package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testDaemonPaths(t *testing.T) Paths {
	t.Helper()
	dir := shortTempDir(t)
	return Paths{
		DataDir:     dir,
		Config:      filepath.Join(dir, "config.json"),
		State:       filepath.Join(dir, "state.json"),
		RunDir:      filepath.Join(dir, "run"),
		Socket:      filepath.Join(dir, "rc.sock"),
		MacIdentity: filepath.Join(dir, "mac-identity.key"),
		Log:         filepath.Join(dir, "daemon.log"),
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func testDaemonConfig(port int) Config {
	cfg := DefaultConfig()
	cfg.Listen = "127.0.0.1:" + strconv.Itoa(port)
	cfg.PublicURL = "http://127.0.0.1:" + strconv.Itoa(port)
	cfg.PollInterval = "60ms"
	cfg.MaxLines = 200
	cfg.MaxBytes = 64 << 10
	cfg.MaxClients = 4
	cfg.MaxConnections = 16
	return cfg
}

func startTestDaemon(t *testing.T, e *fakeTestEnv, paths Paths, cfg Config) *Daemon {
	t.Helper()
	d, err := newDaemon(paths, cfg, &daemonDeps{backend: e.fake, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("newDaemon: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.Stop(ctx)
	})
	return d
}

func TestDaemonAdminLifecycle(t *testing.T) {
	e := newFakeTestEnv(t)
	sid := e.startSession(t, "work", 100, 30, "/bin/sh", "-c", `printf "READY\n"; exec cat`)
	waitCapture(t, e, sid, "READY")
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	cfg.MaxDevices = 0 // local-only test daemon: pairing a second device is allowed
	d := startTestDaemon(t, e, paths, cfg)

	info, err := os.Stat(paths.Socket)
	if err != nil || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode/info: %v err=%v", info.Mode(), err)
	}
	dirInfo, _ := os.Stat(paths.DataDir)
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("data dir mode = %o", dirInfo.Mode().Perm())
	}
	// Socket owned by current user; client accepts it.
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatalf("newAdminClient: %v", err)
	}
	var st AdminStatus
	if err := admin.do(http.MethodGet, "/admin/status", nil, &st); err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.RequirePoP != cfg.RequirePoP {
		t.Fatalf("status require_pop=%v want %v", st.RequirePoP, cfg.RequirePoP)
	}
	if st.Version != Version || st.Commit != BuildCommit || st.BuiltAt != BuildDate || st.PID != os.Getpid() || st.Listen != cfg.Listen || st.PublicURL != cfg.PublicURL {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Second daemon on same data dir fails and does not disturb first.
	d2, err := newDaemon(paths, cfg, &daemonDeps{backend: e.fake, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d2.Start(); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second daemon Start err = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_ = d2.Stop(ctx)
	cancel()

	// Share session by name, idempotently; private sessions stay unshared.
	var sr AdminShareResponse
	if err := admin.do(http.MethodPost, "/admin/share", map[string]string{"session": "work"}, &sr); err != nil {
		t.Fatalf("share: %v", err)
	}
	if !sr.Added || sr.Share.SessionID != sid || !sr.Active {
		t.Fatalf("share response: %+v", sr)
	}
	if err := admin.do(http.MethodPost, "/admin/share", map[string]string{"session": "work"}, &sr); err != nil || sr.Added {
		t.Fatalf("duplicate share: added=%v err=%v", sr.Added, err)
	}
	var listResp struct {
		Sessions []AdminSession `json:"sessions"`
	}
	if err := admin.do(http.MethodGet, "/admin/sessions", nil, &listResp); err != nil {
		t.Fatalf("admin sessions: %v", err)
	}
	if len(listResp.Sessions) != 1 || !listResp.Sessions[0].Active || listResp.Sessions[0].ID != sid || listResp.Sessions[0].Width != 100 || listResp.Sessions[0].Height != 30 {
		t.Fatalf("unexpected admin sessions: %+v", listResp.Sessions)
	}

	// Pair + enroll over the local HTTP listener and authenticate.
	var pair AdminPairResponse
	if err := admin.do(http.MethodPost, "/admin/pair", struct{}{}, &pair); err != nil {
		t.Fatalf("pair: %v", err)
	}
	prefix := fmt.Sprintf("http://127.0.0.1:%d/pair/", port)
	if !strings.HasPrefix(pair.URL, prefix) || !strings.Contains(pair.URL, "#") {
		t.Fatalf("pair URL unexpected: %q", pair.URL)
	}
	capAndSecret := strings.SplitN(strings.TrimPrefix(pair.URL, prefix), "#", 2)
	capability := capAndSecret[0]
	// Fragment is "<secret>.<macPubBase64Url>"; the secret precedes the dot.
	code := strings.SplitN(capAndSecret[1], ".", 2)[0]
	if len(capability) < 40 || len(code) < 40 {
		t.Fatalf("pair URL unexpected: %q", pair.URL)
	}
	// Fragment must pin this daemon's actual Mac identity public key.
	fragParts := strings.SplitN(capAndSecret[1], ".", 2)
	if len(fragParts) != 2 || fragParts[1] != macPublicKeyB64u(d.web.macIdentity) {
		t.Fatalf("pair fragment macPub mismatch: %q", pair.URL)
	}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	body, _ := json.Marshal(map[string]string{"code": code, "name": "Daemon Phone"})
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/enroll/"+capability, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RC-CSRF", "1")
	req.Header.Set("Origin", baseURL)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("enroll status=%d body=%s", resp.StatusCode, data)
	}
	var sessionToken string
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessionToken = c.Value
		}
	}
	if sessionToken == "" {
		t.Fatal("enrollment did not set session cookie")
	}
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/api/sessions", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionToken})
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(data), sid) {
		t.Fatalf("sessions after enroll: %d %s", resp.StatusCode, data)
	}

	// Admin unshare, share again, then device commands through CLI helpers.
	var unshareResp struct {
		Removed int `json:"removed"`
	}
	if err := admin.do(http.MethodPost, "/admin/unshare", map[string]string{"session": "work"}, &unshareResp); err != nil || unshareResp.Removed != 1 {
		t.Fatalf("unshare: %+v err=%v", unshareResp, err)
	}
	if err := admin.do(http.MethodPost, "/admin/share", map[string]string{"session": "work"}, &sr); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := cmdStatus(paths, &out, &errOut); code != 0 || !strings.Contains(out.String(), "version:") ||
		!strings.Contains(out.String(), "require_pop=false") {
		t.Fatalf("cmdStatus code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	// ls is local keeper discovery and works regardless of daemon
	// state; shared marks are asserted by keeper-backend tests.
	if code := cmdList(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("cmdList code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := cmdDevices(paths, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "Daemon Phone") ||
		!strings.Contains(out.String(), "cookie-only (no device key)") {
		t.Fatalf("cmdDevices code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := cmdPair(paths, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "/pair/") {
		t.Fatalf("cmdPair code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	// Find device id from admin devices.
	var devResp struct {
		Devices []DeviceView `json:"devices"`
	}
	if err := admin.do(http.MethodGet, "/admin/devices", nil, &devResp); err != nil || len(devResp.Devices) != 1 {
		t.Fatalf("devices: %+v err=%v", devResp, err)
	}
	out.Reset()
	if code := cmdRevoke(paths, []string{devResp.Devices[0].ID}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "revoked device") {
		t.Fatalf("cmdRevoke code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	// Revoked cookie no longer authenticates.
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/api/sessions", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionToken})
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("revoked cookie status=%d", resp.StatusCode)
	}
	// Bare cmdOff SUSPENDS: shares/device retained, session remains.
	out.Reset()
	if code := cmdOff(paths, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "remote access off") {
		t.Fatalf("cmdOff code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if err := admin.do(http.MethodGet, "/admin/sessions", nil, &listResp); err != nil || len(listResp.Sessions) != 1 {
		t.Fatalf("shares after suspend-off: %+v err=%v, want retained", listResp.Sessions, err)
	}
	// cmdOff --revoke is the emergency operation: shares cleared.
	out.Reset()
	if code := cmdOff(paths, []string{"--revoke"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "revoked") {
		t.Fatalf("cmdOff --revoke code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if err := admin.do(http.MethodGet, "/admin/sessions", nil, &listResp); err != nil || len(listResp.Sessions) != 0 {
		t.Fatalf("shares after off --revoke: %+v err=%v", listResp.Sessions, err)
	}
	if _, err := e.fake.Meta(context.Background(), sid); err != nil {
		t.Fatalf("session lost after off: %v", err)
	}
	// Stop removes socket and preserves the session.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopCancel()
	if err := d.Stop(stopCtx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, err := os.Lstat(paths.Socket); !os.IsNotExist(err) {
		t.Fatalf("socket not removed: %v", err)
	}
	meta, err := e.fake.Meta(context.Background(), sid)
	if err != nil || meta.Width != 100 || meta.Height != 30 {
		t.Fatalf("session changed/lost after daemon stop: %+v err=%v", meta, err)
	}
	if _, err := newAdminClient(paths); err == nil {
		t.Fatal("admin client connected after stop")
	}
}

func TestAdminAttachPIDAndErrors(t *testing.T) {
	e := newFakeTestEnv(t)
	sid := e.startSession(t, "pidwork", 80, 12, "/bin/sleep", "30")
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	fakeMeta, err := e.fake.Meta(context.Background(), sid)
	if err != nil {
		t.Fatal(err)
	}
	panePID := fakeMeta.ChildPID
	if panePID <= 1 {
		t.Fatalf("child pid not found: %d", panePID)
	}
	var sr AdminShareResponse
	if err := admin.do(http.MethodPost, "/admin/share", map[string]int{"pid": panePID}, &sr); err != nil {
		t.Fatalf("share pid: %v", err)
	}
	if sr.Share.SessionID != sid {
		t.Fatalf("shared wrong session: %+v", sr)
	}
	// Both fields / neither / invalid pid errors.
	for _, body := range []any{
		map[string]any{"session": "pidwork", "pid": panePID},
		map[string]any{},
		map[string]int{"pid": 1},
		map[string]int{"pid": -5},
		map[string]string{"session": "does-not-exist"},
	} {
		if err := admin.do(http.MethodPost, "/admin/share", body, nil); err == nil {
			t.Errorf("admin share %+v unexpectedly succeeded", body)
		}
	}
	// Unshare missing / revoke missing / unknown endpoint / wrong method.
	if err := admin.do(http.MethodPost, "/admin/unshare", map[string]string{"session": "missing"}, nil); err == nil {
		t.Error("unshare missing succeeded")
	}
	if err := admin.do(http.MethodPost, "/admin/revoke", map[string]string{"device": "dev-missing"}, nil); err == nil {
		t.Error("revoke missing succeeded")
	}
	if err := admin.do(http.MethodGet, "/admin/unknown", nil, nil); err == nil {
		t.Error("unknown admin endpoint succeeded")
	}
	if err := admin.do(http.MethodGet, "/admin/share", nil, nil); err == nil {
		t.Error("GET admin share succeeded")
	}
	// Malformed admin JSON.
	req, _ := http.NewRequest(http.MethodPost, "http://rc.local/admin/share", strings.NewReader("{"))
	resp, err := admin.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("malformed admin json status=%d", resp.StatusCode)
	}
}

func TestAdminSocketClientSafetyAndStale(t *testing.T) {
	// Missing socket.
	paths := testDaemonPaths(t)
	if _, err := newAdminClient(paths); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("missing socket error = %v", err)
	}
	// Non-socket path.
	if err := os.WriteFile(paths.Socket, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newAdminClient(paths); err == nil || !strings.Contains(err.Error(), "not a Unix socket") {
		t.Fatalf("non-socket error = %v", err)
	}
	_ = os.Remove(paths.Socket)

	// Unsafe socket permissions rejected by client and doctor.
	ln, err := net.Listen("unix", paths.Socket)
	if err != nil {
		t.Fatal(err)
	}
	ul := ln.(*net.UnixListener)
	ul.SetUnlinkOnClose(false)
	if err := os.Chmod(paths.Socket, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := newAdminClient(paths); err == nil || !strings.Contains(err.Error(), "unsafe socket permissions") {
		t.Fatalf("unsafe socket error = %v", err)
	}
	_ = ln.Close()
	_ = os.Remove(paths.Socket)

	// Stale socket is replaced on daemon start.
	ln2, err := net.Listen("unix", paths.Socket)
	if err != nil {
		t.Fatal(err)
	}
	ul2 := ln2.(*net.UnixListener)
	ul2.SetUnlinkOnClose(false)
	_ = ln2.Close()
	e := newFakeTestEnv(t)
	_ = e.startSession(t, "stale", 80, 12, "/bin/cat")
	d := startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	if _, err := newAdminClient(paths); err != nil {
		t.Fatalf("client after stale cleanup: %v", err)
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := d.Stop(stopCtx); err != nil {
		t.Fatal(err)
	}
}

// TestEnableResharesLiveSessionsAfterOff covers the owner-reported
// acceptance flow with delta5 D5-05 semantics: revoking OFF clears
// share registrations while keeper sessions keep running, recording
// the exact identities it cleared. Turning exposure back ON restores
// precisely those identities (exact-identity AddShare path) so a
// re-paired phone sees the still-running session again — but NEVER
// sessions that were explicitly unshared or never shared, and an
// unshare issued while OFF cancels the pending restore.
func TestEnableResharesLiveSessionsAfterOff(t *testing.T) {
	e := newFakeTestEnv(t)
	sid := e.startSession(t, "reshareme", 95, 25, "/bin/cat")
	sidPrivate := e.startSession(t, "privateme", 95, 25, "/bin/cat")
	sidLocal := e.startSession(t, "localonly", 95, 25, "/bin/cat")
	_ = sidLocal // never shared: must never be restored (D5-05)
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	tlsPort := freeTCPPort(t)
	cfg.E2EEListen = fmt.Sprintf("127.0.0.1:%d", tlsPort)
	cfg.VerifierURL = "https://verifier.example.com"
	cfg.RequirePoP = true
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", tlsPort)
	cfg.PublicHosts = []string{"rc.test"}
	d := startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	share := func(name string) {
		t.Helper()
		if err := admin.do(http.MethodPost, "/admin/share", map[string]string{"session": name}, nil); err != nil {
			t.Fatal(err)
		}
	}
	unshare := func(name string) {
		t.Helper()
		var resp struct {
			Removed int `json:"removed"`
		}
		if err := admin.do(http.MethodPost, "/admin/unshare", map[string]string{"session": name}, &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Removed < 1 {
			t.Fatalf("unshare %s: removed=%d, want >=1", name, resp.Removed)
		}
	}
	expose := func(readOnly *bool) bool {
		t.Helper()
		var exposeResp struct {
			Exposed bool `json:"exposed"`
		}
		if err := admin.do(http.MethodPost, "/admin/expose", struct {
			Enabled    bool  `json:"enabled"`
			TTLSeconds int64 `json:"ttl_seconds,omitempty"`
			ReadOnly   *bool `json:"read_only,omitempty"`
		}{Enabled: true, ReadOnly: readOnly}, &exposeResp); err != nil {
			t.Fatal(err)
		}
		return exposeResp.Exposed
	}
	off := func() {
		t.Helper()
		var offResp AdminOffResponse
		if err := admin.do(http.MethodPost, "/admin/off", struct{}{}, &offResp); err != nil {
			t.Fatal(err)
		}
	}
	sharedIDs := func() map[string]bool {
		out := map[string]bool{}
		for _, sh := range d.store.ListShares() {
			out[sh.SessionID] = true
		}
		return out
	}

	// Share two sessions, explicitly unshare one, leave one local.
	share("reshareme")
	share("privateme")
	unshare("privateme")
	if got := sharedIDs(); len(got) != 1 || !got[sid] {
		t.Fatalf("after share/unshare: shares = %v, want only %s", got, sid)
	}
	// Enable read-only first: the policy must survive off -> on
	// (dashboard bare enable omits read_only; never silently
	// becomes writable).
	if !expose(boolPtr(true)) {
		t.Fatal("expose-on did not report exposed")
	}
	off()
	if got := d.store.ListShares(); len(got) != 0 {
		t.Fatalf("after off: shares = %+v, want 0", got)
	}
	if _, err := e.fake.Meta(context.Background(), sid); err != nil {
		t.Fatalf("session must survive off: %v", err)
	}
	// Pending-restore set = exactly what off cleared: reshareme only.
	pend := d.store.PendingReshares()
	if len(pend) != 1 || pend[0].SessionID != sid {
		t.Fatalf("after off: pending = %+v, want only %s", pend, sid)
	}
	// ON again: only the recorded identity is restored.
	if !expose(nil) {
		t.Fatal("expose-on did not report exposed")
	}
	if got := sharedIDs(); len(got) != 1 || !got[sid] || got[sidPrivate] {
		t.Fatalf("after on: shares = %v, want only restored %s (not unshared %s, not never-shared)", got, sid, sidPrivate)
	}
	if got := d.store.PendingReshares(); len(got) != 0 {
		t.Fatalf("after on: pending = %+v, want drained", got)
	}
	// Read-only retained across off -> on with omitted policy.
	var st AdminStatus
	if err := admin.do(http.MethodGet, "/admin/status", nil, &st); err != nil {
		t.Fatal(err)
	}
	if !st.ReadOnly {
		t.Fatal("read-only policy lost across off -> on")
	}
	// Idempotent: a second enable must not duplicate or resurrect.
	if !expose(nil) {
		t.Fatal("second expose-on did not report exposed")
	}
	if got := sharedIDs(); len(got) != 1 {
		t.Fatalf("after second on: shares = %v, want still 1", got)
	}
	// Unshare WHILE OFF cancels the pending restore (D5-05).
	off()
	unshare("reshareme")
	if got := d.store.PendingReshares(); len(got) != 0 {
		t.Fatalf("after off+unshare: pending = %+v, want cancelled", got)
	}
	if !expose(nil) {
		t.Fatal("expose-on did not report exposed")
	}
	if got := sharedIDs(); len(got) != 0 {
		t.Fatalf("after on following off+unshare: shares = %v, want 0 (unshare must win)", got)
	}
	// A fresh manual share + off -> on restores again (intent re-established).
	share("reshareme")
	off()
	if !expose(nil) {
		t.Fatal("expose-on did not report exposed")
	}
	if got := sharedIDs(); len(got) != 1 || !got[sid] {
		t.Fatalf("after manual re-share cycle: shares = %v, want %s restored", got, sid)
	}
}

// TestSuspendOffRetainsDeviceAndShares covers the owner-chosen
// OFF semantics: bare `rc off` (and dashboard O) SUSPENDS like TTL
// expiry — gate+tunnel close, pending enrollments cancelled, but
// the paired device, shares and read-only policy survive, so the
// next ON reconnects the same credential without re-pairing.
// Explicit revocation (cmdRevoke / rc off --revoke) still works
// immediately, including while suspended.
func TestSuspendOffRetainsDeviceAndShares(t *testing.T) {
	e := newFakeTestEnv(t)
	sid := e.startSession(t, "suspendme", 95, 25, "/bin/cat")
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	baseURL := "http://127.0.0.1:" + strconv.Itoa(port)
	client := &http.Client{Timeout: 5 * time.Second}
	d := startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.do(http.MethodPost, "/admin/share", map[string]string{"session": "suspendme"}, nil); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	issuePair := func() (capability, code string) {
		t.Helper()
		var pair AdminPairResponse
		if err := admin.do(http.MethodPost, "/admin/pair", struct{}{}, &pair); err != nil {
			t.Fatal(err)
		}
		code = strings.SplitN(pair.URL[strings.LastIndex(pair.URL, "#")+1:], ".", 2)[0]
		capability = pair.URL[strings.LastIndex(pair.URL, "/pair/")+len("/pair/") : strings.LastIndex(pair.URL, "#")]
		return capability, code
	}
	redeem := func(capability, code string) int {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"code": code, "name": "Suspend Phone"})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/enroll/"+capability, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-RC-CSRF", "1")
		req.Header.Set("Origin", baseURL)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	enroll := func() string {
		t.Helper()
		capability, code := issuePair()
		body, _ := json.Marshal(map[string]string{"code": code, "name": "Suspend Phone"})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/enroll/"+capability, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-RC-CSRF", "1")
		req.Header.Set("Origin", baseURL)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("enroll status=%d", resp.StatusCode)
		}
		for _, c := range resp.Cookies() {
			if c.Name == sessionCookieName {
				return c.Value
			}
		}
		t.Fatal("enroll issued no session cookie")
		return ""
	}
	// A pending enrollment issued BEFORE a suspend must not stay
	// redeemable after it (single-device limit prevents issuing
	// the pair after enrollment, so test cancellation up front).
	capEarly, codeEarly := issuePair()
	if code := cmdOff(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("cmdOff (early suspend) code=%d err=%q", code, errOut.String())
	}
	if st := redeem(capEarly, codeEarly); st < 400 {
		t.Fatalf("pre-suspend enrollment redeemable after suspend: status=%d", st)
	}
	token := enroll()
	var devResp struct {
		Devices []DeviceView `json:"devices"`
	}
	if err := admin.do(http.MethodGet, "/admin/devices", nil, &devResp); err != nil || len(devResp.Devices) != 1 {
		t.Fatalf("devices after enroll: %+v err=%v", devResp, err)
	}
	deviceID := devResp.Devices[0].ID
	cookieOK := func() int {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/sessions", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := cookieOK(); code != 200 {
		t.Fatalf("cookie auth after enroll: %d, want 200", code)
	}
	// Suspend: device + share retained, exposure off.
	out.Reset()
	if code := cmdOff(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("cmdOff suspend code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if got := d.store.ListShares(); len(got) != 1 || got[0].SessionID != sid {
		t.Fatalf("shares after suspend: %+v, want retained", got)
	}
	if got := d.store.ListDevices(); len(got) != 1 {
		t.Fatalf("devices after suspend: %+v, want retained", got)
	}
	var st AdminStatus
	if err := admin.do(http.MethodGet, "/admin/status", nil, &st); err != nil || st.Exposed {
		t.Fatalf("status after suspend: exposed=%v err=%v, want off", st.Exposed, err)
	}
	// (Pending-enrollment cancellation is asserted up front:
	// the single-device limit prevents issuing a second pair
	// while enrolled.)
	// Same credential still authenticates after suspend (plain
	// loopback mode has no gate to reopen; in E2EE mode the gate
	// reopen is the TTL-identical setExposure(true) path).
	if code := cookieOK(); code != 200 {
		t.Fatalf("cookie auth after suspend: %d, want 200 (credential retained)", code)
	}
	if got := d.store.ListShares(); len(got) != 1 {
		t.Fatalf("shares after on: %+v, want retained", got)
	}
	// Revoke WHILE SUSPENDED is immediate and permanent.
	if code := cmdOff(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("third cmdOff code=%d", code)
	}
	out.Reset()
	if code := cmdRevoke(paths, []string{deviceID}, &out, &errOut); code != 0 {
		t.Fatalf("cmdRevoke while suspended code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if got := d.store.ListDevices(); len(got) != 0 {
		t.Fatalf("devices after revoke while suspended: %+v, want 0", got)
	}
	if code := cookieOK(); code != 401 {
		t.Fatalf("cookie auth after revoke: %d, want 401", code)
	}
}

func TestDaemonRestartPreservesDevicesSharesAndSessions(t *testing.T) {
	e := newFakeTestEnv(t)
	sid := e.startSession(t, "persist", 95, 25, "/bin/cat")
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	baseURL := "http://127.0.0.1:" + strconv.Itoa(port)
	client := &http.Client{Timeout: 5 * time.Second}

	d1, err := newDaemon(paths, cfg, &daemonDeps{backend: e.fake, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d1.Start(); err != nil {
		t.Fatal(err)
	}
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.do(http.MethodPost, "/admin/share", map[string]string{"session": "persist"}, nil); err != nil {
		t.Fatal(err)
	}
	var pair AdminPairResponse
	if err := admin.do(http.MethodPost, "/admin/pair", struct{}{}, &pair); err != nil {
		t.Fatal(err)
	}
	code := strings.SplitN(pair.URL[strings.LastIndex(pair.URL, "#")+1:], ".", 2)[0]
	capability := pair.URL[strings.LastIndex(pair.URL, "/pair/")+len("/pair/") : strings.LastIndex(pair.URL, "#")]
	body, _ := json.Marshal(map[string]string{"code": code, "name": "Restart Phone"})
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/enroll/"+capability, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RC-CSRF", "1")
	req.Header.Set("Origin", baseURL)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var token string
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			token = c.Value
		}
	}
	if token == "" {
		t.Fatal("no cookie")
	}
	identityBefore := macPublicKeyB64u(d1.web.macIdentity)
	stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := d1.Stop(stopCtx); err != nil {
		t.Fatalf("d1 stop: %v", err)
	}
	cancel()

	// Restart daemon on same data/config; the session is never touched.
	// The Mac identity file (paths.MacIdentity) must persist across restart
	// so previously pinned pairings keep verifying.
	d2, err := newDaemon(paths, cfg, &daemonDeps{backend: e.fake, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("restart newDaemon: %v", err)
	}
	if err := d2.Start(); err != nil {
		t.Fatalf("restart Start: %v", err)
	}
	if got := macPublicKeyB64u(d2.web.macIdentity); got != identityBefore {
		t.Fatalf("mac identity changed across restart: before=%q after=%q", identityBefore, got)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d2.Stop(ctx)
	}()
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/api/sessions", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(data), sid) {
		t.Fatalf("device/share not preserved across restart: %d %s", resp.StatusCode, data)
	}
	meta, err := e.fake.Meta(context.Background(), sid)
	if err != nil || meta.Width != 95 || meta.Height != 25 {
		t.Fatalf("session changed after daemon restart: %+v err=%v", meta, err)
	}
}

func TestDaemonAttachAndUnshareCommands(t *testing.T) {
	e := newFakeTestEnv(t)
	_ = e.startSession(t, "cliwork", 80, 12, "/bin/cat")
	paths := testDaemonPaths(t)
	startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	var out, errOut bytes.Buffer
	if code := cmdShare(paths, []string{"cliwork"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "shared cliwork") {
		t.Fatalf("cmdShare code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := cmdShare(paths, []string{"cliwork"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "already shared") {
		t.Fatalf("cmdShare duplicate code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := cmdUnshare(paths, []string{"cliwork"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "unshared 1") {
		t.Fatalf("cmdUnshare code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if code := cmdShare(paths, []string{"missing"}, &out, &errOut); code == 0 {
		t.Fatal("cmdShare missing succeeded")
	}
	if code := cmdUnshare(paths, []string{"missing"}, &out, &errOut); code == 0 {
		t.Fatal("cmdUnshare missing succeeded")
	}
}

func TestAdminExactShareIdentity(t *testing.T) {
	e := newFakeTestEnv(t)
	sid := e.startSession(t, "race", 80, 12, "/bin/cat")
	paths := testDaemonPaths(t)
	d := startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := e.fake.ResolveSelector(context.Background(), "race")
	if err != nil {
		t.Fatal(err)
	}
	var resp AdminShareResponse
	exact := map[string]any{
		"session_id":     meta.ID,
		"name":           meta.Name,
		"created":        meta.Created,
		"keeper_pid":     meta.KeeperPID,
		"keeper_started": meta.KeeperStarted,
	}
	if err := admin.do(http.MethodPost, "/admin/share", exact, &resp); err != nil || !resp.Added {
		t.Fatalf("exact share: %+v err=%v", resp, err)
	}
	// Simulate identity replacement with the same session name.
	e.fake.Remove(sid)
	newID := e.startSession(t, "race", 80, 12, "/bin/cat")
	newMeta, err := e.fake.ResolveSelector(context.Background(), "race")
	if err != nil {
		t.Fatal(err)
	}
	_ = newID
	if err := admin.do(http.MethodPost, "/admin/share", exact, nil); err == nil {
		t.Fatal("exact share of replaced session unexpectedly succeeded")
	}
	if d.store.MatchShare(newMeta) {
		t.Fatal("replacement session was shared by stale identity")
	}
	// Mismatched identity for the current session is rejected.
	bad := map[string]any{
		"session_id":     newMeta.ID,
		"name":           newMeta.Name,
		"created":        newMeta.Created + 1,
		"keeper_pid":     newMeta.KeeperPID,
		"keeper_started": newMeta.KeeperStarted,
	}
	if err := admin.do(http.MethodPost, "/admin/share", bad, nil); err == nil || !strings.Contains(err.Error(), "identity changed") {
		t.Fatalf("mismatched exact share error = %v", err)
	}
	good := map[string]any{
		"session_id":     newMeta.ID,
		"name":           newMeta.Name,
		"created":        newMeta.Created,
		"keeper_pid":     newMeta.KeeperPID,
		"keeper_started": newMeta.KeeperStarted,
	}
	if err := admin.do(http.MethodPost, "/admin/share", good, &resp); err != nil || !resp.Added {
		t.Fatalf("exact share new identity: %+v err=%v", resp, err)
	}
	// Partial exact identity is rejected.
	partial := map[string]any{"session_id": newMeta.ID, "name": newMeta.Name}
	if err := admin.do(http.MethodPost, "/admin/share", partial, nil); err == nil {
		t.Fatal("partial exact identity accepted")
	}
}

func TestDaemonStopBoundedWithStalledPoll(t *testing.T) {
	e := newFakeTestEnv(t)
	_ = e.startSession(t, "stall", 80, 12, "/bin/cat")
	paths := testDaemonPaths(t)
	d, err := newDaemon(paths, testDaemonConfig(freeTCPPort(t)), &daemonDeps{backend: e.fake, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	// Replace the hub with a poller that deliberately ignores cancellation.
	oldHub := d.web.hub
	_ = oldHub.closeContext(context.Background())
	pollStarted := make(chan struct{}, 1)
	release := make(chan struct{})
	stalled := newHub(10*time.Millisecond, time.Hour, func(ctx context.Context, id string) (Snapshot, error) {
		select {
		case pollStarted <- struct{}{}:
		default:
		}
		<-release
		return Snapshot{}, context.Canceled
	})
	d.web.hub = stalled
	_, unsub := stalled.subscribe("$0")
	defer unsub()
	select {
	case <-pollStarted:
	case <-time.After(time.Second):
		t.Fatal("stalled poller did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = d.Stop(ctx)
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("Stop exceeded bound: %s", elapsed)
	}
	if err == nil {
		t.Fatal("expected Stop error when poller ignores cancellation beyond context")
	}
	close(release)
	select {
	case <-stalled.done:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled poller did not exit after release")
	}
}

func TestDaemonStartReleasesLockOnUnixListenFailure(t *testing.T) {
	e := newFakeTestEnv(t)
	_ = e.startSession(t, "locktest", 80, 12, "/bin/cat")
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	badPaths := paths
	badPaths.Socket = filepath.Join(paths.DataDir, "missing-parent", "rc.sock")
	d1, err := newDaemon(badPaths, cfg, &daemonDeps{backend: e.fake, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d1.Start(); err == nil {
		t.Fatal("Start succeeded with missing socket parent")
	}
	if held, err := daemonLockHeld(paths.DataDir); err != nil || held {
		t.Fatalf("failed Start leaked daemon lock: held=%v err=%v", held, err)
	}
	// Same data dir can start on a retry / new daemon immediately.
	d2, err := newDaemon(paths, cfg, &daemonDeps{backend: e.fake, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d2.Start(); err != nil {
		t.Fatalf("retry Start after failed Start: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d2.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func TestDaemonStopFlushesBeforeUnlock(t *testing.T) {
	e := newFakeTestEnv(t)
	_ = e.startSession(t, "stopflush", 80, 12, "/bin/cat")
	paths := testDaemonPaths(t)
	d := startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	// Hold the store mutex so Stop blocks inside Flush. The daemon flock and
	// socket must remain owned until after Flush returns.
	d.store.mu.Lock()
	locked := true
	defer func() {
		if locked {
			d.store.mu.Unlock()
		}
	}()
	stopDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stopDone <- d.Stop(ctx)
	}()
	select {
	case err := <-stopDone:
		t.Fatalf("Stop completed while store flush was blocked: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	held, err := daemonLockHeld(paths.DataDir)
	if err != nil || !held {
		t.Fatalf("daemon lock released before Flush completed: held=%v err=%v", held, err)
	}
	if owner, err := acquireDaemonLock(paths.DataDir); err == nil {
		owner.Close()
		t.Fatal("successor acquired daemon lock before Flush completed")
	}
	d.store.mu.Unlock()
	locked = false
	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Stop did not complete after Flush was released")
	}
	if held, err := daemonLockHeld(paths.DataDir); err != nil || held {
		t.Fatalf("daemon lock still held after Stop: held=%v err=%v", held, err)
	}
	if _, err := os.Lstat(paths.Socket); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after Stop: %v", err)
	}
}

func TestAdminErrorDetailNotOpaque(t *testing.T) {
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	d, err := newDaemon(paths, cfg, &daemonDeps{backend: &FakeBackend{ListErr: errors.New("backend unavailable")}, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.Stop(ctx)
	})
	_ = startKeeperInPaths(t, paths, "whatever", "/bin/sleep", "30")
	var out, errOut bytes.Buffer
	if code := cmdShare(paths, []string{"whatever"}, &out, &errOut); code != 1 {
		t.Fatalf("share with broken backend code=%d want 1 out=%q err=%q", code, out.String(), errOut.String())
	}
	s := errOut.String()
	if !strings.Contains(s, "internal error:") || strings.TrimSpace(s) == "rc: internal error" {
		t.Fatalf("opaque error: %q", s)
	}
}

func TestDaemonPairMaxDevicesReplace(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	cfg.MaxDevices = 1
	_ = startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	enroll := func(pairURL string) (string, string) {
		t.Helper()
		capability := pairURL[strings.LastIndex(pairURL, "/pair/")+len("/pair/") : strings.LastIndex(pairURL, "#")]
		code := strings.SplitN(pairURL[strings.LastIndex(pairURL, "#")+1:], ".", 2)[0]
		body, _ := json.Marshal(map[string]string{"code": code, "name": "Limit Phone"})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/enroll/"+capability, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-RC-CSRF", "1")
		req.Header.Set("Origin", baseURL)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("enroll status=%d", resp.StatusCode)
		}
		var token string
		for _, c := range resp.Cookies() {
			if c.Name == sessionCookieName {
				token = c.Value
			}
		}
		if token == "" || resp.Header.Get("X-RC-Device-Id") == "" {
			t.Fatal("enroll missing token/device")
		}
		return token, resp.Header.Get("X-RC-Device-Id")
	}

	var pair1 AdminPairResponse
	if err := admin.do(http.MethodPost, "/admin/pair", struct{}{}, &pair1); err != nil {
		t.Fatal(err)
	}
	tok1, dev1 := enroll(pair1.URL)

	// At limit: plain pair is refused locally with an actionable message.
	var pairX AdminPairResponse
	if err := admin.do(http.MethodPost, "/admin/pair", struct{}{}, &pairX); err == nil || !strings.Contains(err.Error(), "device limit") {
		t.Fatalf("pair at limit err=%v want device limit refusal", err)
	}
	// CLI without --replace also refuses (exit 1).
	var outBuf, errBuf bytes.Buffer
	if code := cmdPair(paths, nil, &outBuf, &errBuf); code != 1 {
		t.Fatalf("cmdPair at limit code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}

	// --replace revokes the existing device (closing its access) and pairs anew.
	var pair3 AdminPairResponse
	if err := admin.do(http.MethodPost, "/admin/pair", struct {
		Replace bool `json:"replace"`
	}{Replace: true}, &pair3); err != nil {
		t.Fatal(err)
	}
	if pair3.ReplacedDevice != dev1 {
		t.Fatalf("replaced=%q want %q", pair3.ReplacedDevice, dev1)
	}
	tok3, _ := enroll(pair3.URL)
	if st, _, _ := testGet(t, client, baseURL, tok1); st != 401 {
		t.Fatalf("replaced device token status=%d want 401", st)
	}
	if st, _, _ := testGet(t, client, baseURL, tok3); st != 200 {
		t.Fatalf("replacement device token status=%d want 200", st)
	}

	// CLI --replace works end to end.
	outBuf.Reset()
	errBuf.Reset()
	if code := cmdPair(paths, []string{"--replace"}, &outBuf, &errBuf); code != 0 || !strings.Contains(outBuf.String(), "Replaced device") {
		t.Fatalf("cmdPair --replace code=%d out=%q err=%q", code, outBuf.String(), errBuf.String())
	}
}

func TestDaemonPairReplaceExcessDevices(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	cfg.MaxDevices = 0 // enroll two devices before tightening the limit
	d := startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	enroll := func(pairURL string) string {
		t.Helper()
		capability := pairURL[strings.LastIndex(pairURL, "/pair/")+len("/pair/") : strings.LastIndex(pairURL, "#")]
		code := strings.SplitN(pairURL[strings.LastIndex(pairURL, "#")+1:], ".", 2)[0]
		body, _ := json.Marshal(map[string]string{"code": code, "name": "Excess Phone"})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/enroll/"+capability, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-RC-CSRF", "1")
		req.Header.Set("Origin", baseURL)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("enroll status=%d", resp.StatusCode)
		}
		return resp.Header.Get("X-RC-Device-Id")
	}
	pairEnroll := func() string {
		var pr AdminPairResponse
		if err := admin.do(http.MethodPost, "/admin/pair", struct{}{}, &pr); err != nil {
			t.Fatal(err)
		}
		return enroll(pr.URL)
	}
	devA := pairEnroll()
	devB := pairEnroll()
	// Owner lowers the limit to 1 without revoking anyone (as after a
	// config edit + restart); --replace must free a real slot.
	d.store.SetMaxDevices(1)
	d.cfg.MaxDevices = 1
	var pairR AdminPairResponse
	if err := admin.do(http.MethodPost, "/admin/pair", struct {
		Replace bool `json:"replace"`
	}{Replace: true}, &pairR); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pairR.ReplacedDevice, devA) || !strings.Contains(pairR.ReplacedDevice, devB) {
		t.Fatalf("replaced=%q want both %q and %q", pairR.ReplacedDevice, devA, devB)
	}
	_ = enroll(pairR.URL) // must succeed now that both slots were freed
}

// dialRetry retries a TCP dial until the gated listener has (re)bound
// its underlying socket after an enable transition.
func dialRetry(t *testing.T, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err == nil {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Exposure never survives a daemon restart: the gate starts off and
// the underlying socket stays closed until `rc expose on` again.
func TestExposureDoesNotSurviveRestart(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	tlsPort := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	cfg.RequirePoP = true
	cfg.E2EEListen = fmt.Sprintf("127.0.0.1:%d", tlsPort)
	cfg.VerifierURL = "https://verifier.example.com"
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", tlsPort)
	cfg.PublicHosts = []string{"rc.test"}
	d := startTestDaemon(t, e, paths, cfg)
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", tlsPort)
	dialRetry(t, addr).Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	d2 := startTestDaemon(t, e, paths, cfg)
	if d2.exposeGate == nil || d2.exposeGate.Enabled() {
		t.Fatal("exposure enabled after restart")
	}
	if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		conn.Close()
		t.Fatal("e2ee listener reachable after restart with exposure never re-enabled")
	}
}

// The write gate must deny in read-only windows AND whenever exposure
// is off (a write queued across the end of a read-only window must not
// slip through on the cleared flag), and in-flight writes drain before
// an exposure transition returns.
func TestWriteGateDeniesWhenDisabledOrReadOnly(t *testing.T) {
	e := newFakeTestEnv(t)
	sid := e.startSession(t, "gatecat", 80, 12, "/bin/sh", "-c", "exec cat")
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	tlsPort := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	cfg.RequirePoP = true
	cfg.E2EEListen = fmt.Sprintf("127.0.0.1:%d", tlsPort)
	cfg.VerifierURL = "https://verifier.example.com"
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", tlsPort)
	cfg.PublicHosts = []string{"rc.test"}
	d := startTestDaemon(t, e, paths, cfg)
	// Share the fixture session through the store directly (the
	// daemon's backend is the same test env).
	meta, err := e.fake.ResolveSelector(context.Background(), "gatecat")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.store.AddShare(meta); err != nil {
		t.Fatal(err)
	}
	_ = sid
	if !d.web.readOnly() {
		t.Fatal("writable before any exposure (gate exists but disabled)")
	}
	if err := d.setExposure(true, time.Hour, boolPtr(true)); err != nil {
		t.Fatal(err)
	}
	if !d.web.readOnly() {
		t.Fatal("writable in read-only window")
	}
	// Outstanding challenges die at disable (checked against a fresh
	// challenge minted inside the window).
	nonce, _, err := d.web.issuePoPChallenge("dev-gate")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.setExposure(false, 0, boolPtr(false)); err != nil {
		t.Fatal(err)
	}
	if !d.web.readOnly() {
		t.Fatal("writable after exposure off (queued-write bypass)")
	}
	if d.web.consumePoPChallenge(nonce, "dev-gate") {
		t.Fatal("PoP challenge from ended window still consumable")
	}
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatal(err)
	}
	if d.web.readOnly() {
		t.Fatal("read-only denied a normal read-write window")
	}
	// Past the wall deadline (e.g. after wake from sleep) writes are
	// denied even before the watchdog tears the window down.
	d.exposeGate.state().wallDeadline.Store(time.Now().Add(-time.Second).UnixNano())
	if !d.web.readOnly() {
		t.Fatal("writable past wall deadline")
	}
	d.exposeGate.state().wallDeadline.Store(0)
	if d.web.consumePoPChallenge(nonce, "dev-gate") {
		t.Fatal("PoP challenge resurrected in a later window")
	}
}

type temporaryAcceptError struct{}

func (temporaryAcceptError) Error() string   { return "temporary accept error" }
func (temporaryAcceptError) Timeout() bool   { return false }
func (temporaryAcceptError) Temporary() bool { return true }

type flakyListener struct {
	net.Listener
	failures int
	err      error // nil means temporaryAcceptError
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures > 0 {
		l.failures--
		if l.err != nil {
			return nil, l.err
		}
		return nil, temporaryAcceptError{}
	}
	return l.Listener.Accept()
}

type permanentAcceptError struct{}

func (permanentAcceptError) Error() string   { return "permanent accept error" }
func (permanentAcceptError) Timeout() bool   { return false }
func (permanentAcceptError) Temporary() bool { return false }

// A non-temporary Accept error clears and closes the socket (no leak:
// the address is immediately rebindable) and surfaces from Serve.
func TestGatedListenerPermanentAcceptErrorClosesSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	g := newGatedListener(func() (net.Listener, error) {
		real, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return &flakyListener{Listener: real, failures: 1, err: permanentAcceptError{}}, nil
	}, nil, nil)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(g) }()
	g.SetEnabled(true)
	select {
	case serr := <-serveErr:
		if serr == nil {
			t.Fatal("Serve returned nil on permanent Accept error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not surface the permanent Accept error")
	}
	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("address still bound after permanent Accept error (socket leaked): %v", err)
	}
	ln2.Close()
}

// A temporary Accept error must not leak the bound socket: the retry
// reuses it (bind happens exactly once) and the server recovers.
func TestGatedListenerTemporaryAcceptErrorKeepsSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	binds := 0
	g := newGatedListener(func() (net.Listener, error) {
		binds++
		real, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return &flakyListener{Listener: real, failures: 3}, nil
	}, nil, nil)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(g) }()
	defer srv.Close()
	g.SetEnabled(true)
	client := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Get("http://" + addr + "/")
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve never recovered from temporary Accept errors: %v (binds=%d)", err, binds)
		}
		select {
		case serr := <-serveErr:
			t.Fatalf("Serve died on temporary Accept error: %v", serr)
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
	if binds != 1 {
		t.Fatalf("binds=%d, want 1 (temporary errors must reuse the socket)", binds)
	}
	// Disable must still close the (single) underlying socket.
	g.SetEnabled(false)
	if conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("port still accepting after disable (socket leaked)")
	}
}

// Exposure publishes disabled BEFORE draining writers, so a writer
// stalled under authGate.RLock cannot keep `rc expose off` atomic-
// ally stuck in the enabled state.
func TestExposurePublishesBeforeDrain(t *testing.T) {
	ws := &WebServer{popChallenges: make(map[string]popChallengeEntry)}
	d := &Daemon{exposeGate: &gatedListener{gate: &gateState{}}, web: ws}
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatal(err)
	}
	ws.authGate.RLock() // simulate an in-flight writer
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = d.setExposure(false, 0, boolPtr(false))
	}()
	deadline := time.Now().Add(3 * time.Second)
	for d.exposeGate.Enabled() {
		if time.Now().After(deadline) {
			ws.authGate.RUnlock()
			t.Fatal("gate still enabled while drain blocked (publish-after-drain)")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ws.authGate.RUnlock()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("setExposure did not return after writer released")
	}
}

func TestGatedListenerServeSurvivesToggleStorm(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	g := newGatedListener(func() (net.Listener, error) { return net.Listen("tcp", addr) }, nil, nil)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(g) }()
	defer srv.Close()
	for i := 0; i < 100; i++ {
		g.SetEnabled(i%2 == 0)
		time.Sleep(time.Millisecond)
	}
	g.SetEnabled(true)
	client := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Get("http://" + addr + "/")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status=%d", resp.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("HTTP serve never recovered after toggle storm: %v", err)
		}
		select {
		case serr := <-serveErr:
			t.Fatalf("http.Server.Serve died during storm: %v", serr)
		default:
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSetExposureDefaultAndMaxTTL(t *testing.T) {
	d := &Daemon{exposeGate: &gatedListener{gate: &gateState{}}}
	if err := d.setExposure(true, 25*time.Hour, boolPtr(false)); err == nil {
		t.Fatal("ttl over 24h accepted")
	}
	if err := d.setExposure(true, 0, boolPtr(true)); err != nil {
		t.Fatal(err)
	}
	until := d.exposedUntil()
	if until.IsZero() {
		t.Fatal("zero ttl did not produce the finite default window")
	}
	if until.Sub(time.Now()) < defaultExposeTTL-time.Minute || until.Sub(time.Now()) > defaultExposeTTL {
		t.Fatalf("default window ends at %v, want ~%s from now", until, defaultExposeTTL)
	}
	if !d.exposeGate.state().readOnly.Load() {
		t.Fatal("read-only window not recorded on gate")
	}
	if err := d.setExposure(false, 0, boolPtr(false)); err != nil {
		t.Fatal(err)
	}
	// Exposure is off (writes denied via !enabled), but the
	// read-only POLICY is retained for the next bare enable —
	// clearing it here was the H07 silent-upgrade bug.
	enabled, policyRO, _, _ := d.exposeGate.state().policy()
	if enabled {
		t.Fatal("exposure still enabled after off")
	}
	if !policyRO {
		t.Fatal("read-only policy not retained across exposure off")
	}
}

// Rapid off/on toggle storms must never wedge a listener: ending
// enabled means the socket is bound and accepting.
func TestGatedListenerToggleStormRebinds(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	g := newGatedListener(func() (net.Listener, error) { return net.Listen("tcp", addr) }, nil, nil)
	defer g.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := g.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for i := 0; i < 200; i++ {
		g.SetEnabled(i%2 == 0)
	}
	g.SetEnabled(true)
	c := dialRetry(t, addr)
	defer c.Close()
	select {
	case ac := <-accepted:
		ac.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("listener never accepted after toggle storm ending enabled (missed wakeup)")
	}
}

func TestGatedListenerNoSurvivorAfterOff(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // gated listener (re)binds lazily while enabled
	g := newGatedListener(func() (net.Listener, error) { return net.Listen("tcp", addr) }, nil, nil)
	defer g.Close()
	accepted := make(chan net.Conn, 64)
	go func() {
		for {
			c, err := g.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for i := 0; i < 20; i++ {
		g.SetEnabled(true)
		client := dialRetry(t, addr)
		// Race the disable against Accept registering the connection:
		// whichever side wins, the connection must end up closed.
		g.SetEnabled(false)
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, rerr := client.Read(make([]byte, 1))
		if rerr == nil {
			t.Fatalf("iteration %d: connection survived expose off", i)
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("iteration %d: connection still open after expose off (read timed out)", i)
		}
		client.Close()
		select {
		case c := <-accepted:
			c.Close()
		default:
		}
	}
}

func TestDaemonExposeTTL(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	directPort := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	cfg.E2EEListen = fmt.Sprintf("127.0.0.1:%d", directPort)
	cfg.VerifierURL = "https://verifier.example.com"
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", directPort)
	cfg.PublicHosts = []string{"rc.test"}
	cfg.RequirePoP = true
	_ = startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	status := func() AdminStatus {
		var st AdminStatus
		if err := admin.do(http.MethodGet, "/admin/status", nil, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	// Enable with a 1s TTL: expires server-side with no client action.
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": true, "ttl_seconds": 1}, nil); err != nil {
		t.Fatal(err)
	}
	st := status()
	if !st.Exposed || st.ExposedUntil == "" {
		t.Fatalf("after ttl on: exposed=%v until=%q", st.Exposed, st.ExposedUntil)
	}
	time.Sleep(1600 * time.Millisecond)
	if st := status(); st.Exposed || st.ExposedUntil != "" {
		t.Fatalf("after ttl expiry: exposed=%v until=%q want off", st.Exposed, st.ExposedUntil)
	}
	// A stale timer must not kill a newer manual enable.
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": true, "ttl_seconds": 1}, nil); err != nil {
		t.Fatal(err)
	}
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": false}, nil); err != nil {
		t.Fatal(err)
	}
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": true}, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1600 * time.Millisecond)
	st = status()
	if !st.Exposed {
		t.Fatal("stale ttl timer disabled a newer manual enable")
	}
	if st.ExposedUntil == "" {
		t.Fatal("enable without ttl must carry the finite default TTL")
	}
	// Read-only window is reported and ends with the window.
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": true, "ttl_seconds": 3600, "read_only": true}, nil); err != nil {
		t.Fatal(err)
	}
	if st := status(); !st.Exposed || !st.ReadOnly {
		t.Fatalf("read-only window status: exposed=%v readOnly=%v", st.Exposed, st.ReadOnly)
	}
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": true, "ttl_seconds": 90000}, nil); err == nil {
		t.Fatal("ttl over 24h accepted")
	}
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": false}, nil); err != nil {
		t.Fatal(err)
	}
	// Out-of-range TTL is refused.
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": true, "ttl_seconds": -5}, nil); err == nil {
		t.Fatal("negative ttl accepted")
	}
}

func TestCmdExposeTTLParsing(t *testing.T) {
	paths := testDaemonPaths(t)
	var outBuf, errBuf bytes.Buffer
	for _, args := range [][]string{
		{"on", "--ttl", "xyz"},
		{"on", "--ttl"},
		{"off", "--ttl", "8h"},
		{"on", "--bogus"},
		{"on", "--ttl", "0s"},
		{"on", "--ttl", "9999h"},
		{"on", "--ttl", "25h"},
		{"off", "--read-only"},
		{"bogus"},
		{},
	} {
		outBuf.Reset()
		errBuf.Reset()
		if code := cmdExpose(paths, args, &outBuf, &errBuf); code != 2 {
			t.Errorf("cmdExpose %v code=%d want 2 (out=%q err=%q)", args, code, outBuf.String(), errBuf.String())
		}
	}
	// A valid parse reaches the admin client (no daemon here -> code 1).
	outBuf.Reset()
	errBuf.Reset()
	if code := cmdExpose(paths, []string{"on", "--ttl", "8h"}, &outBuf, &errBuf); code != 1 {
		t.Errorf("valid --ttl parse code=%d want 1 (connection failure)", code)
	}
}

func TestGatedListenerWallDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // gated listener (re)binds lazily while enabled
	g := newGatedListener(func() (net.Listener, error) { return net.Listen("tcp", addr) }, nil, nil)
	defer g.Close()
	go func() {
		for {
			c, err := g.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	// Simulate waking after sleep past the TTL wall deadline: the
	// next Accept must refuse and disable the gate.
	g.setWallDeadline(time.Now().Add(-time.Second))
	g.SetEnabled(true)
	// Re-arm the already-past deadline (SetEnabled(true) keeps it;
	// set again to be independent of call order).
	g.setWallDeadline(time.Now().Add(-time.Second))
	client := dialRetry(t, addr)
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection past wall deadline was admitted")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection past wall deadline still open (read timed out)")
	}
	if g.Enabled() {
		t.Fatal("gate still enabled after wall deadline passed")
	}
}

func TestGatedListenersSharedGate(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	gate := &gateState{}
	bindAddr := func(ln net.Listener) func() (net.Listener, error) {
		a := ln.Addr().String()
		_ = ln.Close() // gated listener (re)binds lazily while enabled
		return func() (net.Listener, error) { return net.Listen("tcp", a) }
	}
	g1 := newGatedListener(bindAddr(ln1), gate, nil)
	g2 := newGatedListener(bindAddr(ln2), gate, nil)
	accepted := make(chan net.Conn, 4)
	for _, g := range []*gatedListener{g1, g2} {
		go func(g *gatedListener) {
			for {
				c, err := g.Accept()
				if err != nil {
					return
				}
				accepted <- c
			}
		}(g)
	}
	// One enable through the first listener opens both.
	g1.SetEnabled(true)
	if !g2.Enabled() {
		t.Fatal("second listener gate not enabled via shared state")
	}
	c1 := dialRetry(t, ln1.Addr().String())
	defer c1.Close()
	c2 := dialRetry(t, ln2.Addr().String())
	defer c2.Close()
	for i := 0; i < 2; i++ {
		select {
		case <-accepted:
		case <-time.After(2 * time.Second):
			t.Fatal("connection not accepted through shared gate")
		}
	}
	// Disabling through the second listener kills connections
	// accepted through the first one too.
	g2.SetEnabled(false)
	for _, cl := range []net.Conn{c1, c2} {
		_ = cl.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := cl.Read(make([]byte, 1)); err == nil {
			t.Fatal("connection survived shared-gate disable")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("connection still open after shared-gate disable (read timed out)")
		}
	}
}

func testGet(t *testing.T, client *http.Client, baseURL, token string) (int, http.Header, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/sessions", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, body
}

// Closure M23 delta3: after a cancel bumped exposeGen past the
// startup's generation, rollback must still disable when the
// startup's tunnel remains the live handle — otherwise the gate
// (and exposureGenHook) stay live across the whole stopTunnel.
func TestRollbackMustDisableLocked(t *testing.T) {
	mt := &managedTunnel{gen: 6}
	d := &Daemon{exposeGen: 7, tunnel: mt}
	if !d.rollbackMustDisableLocked(6, mt) {
		t.Fatal("cancel-bumped gen with live own tunnel must roll back (gate would stay open)")
	}
	d.tunnel = nil
	if d.rollbackMustDisableLocked(6, mt) {
		t.Fatal("superseded startup with no live tunnel must not disable a newer generation")
	}
	d.tunnel = &managedTunnel{gen: 5}
	if d.rollbackMustDisableLocked(6, mt) {
		t.Fatal("foreign tunnel handle must not authorize rollback disable")
	}
	d.exposeGen = 6
	if !d.rollbackMustDisableLocked(6, nil) {
		t.Fatal("current generation must roll back even without a tunnel handle")
	}
}

// Closure H14 delta3: adminShare with an expired/cancelled
// context must refuse the commit with truthful "not committed"
// wording and must not create a share.
func TestAdminShareExpiredContextRefusesCommit(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	d := startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	meta := e.fake.AddSession("work", 80, 24, "")
	exact := &backendSession{ID: meta.ID, Name: meta.Name, Created: meta.Created, KeeperPID: meta.KeeperPID, KeeperStarted: meta.KeeperStarted}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := d.adminShare(ctx, "", 0, exact)
	if err == nil || !strings.Contains(err.Error(), "not committed") {
		t.Fatalf("expired-ctx share err=%v, want truthful not-committed refusal", err)
	}
	if !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("cancelled-ctx share err=%q, want cancelled wording", err)
	}
	if n := len(d.store.ListShares()); n != 0 {
		t.Fatalf("share committed despite expired ctx (%d shares)", n)
	}
}

func TestDisableIfGenGenerationGuard(t *testing.T) {
	d := &Daemon{
		exposeGate: &gatedListener{gate: &gateState{}},
		logger:     log.New(io.Discard, "", 0),
	}
	d.exposeGate.gate.enabled.Store(true)
	d.exposeGen = 7
	d.disableIfGen(6)
	if !d.exposeGate.Enabled() {
		t.Fatal("stale generation disabled exposure")
	}
	d.disableIfGen(7)
	if d.exposeGate.Enabled() {
		t.Fatal("current generation did not disable exposure")
	}
	// Closure M23: the cancel bumps the generation (7→8) and
	// the disable transition bumps again (8→9).
	if d.exposeGen != 9 {
		t.Fatalf("exposeGen=%d want 9 after disable", d.exposeGen)
	}
}

func TestSetExposureNegativeTTL(t *testing.T) {
	d := &Daemon{exposeGate: &gatedListener{gate: &gateState{}}}
	if err := d.setExposure(true, -time.Second, boolPtr(false)); err == nil {
		t.Fatal("negative ttl accepted by setExposure")
	}
	if d.exposeGate.Enabled() {
		t.Fatal("exposure enabled despite rejected negative ttl")
	}
}

// rc off is the emergency stop: it must close direct exposure (and
// with it live direct connections), not only devices and shares.
func TestAdminOffDisablesExposure(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	directPort := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	cfg.E2EEListen = fmt.Sprintf("127.0.0.1:%d", directPort)
	cfg.VerifierURL = "https://verifier.example.com"
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", directPort)
	cfg.PublicHosts = []string{"rc.test"}
	cfg.RequirePoP = true
	_ = startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": true, "ttl_seconds": 3600}, nil); err != nil {
		t.Fatal(err)
	}
	// A live raw connection on the e2ee listener. The gated
	// listener rebinds its socket lazily after exposure is enabled,
	// so poll the dial until the bind lands instead of racing it.
	var conn net.Conn
	waitFor(t, 3*time.Second, func() bool {
		c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", directPort), 500*time.Millisecond)
		if derr != nil {
			return false
		}
		conn = c
		return true
	}, "e2ee listener accepting after expose on")
	defer conn.Close()
	if err := admin.do(http.MethodPost, "/admin/off", map[string]any{}, nil); err != nil {
		t.Fatal(err)
	}
	var st AdminStatus
	if err := admin.do(http.MethodGet, "/admin/status", nil, &st); err != nil {
		t.Fatal(err)
	}
	if st.Exposed || st.ExposedUntil != "" {
		t.Fatalf("exposure still on after rc off: exposed=%v until=%q", st.Exposed, st.ExposedUntil)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("live e2ee connection survived rc off")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("live e2ee connection still open after rc off (read timed out)")
	}
}

// With the E2EE listener configured, the plain HTTP loopback
// listener is not bound at all: no ungated parallel web server and
// no non-Secure cookie path. Local administration stays on the
// Unix socket (covered by the admin lifecycle tests).
func TestPlainHTTPNotBoundWhenE2EEConfigured(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	tlsPort := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	cfg.RequirePoP = true
	cfg.E2EEListen = fmt.Sprintf("127.0.0.1:%d", tlsPort)
	cfg.VerifierURL = "https://verifier.example.com"
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", tlsPort)
	cfg.PublicHosts = []string{"rc.test"}
	d := startTestDaemon(t, e, paths, cfg)
	if d.HTTPAddr() != "" {
		t.Fatalf("HTTPAddr = %q, want empty (plain listener unbound)", d.HTTPAddr())
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("plain HTTP port accepted a connection while E2EE is configured")
	}
}

// Closure M08: --replace with a FREE device slot must also
// invalidate every older pending link (the at-cap case is
// covered by TestPairReplaceClearsPriorPendingEnrollments).
func TestPairReplaceFreeSlotClearsOlderPending(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.MaxDevices = 1
	d := startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	parsePairURL := func(url string) (string, string) {
		t.Helper()
		hash := strings.Index(url, "#")
		if hash < 0 {
			t.Fatalf("pair URL lacks fragment: %q", url)
		}
		secret := strings.SplitN(url[hash+1:], ".", 2)[0]
		rest := url[:hash]
		return rest[strings.LastIndex(rest, "/")+1:], secret
	}
	pair := func(replace bool) AdminPairResponse {
		t.Helper()
		var resp AdminPairResponse
		if err := admin.do(http.MethodPost, "/admin/pair", map[string]any{"replace": replace}, &resp); err != nil {
			t.Fatalf("admin pair: %v", err)
		}
		return resp
	}
	cap0, sec0 := parsePairURL(pair(false).URL)
	resp1 := pair(true)
	if resp1.ReplacedDevice != "" {
		t.Fatalf("free-slot replace reported replaced device %q", resp1.ReplacedDevice)
	}
	if _, _, err := d.store.ConsumeEnrollmentWithPubkey(cap0, sec0, "squatter", ""); !errors.Is(err, errInvalidEnrollment) {
		t.Fatalf("older pending after free-slot replace err=%v want errInvalidEnrollment", err)
	}
	cap1, sec1 := parsePairURL(resp1.URL)
	dev, _, err := d.store.ConsumeEnrollmentWithPubkey(cap1, sec1, "phone", "")
	if err != nil {
		t.Fatalf("enroll via free-slot replacement link: %v", err)
	}
	_ = dev
}

func TestPairReplaceClearsPriorPendingEnrollments(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.MaxDevices = 1
	d := startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	parsePairURL := func(url string) (string, string) {
		t.Helper()
		hash := strings.Index(url, "#")
		if hash < 0 {
			t.Fatalf("pair URL lacks fragment: %q", url)
		}
		secret := strings.SplitN(url[hash+1:], ".", 2)[0]
		rest := url[:hash]
		return rest[strings.LastIndex(rest, "/")+1:], secret
	}
	pair := func(replace bool) AdminPairResponse {
		t.Helper()
		var resp AdminPairResponse
		if err := admin.do(http.MethodPost, "/admin/pair", map[string]any{"replace": replace}, &resp); err != nil {
			t.Fatalf("admin pair: %v", err)
		}
		return resp
	}
	cap0, sec0 := parsePairURL(pair(false).URL)
	cap1, sec1 := parsePairURL(pair(false).URL)
	devA, _, err := d.store.ConsumeEnrollmentWithPubkey(cap1, sec1, "A", "")
	if err != nil {
		t.Fatalf("enroll A: %v", err)
	}
	// At the cap: E0 is refused without being consumed.
	if _, _, err := d.store.ConsumeEnrollmentWithPubkey(cap0, sec0, "squatter", ""); !errors.Is(err, errDeviceLimit) {
		t.Fatalf("E0 at cap err=%v want errDeviceLimit", err)
	}
	resp2 := pair(true)
	if resp2.ReplacedDevice == "" {
		t.Fatal("replace pair reported no replaced device")
	}
	// E0 was cleared by the replace: it can no longer seize the slot.
	if _, _, err := d.store.ConsumeEnrollmentWithPubkey(cap0, sec0, "squatter", ""); !errors.Is(err, errInvalidEnrollment) {
		t.Fatalf("E0 after replace err=%v want errInvalidEnrollment", err)
	}
	cap2, sec2 := parsePairURL(resp2.URL)
	devB, rawB, err := d.store.ConsumeEnrollmentWithPubkey(cap2, sec2, "B", "")
	if err != nil {
		t.Fatalf("enroll B via replacement link: %v", err)
	}
	if _, err := d.store.Authenticate(rawB); err != nil {
		t.Fatalf("replacement device cannot authenticate: %v", err)
	}
	if devB.ID == devA.ID {
		t.Fatal("replacement device reused replaced device ID")
	}
}

// Stop invalidates the exposure generation so a late watchdog
// tick (or TTL timer) can never act on a stopped daemon.
func TestDaemonStopBumpsExposureGeneration(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	d := startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	d.mu.Lock()
	before := d.exposeGen
	d.mu.Unlock()
	d.Stop(context.Background())
	d.mu.Lock()
	after := d.exposeGen
	d.mu.Unlock()
	if after != before+1 {
		t.Fatalf("exposeGen after Stop=%d want %d", after, before+1)
	}
	// A stale-generation disable is a no-op on the stopped daemon.
	d.disableIfGen(before)
}

// Regression: /admin/off must disable exposure even when persisting
// revocations fails (read-only state dir): closing the gate needs
// no disk write and must not be skipped on the error path.
func TestAdminOffDisablesExposureOnPersistFailure(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	directPort := freeTCPPort(t)
	cfg.E2EEListen = fmt.Sprintf("127.0.0.1:%d", directPort)
	cfg.VerifierURL = "https://verifier.example.com"
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", directPort)
	cfg.PublicHosts = []string{"rc.test"}
	cfg.RequirePoP = true
	e.startSession(t, "work", 100, 30, "/bin/sh", "-c", "exec cat")
	_ = startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": true, "ttl_seconds": 3600}, nil); err != nil {
		t.Fatal(err)
	}
	// A persisted share gives Off() something it must write.
	if err := admin.do(http.MethodPost, "/admin/share", map[string]any{"session": "work"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(paths.DataDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(paths.DataDir, 0o700) })
	if err := admin.do(http.MethodPost, "/admin/off", map[string]any{}, nil); err == nil {
		t.Fatal("/admin/off succeeded despite unwritable state dir")
	}
	var st AdminStatus
	if err := admin.do(http.MethodGet, "/admin/status", nil, &st); err != nil {
		t.Fatal(err)
	}
	if st.Exposed {
		t.Fatal("exposure still enabled after failed /admin/off persistence")
	}
}

// Test-only gate drivers (moved from daemon.go: production toggles
// exposure exclusively through Daemon.setExposure/applyExposure).
func (g *gatedListener) SetEnabled(on bool) { g.state().setEnabled(on) }

func (g *gatedListener) setWallDeadline(t time.Time) {
	s := g.state()
	if t.IsZero() {
		s.wallDeadline.Store(0)
		return
	}
	s.wallDeadline.Store(t.UnixNano())
}

func (s *gateState) setEnabled(on bool) {
	s.mu.Lock()
	s.enabled.Store(on)
	s.broadcastLocked()
	var live []net.Conn
	if !on {
		// Exposure off is immediate: snapshot every tracked connection
		// (keep-alive requests, SSE streams) under the same lock
		// Accept uses, then close them outside it.
		s.wallDeadline.Store(0)
		live = s.snapshotLocked()
	}
	s.mu.Unlock()
	for _, c := range live {
		_ = c.Close()
	}
	if !on {
		s.closeUnderlyings()
	}
}
