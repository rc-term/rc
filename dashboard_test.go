package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Dashboard with daemon stopped renders the stopped frame and
// quits on q without hanging (pipe stdin, no TTY).
// Regression (owner-found): a footer message shorter than the
// previous frame's row left the old tail visible ("deviceess"
// residue). Every rendered line must end with ESC[K so a shrunk
// row is erased to end-of-line.
func TestDashboardRenderClearsShrunkLines(t *testing.T) {
	var out bytes.Buffer
	d := &dashboard{paths: testDaemonPaths(t), out: &out}
	st := AdminStatus{Sessions: []AdminSessionStatus{{ID: "id-one", Name: "one", Command: "sleep"}}}
	d.setMessage("no paired devices revoked (0 device(s), 1 share(s)); sessions keep running")
	d.render(st, true)
	out.Reset()
	d.setMessage("x")
	d.render(st, true)
	frame := out.String()
	if !strings.Contains(frame, "x\x1b[K\r\n") {
		t.Fatalf("shrunk message line not erased to EOL:\\n%q", frame)
	}
	// Every line in the frame must carry the erase-to-EOL marker.
	if n := strings.Count(frame, "\r\n"); n == 0 || strings.Count(frame, "\x1b[K\r\n") != n {
		for _, seg := range strings.Split(frame, "\r\n") {
			if !strings.HasSuffix(seg, "\x1b[K") && seg != "" && seg != "\x1b[J" {
				t.Logf("unerased segment: %q", seg)
			}
		}
		t.Fatalf("frame lines=%d erased=%d, want every line erased", n, strings.Count(frame, "\x1b[K\r\n"))
	}
	if strings.Contains(frame, "deviceess") || strings.Contains(frame, "revoked (0") {
		t.Fatalf("previous frame tail survived:\\n%q", frame)
	}
}

func TestDashboardFrameShowsVersion(t *testing.T) {
	var out bytes.Buffer
	d := &dashboard{paths: testDaemonPaths(t), out: &out}
	// Daemon reachable: its stamped build is shown.
	st := AdminStatus{Version: Version, Commit: "abc1234", BuiltAt: "2026-12-30T21:00:00Z"}
	d.render(st, true)
	if !strings.Contains(out.String(), "Version") || !strings.Contains(out.String(), Version+"+abc1234 built 2026-12-30T21:00:00Z") {
		t.Fatalf("daemon-up frame missing stamped version:\n%s", out.String())
	}
	// Daemon down: the local binary's stamp still shows.
	out.Reset()
	d.render(AdminStatus{}, false)
	if !strings.Contains(out.String(), "Version") || !strings.Contains(out.String(), Version) {
		t.Fatalf("daemon-down frame missing local version:\n%s", out.String())
	}
}

func TestDashboardDaemonDownFrame(t *testing.T) {
	paths := testDaemonPaths(t)
	var out bytes.Buffer
	act, arg, code := runDashboard(paths, strings.NewReader("q"), &out, nil)
	if act != dashNone || arg != "" || code != 0 {
		t.Fatalf("quit action=%v arg=%q code=%d", act, arg, code)
	}
	s := out.String()
	if !strings.Contains(s, "Stopped") || !strings.Contains(s, "Self-hosted remote terminal") {
		t.Fatalf("daemon-down frame missing states:\n%s", s)
	}
	if strings.Contains(s, "\x1b[?1049h") {
		t.Fatal("alt screen entered without a TTY term file")
	}
}

// Dashboard with a running daemon renders live state and the
// session list; selection + Enter returns the attach action for
// the highlighted session (exec itself is the caller's job).
func TestDashboardRunningFrameAndAttachAction(t *testing.T) {
	e := newFakeTestEnv(t)
	sid := e.startSession(t, "dashwork", 80, 24, "/bin/sh", "-c", "exec cat")
	_ = sid
	paths := testDaemonPaths(t)
	port := freeTCPPort(t)
	cfg := testDaemonConfig(port)
	// Share the fixture session so /admin/status lists it.
	d := startTestDaemon(t, e, paths, cfg)
	meta, err := e.fake.ResolveSelector(t.Context(), "dashwork")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.store.AddShare(meta); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	act, arg, code := runDashboard(paths, strings.NewReader("\r"), &out, nil)
	if code != 0 {
		t.Fatalf("code=%d", code)
	}
	if act != dashAttach || arg != sid {
		t.Fatalf("attach action=%v arg=%q want session ID %q out=%q", act, arg, sid, out.String())
	}
	if !strings.Contains(out.String(), "Running") || !strings.Contains(out.String(), "dashwork") {
		t.Fatalf("running frame missing states:\n%s", out.String())
	}
}

// Level-A verification passes against the production protocol
// stack in isolation (no daemon, no tunnel): config + identity
// present, all crypto checks PASS, nothing FAIL.
func TestVerifyLevelAPassesIsolated(t *testing.T) {
	dir := shortTempDir(t)
	paths := Paths{
		DataDir:     dir,
		Config:      filepath.Join(dir, "config.json"),
		State:       filepath.Join(dir, "state.json"),
		MacIdentity: filepath.Join(dir, "mac-identity.key"),
		Socket:      filepath.Join(dir, "rc.sock"),
	}
	cfg := DefaultConfig()
	cfg.VerifierURL = "https://rc-term.github.io/rc"
	cfg.PublicURL = "https://rc.example.com"
	cfg.E2EEListen = "127.0.0.1:8787"
	cfg.TunnelMode = "external"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	if err := saveConfig(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateMacIdentity(paths.MacIdentity); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	summary, aPassed := runVerify(paths, &out)
	if !aPassed {
		t.Fatalf("Level A should pass:\n%s", out.String())
	}
	if !strings.Contains(summary, "E2EE VERIFIED") {
		t.Fatalf("summary=%q", summary)
	}
	for _, want := range []string{
		"Mac signature + device auth    PASS",
		"Encrypted canary (client -> Mac)           PASS",
		"Ingress-boundary canary (tap)              PASS",
		"Tamper rejection                           PASS",
		"Replay rejection                           PASS",
		"Unauthorized device rejection              PASS",
		"Physical iPhone E2EE channel               NOT TESTED",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("verify output missing %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "FAIL") {
		t.Fatalf("unexpected FAIL in verify output:\n%s", out.String())
	}
}

// F-01 regression: status must never report a session as
// remote-attached just because status itself probed it.
func TestStatusRemoteFalseWithoutPhone(t *testing.T) {
	e := newFakeTestEnv(t)
	e.startSession(t, "statwork", 80, 24, "/bin/sh", "-c", "exec cat")
	paths := testDaemonPaths(t)
	d := startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	var metaCalls atomic.Int32
	d.backend = &countingBackend{Backend: e.fake, metaCalls: &metaCalls}
	meta, err := e.fake.ResolveSelector(t.Context(), "statwork")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.store.AddShare(meta); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		st := d.status()
		if len(st.Sessions) != 1 {
			t.Fatalf("sessions=%+v", st.Sessions)
		}
		if st.Sessions[0].Remote {
			t.Fatalf("session reported Remote without any phone: %+v", st.Sessions[0])
		}
		if st.E2EEClients != 0 {
			t.Fatalf("E2EEClients=%d, want 0", st.E2EEClients)
		}
	}
	if n := metaCalls.Load(); n != 0 {
		t.Fatalf("status() called Backend.Meta %d time(s): probing meta must not happen (self-counting F-01)", n)
	}
	v := humanStatus(d.status(), time.Now())
	if v.RemoteCount != 0 {
		t.Fatalf("RemoteCount=%d, want 0", v.RemoteCount)
	}
}

type countingBackend struct {
	Backend
	metaCalls *atomic.Int32
}

func (c *countingBackend) Meta(ctx context.Context, id string) (backendSession, error) {
	c.metaCalls.Add(1)
	return c.Backend.Meta(ctx, id)
}

// authedCount counts occupied slots, not free ones.
func TestAuthedCountDirection(t *testing.T) {
	e := &E2EEServer{authed: make(chan struct{}, 16)}
	if got := e.authedCount(); got != 0 {
		t.Fatalf("idle authedCount=%d, want 0", got)
	}
	e.authed <- struct{}{}
	e.authed <- struct{}{}
	if got := e.authedCount(); got != 2 {
		t.Fatalf("authedCount=%d, want 2", got)
	}
}

// Bundle signature check must fail when the verifying key differs.
func TestCheckBundleSignatureMismatch(t *testing.T) {
	dir := shortTempDir(t)
	store, err := NewStore(filepath.Join(dir, "state.json"), defaultDeviceTTL)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := loadOrCreateMacIdentity(filepath.Join(dir, "mac-identity.key"))
	if err != nil {
		t.Fatal(err)
	}
	pub := newBundlePublisher(priv, store)
	if _, err := pub.ensurePublished(); err != nil {
		t.Fatal(err)
	}
	good := &verifyIsolated{pub: pub, macPub: priv.Public().(ed25519.PublicKey)}
	if !good.checkBundleSignature() {
		t.Fatal("valid signature rejected")
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bad := &verifyIsolated{pub: pub, macPub: otherPriv.Public().(ed25519.PublicKey)}
	if bad.checkBundleSignature() {
		t.Fatal("signature verified under the wrong key (result discarded?)")
	}
}

// Dashboard key parser: extended/mouse CSI sequences must be
// consumed whole (never leak tails as actions), arrows clamp at
// selection time, Ctrl+C quits, ESC cancels prompts without
// re-executing the following byte as a command.
func TestDashboardKeyParser(t *testing.T) {
	st := AdminStatus{Sessions: []AdminSessionStatus{{ID: "id-one", Name: "one"}, {ID: "id-two", Name: "two"}}}
	mk := func() *dashboard { return &dashboard{paths: Paths{}} }

	// Modified arrow / PgUp / mouse sequences: no action, no quit.
	for _, seq := range []string{"\x1b[1;5A", "\x1b[5~", "\x1b[<64;10;10M", "\x1b[1;2Q"} {
		d := mk()
		act, arg, _ := d.handleKeys([]byte(seq), st, true)
		if act != dashNone || arg != "" {
			t.Fatalf("sequence %q leaked action %v %q", seq, act, arg)
		}
		if d.selected != 0 {
			t.Fatalf("sequence %q moved selection", seq)
		}
	}
	// Up at top clamps, then Enter in the SAME chunk attaches "one".
	d := mk()
	act, arg, _ := d.handleKeys([]byte("\x1b[A\r"), st, true)
	if act != dashAttach || arg != "id-one" {
		t.Fatalf("up+enter: act=%v arg=%q (want stable ID, not name)", act, arg)
	}
	// Down then Enter attaches "two" by ID.
	d = mk()
	act, arg, _ = d.handleKeys([]byte("\x1b[B\r"), st, true)
	if act != dashAttach || arg != "id-two" {
		t.Fatalf("down+enter: act=%v arg=%q", act, arg)
	}
	// Ctrl+C quits in normal mode.
	d = mk()
	if _, arg, _ := d.handleKeys([]byte{0x03}, st, true); arg != "\x00quit" {
		t.Fatalf("ctrl+c arg=%q, want quit sentinel", arg)
	}
	// ESC then a following byte in prompt mode: cancels, byte not executed.
	d = mk()
	d.mode = dashPromptNew
	d.prompt = []rune("claude")
	act, _, _ = d.handleKeys([]byte{0x1b, 'o'}, st, true)
	if act != dashNone || d.mode != dashNormal {
		t.Fatalf("esc+byte in prompt: act=%v mode=%v", act, d.mode)
	}
	if d.message != "" {
		t.Fatalf("esc+byte leaked into a command (message=%q)", d.message)
	}
	// Split escape across chunks: held, then completed as Down.
	d = mk()
	if _, _, _ = d.handleKeys([]byte{0x1b}, st, true); d.selected != 0 {
		t.Fatal("bare ESC chunk moved selection")
	}
	act, arg, _ = d.handleKeys([]byte("[B\r"), st, true)
	if act != dashAttach || arg != "id-two" {
		t.Fatalf("split down+enter: act=%v arg=%q", act, arg)
	}
	// Prompt typing then Enter runs the app.
	d = mk()
	if _, _, _ = d.handleKeys([]byte("n"), st, true); d.mode != dashPromptNew {
		t.Fatal("n did not open prompt")
	}
	d.handleKeys([]byte("codex"), st, true)
	act, arg, _ = d.handleKeys([]byte("\r"), st, true)
	if act != dashRun || arg != "codex" {
		t.Fatalf("prompt run: act=%v arg=%q", act, arg)
	}
}

// rc off with no daemon running is an idempotent success:
// a second invocation must also succeed and revoke nothing.
func TestCmdOffDaemonDownIdempotent(t *testing.T) {
	paths := testDaemonPaths(t)
	var out, errOut bytes.Buffer
	for i := 0; i < 2; i++ {
		out.Reset()
		errOut.Reset()
		if code := cmdOff(paths, nil, &out, &errOut); code != 0 {
			t.Fatalf("call %d: cmdOff daemon-down code=%d out=%q err=%q", i, code, out.String(), errOut.String())
		}
		if !strings.Contains(out.String(), "remote access off") {
			t.Fatalf("call %d: cmdOff output=%q", i, out.String())
		}
	}
}

// Launchd is only ever selected for the canonical default
// instance (data dir equal to the default for this HOME) with a
// plist present. Any other RC_HOME — or any non-default dir —
// must never select the global launchd label.
func TestUseLaunchdForDaemonRC_HOME(t *testing.T) {
	home := shortTempDir(t)
	dataDir := filepath.Join(home, ".rc")
	plist := filepath.Join(home, "Library", "LaunchAgents", "dev.rc.daemon.plist")
	if err := os.MkdirAll(filepath.Dir(plist), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	// RC_HOME pointing elsewhere => real callers derive DataDir
	// from it, so the non-default instance case has that DataDir.
	paths := Paths{Plist: plist, DataDir: filepath.Join(home, "elsewhere")}
	t.Setenv("RC_HOME", paths.DataDir)
	if useLaunchdForDaemon(paths) {
		t.Fatal("launchd selected for a non-default instance")
	}
	paths.DataDir = dataDir
	t.Setenv("RC_HOME", dataDir)
	// Closure H02: an EXPLICIT RC_HOME — even one resolving to
	// the canonical ~/.rc — is an isolated instance and must
	// never select the global launchd label. Only the ambient
	// default (no RC_HOME in env) manages the installation.
	if useLaunchdForDaemon(paths) {
		t.Fatal("launchd selected with explicit RC_HOME at canonical default dir (H02)")
	}
	t.Setenv("RC_HOME", "")
	if !useLaunchdForDaemon(paths) {
		t.Fatal("launchd not selected for the default instance without RC_HOME")
	}
	paths.DataDir = filepath.Join(home, "nowhere")
	if useLaunchdForDaemon(paths) {
		t.Fatal("launchd selected for a non-canonical data dir")
	}
}

// Bare rc setup on a managed-tunnel install preserves tunnel fields.
func TestSetupPreservesManagedTunnel(t *testing.T) {
	dir := shortTempDir(t)
	paths := Paths{
		DataDir: dir, Config: filepath.Join(dir, "config.json"),
		State: filepath.Join(dir, "state.json"), Socket: filepath.Join(dir, "rc.sock"),
		Log: filepath.Join(dir, "daemon.log"), Plist: filepath.Join(dir, "dev.rc.daemon.plist"),
	}
	cfg := DefaultConfig()
	cfg.VerifierURL = "https://rc-term.github.io/rc"
	cfg.PublicURL = "https://rc.example.com"
	cfg.E2EEListen = "127.0.0.1:9999"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	cfg.TunnelMode = "managed"
	cfg.TunnelConfig = filepath.Join(dir, "cloudflared.yml")
	cfg.CloudflaredPath = "/opt/homebrew/bin/cloudflared"
	if err := saveConfig(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := cmdSetup(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("bare setup code=%d err=%q out=%q", code, errOut.String(), out.String())
	}
	got, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got.TunnelMode != "managed" || got.TunnelConfig != cfg.TunnelConfig ||
		got.CloudflaredPath != cfg.CloudflaredPath || got.E2EEListen != "127.0.0.1:9999" {
		t.Fatalf("managed fields not preserved: %+v", got)
	}
}

// summaryLine renders every tunnel state without truncation or
// overclaiming (F-07/NEW-03 closure).
func TestSummaryLineTunnelStates(t *testing.T) {
	now := time.Now()
	cases := []struct {
		st   AdminStatus
		want string
	}{
		{AdminStatus{TunnelMode: "managed"}, "tunnel stopped"},
		{AdminStatus{TunnelMode: "managed", TunnelRunning: true}, "tunnel starting"},
		{AdminStatus{TunnelMode: "managed", TunnelRunning: true, TunnelReady: true}, "tunnel running"},
		{AdminStatus{E2EEListen: "127.0.0.1:8787"}, "tunnel not configured"},
		{AdminStatus{TunnelMode: "external", E2EEListen: "127.0.0.1:8787"}, "tunnel external"},
	}
	for _, tc := range cases {
		line := humanStatus(tc.st, now).summaryLine()
		if !strings.Contains(line, tc.want) {
			t.Errorf("summary %q missing %q (status %+v)", line, tc.want, tc.st)
		}
	}
}

// Expired devices count separately and read as expired, not paired.
func TestStatusExpiredDevices(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	d := startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	capability, secret, _, err := d.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	_, spki := e2eeTestDeviceKey(t)
	device, _, err := d.store.ConsumeEnrollmentWithPubkey(capability, secret, "oldphone", spki)
	if err != nil {
		t.Fatal(err)
	}
	_ = device
	d.store.now = func() time.Time { return time.Now().Add(31 * 24 * time.Hour) }
	st := d.status()
	if st.Devices != 0 || st.ExpiredDevices != 1 {
		t.Fatalf("devices=%d expired=%d, want 0/1", st.Devices, st.ExpiredDevices)
	}
	if got := humanStatus(st, time.Now()).DeviceState; !strings.Contains(got, "expired") {
		t.Fatalf("device state=%q, want expired guidance", got)
	}
}

// daemonAbsent: lock held means present even without a socket file.
func TestDaemonAbsentLockSemantics(t *testing.T) {
	dir := shortTempDir(t)
	paths := Paths{DataDir: dir, Socket: filepath.Join(dir, "rc.sock")}
	if !daemonAbsent(paths) {
		t.Fatal("no socket + no lock must read absent")
	}
	// Stale socket file (daemon dead): not absent regardless of lock.
	if err := os.WriteFile(paths.Socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if daemonAbsent(paths) {
		t.Fatal("stale socket file must NOT read absent")
	}
	if err := os.Remove(paths.Socket); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireDaemonLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if daemonAbsent(paths) {
		t.Fatal("lock held must NOT read absent (fail-open regression)")
	}
}

// rc off with daemon down revokes persisted devices under the lock.
func TestCmdOffDaemonDownRevokesPersisted(t *testing.T) {
	dir := shortTempDir(t)
	paths := Paths{
		DataDir: dir, Config: filepath.Join(dir, "config.json"),
		State: filepath.Join(dir, "state.json"), Socket: filepath.Join(dir, "rc.sock"),
	}
	store, err := NewStore(paths.State, defaultDeviceTTL)
	if err != nil {
		t.Fatal(err)
	}
	capability, secret, _, err := store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	_, spki := e2eeTestDeviceKey(t)
	if _, _, err := store.ConsumeEnrollmentWithPubkey(capability, secret, "phone", spki); err != nil {
		t.Fatal(err)
	}
	// Store saves may debounce: wait until the device is on disk.
	deadline := time.Now().Add(3 * time.Second)
	for {
		rawState, _ := os.ReadFile(paths.State)
		if strings.Contains(string(rawState), `"phone"`) || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	var out, errOut bytes.Buffer
	// Bare cmdOff with no daemon SUSPENDS: nothing is exposed
	// without a daemon, and the persisted device is retained.
	if code := cmdOff(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("cmdOff code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "remote access off") {
		t.Fatalf("cmdOff out=%q, want suspended-off wording", out.String())
	}
	reloaded, err := NewStore(paths.State, defaultDeviceTTL)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(reloaded.ListDevices()); n != 1 {
		t.Fatalf("devices after offline suspend=%d, want retained 1", n)
	}
	// cmdOff --revoke with no daemon performs the persisted revocation.
	out.Reset()
	if code := cmdOff(paths, []string{"--revoke"}, &out, &errOut); code != 0 {
		t.Fatalf("cmdOff --revoke code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "revoked 1 device") {
		t.Fatalf("cmdOff --revoke out=%q, want revoked count", out.String())
	}
	reloaded, err = NewStore(paths.State, defaultDeviceTTL)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(reloaded.ListDevices()); n != 0 {
		t.Fatalf("devices after offline revoke=%d, want 0", n)
	}
}

// Setup switching managed -> external clears the preserved path.
func TestSetupSwitchToExternalClearsPath(t *testing.T) {
	dir := shortTempDir(t)
	paths := Paths{
		DataDir: dir, Config: filepath.Join(dir, "config.json"),
		State: filepath.Join(dir, "state.json"), Socket: filepath.Join(dir, "rc.sock"),
		Log: filepath.Join(dir, "daemon.log"), Plist: filepath.Join(dir, "dev.rc.daemon.plist"),
	}
	cfg := DefaultConfig()
	cfg.VerifierURL = "https://rc-term.github.io/rc"
	cfg.PublicURL = "https://rc.example.com"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	cfg.TunnelMode = "managed"
	cfg.E2EEListen = "127.0.0.1:8787"
	cfg.CloudflaredPath = "/opt/homebrew/bin/cloudflared"
	cfg.TunnelConfig = filepath.Join(dir, "cloudflared.yml")
	if err := saveConfig(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	args := []string{"--public-url", "https://rc.example.com", "--tunnel", "external"}
	if code := cmdSetup(paths, args, &out, &errOut); code != 0 {
		t.Fatalf("setup external code=%d err=%q", code, errOut.String())
	}
	got, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got.TunnelMode != "external" || got.CloudflaredPath != "" || got.TunnelConfig != "" {
		t.Fatalf("external switch left managed fields: %+v", got)
	}
}

// verifyEdgeManifest: valid served bundle passes; expired manifest fails.
func TestVerifyEdgeManifest(t *testing.T) {
	dir := shortTempDir(t)
	store, err := NewStore(filepath.Join(dir, "state.json"), defaultDeviceTTL)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := loadOrCreateMacIdentity(filepath.Join(dir, "mac-identity.key"))
	if err != nil {
		t.Fatal(err)
	}
	pub := newBundlePublisher(priv, store)
	if _, err := pub.ensurePublished(); err != nil {
		t.Fatal(err)
	}
	manBytes, err := pub.manifestJSON()
	if err != nil {
		t.Fatal(err)
	}
	var man bundleManifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		t.Fatal(err)
	}
	serve := func(manifest []byte, app []byte) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/bundle/manifest.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifest) })
		mux.HandleFunc("/bundle/"+bundleAppName, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(app) })
		return httptest.NewServer(mux)
	}
	good := serve(manBytes, pub.app)
	defer good.Close()
	if ok, detail := verifyEdgeManifest(good.URL, priv); !ok {
		t.Fatalf("valid edge bundle rejected: %s", detail)
	}
	man.ExpiresUnix = time.Now().Add(-time.Hour).Unix()
	expiredBytes, _ := json.Marshal(man)
	stale := serve(expiredBytes, pub.app)
	defer stale.Close()
	if ok, _ := verifyEdgeManifest(stale.URL, priv); ok {
		t.Fatal("expired manifest accepted")
	}
	// Expired but correctly re-signed: must fail on expiry alone,
	// proving the expiry check itself (not just signature failure).
	man.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(bundleManifestCanonical(man.Version, man.ExpiresUnix, man.SHA256))))
	expiredSigned, _ := json.Marshal(man)
	staleSigned := serve(expiredSigned, pub.app)
	defer staleSigned.Close()
	if ok, detail := verifyEdgeManifest(staleSigned.URL, priv); ok {
		t.Fatalf("re-signed expired manifest accepted: %s", detail)
	}
	tampered := serve(manBytes, append(append([]byte{}, pub.app...), 'x'))
	defer tampered.Close()
	if ok, _ := verifyEdgeManifest(tampered.URL, priv); ok {
		t.Fatal("tampered app.js accepted")
	}
}

// The Level-A tap detector must fire on planted plaintext and
// stay silent on ciphertext-shaped bytes; otherwise the
// ingress-boundary PASS line would be vacuous.
func TestWireLeakLabels(t *testing.T) {
	canary := "rc-verify-canary-deadbeef"
	cases := []struct {
		name string
		wire []byte
		want int
	}{
		{"canary plaintext", []byte("GET /ws HTTP/1.1\r\n\r\n" + canary), 1},
		{"echo plaintext", []byte("\x01\x02verify-echo\x03"), 1},
		{"op keys plaintext", []byte(`{"op":"paste","sessionId":"x"}`), 1},
		{"ciphertext only", []byte{0x7a, 0x11, 0xfe, 0x42, 0x09, 0xbb}, 0},
		{"empty", nil, 0},
	}
	for _, tc := range cases {
		if got := wireLeakLabels(tc.wire, canary); len(got) != tc.want {
			t.Errorf("%s: leaks=%v, want %d label(s)", tc.name, got, tc.want)
		}
	}
}

// Level C snapshot: per-connection counters. Flight-3 must not
// count inbound; the ready frame must not count outbound; a
// ping/pong pair qualifies that one connection; a tampered
// frame neither increments nor lingers; a second silent
// connection inherits nothing (no cross-connection attribution).
func TestE2EELiveSnapshot(t *testing.T) {
	iso, err := setupVerifyIsolated(Paths{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer iso.close()
	waitClients := func(want int) (int, int64, int64, bool) {
		deadline := time.Now().Add(3 * time.Second)
		for {
			clients, _, in, out, bidir := iso.e2ee.liveSnapshot()
			if clients == want || time.Now().After(deadline) {
				return clients, in, out, bidir
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	client, err := iso.dialAuthed()
	if err != nil {
		t.Fatal(err)
	}
	iso.e2ee.connsMu.Lock()
	var conn1 *e2eeConn
	for c := range iso.e2ee.conns {
		conn1 = c
	}
	iso.e2ee.connsMu.Unlock()
	if conn1 == nil {
		t.Fatal("conn not registered after handshake")
	}
	if got := conn1.framesIn.Load(); got != 0 {
		t.Fatalf("framesIn after handshake=%d, want 0 (flight-3 excluded)", got)
	}
	if got := conn1.framesOut.Load(); got != 0 {
		t.Fatalf("framesOut after handshake=%d, want 0 (ready excluded)", got)
	}
	if _, lastHS, _, _, _ := iso.e2ee.liveSnapshot(); lastHS.IsZero() {
		t.Fatal("lastHandshake zero after handshake")
	}
	if err := client.sendOp(map[string]any{"op": "ping", "rid": "lc1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.readOp(); err != nil {
		t.Fatal(err)
	}
	if conn1.framesIn.Load() < 1 || conn1.framesOut.Load() < 1 {
		t.Fatalf("counters after ping/pong in=%d out=%d, want both >=1", conn1.framesIn.Load(), conn1.framesOut.Load())
	}
	if clients, in, out, bidir := waitClients(1); clients != 1 || in < 1 || out < 1 || !bidir {
		t.Fatalf("snapshot after ping/pong clients=%d in=%d out=%d bidir=%v, want 1/>=1/>=1/true", clients, in, out, bidir)
	}
	// Concurrent silent second connection: conn2 must inherit
	// none of conn1's counters; closing conn1 must drop
	// bidirectionality while conn2 stays connected (strict
	// per-connection attribution, no cross-connection forgery).
	c2, err := iso.dialAuthed()
	if err != nil {
		t.Fatal(err)
	}
	iso.e2ee.connsMu.Lock()
	var conn2 *e2eeConn
	for c := range iso.e2ee.conns {
		if c != conn1 {
			conn2 = c
		}
	}
	iso.e2ee.connsMu.Unlock()
	if conn2 == nil {
		t.Fatal("second conn not registered")
	}
	if clients, in, out, bidir := waitClients(2); clients != 2 || in < 1 || out < 1 || !bidir {
		t.Fatalf("concurrent snapshot clients=%d in=%d out=%d bidir=%v, want 2/>=1/>=1/true", clients, in, out, bidir)
	}
	if conn2.framesIn.Load() != 0 || conn2.framesOut.Load() != 0 {
		t.Fatalf("silent conn2 counters in=%d out=%d, want 0/0", conn2.framesIn.Load(), conn2.framesOut.Load())
	}
	client.close()
	if clients, in, out, bidir := waitClients(1); clients != 1 || in != 0 || out != 0 || bidir {
		t.Fatalf("after conn1 close clients=%d in=%d out=%d bidir=%v, want 1/0/0/false", clients, in, out, bidir)
	}

	// Tampered frame on conn2: AEAD failure must not increment
	// inbound, and the connection must deregister.
	// sendTampered returns the read error when the server drops
	// us — that is success.
	if err := c2.sendTampered(); err == nil {
		t.Fatal("tampered frame was accepted (sendTampered saw no drop)")
	}
	c2.close()
	if got := conn2.framesIn.Load(); got != 0 {
		t.Fatalf("conn2 framesIn after tamper=%d, want unchanged 0", got)
	}
	if clients, _, _, _ := waitClients(0); clients != 0 {
		t.Fatalf("clients after tamper=%d, want 0", clients)
	}
}

// Split directions across two connections must never combine
// into bidirectionality (white-box snapshot semantics).
func TestLiveSnapshotSplitAttribution(t *testing.T) {
	e := &E2EEServer{}
	a := &e2eeConn{}
	a.framesIn.Store(1) // inbound only
	b := &e2eeConn{}
	b.framesOut.Store(1) // outbound only
	e.registerConn(a)
	e.registerConn(b)
	clients, _, in, out, bidir := e.liveSnapshot()
	if clients != 2 || in != 1 || out != 1 || bidir {
		t.Fatalf("split snapshot clients=%d in=%d out=%d bidir=%v, want 2/1/1/false", clients, in, out, bidir)
	}
	b.framesIn.Store(1) // b now bidirectional on its own
	if _, _, _, _, bidir := e.liveSnapshot(); !bidir {
		t.Fatal("bidirectional not detected after conn b gained inbound")
	}
	e.unregisterConn(a)
	e.unregisterConn(b)
	if clients, _, _, _, bidir := e.liveSnapshot(); clients != 0 || bidir {
		t.Fatalf("empty snapshot clients=%d bidir=%v, want 0/false", clients, bidir)
	}
}

// RFC6455 masking must not blind the inbound tap scan: raw rx
// hides the canary, unmasked payloads expose it.
func TestUnmaskClientFrames(t *testing.T) {
	canary := "rc-verify-canary-deadbeef"
	mask := [4]byte{0x11, 0x22, 0x33, 0x44}
	payload := []byte(`{"op":"paste","text":"` + canary + `"}`)
	frame := []byte{0x82, 0x80 | byte(len(payload))}
	frame = append(frame, mask[:]...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	rx := append([]byte("GET /ws HTTP/1.1\r\nHost: rc.test\r\n\r\n"), frame...)
	if leaks := wireLeakLabels(rx, canary); len(leaks) != 0 {
		t.Fatalf("raw masked rx unexpectedly leaked %v (test premise broken)", leaks)
	}
	if leaks := wireLeakLabels(unmaskClientFrames(rx), canary); len(leaks) == 0 {
		t.Fatal("unmasked rx did not expose canary; inbound detector would be vacuous")
	}
	if got := unmaskClientFrames([]byte("garbage without headers")); got != nil {
		t.Fatalf("headerless rx decoded to %q, want nil", got)
	}
	if got := unmaskClientFrames(rx[:len(rx)-3]); bytes.Contains(got, []byte(canary)) {
		t.Fatal("truncated frame decoded the canary")
	}
}

// Extended-length (126/127), unmasked, fragmented, and
// truncated-masking paths of unmaskClientFrames. Live Level-A
// canary frames (~188 bytes) exercise case 126 for real.
func TestUnmaskClientFramesExtended(t *testing.T) {
	canary := "rc-verify-canary-deadbeef"
	hdr := []byte("GET /ws HTTP/1.1\r\nHost: rc.test\r\n\r\n")
	mask := [4]byte{0xaa, 0xbb, 0xcc, 0xdd}
	mk := func(payload []byte, useMask bool, mode int, firstByte byte) []byte {
		var frame []byte
		frame = append(frame, firstByte)
		m := byte(0)
		if useMask {
			m = 0x80
		}
		switch mode {
		case 16:
			frame = append(frame, m|126, byte(len(payload)>>8), byte(len(payload)))
		case 64:
			frame = append(frame, m|127, 0, 0, 0, 0, 0, 0, byte(len(payload)>>8), byte(len(payload)))
		default:
			frame = append(frame, m|byte(len(payload)))
		}
		if useMask {
			frame = append(frame, mask[:]...)
			for i, b := range payload {
				frame = append(frame, b^mask[i%4])
			}
		} else {
			frame = append(frame, payload...)
		}
		return frame
	}
	has := func(rx []byte) bool {
		return bytes.Contains(unmaskClientFrames(rx), []byte(canary))
	}
	small := []byte(`{"op":"paste","text":"` + canary + `"}`)
	long := []byte(`{"op":"paste","text":"` + canary + strings.Repeat("x", 200) + `"}`)

	if !has(append(append([]byte{}, hdr...), mk(long, true, 16, 0x82)...)) {
		t.Error("case 126 masked frame: canary not decoded")
	}
	if !has(append(append([]byte{}, hdr...), mk(small, true, 64, 0x82)...)) {
		t.Error("case 127 masked frame: canary not decoded")
	}
	if !has(append(append([]byte{}, hdr...), mk(small, false, 0, 0x82)...)) {
		t.Error("unmasked frame: canary not decoded")
	}
	// Fragmented: canary split across a FIN=0 data frame and a
	// continuation frame must rejoin after unmasking.
	split := len(small) / 2
	frag := append(append([]byte{}, hdr...), mk(small[:split], true, 0, 0x02)...)
	frag = append(frag, mk(small[split:], true, 0, 0x82)...)
	if !has(frag) {
		t.Error("fragmented frames: canary not rejoined")
	}
	// Huge declared length (0xffffffffffffffff): no panic, no decode.
	huge := append(append([]byte{}, hdr...), 0x82, 0x80|127, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	huge = append(huge, mask[:]...)
	huge = append(huge, []byte("short")...)
	if has(huge) {
		t.Error("huge-length frame decoded a canary")
	}
	// Truncated extended-length header and truncated mask key.
	trunc16 := append(append([]byte{}, hdr...), 0x82, 0x80|126, 0x00)
	if got := unmaskClientFrames(trunc16); len(got) != 0 {
		t.Errorf("truncated 126 header decoded %q, want empty", got)
	}
	truncMask := append(append([]byte{}, hdr...), 0x82, 0x80|10, 0x01, 0x02)
	if got := unmaskClientFrames(truncMask); len(got) != 0 {
		t.Errorf("truncated mask decoded %q, want empty", got)
	}
}

func TestByteCaptureOverflow(t *testing.T) {
	c := newByteCapture(4)
	c.addRx([]byte("abcd"))
	if c.overflowed() {
		t.Fatal("overflow flagged at exactly capacity")
	}
	c.addRx([]byte("e"))
	if !c.overflowed() {
		t.Fatal("overflow not flagged past capacity")
	}
	if got := string(c.rxBytes()); got != "abcd" {
		t.Fatalf("rx=%q, want abcd", got)
	}
	c.addTx([]byte("xy"))
	if got := string(c.txBytes()); got != "xy" {
		t.Fatalf("tx=%q, want xy (directions independent)", got)
	}
}

// Every levelCVerdict branch, plus the no-overclaim wording rule.
func TestLevelCVerdictBranches(t *testing.T) {
	cases := []struct {
		name string
		st   AdminStatus
		want string
	}{
		{"no clients", AdminStatus{}, verifyNotTested},
		{"connected silent", AdminStatus{E2EEClients: 1}, verifyObserved},
		{"outbound only", AdminStatus{E2EEClients: 1, E2EEFramesOut: 2}, verifyObserved},
		{"inbound only", AdminStatus{E2EEClients: 1, E2EEFramesIn: 1}, verifyObserved},
		{"bidirectional", AdminStatus{E2EEClients: 1, E2EEFramesIn: 1, E2EEFramesOut: 2, E2EEBidirectional: true}, verifyPass},
		{"bidirectional multi-client", AdminStatus{E2EEClients: 2, E2EEFramesIn: 5, E2EEFramesOut: 5, E2EEBidirectional: true}, verifyPass},
		// Mutation killer: summed directions without any single
		// bidirectional connection must NOT pass. Reverting the
		// gate to in>0 && out>0 fails this case.
		{"split sums not bidirectional", AdminStatus{E2EEClients: 2, E2EEFramesIn: 1, E2EEFramesOut: 1, E2EEBidirectional: false}, verifyObserved},
		{"zero clients defensive", AdminStatus{E2EEClients: 0, E2EEFramesIn: 3, E2EEFramesOut: 3, E2EEBidirectional: true}, verifyNotTested},
		{"with handshake time", AdminStatus{E2EEClients: 1, E2EEFramesIn: 1, E2EEFramesOut: 1, E2EEBidirectional: true, LastE2EEHandshake: time.Now().UTC().Format(time.RFC3339)}, verifyPass},
	}
	for _, tc := range cases {
		got := levelCVerdict(tc.st)
		if got.Status != tc.want {
			t.Errorf("%s: status=%s want %s (detail %q)", tc.name, got.Status, tc.want, got.Detail)
		}
		if got.Name != "Physical iPhone E2EE channel" {
			t.Errorf("%s: name=%q", tc.name, got.Name)
		}
	}
	pass := levelCVerdict(AdminStatus{E2EEClients: 1, E2EEFramesIn: 1, E2EEFramesOut: 1, E2EEBidirectional: true})
	if strings.Contains(pass.Detail, "both directions AEAD-verified") {
		t.Fatalf("PASS detail overclaims outbound verification: %q", pass.Detail)
	}
	if !strings.Contains(pass.Detail, "inbound frames AEAD-verified") || !strings.Contains(pass.Detail, "outbound encrypted by daemon") {
		t.Fatalf("PASS detail lacks honest bidirectional wording: %q", pass.Detail)
	}
	hs := levelCVerdict(AdminStatus{E2EEClients: 1, E2EEBidirectional: true, E2EEFramesIn: 1, E2EEFramesOut: 1, LastE2EEHandshake: time.Now().UTC().Format(time.RFC3339)})
	if !strings.Contains(hs.Detail, "last handshake") {
		t.Fatalf("handshake time missing from detail: %q", hs.Detail)
	}
}

// Diagnostics must never echo real terminal content: rc verify
// runs against a live daemon whose session output contains a
// secret canary; the secret must appear nowhere in verify's
// output (Levels A/B/C use synthetic data and counters only).
func TestVerifyOutputNoTerminalSecrets(t *testing.T) {
	e := newFakeTestEnv(t)
	e.startSession(t, "secretwork", 80, 24, "/bin/sh", "-c", "exec cat")
	const secret = "rc-secret-canary-do-not-print-7f3a"
	e.sendLiteral(t, "secretwork", secret+"\n")
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(e.capture(t, "secretwork"), secret) {
		if time.Now().After(deadline) {
			t.Fatal("secret never reached the session output; test would be vacuous")
		}
		time.Sleep(50 * time.Millisecond)
	}

	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.VerifierURL = "https://rc-term.github.io/rc"
	cfg.PublicURL = "https://rc.example.com"
	cfg.E2EEListen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	cfg.RequirePoP = true
	cfg.TunnelMode = "external"
	if err := saveConfig(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateMacIdentity(paths.MacIdentity); err != nil {
		t.Fatal(err)
	}
	d := startTestDaemon(t, e, paths, cfg)
	// Share the session too, so a future regression that prints
	// shared-session content (not just backend snapshots) fails.
	meta, err := e.fake.ResolveSelector(t.Context(), "secretwork")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.store.AddShare(meta); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	summary, aPassed := runVerify(paths, &out)
	if !aPassed {
		t.Fatalf("Level A should pass:\n%s", out.String())
	}
	if strings.Contains(out.String(), secret) || strings.Contains(summary, secret) {
		t.Fatalf("verify diagnostics leaked terminal content:\n%s", out.String())
	}
}

// --- Guided setup regressions ---
//
// Bare `rc setup` (what the dashboard S key runs) must guide both
// fresh installs (no config) and pre-E2EE installs whose stored
// public_url is loopback http. Previously the stored loopback
// value flowed straight into validation and setup died with
// "remote listeners require an https public_url..." and no prompt.

func seedLegacyLoopbackConfig(t *testing.T, paths Paths) []byte {
	t.Helper()
	raw := []byte("{\n  \"listen\": \"127.0.0.1:8787\",\n  \"public_url\": \"http://127.0.0.1:8787\",\n  \"require_pop\": true,\n  \"max_devices\": 1,\n  \"poll_interval\": \"350ms\",\n  \"max_lines\": 2000,\n  \"max_bytes\": 262144,\n  \"max_clients\": 8,\n  \"device_ttl_days\": 10,\n  \"max_connections\": 64\n}\n")
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return raw
}

func stubSetupInput(t *testing.T, input string, tty bool) {
	t.Helper()
	oldStdin, oldTTY := cliStdin, stdinIsTTY
	cliStdin = strings.NewReader(input)
	stdinIsTTY = func() bool { return tty }
	t.Cleanup(func() { cliStdin, stdinIsTTY = oldStdin, oldTTY })
}

func TestSetupGuidedExistingLoopbackConfig(t *testing.T) {
	paths := testDaemonPaths(t)
	seedLegacyLoopbackConfig(t, paths)
	stubSetupInput(t, "https://rc.example.com\nexternal\n", true)
	var out, errOut bytes.Buffer
	if code := cmdSetup(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("guided setup code=%d err=%q out=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "Public URL") {
		t.Fatalf("no guided prompt shown:\n%s", out.String())
	}
	got, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got.PublicURL != "https://rc.example.com" || got.E2EEListen != "127.0.0.1:8787" ||
		got.VerifierURL != "https://rc-term.github.io/rc" || got.TunnelMode != "external" {
		t.Fatalf("saved config wrong: %+v", got)
	}
}

func TestSetupGuidedFreshConfig(t *testing.T) {
	paths := testDaemonPaths(t)
	stubSetupInput(t, "https://rc.example.com\nexternal\n", true)
	var out, errOut bytes.Buffer
	if code := cmdSetup(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("guided fresh setup code=%d err=%q out=%q", code, errOut.String(), out.String())
	}
	got, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got.PublicURL != "https://rc.example.com" || got.E2EEListen != "127.0.0.1:8787" || got.TunnelMode != "external" {
		t.Fatalf("saved config wrong: %+v", got)
	}
}

func TestSetupGuidedManagedDeclinesCreate(t *testing.T) {
	paths := testDaemonPaths(t)
	stubSetupInput(t, "https://rc.example.com\nmanaged\nn\n", true)
	var out, errOut bytes.Buffer
	if code := cmdSetup(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("guided managed setup code=%d err=%q out=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "Create and configure the Cloudflare Tunnel now") {
		t.Fatalf("create-tunnel offer not shown:\n%s", out.String())
	}
	got, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got.TunnelMode != "managed" {
		t.Fatalf("TunnelMode=%q, want managed", got.TunnelMode)
	}
}

func TestSetupNonInteractiveLoopbackNeedsFlag(t *testing.T) {
	paths := testDaemonPaths(t)
	raw := seedLegacyLoopbackConfig(t, paths)
	stubSetupInput(t, "", false)
	var out, errOut bytes.Buffer
	if code := cmdSetup(paths, nil, &out, &errOut); code != 2 {
		t.Fatalf("code=%d, want 2 err=%q out=%q", code, errOut.String(), out.String())
	}
	if !strings.Contains(errOut.String(), "--public-url") {
		t.Fatalf("no flag guidance: %q", errOut.String())
	}
	after, err := os.ReadFile(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(raw) {
		t.Fatal("config modified by refused non-interactive setup")
	}
}

func TestSetupFlagOverridesStoredLoopback(t *testing.T) {
	paths := testDaemonPaths(t)
	seedLegacyLoopbackConfig(t, paths)
	stubSetupInput(t, "", false)
	var out, errOut bytes.Buffer
	code := cmdSetup(paths, []string{"--public-url", "https://rc.example.com", "--tunnel", "external"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("flag setup code=%d err=%q out=%q", code, errOut.String(), out.String())
	}
	got, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got.PublicURL != "https://rc.example.com" {
		t.Fatalf("PublicURL=%q, want flag value", got.PublicURL)
	}
}

// A config with e2ee_listen but no verifier_url fails strict
// loading; setup must tolerate it, fill the official verifier
// default, and save a valid config (guided recovery).
func TestSetupToleratesE2EEListenWithoutVerifier(t *testing.T) {
	paths := testDaemonPaths(t)
	raw := []byte("{\"listen\":\"127.0.0.1:8787\",\"e2ee_listen\":\"127.0.0.1:8788\",\"public_url\":\"http://127.0.0.1:8787\",\"require_pop\":true,\"max_devices\":1,\"poll_interval\":\"350ms\",\"max_lines\":2000,\"max_bytes\":262144,\"max_clients\":8,\"device_ttl_days\":10,\"max_connections\":64}\n")
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Config, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateConfig(paths.Config); err == nil {
		t.Fatal("strict load must reject e2ee_listen without verifier_url (premise)")
	}
	stubSetupInput(t, "https://rc.example.com\nexternal\n", true)
	var out, errOut bytes.Buffer
	if code := cmdSetup(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("setup code=%d err=%q out=%q", code, errOut.String(), out.String())
	}
	got, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		t.Fatalf("saved config must load strictly: %v", err)
	}
	if got.VerifierURL != "https://rc-term.github.io/rc" || got.PublicURL != "https://rc.example.com" || got.E2EEListen != "127.0.0.1:8788" {
		t.Fatalf("saved config wrong: %+v", got)
	}
}

// An unparseable config must fail setup immediately with the
// parse error — before any prompt collects answers to discard.
func TestSetupMalformedConfigFailsBeforePrompts(t *testing.T) {
	paths := testDaemonPaths(t)
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Config, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	stubSetupInput(t, "https://rc.example.com\n", true)
	var out, errOut bytes.Buffer
	if code := cmdSetup(paths, nil, &out, &errOut); code != 1 {
		t.Fatalf("code=%d, want 1 err=%q out=%q", code, errOut.String(), out.String())
	}
	if strings.Contains(out.String(), "Public URL:") {
		t.Fatalf("prompted before load error:\n%s", out.String())
	}
	if !strings.Contains(errOut.String(), "parse config") {
		t.Fatalf("err=%q, want parse config error", errOut.String())
	}
}

// Dashboard-launched setup returns via exec with the outcome in a
// result file; the fresh dashboard seeds its footer from it.
func TestSetupResultSeedsDashboardMessage(t *testing.T) {
	paths := testDaemonPaths(t)
	writeSetupResult(paths, 0, "")
	if msg := readSetupResultMsg(paths); !strings.Contains(msg, "setup complete") {
		t.Fatalf("success msg=%q", msg)
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir, setupResultName)); !os.IsNotExist(err) {
		t.Fatalf("result file not consumed: %v", err)
	}
	writeSetupResult(paths, 1, "config validation failed: verifier_url required")
	if msg := readSetupResultMsg(paths); !strings.Contains(msg, "setup failed: config validation failed") {
		t.Fatalf("failure msg=%q, want preserved error line", msg)
	}
	writeSetupResult(paths, 1, "")
	if msg := readSetupResultMsg(paths); !strings.Contains(msg, "setup did not complete") {
		t.Fatalf("failure msg=%q", msg)
	}
	if msg := readSetupResultMsg(paths); msg != "" {
		t.Fatalf("no result file must seed nothing, got %q", msg)
	}
}

// Isolated stop/restart helpers with no daemon running: strict
// mode errors, lenient (restart) mode is a no-op — and neither
// path may fall through to the global launchd label even when a
// plist exists (RC_HOME override always wins).
func TestStopIsolatedDaemonNoDaemonModes(t *testing.T) {
	paths := testDaemonPaths(t)
	paths.Plist = filepath.Join(paths.DataDir, "dev.rc.daemon.plist")
	t.Setenv("RC_HOME", paths.DataDir)
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths.Plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := stopIsolatedDaemon(paths, false); err != nil {
		t.Fatalf("lenient stop with no daemon must be nil, got %v", err)
	}
	err := stopIsolatedDaemon(paths, true)
	if err == nil || !strings.Contains(err.Error(), "daemon not running for this data dir") {
		t.Fatalf("strict stop err=%v, want not-running error", err)
	}
	var out, errOut bytes.Buffer
	if code := cmdDaemonStop(paths, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "daemon not running for this data dir") {
		t.Fatalf("cmdDaemonStop code=%d err=%q out=%q, want isolated not-running refusal", code, errOut.String(), out.String())
	}
}

// Fake admin socket for isolated-stop regression tests: status
// reports an arbitrary (foreign) PID; shutdown may or may not
// exist. Isolated stop must use the RPC and never signal PID.
func serveFakeAdmin(t *testing.T, paths Paths, shutdownOK bool, statusPID int, hits *atomic.Int32) {
	t.Helper()
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", paths.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(paths.Socket, 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RC-Version", Version)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"pid": statusPID, "version": Version})
	})
	mux.HandleFunc("/admin/shutdown", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("X-RC-Version", Version)
		w.Header().Set("Content-Type", "application/json")
		if !shutdownOK {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"stopping": true})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
}

func startDummySleep(t *testing.T) *exec.Cmd {
	t.Helper()
	bin, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep binary not available")
	}
	c := exec.Command(bin, "60")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Process.Kill()
		_ = c.Wait()
	})
	return c
}

// Isolated stop goes through /admin/shutdown RPC: a foreign PID
// in status is never signalled, and the launchd label is never
// touched under RC_HOME.
func TestDaemonStopIsolatedUsesShutdownRPC(t *testing.T) {
	dummy := startDummySleep(t)
	paths := testDaemonPaths(t)
	t.Setenv("RC_HOME", paths.DataDir)
	var hits atomic.Int32
	serveFakeAdmin(t, paths, true, dummy.Process.Pid, &hits)
	var out, errOut bytes.Buffer
	if code := cmdDaemonStop(paths, &out, &errOut); code != 0 {
		t.Fatalf("isolated stop code=%d err=%q out=%q", code, errOut.String(), out.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("shutdown RPC hits=%d, want 1", hits.Load())
	}
	if !pidAlive(dummy.Process.Pid) {
		t.Fatal("foreign pid from status was signalled by isolated stop")
	}
}

// Without a shutdown endpoint (older build), isolated stop must
// fail closed: error out and signal nothing.
func TestDaemonStopIsolatedNoShutdownEndpointFailsClosed(t *testing.T) {
	dummy := startDummySleep(t)
	paths := testDaemonPaths(t)
	t.Setenv("RC_HOME", paths.DataDir)
	var hits atomic.Int32
	serveFakeAdmin(t, paths, false, dummy.Process.Pid, &hits)
	var out, errOut bytes.Buffer
	if code := cmdDaemonStop(paths, &out, &errOut); code != 1 {
		t.Fatalf("isolated stop code=%d, want 1 out=%q err=%q", code, out.String(), errOut.String())
	}
	if !pidAlive(dummy.Process.Pid) {
		t.Fatal("foreign pid was signalled despite missing shutdown endpoint")
	}
}

// Install/uninstall under an isolated RC_HOME must refuse before
// writing anything: they manage only the default installation.
func TestInstallUninstallRefuseIsolatedInstance(t *testing.T) {
	paths := testDaemonPaths(t)
	paths.BinDir = filepath.Join(paths.DataDir, "bin")
	paths.Plist = filepath.Join(paths.DataDir, "dev.rc.daemon.plist")
	t.Setenv("RC_HOME", paths.DataDir)
	var out, errOut bytes.Buffer
	if code := cmdInstall(paths, nil, &out, &errOut); code != 1 {
		t.Fatalf("isolated install code=%d, want 1 out=%q err=%q", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(filepath.Join(paths.BinDir, "rc")); !os.IsNotExist(err) {
		t.Fatal("isolated install wrote a binary")
	}
	if code := cmdUninstall(paths, nil, &out, &errOut); code != 1 {
		t.Fatalf("isolated uninstall code=%d, want 1 out=%q err=%q", code, out.String(), errOut.String())
	}
}

// A symlinked daemon.lock must fail closed and never be followed.
func TestAcquireDaemonLockRejectsSymlink(t *testing.T) {
	dir := shortTempDir(t)
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "daemon.lock")); err != nil {
		t.Fatal(err)
	}
	lock, err := acquireDaemonLock(dir)
	if err == nil {
		lock.Close()
		t.Fatal("symlinked lock path accepted")
	}
	b, _ := os.ReadFile(victim)
	if string(b) != "keep" {
		t.Fatalf("victim file modified: %q", b)
	}
}

// Strict discovery (purge preflight) fails on invalid entries
// instead of treating them as absent.
func TestDiscoverSessionsStrictRejectsInvalidEntry(t *testing.T) {
	runDir := shortTempDir(t)
	sid, err := newSessionID()
	if err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(runDir, sid)
	if err := os.Mkdir(entry, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(entry, metaFileName()), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := discoverSessionsStrict(runDir); err == nil {
		t.Fatal("strict discovery accepted invalid entry")
	}
	if got := discoverSessions(runDir); len(got) != 0 {
		t.Fatal("lenient discovery must still skip invalid entries")
	}
	if _, err := discoverSessionsStrict(shortTempDir(t)); err != nil {
		t.Fatalf("empty run dir must be strict-clean: %v", err)
	}
}
