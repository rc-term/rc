package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Dashboard with daemon stopped renders the stopped frame and
// quits on q without hanging (pipe stdin, no TTY).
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
	if act != dashAttach || arg != "dashwork" {
		t.Fatalf("attach action=%v arg=%q out=%q", act, arg, out.String())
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
	st := AdminStatus{Sessions: []AdminSessionStatus{{Name: "one"}, {Name: "two"}}}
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
	if act != dashAttach || arg != "one" {
		t.Fatalf("up+enter: act=%v arg=%q", act, arg)
	}
	// Down then Enter attaches "two".
	d = mk()
	act, arg, _ = d.handleKeys([]byte("\x1b[B\r"), st, true)
	if act != dashAttach || arg != "two" {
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
	if act != dashAttach || arg != "two" {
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

// rc off with no daemon running is an idempotent success.
func TestCmdOffDaemonDownIdempotent(t *testing.T) {
	paths := testDaemonPaths(t)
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
	if code := cmdOff(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("cmdOff daemon-down code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "remote access off") {
		t.Fatalf("cmdOff output=%q", out.String())
	}
}

// The launchd branch must never be selected under RC_HOME override.
func TestUseLaunchdForDaemonRC_HOME(t *testing.T) {
	dir := shortTempDir(t)
	plist := filepath.Join(dir, "dev.rc.daemon.plist")
	if err := os.WriteFile(plist, []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	paths := Paths{Plist: plist, DataDir: dir}
	t.Setenv("RC_HOME", dir)
	if useLaunchdForDaemon(paths) {
		t.Fatal("launchd selected under RC_HOME override (would kickstart the default daemon)")
	}
	t.Setenv("RC_HOME", "")
	if !useLaunchdForDaemon(paths) {
		t.Fatal("launchd not selected for default dir with plist present")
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
	if code := cmdOff(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("cmdOff code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "revoked 1 device") {
		t.Fatalf("cmdOff out=%q, want revoked count", out.String())
	}
	reloaded, err := NewStore(paths.State, defaultDeviceTTL)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(reloaded.ListDevices()); n != 0 {
		t.Fatalf("devices after offline off=%d, want 0", n)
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

// Level C counters: flight-3 must not count as inbound traffic;
// the ready frame counts outbound; a ping/pong pair counts both
// ways; a fresh handshake resets the baseline.
func TestE2EELiveFrameDeltas(t *testing.T) {
	iso, err := setupVerifyIsolated(Paths{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer iso.close()
	client, err := iso.dialAuthed()
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	in, out := iso.e2ee.liveFrameDeltas()
	if in != 0 {
		t.Fatalf("inbound delta after handshake = %d, want 0", in)
	}
	if out < 1 {
		t.Fatalf("outbound delta after ready = %d, want >=1", out)
	}
	if err := client.sendOp(map[string]any{"op": "ping", "rid": "lc1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.readOp(); err != nil {
		t.Fatal(err)
	}
	in, out = iso.e2ee.liveFrameDeltas()
	if in < 1 || out < 2 {
		t.Fatalf("deltas after ping/pong in=%d out=%d, want in>=1 out>=2", in, out)
	}
	c2, err := iso.dialAuthed()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.close()
	in, out = iso.e2ee.liveFrameDeltas()
	if in != 0 {
		t.Fatalf("inbound delta after re-handshake = %d, want 0 (baseline reset)", in)
	}
	if out < 1 {
		t.Fatalf("outbound delta after re-handshake = %d, want >=1 (ready)", out)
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
	_ = startTestDaemon(t, e, paths, cfg)

	var out bytes.Buffer
	summary, aPassed := runVerify(paths, &out)
	if !aPassed {
		t.Fatalf("Level A should pass:\n%s", out.String())
	}
	if strings.Contains(out.String(), secret) || strings.Contains(summary, secret) {
		t.Fatalf("verify diagnostics leaked terminal content:\n%s", out.String())
	}
}
