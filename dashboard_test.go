package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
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
		"Tamper rejection                           PASS",
		"Replay rejection                           PASS",
		"Unauthorized device rejection              PASS",
		"Physical iPhone acceptance                 NOT TESTED",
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
	v := humanStatus(d.status(), time.Now())
	if v.RemoteCount != 0 {
		t.Fatalf("RemoteCount=%d, want 0", v.RemoteCount)
	}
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
	var out, errOut bytes.Buffer
	if code := cmdOff(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("cmdOff daemon-down code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "already off") {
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
