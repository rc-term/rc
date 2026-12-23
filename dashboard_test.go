package main

import (
	"bytes"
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
	_ = os.Stderr
	_ = time.Now
}
