package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeCloudflared writes a stand-in cloudflared shell script and
// returns its path plus the scratch dir it records into.
func fakeCloudflared(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	home := filepath.Join(dir, "cfhome")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
echo "$@" >> "$FAKECF_LOG"
case "$1 $2" in
  "tunnel login")
    mkdir -p "$FAKECF_HOME"
    touch "$FAKECF_HOME/cert.pem"
    exit 0 ;;
  "tunnel list")
    echo "ID NAME CREATED"
    if [ -f "$FAKECF_HOME/tunnel.id" ]; then echo "$(cat "$FAKECF_HOME/tunnel.id") rc 2026-01-01T00:00:00Z"; fi
    exit 0 ;;
  "tunnel create")
    id="11111111-2222-3333-4444-555555555555"
    echo "$id" > "$FAKECF_HOME/tunnel.id"
    echo '{}' > "$FAKECF_HOME/$id.json"
    echo "Created tunnel $3 with id $id"
    exit 0 ;;
  "tunnel route")
    exit 0 ;;
esac
# run mode: tunnel --config <path> run
echo "run pid=$$" >> "$FAKECF_RUNLOG"
trap 'echo TERM >> "$FAKECF_RUNLOG"; exit 0' TERM INT
if [ "$FAKECF_FAILRUN" = "1" ]; then echo "boom" >&2; exit 3; fi
while true; do sleep 0.2; done
`
	bin := filepath.Join(dir, "cloudflared")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKECF_HOME", home)
	t.Setenv("FAKECF_LOG", filepath.Join(dir, "argv.log"))
	t.Setenv("FAKECF_RUNLOG", filepath.Join(dir, "run.log"))
	return bin, dir
}

func fakeRunPID(t *testing.T, dir string) int {
	t.Helper()
	var b []byte
	waitFor(t, 5*time.Second, func() bool {
		var err error
		b, err = os.ReadFile(filepath.Join(dir, "run.log"))
		return err == nil && strings.Contains(string(b), "run pid=")
	}, "fake cloudflared run start")
	_ = b
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(line, "run pid=") {
			n, err := strconv.Atoi(strings.TrimPrefix(line, "run pid="))
			if err == nil {
				return n
			}
		}
	}
	t.Fatalf("no run pid in %s", filepath.Join(dir, "run.log"))
	return 0
}

// managedTunnelTestDaemon builds a daemon in managed-tunnel mode
// against the fake cloudflared, with the readiness probe pointed
// at a local manifest server.
func managedTunnelTestDaemon(t *testing.T, e *fakeTestEnv, bin string) (*Daemon, Paths, string) {
	t.Helper()
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.E2EEListen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	cfg.VerifierURL = "https://verify.example"
	cfg.PublicURL = "https://rc.example.com"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	cfg.TunnelMode = "managed"
	cfg.CloudflaredPath = bin
	cfg.TunnelConfig = filepath.Join(paths.DataDir, "cloudflared.yml")
	if err := os.WriteFile(cfg.TunnelConfig, []byte("tunnel: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("test config invalid: %v", err)
	}
	d := startTestDaemon(t, e, paths, cfg)
	return d, paths, filepath.Dir(bin)
}

func TestManagedTunnelLifecycleOnOff(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	e := newFakeTestEnv(t)
	d, paths, _ := managedTunnelTestDaemon(t, e, bin)

	// Unrelated bystander process: must survive everything.
	bystander := exec.Command("/bin/sleep", "60")
	if err := bystander.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = bystander.Process.Kill()
		_ = bystander.Wait()
	}()

	if err := d.setExposure(true, time.Hour, false); err != nil {
		t.Fatalf("expose on: %v", err)
	}
	if !d.tunnelRunning() {
		t.Fatal("tunnel not running after expose on")
	}
	fakePID := fakeRunPID(t, dir)
	if !pidAlive(fakePID) {
		t.Fatalf("fake cloudflared pid %d not alive", fakePID)
	}
	// State file records the exact pid for orphan cleanup.
	sb, err := os.ReadFile(filepath.Join(paths.DataDir, "tunnel.json"))
	if err != nil {
		t.Fatal(err)
	}
	var st tunnelState
	if err := json.Unmarshal(sb, &st); err != nil {
		t.Fatal(err)
	}
	if st.PID != fakePID || st.Token == 0 {
		t.Fatalf("state file = %+v, want pid %d with token", st, fakePID)
	}
	// Idempotent second on.
	if err := d.setExposure(true, time.Hour, false); err != nil {
		t.Fatalf("second expose on: %v", err)
	}
	if got := fakeRunPID(t, dir); got != fakePID {
		t.Fatalf("second on spawned a new tunnel: %d != %d", got, fakePID)
	}

	if err := d.setExposure(false, 0, false); err != nil {
		t.Fatalf("expose off: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return !pidAlive(fakePID) }, "fake tunnel stopped after off")
	if d.tunnelRunning() {
		t.Fatal("tunnel still marked running after off")
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir, "tunnel.json")); !os.IsNotExist(err) {
		t.Fatal("tunnel state file not cleared after off")
	}
	if !pidAlive(bystander.Process.Pid) {
		t.Fatal("bystander process was terminated by tunnel lifecycle")
	}
	// Idempotent off.
	if err := d.setExposure(false, 0, false); err != nil {
		t.Fatalf("second expose off: %v", err)
	}
}

func TestManagedTunnelTTLStopsTunnel(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	e := newFakeTestEnv(t)
	d, _, _ := managedTunnelTestDaemon(t, e, bin)
	if err := d.setExposure(true, 1500*time.Millisecond, false); err != nil {
		t.Fatalf("expose on: %v", err)
	}
	fakePID := fakeRunPID(t, dir)
	waitFor(t, 5*time.Second, func() bool {
		return !pidAlive(fakePID) && !d.tunnelRunning()
	}, "tunnel stopped at TTL expiry")
}

func TestManagedTunnelUnexpectedExitDisablesExposure(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	e := newFakeTestEnv(t)
	d, _, _ := managedTunnelTestDaemon(t, e, bin)
	if err := d.setExposure(true, time.Hour, false); err != nil {
		t.Fatalf("expose on: %v", err)
	}
	fakePID := fakeRunPID(t, dir)
	m := d.tunnel
	if m == nil || pidStartToken(fakePID) != m.token {
		t.Fatalf("tunnel identity mismatch: %+v", m)
	}
	if err := syscall.Kill(fakePID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		return !d.tunnelRunning() && (d.exposeGate == nil || !d.exposeGate.Enabled())
	}, "exposure auto-disabled after unexpected tunnel exit")
}

func TestManagedTunnelStartupFailureRollsBack(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	t.Setenv("FAKECF_FAILRUN", "1")
	e := newFakeTestEnv(t)
	d, paths, _ := managedTunnelTestDaemon(t, e, bin)
	err := d.setExposure(true, time.Hour, false)
	if err == nil {
		t.Fatal("expose on with dying cloudflared succeeded, want error")
	}
	if d.tunnelRunning() {
		t.Fatal("tunnel marked running after failed startup")
	}
	if d.exposeGate != nil && d.exposeGate.Enabled() {
		t.Fatal("exposure left enabled after tunnel startup rollback")
	}
	_ = dir
	_ = paths
}

func TestTunnelOrphanCleanupOnDaemonStart(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	// Simulate an orphan tunnel from a SIGKILLed daemon.
	orphan := exec.Command(bin, "tunnel", "--config", filepath.Join(dir, "x.yml"), "run")
	if err := orphan.Start(); err != nil {
		t.Fatal(err)
	}
	orphanPID := orphan.Process.Pid
	reaped := make(chan struct{})
	go func() {
		_ = orphan.Wait()
		close(reaped)
	}()
	t.Cleanup(func() {
		_ = orphan.Process.Kill()
		select {
		case <-reaped:
		case <-time.After(2 * time.Second):
		}
	})
	token := pidStartToken(orphanPID)
	if token == 0 {
		t.Fatal("no start token for orphan")
	}

	paths := testDaemonPaths(t)
	st := tunnelState{PID: orphanPID, Token: token, Bin: bin, Config: "x", StartedAt: 1}
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(paths.DataDir, "tunnel.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	e := newFakeTestEnv(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.PublicURL = "https://rc.example.com"
	cfg.TunnelMode = "managed"
	cfg.CloudflaredPath = bin
	cfg.TunnelConfig = filepath.Join(paths.DataDir, "cloudflared.yml")
	cfg.E2EEListen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	cfg.VerifierURL = "https://verify.example"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	d := startTestDaemon(t, e, paths, cfg)
	_ = d
	waitFor(t, 5*time.Second, func() bool { return !pidAlive(orphanPID) }, "orphan tunnel reaped at daemon start")
	if _, err := os.Stat(filepath.Join(paths.DataDir, "tunnel.json")); !os.IsNotExist(err) {
		t.Fatal("orphan state file not removed")
	}
}

func TestTunnelOrphanTokenMismatchNeverSignalled(t *testing.T) {
	bin, _ := fakeCloudflared(t)
	sleeper := exec.Command("/bin/sleep", "60")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = sleeper.Process.Kill()
		_ = sleeper.Wait()
	}()
	paths := testDaemonPaths(t)
	// State file claims sleeper's pid with a bogus token: daemon
	// start must discard it without signalling.
	st := tunnelState{PID: sleeper.Process.Pid, Token: 424242, Bin: bin, StartedAt: 1}
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(paths.DataDir, "tunnel.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	e := newFakeTestEnv(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.PublicURL = "https://rc.example.com"
	cfg.TunnelMode = "managed"
	cfg.CloudflaredPath = bin
	cfg.TunnelConfig = filepath.Join(paths.DataDir, "cloudflared.yml")
	cfg.E2EEListen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	cfg.VerifierURL = "https://verify.example"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	_ = startTestDaemon(t, e, paths, cfg)
	time.Sleep(300 * time.Millisecond)
	if !pidAlive(sleeper.Process.Pid) {
		t.Fatal("daemon start signalled a pid with mismatched token")
	}
}

func TestCreateManagedTunnelGuidedFlow(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	home := filepath.Join(dir, "cfhome")
	var stdout, stderr bytes.Buffer
	opts := tunnelCreateOpts{
		Bin:       bin,
		Name:      "rc",
		Hostname:  "rc.example.com",
		Listen:    "127.0.0.1:8787",
		ConfigOut: filepath.Join(dir, "cloudflared.yml"),
		CertDir:   home,
		Stdin:     strings.NewReader(""),
		Stdout:    &stdout,
		Stderr:    &stderr,
	}
	if err := createManagedTunnel(opts); err != nil {
		t.Fatalf("createManagedTunnel: %v (stderr %s)", err, stderr.String())
	}
	yml, err := os.ReadFile(opts.ConfigOut)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"tunnel: 11111111-2222-3333-4444-555555555555",
		"hostname: rc.example.com",
		"service: http://127.0.0.1:8787",
		"http_status:404",
	} {
		if !strings.Contains(string(yml), want) {
			t.Fatalf("cloudflared.yml missing %q:\n%s", want, yml)
		}
	}
	if info, err := os.Stat(opts.ConfigOut); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config perm = %v err=%v, want 0600", info.Mode(), err)
	}
	// Second run reuses the existing tunnel (idempotent).
	before, _ := os.ReadFile(opts.ConfigOut)
	if err := createManagedTunnel(opts); err != nil {
		t.Fatalf("second createManagedTunnel: %v", err)
	}
	after, _ := os.ReadFile(opts.ConfigOut)
	if !bytes.Equal(before, after) {
		t.Fatal("second run rewrote config")
	}
	log, _ := os.ReadFile(filepath.Join(dir, "argv.log"))
	if !strings.Contains(string(log), "tunnel login") || !strings.Contains(string(log), "tunnel route dns rc rc.example.com") {
		t.Fatalf("unexpected cloudflared argv:\n%s", log)
	}
}

func TestConfigureSetupE2EETunnelModeValidation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RequirePoP = true
	// Managed without tunnel_config must fail validation.
	if _, _, err := configureSetupE2EEFull(cfg, "https://verify.example", "https://rc.example.com", "", setupE2EEOpts{TunnelMode: "managed"}); err == nil {
		t.Fatal("managed mode without tunnel_config accepted")
	}
	out, _, err := configureSetupE2EEFull(cfg, "https://verify.example", "https://rc.example.com", "", setupE2EEOpts{
		TunnelMode: "managed", TunnelConfig: "/tmp/rc-test/cloudflared.yml", CloudflaredPath: "/usr/local/bin/cloudflared",
	})
	if err != nil {
		t.Fatalf("managed setup: %v", err)
	}
	if out.TunnelMode != "managed" || out.TunnelConfig == "" || out.E2EEListen == "" {
		t.Fatalf("managed setup output = %+v", out)
	}
	// External mode needs no tunnel_config.
	if _, _, err := configureSetupE2EEFull(cfg, "https://verify.example", "https://rc.example.com", "", setupE2EEOpts{TunnelMode: "external"}); err != nil {
		t.Fatalf("external setup: %v", err)
	}
	// cloudflared_path without managed mode is rejected.
	bad := out
	bad.TunnelMode = "external"
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("cloudflared_path with external mode accepted")
	}
	_ = context.Background
	_ = fmt.Sprint
}
