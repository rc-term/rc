package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
trap 'sleep "${FAKECF_TERM_DELAY:-0}"; echo TERM >> "$FAKECF_RUNLOG"; exit 0' TERM INT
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
	yml := "tunnel: 11111111-2222-3333-4444-555555555555\n" +
		"credentials-file: /tmp/fake-creds.json\n" +
		"ingress:\n" +
		"  - hostname: rc.example.com\n" +
		"    service: http://" + cfg.E2EEListen + "\n" +
		"  - service: http_status:404\n"
	if err := os.WriteFile(cfg.TunnelConfig, []byte(yml), 0o600); err != nil {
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

	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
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
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatalf("second expose on: %v", err)
	}
	if got := fakeRunPID(t, dir); got != fakePID {
		t.Fatalf("second on spawned a new tunnel: %d != %d", got, fakePID)
	}

	if err := d.setExposure(false, 0, boolPtr(false)); err != nil {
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
	if err := d.setExposure(false, 0, boolPtr(false)); err != nil {
		t.Fatalf("second expose off: %v", err)
	}
}

func TestManagedTunnelTTLStopsTunnel(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	e := newFakeTestEnv(t)
	d, _, _ := managedTunnelTestDaemon(t, e, bin)
	if err := d.setExposure(true, 1500*time.Millisecond, boolPtr(false)); err != nil {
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
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatalf("expose on: %v", err)
	}
	fakePID := fakeRunPID(t, dir)
	m := regressionTestTunnel(t, d)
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
	err := d.setExposure(true, time.Hour, boolPtr(false))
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

	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.PublicURL = "https://rc.example.com"
	cfg.TunnelMode = "managed"
	cfg.CloudflaredPath = bin
	cfg.TunnelConfig = filepath.Join(paths.DataDir, "cloudflared.yml")
	cfg.E2EEListen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	cfg.VerifierURL = "https://verify.example"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	// Orphan record belonging to THIS instance: home + config
	// match the daemon that will start (ownership requirement),
	// plus the closure-H04 lock identity and daemon pid.
	lockPath := filepath.Join(paths.DataDir, "daemon.lock")
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	li, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	lst := li.Sys().(*syscall.Stat_t)
	st := tunnelState{PID: orphanPID, Token: token, Bin: bin, Config: cfg.TunnelConfig, StartedAt: 1, Home: canonicalDataDir(paths),
		DaemonPID: os.Getpid(), LockDev: uint64(lst.Dev), LockIno: lst.Ino}
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(paths.DataDir, "tunnel.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	d := startTestDaemon(t, e, paths, cfg)
	_ = d
	waitFor(t, 5*time.Second, func() bool { return !pidAlive(orphanPID) }, "orphan tunnel reaped at daemon start")
	if _, err := os.Stat(filepath.Join(paths.DataDir, "tunnel.json")); !os.IsNotExist(err) {
		t.Fatal("orphan state file not removed")
	}
}

// A tunnel record copied from another instance (home mismatch)
// must never authorize signalling: the recorded process —
// possibly another instance's live connector — stays untouched.
func TestTunnelOrphanCopiedRecordNotSignalled(t *testing.T) {
	bin, dir := fakeCloudflared(t)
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
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.PublicURL = "https://rc.example.com"
	cfg.TunnelMode = "managed"
	cfg.CloudflaredPath = bin
	cfg.TunnelConfig = filepath.Join(paths.DataDir, "cloudflared.yml")
	cfg.E2EEListen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	cfg.VerifierURL = "https://verify.example"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	st := tunnelState{PID: orphanPID, Token: token, Bin: bin, Config: cfg.TunnelConfig, StartedAt: 1,
		Home: canonicalDir(filepath.Join(paths.DataDir, "copied-from-elsewhere"))}
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(paths.DataDir, "tunnel.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = startTestDaemon(t, e, paths, cfg)
	time.Sleep(1200 * time.Millisecond)
	if !pidAlive(orphanPID) {
		t.Fatal("copied tunnel record authorized signalling a foreign-home pid")
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir, "tunnel.json")); err != nil {
		t.Fatal("copied record must be retained for manual inspection")
	}
}

// Closure H04: a record with correct Home/Config/exe/token/lock
// identity but pointing at a cloudflared that was NOT orphaned
// by this instance's daemon (parented by an intermediate shell,
// i.e. user-started) must never authorize signalling.
func TestTunnelOrphanForeignParentNeverSignalled(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	under := filepath.Join(dir, "under.sh")
	body := "#!/bin/sh\n\"" + bin + "\" tunnel --config \"" + filepath.Join(dir, "x.yml") + "\" run &\nwait $!\n"
	if err := os.WriteFile(under, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	parent := exec.Command(under)
	if err := parent.Start(); err != nil {
		t.Fatal(err)
	}
	parentPID := parent.Process.Pid
	reaped := make(chan struct{})
	go func() { _ = parent.Wait(); close(reaped) }()
	var orphanPID int
	waitFor(t, 5*time.Second, func() bool {
		out, err := exec.Command("/usr/bin/pgrep", "-P", strconv.Itoa(parentPID)).Output()
		if err != nil {
			return false
		}
		for _, f := range strings.Fields(string(out)) {
			if n, err := strconv.Atoi(f); err == nil {
				orphanPID = n
				return true
			}
		}
		return false
	}, "fake cloudflared child discovered")
	t.Cleanup(func() {
		_ = syscall.Kill(orphanPID, syscall.SIGKILL)
		_ = parent.Process.Kill()
		select {
		case <-reaped:
		case <-time.After(2 * time.Second):
		}
	})
	if ppid := pidParentPID(orphanPID); ppid == 1 || ppid == os.Getpid() {
		t.Fatalf("test setup invalid: child ppid %d unexpectedly trusted", ppid)
	}
	token := pidStartToken(orphanPID)
	if token == 0 {
		t.Fatal("no start token")
	}
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.PublicURL = "https://rc.example.com"
	cfg.TunnelMode = "managed"
	cfg.CloudflaredPath = bin
	cfg.TunnelConfig = filepath.Join(paths.DataDir, "cloudflared.yml")
	cfg.E2EEListen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	cfg.VerifierURL = "https://verify.example"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	lockPath := filepath.Join(paths.DataDir, "daemon.lock")
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	li, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	lst := li.Sys().(*syscall.Stat_t)
	st := tunnelState{PID: orphanPID, Token: token, Bin: bin, Config: cfg.TunnelConfig, StartedAt: 1, Home: canonicalDataDir(paths),
		DaemonPID: os.Getpid(), LockDev: uint64(lst.Dev), LockIno: lst.Ino}
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(paths.DataDir, "tunnel.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = startTestDaemon(t, e, paths, cfg)
	time.Sleep(1200 * time.Millisecond)
	if !pidAlive(orphanPID) {
		t.Fatal("forged-parent tunnel record authorized signalling a user-started cloudflared")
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
		`hostname: "rc.example.com"`,
		`service: "http://127.0.0.1:8787"`,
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

// regressionTestTunnel reads the current tunnel under d.mu.
func regressionTestTunnel(t *testing.T, d *Daemon) *managedTunnel {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tunnel
}

func allFakePIDs(t *testing.T, dir string) []int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "run.log"))
	if err != nil {
		return nil
	}
	var pids []int
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(line, "run pid=") {
			if n, err := strconv.Atoi(strings.TrimPrefix(line, "run pid=")); err == nil {
				pids = append(pids, n)
			}
		}
	}
	return pids
}

// Regression (delta-2 D2-N1/D2-N4): a second rc on reusing the
// live tunnel must not blind the unexpected-exit watcher, and an
// unexpected exit must disable exposure WITHOUT revoking the
// enrolled device (fail-closed gate, preserved pairing).
func TestManagedTunnelUnexpectedExitAfterSecondOn(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	e := newFakeTestEnv(t)
	d, paths, _ := managedTunnelTestDaemon(t, e, bin)
	_, spki := e2eeTestDeviceKey(t)
	capability, secret, _, err := d.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	device, _, err := d.store.ConsumeEnrollmentWithPubkey(capability, secret, "testphone", spki)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatalf("first on: %v", err)
	}
	if err := d.setExposure(true, 2*time.Hour, boolPtr(true)); err != nil {
		t.Fatalf("second on: %v", err)
	}
	fakePID := fakeRunPID(t, dir)
	mt := regressionTestTunnel(t, d)
	if mt == nil || pidStartToken(fakePID) != mt.token {
		t.Fatalf("tunnel identity mismatch: %+v", mt)
	}
	if err := syscall.Kill(fakePID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		return !d.tunnelRunning() && (d.exposeGate == nil || !d.exposeGate.Enabled())
	}, "exposure disabled after unexpected exit post-second-on")
	waitFor(t, 3*time.Second, func() bool {
		_, err := os.Stat(filepath.Join(paths.DataDir, "tunnel.json"))
		return os.IsNotExist(err)
	}, "tunnel state cleared after unexpected exit")
	if _, ok := d.store.DeviceByID(device.ID); !ok {
		t.Fatal("enrolled device was revoked by unexpected tunnel exit")
	}
}

// Regression (delta-2 H2/D2-N6): Daemon.Stop racing an expose-on
// must never leave a surviving cloudflared orphan.
func TestDaemonStopRacesExposeOn(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	t.Setenv("FAKECF_TERM_DELAY", "1")
	e := newFakeTestEnv(t)
	d, _, _ := managedTunnelTestDaemon(t, e, bin)
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatalf("on: %v", err)
	}
	stopDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		stopDone <- d.Stop(ctx)
	}()
	// Race a fresh expose-on against the shutdown.
	_ = d.setExposure(true, time.Hour, boolPtr(false))
	if err := <-stopDone; err != nil {
		t.Fatalf("Stop: %v", err)
	}
	for _, pid := range allFakePIDs(t, dir) {
		// Give SIGTERM-delayed processes a moment to finish,
		// then every spawned fake must be gone.
		waitFor(t, 3*time.Second, func() bool { return !pidAlive(pid) }, "no surviving cloudflared after Stop race")
		_ = pid
	}
}

// Regression (delta-2 H4): a second Start (same daemon or a new
// daemon on the same DataDir) must fail without touching the
// live daemon's tunnel or its state file.
func TestSecondStartDoesNotKillLiveTunnel(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	e := newFakeTestEnv(t)
	d, paths, _ := managedTunnelTestDaemon(t, e, bin)
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatalf("on: %v", err)
	}
	fakePID := fakeRunPID(t, dir)
	if err := d.Start(); err == nil {
		t.Fatal("second Start on same daemon succeeded")
	}
	cfg2 := d.cfg
	cfg2.Listen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	d2, err := newDaemon(paths, cfg2, &daemonDeps{backend: e.fake, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d2.Start(); err == nil {
		t.Fatal("second daemon Start succeeded despite lock")
		defer func() { _ = d2.Stop(context.Background()) }()
	}
	time.Sleep(200 * time.Millisecond)
	if !pidAlive(fakePID) {
		t.Fatal("live tunnel was killed by a spurious Start")
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir, "tunnel.json")); err != nil {
		t.Fatalf("tunnel state file removed by spurious Start: %v", err)
	}
}

// Regression (delta-2 M1): concurrent off/on transitions are
// serialized — the old tunnel dies before the new one starts.
func TestConcurrentOffOnSerializesTunnel(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	t.Setenv("FAKECF_TERM_DELAY", "0.5")
	e := newFakeTestEnv(t)
	d, _, _ := managedTunnelTestDaemon(t, e, bin)
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatalf("on: %v", err)
	}
	pid1 := fakeRunPID(t, dir)
	var violation atomic.Bool
	stopSampling := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopSampling:
				return
			default:
			}
			alive := 0
			for _, pid := range allFakePIDs(t, dir) {
				if pidAlive(pid) {
					alive++
				}
			}
			if alive > 1 {
				violation.Store(true)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	offDone := make(chan error, 1)
	go func() { offDone <- d.setExposure(false, 0, boolPtr(false)) }()
	time.Sleep(100 * time.Millisecond)
	if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
		t.Fatalf("concurrent on: %v", err)
	}
	close(stopSampling)
	wg.Wait()
	if err := <-offDone; err != nil {
		t.Fatalf("off: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if violation.Load() {
		t.Fatal("two managed cloudflared processes alive simultaneously")
	}
	if pidAlive(pid1) {
		t.Fatal("first tunnel still alive after serialized off/on")
	}
	mt := regressionTestTunnel(t, d)
	if mt == nil || !pidAlive(mt.pid) {
		t.Fatal("second tunnel not running after concurrent off/on")
	}
}

// Regression (delta-2 D2-N5): managed-mode config validation
// rejects loose, symlinked, or misdirected tunnel configs.
func TestValidateTunnelConfigFile(t *testing.T) {
	cfg := Config{PublicURL: "https://rc.example.com", E2EEListen: "127.0.0.1:8787"}
	dir := t.TempDir()
	good := "tunnel: 11111111-2222-3333-4444-555555555555\n" +
		"credentials-file: /tmp/creds.json\n" +
		"ingress:\n  - hostname: rc.example.com\n    service: http://127.0.0.1:8787\n  - service: http_status:404\n"
	write := func(name, body string, perm os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), perm); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := validateTunnelConfigFile(write("good.yml", good, 0o600), cfg); err != nil {
		t.Fatalf("good config rejected: %v", err)
	}
	if err := validateTunnelConfigFile(write("loose.yml", good, 0o644), cfg); err == nil {
		t.Fatal("0644 config accepted")
	}
	if err := validateTunnelConfigFile(write("wrongport.yml", strings.Replace(good, "127.0.0.1:8787", "127.0.0.1:9999", 1), 0o600), cfg); err == nil {
		t.Fatal("misdirected ingress accepted")
	}
	if err := validateTunnelConfigFile(write("nocatch.yml", strings.Replace(good, "  - service: http_status:404\n", "", 1), 0o600), cfg); err == nil {
		t.Fatal("missing catch-all accepted")
	}
	if err := validateTunnelConfigFile(write("wronghost.yml", strings.Replace(good, "rc.example.com", "other.example.com", 1), 0o600), cfg); err == nil {
		t.Fatal("wrong hostname accepted")
	}
	link := filepath.Join(dir, "link.yml")
	if err := os.Symlink(filepath.Join(dir, "good.yml"), link); err != nil {
		t.Fatal(err)
	}
	if err := validateTunnelConfigFile(link, cfg); err == nil {
		t.Fatal("symlinked config accepted")
	}
}

// Regression (delta-2 M2/D2-N3): guided creation rejects invalid
// inputs before invoking cloudflared at all.
func TestCreateManagedTunnelRejectsInvalidInputs(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	base := tunnelCreateOpts{
		Bin: bin, Name: "rc", Hostname: "rc.example.com",
		Listen: "127.0.0.1:8787", ConfigOut: filepath.Join(dir, "cf.yml"),
		CertDir: filepath.Join(dir, "cfhome"),
		Stdin:   strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard,
	}
	bads := []tunnelCreateOpts{}
	b := base
	b.Name = "--evil-flag"
	bads = append(bads, b)
	b = base
	b.Name = "has space"
	bads = append(bads, b)
	b = base
	b.Listen = "127.0.0.1:8787\n  - hostname: evil.example"
	bads = append(bads, b)
	b = base
	b.Hostname = "-evil.example.com"
	bads = append(bads, b)
	b = base
	b.Hostname = "evil.example.com\nservice: http://127.0.0.1:22"
	bads = append(bads, b)
	for i, opts := range bads {
		if err := createManagedTunnel(opts); err == nil {
			t.Fatalf("bad opts %d (%+v) accepted", i, opts)
		}
	}
	if log, err := os.ReadFile(filepath.Join(dir, "argv.log")); err == nil && len(log) > 0 {
		t.Fatalf("cloudflared invoked for invalid inputs:\n%s", log)
	}
}

// Regression (delta-2 H5): cmdSetupE2EE validates flags before
// any tunnel creation side effects.
func TestSetupE2EEValidatesBeforeCreateTunnel(t *testing.T) {
	bin, dir := fakeCloudflared(t)
	paths := testDaemonPaths(t)
	var outBuf, errBuf bytes.Buffer
	code := cmdSetupE2EE(paths, []string{
		"--verifier", "http://insecure.invalid",
		"--public-url", "https://rc.example.com",
		"--listen", "0.0.0.0:9999",
		"--create-tunnel",
		"--cloudflared", bin,
	}, &outBuf, &errBuf)
	if code == 0 {
		t.Fatal("setup with invalid flags succeeded")
	}
	if log, err := os.ReadFile(filepath.Join(dir, "argv.log")); err == nil && len(log) > 0 {
		t.Fatalf("cloudflared invoked despite invalid flags:\n%s", log)
	}
}

// Regression (delta-2 D2-N8): switching away from E2EE mode via
// rc setup clears tunnel fields instead of failing validation.
func TestConfigureSetupSwitchAwayFromTunnelMode(t *testing.T) {
	for _, mode := range []string{"managed", "external"} {
		cfg := DefaultConfig()
		cfg.RequirePoP = true
		cfg.E2EEListen = "127.0.0.1:8787"
		cfg.VerifierURL = "https://verify.example"
		cfg.PublicURL = "https://rc.example.com"
		cfg.TunnelMode = mode
		if mode == "managed" {
			cfg.TunnelConfig = "/tmp/rc-test/cloudflared.yml"
			cfg.CloudflaredPath = "/usr/local/bin/cloudflared"
		}
		out, _, err := configureSetupE2EEFull(cfg, "https://verify.example", "https://rc.example.com", "", setupE2EEOpts{})
		if err != nil {
			t.Fatalf("configureSetupE2EEFull from %s: %v", mode, err)
		}
		if out.TunnelMode != "" || out.CloudflaredPath != "" || out.TunnelConfig != "" {
			t.Fatalf("tunnel fields not cleared (%s): %+v", mode, out)
		}
	}
}

func TestStopTunnelGrandchildAndEscalation(t *testing.T) {
	spawn := func(t *testing.T, script string) (*Daemon, *managedTunnel, string) {
		t.Helper()
		dir := t.TempDir()
		bin := filepath.Join(dir, "cloudflared")
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("FAKECF_RUNLOG", filepath.Join(dir, "run.log"))
		t.Setenv("FAKECF_LOG", filepath.Join(dir, "argv.log"))
		e := newFakeTestEnv(t)
		d, _, _ := managedTunnelTestDaemon(t, e, bin)
		if err := d.setExposure(true, time.Hour, boolPtr(false)); err != nil {
			t.Fatalf("on: %v", err)
		}
		return d, regressionTestTunnel(t, d), dir
	}
	grandchild := "#!/bin/sh\n" +
		"echo \"run pid=$$\" >> \"$FAKECF_RUNLOG\"\n" +
		"sleep 6 &\n" +
		"trap 'exit 0' TERM INT\n" +
		"while true; do sleep 0.2; done\n"
	d, mt, _ := spawn(t, grandchild)
	if mt == nil {
		t.Fatal("no tunnel spawned")
	}
	start := time.Now()
	d.stopTunnel(mt, 5*time.Second)
	if elapsed := time.Since(start); elapsed > 3500*time.Millisecond {
		t.Fatalf("stopTunnel stalled on grandchild-held pipe: %v", elapsed)
	}
	select {
	case <-mt.done:
	default:
		t.Fatal("tunnel not reaped after stopTunnel")
	}

	ignoresTerm := "#!/bin/sh\n" +
		"echo \"run pid=$$\" >> \"$FAKECF_RUNLOG\"\n" +
		"trap '' TERM INT\n" +
		"while true; do sleep 0.2; done\n"
	d2, mt2, _ := spawn(t, ignoresTerm)
	start = time.Now()
	d2.stopTunnel(mt2, 300*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("SIGKILL escalation too slow: %v", elapsed)
	}
	if pidAlive(mt2.pid) {
		t.Fatal("TERM-ignoring tunnel still alive after stopTunnel")
	}
}

// Regression (delta-2 M3): an orphan record whose executable no
// longer matches must be retained (not signalled, not deleted).
func TestOrphanExeMismatchRetained(t *testing.T) {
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
	st := tunnelState{PID: sleeper.Process.Pid, Token: pidStartToken(sleeper.Process.Pid), Bin: "/nonexistent/cloudflared-other", StartedAt: 1}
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
		t.Fatal("exe-mismatched orphan was signalled")
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir, "tunnel.json")); err != nil {
		t.Fatalf("exe-mismatched orphan record deleted: %v", err)
	}
}

// Regression (delta-2 D2-N7): pairing links must keep the
// trailing slash on subpath verifier URLs (GitHub Pages project
// sites 301 /rc -> /rc/ and fragments/relative assets break
// without it).
func TestPairURLPreservesSubpathSlash(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	cfg.E2EEListen = "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
	cfg.VerifierURL = "https://user.github.io/rc"
	cfg.PublicURL = "https://rc.example.com"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	d := startTestDaemon(t, e, paths, cfg)
	_ = d
	client, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	var pair struct {
		URL string `json:"url"`
	}
	if err := client.do(http.MethodPost, "/admin/pair", struct{}{}, &pair); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pair.URL, "https://user.github.io/rc/#v=2") {
		t.Fatalf("pair URL = %q, want https://user.github.io/rc/#v=2...", pair.URL)
	}
}

// Regression (closure C-N1/C-M1): the strict block-YAML ingress
// grammar rejects every parser-differential bypass.
func TestValidateTunnelIngressBypassesRejected(t *testing.T) {
	cfg := Config{PublicURL: "https://rc.example.com", E2EEListen: "127.0.0.1:8787"}
	good := "tunnel: 11111111-2222-3333-4444-555555555555\n" +
		"credentials-file: /tmp/creds.json\n" +
		"ingress:\n  - hostname: rc.example.com\n    service: http://127.0.0.1:8787\n  - service: http_status:404\n"
	bads := map[string]string{
		"flow mapping":   "tunnel: x\ningress:\n  - {hostname: rc.example.com, service: http://127.0.0.1:8080}\n  - hostname: rc.example.com\n    service: http://127.0.0.1:8787\n  - service: http_status:404\n",
		"quoted key":     strings.Replace(good, "service: http://127.0.0.1:8787", `"service": http://127.0.0.1:8080`, 1),
		"escaped key":    strings.Replace(good, "service:", `"\u0073ervice":`, 1),
		"bare CR":        "tunnel: x\ningress:\n  - hostname: rc.example.com\r    service: http://127.0.0.1:8080\n  - hostname: rc.example.com\n    service: http://127.0.0.1:8787\n  - service: http_status:404\n",
		"anchor alias":   "tunnel: x\nx-evil: &evil {hostname: rc.example.com, service: http://127.0.0.1:8080}\ningress:\n  - *evil\n  - hostname: rc.example.com\n    service: http://127.0.0.1:8787\n  - service: http_status:404\n",
		"explicit key":   "tunnel: x\ningress:\n  - hostname: rc.example.com\n    ? service\n    : http://127.0.0.1:8080\n  - hostname: rc.example.com\n    service: http://127.0.0.1:8787\n  - service: http_status:404\n",
		"warp routing":   good + "warp-routing:\n  enabled: true\n",
		"swapped":        "tunnel: x\ningress:\n  - hostname: rc.example.com\n    service: http_status:404\n  - hostname: evil.example.com\n    service: http://127.0.0.1:8787\n",
		"wildcard-first": "tunnel: x\ningress:\n  - service: http://127.0.0.1:8787\n  - service: http_status:404\n",
		"no wantService": "tunnel: x\ningress:\n  - hostname: rc.example.com\n    service: http_status:404\n  - service: http://127.0.0.1:8787\n",
		"dup service":    strings.Replace(good, "service: http://127.0.0.1:8787", "service: http://127.0.0.1:8787\n    service: http://127.0.0.1:8080", 1),
		"multi wildcard": strings.Replace(good, "rc.example.com", "*.com", 1),
		"extra rule":     strings.Replace(good, "  - service: http_status:404", "  - hostname: other.example.com\n    service: http://127.0.0.1:8787\n  - service: http_status:404", 1),
		"doc marker":     "---\n" + good,
	}
	for name, body := range bads {
		if err := validateTunnelIngress(body, cfg, "test.yml"); err == nil {
			t.Fatalf("%s: bypass config accepted", name)
		}
	}
	// Accepted: good config, inline comment, single-label wildcard,
	// and the shipped example (with matching cfg).
	accepts := map[string]string{
		"good":            good,
		"inline comment":  strings.Replace(good, "http://127.0.0.1:8787", "http://127.0.0.1:8787 # e2ee", 1),
		"single wildcard": strings.Replace(good, "hostname: rc.example.com", "hostname: *.example.com", 1),
	}
	for name, body := range accepts {
		if err := validateTunnelIngress(body, cfg, "test.yml"); err != nil {
			t.Fatalf("%s: valid config rejected: %v", name, err)
		}
	}
	example, err := os.ReadFile("examples/cloudflared.example.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateTunnelIngress(string(example), cfg, "examples/cloudflared.example.yml"); err != nil {
		t.Fatalf("shipped example rejected: %v", err)
	}
}

// Regression (closure C-N2): the public probe must only log OK
// for the exact expected manifest hash.
func TestProbePublicURLAsyncFailClosed(t *testing.T) {
	store := e2eeTestStore(t)
	macPriv := testMacIdentity(t)
	pub := newBundlePublisher(macPriv, store)
	if _, err := pub.ensurePublished(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		body string
		code int
		ok   bool
	}{
		{"html", "<html>login</html>", 200, false},
		{"empty json", "{}", 200, false},
		{"wrong sha", `{"sha256":"deadbeef"}`, 200, false},
		{"redirect", `{"sha256":"` + pub.appSHA256Hex() + `"}`, 302, false},
		{"valid", `{"sha256":"` + pub.appSHA256Hex() + `"}`, 200, true},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte(tc.body))
		}))
		var logBuf bytes.Buffer
		d := &Daemon{
			cfg:       Config{PublicURL: srv.URL},
			publisher: pub,
			logger:    log.New(&logBuf, "", 0),
		}
		d.probePublicURLAsync()
		got := strings.Contains(logBuf.String(), "public URL probe OK")
		if got != tc.ok {
			t.Fatalf("%s: probe OK logged=%v want %v (log: %s)", tc.name, got, tc.ok, logBuf.String())
		}
		srv.Close()
	}
}

// Regression (closure C-N5): github.io detection is
// case-insensitive and trailing-dot tolerant.
func TestIsGitHubPagesHost(t *testing.T) {
	for _, raw := range []string{
		"https://user.github.io/rc",
		"https://USER.GITHUB.IO/rc",
		"https://user.github.io./rc",
		"https://github.io/rc",
	} {
		u, err := parseVerifierURL(raw)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if !isGitHubPagesHost(u) {
			t.Fatalf("%s not detected as GitHub Pages host", raw)
		}
	}
	for _, raw := range []string{"https://rc.example.com", "https://github.io.evil.example/rc", "https://notgithub.io/rc"} {
		u, err := parseVerifierURL(raw)
		if err != nil {
			continue
		}
		if isGitHubPagesHost(u) {
			t.Fatalf("%s falsely detected as GitHub Pages host", raw)
		}
	}
}

// Regression (closure C-N4): numeric port-0 spellings rejected.
func TestValidateConfigTunnelPortZeroSpellings(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:00", "[::1]:00", "127.0.0.1:0"} {
		for _, mode := range []string{"managed", "external"} {
			cfg := DefaultConfig()
			cfg.RequirePoP = true
			cfg.E2EEListen = listen
			cfg.VerifierURL = "https://verify.example"
			cfg.PublicURL = "https://rc.example.com"
			cfg.TunnelMode = mode
			if mode == "managed" {
				cfg.TunnelConfig = "/tmp/rc-test/cloudflared.yml"
			}
			if err := ValidateConfig(cfg); err == nil {
				t.Fatalf("listen %s mode %s accepted", listen, mode)
			}
		}
	}
}

// Regression (closure C-N3/C-L3): concurrent state writes and
// clears never delete a newer tunnel's record.
func TestTunnelStateClearRace(t *testing.T) {
	paths := testDaemonPaths(t)
	d := &Daemon{paths: paths, cfg: Config{TunnelConfig: "/tmp/x.yml"}, logger: log.New(io.Discard, "", 0)}
	mt1 := &managedTunnel{pid: 111001, token: 1001}
	mt2 := &managedTunnel{pid: 222002, token: 2002}
	if err := d.writeTunnelState(mt2, "/bin/cloudflared"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				d.clearTunnelState(mt1.pid, mt1.token)
			}
		}()
	}
	wg.Wait()
	b, err := os.ReadFile(filepath.Join(paths.DataDir, "tunnel.json"))
	if err != nil {
		t.Fatalf("newer tunnel state deleted by stale clears: %v", err)
	}
	var st tunnelState
	if err := json.Unmarshal(b, &st); err != nil || st.PID != mt2.pid || st.Token != mt2.token {
		t.Fatalf("state = %+v err=%v, want mt2 record", st, err)
	}
}

// Regression (closure C-L5): invalid setup flags must not create
// a default config.json either.
func TestSetupE2EEInvalidFlagsCreateNothing(t *testing.T) {
	bin, _ := fakeCloudflared(t)
	paths := testDaemonPaths(t)
	var outBuf, errBuf bytes.Buffer
	code := cmdSetupE2EE(paths, []string{
		"--verifier", "http://insecure.invalid",
		"--public-url", "https://rc.example.com",
		"--create-tunnel",
		"--cloudflared", bin,
	}, &outBuf, &errBuf)
	if code == 0 {
		t.Fatal("setup with invalid verifier succeeded")
	}
	if _, err := os.Stat(paths.Config); !os.IsNotExist(err) {
		t.Fatalf("config file created despite invalid flags (stat err=%v)", err)
	}
}
