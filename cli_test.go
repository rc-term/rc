package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCLIHelpVersionAndDispatch(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), Version) {
		t.Fatalf("version code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := runCLI(nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "USAGE") {
		t.Fatalf("help code=%d out=%q", code, out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := runCLI([]string{"nonsense"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown command") {
		t.Fatalf("unknown command code=%d err=%q", code, errOut.String())
	}
	errOut.Reset()
	if code := runCLI([]string{"daemon", "extra"}, &out, &errOut); code != 2 {
		t.Fatalf("daemon extra args code=%d", code)
	}
}

func TestVersionStampedBuild(t *testing.T) {
	oldCommit, oldDate := BuildCommit, BuildDate
	t.Cleanup(func() { BuildCommit, BuildDate = oldCommit, oldDate })

	// Unstamped build: bare version.
	BuildCommit, BuildDate = "unknown", "unknown"
	if got := buildInfo(); got != Version {
		t.Fatalf("unstamped buildInfo=%q want %q", got, Version)
	}
	// Stamped build (Makefile -ldflags): commit and date ride along.
	BuildCommit, BuildDate = "abc1234+dirty", "2026-12-30T21:00:00Z"
	want := Version + "+abc1234+dirty built 2026-12-30T21:00:00Z"
	if got := buildInfo(); got != want {
		t.Fatalf("stamped buildInfo=%q want %q", got, want)
	}
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), want) {
		t.Fatalf("version code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	// versionWithStamp with unknown date keeps the commit only.
	if got := versionWithStamp(Version, "abc1234", "unknown"); got != Version+"+abc1234" {
		t.Fatalf("versionWithStamp=%q", got)
	}
}

// Regression: __keep must dispatch before path resolution —
// keepers run with a minimal environment (no HOME/RC_HOME), so a
// real-binary keeper previously exited during startup.
func TestCLIKeepDispatchBeforePaths(t *testing.T) {
	t.Setenv("RC_HOME", "")
	t.Setenv("HOME", "") // UserHomeDir fails on empty HOME; auto-restored
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"__keep"}, &out, &errOut); code != 2 {
		t.Fatalf("__keep without HOME code=%d err=%q, want 2 (usage, not path resolution)", code, errOut.String())
	}
}

func TestResolvePathsEnvOverrides(t *testing.T) {
	base := shortTempDir(t)
	home := filepath.Join(base, "home")
	_ = os.MkdirAll(home, 0o700)
	t.Setenv("HOME", home)
	t.Setenv("RC_HOME", filepath.Join(base, "data"))
	t.Setenv("RC_BIN_DIR", filepath.Join(base, "bin"))
	paths, err := ResolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	if paths.DataDir != filepath.Join(base, "data") || paths.Bin != filepath.Join(base, "bin", "rc") || paths.Label != DefaultLabel {
		t.Fatalf("unexpected paths: %+v", paths)
	}
	if paths.Config != filepath.Join(paths.DataDir, "config.json") || paths.Socket != filepath.Join(paths.DataDir, "rc.sock") {
		t.Fatalf("unexpected derived paths: %+v", paths)
	}
	if !strings.HasPrefix(paths.Plist, home) {
		t.Fatalf("plist not under HOME: %s", paths.Plist)
	}
}

func TestCLICommandsWithoutDaemon(t *testing.T) {
	oldTTY, oldStdin := stdinIsTTY, cliStdin
	stdinIsTTY = func() bool { return false }
	cliStdin = strings.NewReader("")
	defer func() { stdinIsTTY, cliStdin = oldTTY, oldStdin }()
	paths := testDaemonPaths(t)
	var out, errOut bytes.Buffer
	if code := cmdStatus(paths, &out, &errOut); code != 1 {
		t.Fatalf("status without daemon code=%d", code)
	}
	if code := cmdPair(paths, nil, &out, &errOut); code != 1 {
		t.Fatalf("pair without daemon code=%d", code)
	}
	if code := cmdDevices(paths, nil, &out, &errOut); code != 1 {
		t.Fatalf("devices without daemon code=%d", code)
	}
	if code := cmdRevoke(paths, []string{"dev-x"}, &out, &errOut); code != 1 {
		t.Fatalf("revoke without daemon code=%d", code)
	}
	// rc off with no daemon is an idempotent success: nothing can
	// be exposed without a daemon, and sessions keep running.
	if code := cmdOff(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("off without daemon code=%d (want idempotent 0)", code)
	}
	// ls is local discovery: it works with no daemon at all.
	out.Reset()
	if code := cmdList(paths, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "No sessions") {
		t.Fatalf("list without daemon code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := cmdAttach(paths, []string{"s"}, &out, &errOut); code != 1 {
		t.Fatalf("attach without daemon code=%d", code)
	}
	if code := cmdUnshare(paths, []string{"s"}, &out, &errOut); code != 1 {
		t.Fatalf("unshare without daemon code=%d", code)
	}
	// Usage errors return 2 before contacting daemon.
	for _, tc := range []struct {
		name string
		call func() int
	}{
		{"pair args", func() int { return cmdPair(paths, []string{"x"}, &out, &errOut) }},
		{"devices args", func() int { return cmdDevices(paths, []string{"x"}, &out, &errOut) }},
		{"revoke args", func() int { return cmdRevoke(paths, nil, &out, &errOut) }},
		{"off args", func() int { return cmdOff(paths, []string{"x"}, &out, &errOut) }},
		{"list args", func() int { return cmdList(paths, []string{"x"}, &out, &errOut) }},
		{"attach none", func() int { return cmdAttach(paths, nil, &out, &errOut) }},
		{"attach both", func() int { return cmdAttach(paths, []string{"--pid", "2", "s"}, &out, &errOut) }},
		{"attach bad pid", func() int { return cmdAttach(paths, []string{"--pid", "abc"}, &out, &errOut) }},
		{"attach pid garbage", func() int { return cmdAttach(paths, []string{"--pid", "123abc"}, &out, &errOut) }},
		{"attach missing pid", func() int { return cmdAttach(paths, []string{"--pid"}, &out, &errOut) }},
		{"attach bad opt", func() int { return cmdAttach(paths, []string{"--bad"}, &out, &errOut) }},
		{"unshare args", func() int { return cmdUnshare(paths, nil, &out, &errOut) }},
		{"run none", func() int { return cmdRun(paths, nil, &out, &errOut) }},
		{"run bad opt", func() int { return cmdRun(paths, []string{"--bogus"}, &out, &errOut) }},
		{"run name missing", func() int { return cmdRun(paths, []string{"--name"}, &out, &errOut) }},
		{"run help", func() int { return cmdRun(paths, []string{"--help"}, &out, &errOut) }},
		{"uninstall bad", func() int { return cmdUninstall(paths, []string{"--bogus"}, &out, &errOut) }},
		{"install args", func() int { return cmdInstall(paths, []string{"x"}, &out, &errOut) }},
	} {
		out.Reset()
		errOut.Reset()
		if code := tc.call(); code != 2 && code != 0 {
			t.Errorf("%s: code=%d want 2 (or 0 for help) out=%q err=%q", tc.name, code, out.String(), errOut.String())
		}
	}
	// Run works with no daemon: the keeper owns the session locally.
	// stdin is the stubbed empty reader, so the client detaches at
	// once; /bin/echo exits 0 on its own either way.
	out.Reset()
	errOut.Reset()
	if code := cmdRun(paths, []string{"/bin/echo", "hi"}, &out, &errOut); code != 0 {
		t.Fatalf("run without daemon code=%d err=%q", code, errOut.String())
	}
	waitFor(t, 3*time.Second, func() bool {
		return len(discoverSessions(paths.RunDir)) == 0
	}, "echo session self-cleanup after exit")
}

func TestWaitForDaemonHelpers(t *testing.T) {
	paths := testDaemonPaths(t)
	if _, err := waitForDaemon(paths, 100*time.Millisecond); err == nil {
		t.Fatal("waitForDaemon succeeded without daemon")
	}
	if err := waitForDaemonGone(paths, 100*time.Millisecond); err != nil {
		t.Fatalf("waitForDaemonGone without daemon: %v", err)
	}
	e := newFakeTestEnv(t)
	_ = e.startSession(t, "waitwork", 80, 12, "/bin/cat")
	d := startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	st, err := waitForDaemon(paths, 2*time.Second)
	if err != nil || st.PID != os.Getpid() {
		t.Fatalf("waitForDaemon: %+v err=%v", st, err)
	}
	if err := waitForDaemonGone(paths, 150*time.Millisecond); err == nil {
		t.Fatal("waitForDaemonGone succeeded while daemon running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := d.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if err := waitForDaemonGone(paths, 2*time.Second); err != nil {
		t.Fatalf("waitForDaemonGone after stop: %v", err)
	}
}

func TestNewDaemonErrorPaths(t *testing.T) {
	e := newFakeTestEnv(t)
	_ = e.startSession(t, "bind", 80, 12, "/bin/cat")
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	t.Setenv("PATH", "")
	// The native keeper backend needs no tmux in PATH: daemon
	// construction succeeds with an empty PATH.
	if d0, err := NewDaemon(paths, cfg); err != nil {
		t.Fatalf("daemon construction with empty PATH: %v", err)
	} else {
		d0.web.Close()
	}
	// Invalid config.
	t.Setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
	bad := cfg
	bad.Listen = "0.0.0.0:8787"
	if _, err := NewDaemon(paths, bad); err == nil {
		t.Fatal("invalid config accepted")
	}
	// Bind conflict at Start.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busyCfg := testDaemonConfig(ln.Addr().(*net.TCPAddr).Port)
	d, err := newDaemon(paths, busyCfg, &daemonDeps{backend: e.fake, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err == nil {
		t.Fatal("Start succeeded on busy port")
	}
	// Failed Start must not remove another daemon's socket / leave resources.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_ = d.Stop(ctx)
	cancel()
}

func TestSessionNameHelpers(t *testing.T) {
	if got := sanitizeSessionBase("My Agent/v2!!"); got != "my-agent-v2" {
		t.Fatalf("sanitizeSessionBase = %q", got)
	}
	if got := sanitizeSessionBase("!!!"); got != "session" {
		t.Fatalf("empty sanitize = %q", got)
	}
	if sessionNameRe.MatchString("bad name!") {
		t.Fatal("invalid session name accepted")
	}
	if !sessionNameRe.MatchString("ok-name_1") {
		t.Fatal("valid session name rejected")
	}
}

func TestHostOriginHelpers(t *testing.T) {
	for _, tc := range []struct {
		in   string
		host string
		ok   bool
	}{
		{"127.0.0.1:8787", "127.0.0.1", true},
		{"localhost:8787", "localhost", true},
		{"[::1]:8787", "::1", true},
		{"localhost", "localhost", true},
		{"[::1]", "::1", true},
		{"::1", "::1", true},
		{"", "", false},
		{"evil:bad:more", "", false},
		{"127.0.0.1:99999", "", false},
		{"localhost:abc", "", false},
		{"127.0.0.1:0", "", false},
	} {
		h, ok := hostPart(tc.in)
		if ok != tc.ok || h != tc.host {
			t.Errorf("hostPart(%q) = %q,%v want %q,%v", tc.in, h, ok, tc.host, tc.ok)
		}
	}
}

func TestWaitForDaemonGoneStaleSocket(t *testing.T) {
	paths := testDaemonPaths(t)
	ln, err := net.Listen("unix", paths.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(paths.Socket, 0o600); err != nil {
		t.Fatal(err)
	}
	ul := ln.(*net.UnixListener)
	ul.SetUnlinkOnClose(false)
	_ = ln.Close()
	start := time.Now()
	if err := waitForDaemonGone(paths, 2*time.Second); err != nil {
		t.Fatalf("stale socket without daemon lock not treated as gone: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("stale socket check was slow: %s", time.Since(start))
	}
	// If the daemon flock is held, an unresponsive socket is not assumed gone.
	lock, err := acquireDaemonLock(paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := waitForDaemonGone(paths, 300*time.Millisecond); err == nil {
		t.Fatal("waitForDaemonGone succeeded while daemon lock was held")
	}
	// An absent socket with the daemon flock held is still a live daemon
	// (startup or socket-removal/lock-release window), never "gone".
	if err := os.Remove(paths.Socket); err != nil {
		t.Fatal(err)
	}
	if err := waitForDaemonGone(paths, 200*time.Millisecond); err == nil {
		t.Fatal("waitForDaemonGone treated absent socket with held lock as gone")
	}
	lock.Close()
	start = time.Now()
	if err := waitForDaemonGone(paths, 2*time.Second); err != nil {
		t.Fatalf("waitForDaemonGone after lock release: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("post-lock wait was slow: %s", time.Since(start))
	}
	// A genuinely missing data directory must not be created just to check.
	missing := paths
	missing.DataDir = filepath.Join(filepath.Dir(paths.DataDir), "does-not-exist-rc")
	if err := waitForDaemonGone(missing, 100*time.Millisecond); err != nil {
		t.Fatalf("waitForDaemonGone missing data dir: %v", err)
	}
	if _, err := os.Stat(missing.DataDir); !os.IsNotExist(err) {
		t.Fatal("waitForDaemonGone created missing data directory")
	}
}

func TestWaitHelpersBoundedWithHangingSocket(t *testing.T) {
	paths := testDaemonPaths(t)
	ln, err := net.Listen("unix", paths.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(paths.Socket, 0o600); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	start := time.Now()
	if _, err := waitForDaemon(paths, 150*time.Millisecond); err == nil {
		t.Fatal("waitForDaemon succeeded against hanging socket")
	}
	if elapsed := time.Since(start); elapsed > 750*time.Millisecond {
		t.Fatalf("waitForDaemon exceeded outer deadline: %s", elapsed)
	}
	// Held lock + hanging socket must also honor the outer wait deadline.
	lock, err := acquireDaemonLock(paths.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	start = time.Now()
	if err := waitForDaemonGone(paths, 150*time.Millisecond); err == nil {
		t.Fatal("waitForDaemonGone succeeded with held lock and hanging socket")
	}
	if elapsed := time.Since(start); elapsed > 750*time.Millisecond {
		t.Fatalf("waitForDaemonGone exceeded outer deadline: %s", elapsed)
	}
}

func stubCLIEnv(t *testing.T, e *fakeTestEnv, tty bool, stdin string) {
	t.Helper()
	oldTTY, oldStdin := stdinIsTTY, cliStdin
	stdinIsTTY = func() bool { return tty }
	cliStdin = strings.NewReader(stdin)
	t.Cleanup(func() { stdinIsTTY, cliStdin = oldTTY, oldStdin })
}

// startKeeperInPaths starts a real keeper (test binary via __keep)
// inside paths.RunDir and stops it at test cleanup.
func startKeeperInPaths(t *testing.T, paths Paths, name, command string, args ...string) discoveredSession {
	t.Helper()
	if err := os.MkdirAll(paths.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := startKeeper(exe, paths.RunDir, name, command, args, paths.DataDir, os.Environ(), 80, 12)
	if err != nil {
		t.Fatalf("startKeeper %s: %v", name, err)
	}
	t.Cleanup(func() {
		_ = stopKeeper(sess.SocketPath)
		waitFor(t, 5*time.Second, func() bool {
			_, err := os.Stat(sess.Dir)
			return os.IsNotExist(err)
		}, "keeper cleanup "+name)
		ensureKeeperStopped(t, sess)
	})
	return sess
}

func TestDiscoverAndListDistinguishShared(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	alpha := startKeeperInPaths(t, paths, "alpha", "/bin/cat")
	_ = startKeeperInPaths(t, paths, "beta", "/bin/sleep", "30")
	stubCLIEnv(t, e, false, "")
	var out, errOut bytes.Buffer

	// Local discovery needs no daemon and lists live keeper sessions
	// with child PID, command, state and size. Shared marks are
	// covered by the keeper-backend daemon tests (Phase 3).
	if code := cmdDiscover(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("discover without daemon code=%d err=%q", code, errOut.String())
	}
	s := out.String()
	for _, want := range []string{"alpha", shortSID(alpha.Meta.SID), "cat", "beta", "sleep", "detached"} {
		if !strings.Contains(s, want) {
			t.Fatalf("discover missing %q in %q", want, s)
		}
	}
	out.Reset()
	if code := cmdList(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("list code=%d err=%q", code, errOut.String())
	}
	if s := out.String(); !strings.Contains(s, "alpha") || !strings.Contains(s, "beta") {
		t.Fatalf("list missing sessions: %q", s)
	}
}

func TestAttachInteractiveSelection(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	_ = startKeeperInPaths(t, paths, "alpha", "/bin/cat")
	beta := startKeeperInPaths(t, paths, "beta", "/bin/sleep", "30")
	var out, errOut bytes.Buffer

	// By number: the stubbed stdin is exhausted by the selection
	// prompt, so the local client detaches immediately (exit 0)
	// and both keepers keep running.
	stubCLIEnv(t, e, true, "2\n")
	if code := cmdAttach(paths, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "beta") {
		t.Fatalf("interactive by number code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if !pidAlive(beta.Meta.ChildPID) {
		t.Fatal("beta child died after interactive attach/detach")
	}
	stubCLIEnv(t, e, true, "alpha\n")
	out.Reset()
	errOut.Reset()
	if code := cmdAttach(paths, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "alpha") {
		t.Fatalf("interactive by name code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	stubCLIEnv(t, e, true, "9\n")
	out.Reset()
	errOut.Reset()
	if code := cmdAttach(paths, nil, &out, &errOut); code != 2 {
		t.Fatalf("interactive invalid code=%d want 2 out=%q err=%q", code, out.String(), errOut.String())
	}
	stubCLIEnv(t, e, true, "\n")
	out.Reset()
	errOut.Reset()
	if code := cmdAttach(paths, nil, &out, &errOut); code != 2 {
		t.Fatalf("interactive cancel code=%d want 2", code)
	}
	stubCLIEnv(t, e, false, "")
	out.Reset()
	errOut.Reset()
	if code := cmdAttach(paths, nil, &out, &errOut); code != 2 || !strings.Contains(out.String(), "alpha") || !strings.Contains(errOut.String(), "usage") {
		t.Fatalf("non-tty attach code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestAttachInteractiveNoSessions(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	stubCLIEnv(t, e, true, "1\n")
	var out, errOut bytes.Buffer
	if code := cmdAttach(paths, nil, &out, &errOut); code != 1 || !strings.Contains(out.String(), "No sessions") {
		t.Fatalf("empty interactive code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

// Lifecycle commands take no arguments: extras (including --help) must be
// rejected with exit 2 instead of silently executing the command.
func TestLifecycleCommandsRejectExtraArgs(t *testing.T) {
	t.Setenv("RC_HOME", t.TempDir())
	t.Setenv("RC_BIN_DIR", t.TempDir())
	// Bare stop/restart/status are daemon lifecycle; `rc stop <sel>`
	// is session stop and is covered by keeper tests.
	for _, cmd := range []string{"start", "restart", "status", "doctor", "version"} {
		for _, extra := range [][]string{{"--help"}, {"extra"}} {
			var out, errOut bytes.Buffer
			if code := runCLI(append([]string{cmd}, extra...), &out, &errOut); code != 2 {
				t.Errorf("%s %v: code=%d want 2 out=%q err=%q", cmd, extra, code, out.String(), errOut.String())
			}
		}
	}
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"version"}, &out, &errOut); code != 0 {
		t.Errorf("version: code=%d want 0", code)
	}
}

func TestPairQRCode(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	_ = startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	binDir := t.TempDir()
	qrPath := filepath.Join(binDir, "qrencode")
	argvFile := filepath.Join(binDir, "argv.txt")
	stdinFile := filepath.Join(binDir, "stdin.txt")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argvFile + "'\ncat > '" + stdinFile + "'\necho QRDATA\n"
	if err := os.WriteFile(qrPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	var out, errOut bytes.Buffer
	if code := cmdPair(paths, []string{"--qr"}, &out, &errOut); code != 0 {
		t.Fatalf("pair --qr code=%d err=%q", code, errOut.String())
	}
	if s := out.String(); !strings.Contains(s, "/pair/") || !strings.Contains(s, "QRDATA") {
		t.Fatalf("pair --qr out=%q err=%q", s, errOut.String())
	}
	// The enrollment URL (capability + secret) must travel via stdin only:
	// argv is visible to other local processes and audit logs.
	argvData, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatalf("read recorded qrencode argv: %v", err)
	}
	if string(argvData) != "-t\nUTF8\n" {
		t.Fatalf("qrencode argv = %q; want only -t UTF8 (URL must not be an argument)", argvData)
	}
	stdinData, err := os.ReadFile(stdinFile)
	if err != nil {
		t.Fatalf("read recorded qrencode stdin: %v", err)
	}
	printedURL := ""
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "/pair/") {
			printedURL = strings.TrimSpace(line)
		}
	}
	if printedURL == "" || string(stdinData) != printedURL {
		t.Fatalf("qrencode stdin = %q; want the printed enrollment URL %q", stdinData, printedURL)
	}
}

func TestPairQRCodeMissing(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	_ = startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	emptyBin := t.TempDir()
	t.Setenv("PATH", emptyBin)
	var out, errOut bytes.Buffer
	if code := cmdPair(paths, []string{"--qr"}, &out, &errOut); code != 0 {
		t.Fatalf("pair --qr missing code=%d err=%q", code, errOut.String())
	}
	if s := out.String(); !strings.Contains(s, "/pair/") {
		t.Fatalf("pair --qr missing out=%q", s)
	}
	if !strings.Contains(errOut.String(), "qrencode not found") {
		t.Fatalf("pair --qr missing err=%q", errOut.String())
	}
}

// Closure M17 (delta2): `rc share --id <stale-sid>` and
// `rc attach --id <stale-sid>` must fail when no session has
// that SID — even if a live session is NAMED with that exact
// SID-shaped string (decoy). Exact-ID addressing never falls
// through to name matching.
func TestExactIDNeverFallsThroughToName(t *testing.T) {
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := Paths{DataDir: filepath.Join(home, ".rc"), RunDir: filepath.Join(home, ".rc", "run")}
	realSID := "8d397f62fb6cfd913970ba1d"
	decoyName := "deadbeef0123456789abcdef"
	dir := filepath.Join(paths.RunDir, realSID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tok := pidStartTokenRetry(os.Getpid())
	if tok == 0 {
		t.Skip("no start token for own pid on this platform")
	}
	meta := sessionMeta{
		V: 1, SID: realSID, Name: decoyName, Command: "sleep",
		KeeperPID: os.Getpid(), KeeperStarted: tok,
		ChildPID: os.Getpid(), Created: 1, Proto: keeperProto,
	}
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, metaFileName()), data, 0o600); err != nil {
		t.Fatal(err)
	}
	// Positive control: exact SID resolves.
	if _, ok := findSessionByID(paths, realSID); !ok {
		t.Fatal("findSessionByID missed the real SID")
	}
	// The decoy name must NOT resolve as an ID.
	if _, ok := findSessionByID(paths, decoyName); ok {
		t.Fatal("findSessionByID matched a session NAME")
	}
	var out, errOut bytes.Buffer
	if code := cmdShare(paths, []string{"--id", decoyName}, &out, &errOut); code != 1 {
		t.Fatalf("share --id decoy code=%d out=%q err=%q, want refusal", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := cmdAttach(paths, []string{"--id", decoyName}, &out, &errOut); code != 1 {
		t.Fatalf("attach --id decoy code=%d out=%q err=%q, want refusal", code, out.String(), errOut.String())
	}
}

// Regression: --purge refuses while a verified keeper session
// exists, since purging would delete its runtime socket/metadata
// out from under a running child.
func TestUninstallPurgeRefusedWithLiveKeeper(t *testing.T) {
	// Shape paths as the default instance ($HOME/.rc) so the
	// purge preflight itself is exercised; isolated instances
	// are refused earlier by cmdUninstall.
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".rc")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := Paths{
		DataDir: dir,
		RunDir:  filepath.Join(dir, "run"),
	}
	sid := "aaaaaaaaaaaaaaaaaaaaaaaa"
	dir = filepath.Join(paths.RunDir, sid)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tok := pidStartTokenRetry(os.Getpid())
	if tok == 0 {
		t.Skip("no start token for own pid on this platform")
	}
	meta := sessionMeta{
		V: 1, SID: sid, Name: "liveone", Command: "sleep",
		KeeperPID: os.Getpid(), KeeperStarted: tok,
		ChildPID: os.Getpid(), Created: 1, Proto: keeperProto,
	}
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, metaFileName()), data, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := cmdUninstall(paths, []string{"--purge"}, &out, &errOut); code != 1 {
		t.Fatalf("purge with live keeper code=%d out=%q err=%q, want refusal", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "refusing --purge") {
		t.Fatalf("purge refusal message missing: %q", errOut.String())
	}
}

// Regression: session names are claimed atomically (O_EXCL) so
// concurrent rc run invocations cannot both take the same name;
// dead-claimant claims are reclaimable, live ones are not.
func TestSessionNameClaim(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	release, claimed, err := claimSessionName(runDir, "takename")
	if err != nil || !claimed {
		t.Fatalf("first claim = %v/%v", claimed, err)
	}
	if _, claimed2, err := claimSessionName(runDir, "takename"); err != nil || claimed2 {
		t.Fatalf("second claim = %v/%v, want refused", claimed2, err)
	}
	if !nameClaimAlive(runDir, "takename") {
		t.Fatal("own live claim not reported alive")
	}
	release()
	if _, claimed3, err := claimSessionName(runDir, "takename"); err != nil || !claimed3 {
		t.Fatalf("claim after release = %v/%v", claimed3, err)
	}
	// Stale claim from a dead pid: reclaimable.
	dir := filepath.Join(runDir, ".names")
	if err := os.WriteFile(filepath.Join(dir, "stale.claim"), []byte("2147483647 424242"), 0o600); err != nil {
		t.Fatal(err)
	}
	if nameClaimAlive(runDir, "stale") {
		t.Fatal("dead-pid claim reported alive")
	}
	clearStaleNameClaim(runDir, "stale")
	if _, claimed4, err := claimSessionName(runDir, "stale"); err != nil || !claimed4 {
		t.Fatalf("claim after stale clear = %v/%v", claimed4, err)
	}
}

// Regression (delta D-M6): concurrent claimants racing to reclaim
// a stale claim must never hold the name simultaneously, and a
// live claim must survive other processes' stale-reclaim attempts.
func TestSessionNameClaimConcurrentReclaim(t *testing.T) {
	runDir := t.TempDir()
	if err := os.Chmod(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(runDir, ".names")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "race.claim"), []byte("2147483647 424242"), 0o600); err != nil {
		t.Fatal(err)
	}
	var holders atomic.Int64
	var maxHolders atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				clearStaleNameClaim(runDir, "race")
				release, claimed, err := claimSessionName(runDir, "race")
				if err != nil || !claimed {
					continue
				}
				n := holders.Add(1)
				for {
					m := maxHolders.Load()
					if n <= m || maxHolders.CompareAndSwap(m, n) {
						break
					}
				}
				time.Sleep(time.Millisecond)
				holders.Add(-1)
				release()
			}
		}()
	}
	wg.Wait()
	if got := maxHolders.Load(); got != 1 {
		t.Fatalf("max simultaneous claim holders = %d, want 1", got)
	}
	// A live claim must not be cleared by the stale path.
	release, claimed, err := claimSessionName(runDir, "race")
	if err != nil || !claimed {
		t.Fatalf("final claim = %v/%v", claimed, err)
	}
	defer release()
	clearStaleNameClaim(runDir, "race")
	if _, claimed2, _ := claimSessionName(runDir, "race"); claimed2 {
		t.Fatal("live claim was cleared by stale-reclaim path")
	}
}
