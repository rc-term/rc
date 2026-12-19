package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	errOut.Reset()
	if code := runCLI([]string{"__exec"}, &out, &errOut); code != 2 {
		t.Fatalf("__exec no args code=%d err=%q", code, errOut.String())
	}
	errOut.Reset()
	if code := runCLI([]string{"__exec", "/etc/passwd", "/bin/true"}, &out, &errOut); code != 2 {
		t.Fatalf("__exec bad path code=%d err=%q", code, errOut.String())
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
	e := newTmuxTestEnv(t)
	oldTTY, oldStdin, oldTmux := stdinIsTTY, cliStdin, newLocalTmux
	stdinIsTTY = func() bool { return false }
	cliStdin = strings.NewReader("")
	newLocalTmux = func() (*Tmux, error) { return e.tm, nil }
	defer func() { stdinIsTTY, cliStdin, newLocalTmux = oldTTY, oldStdin, oldTmux }()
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
	if code := cmdOff(paths, nil, &out, &errOut); code != 1 {
		t.Fatalf("off without daemon code=%d", code)
	}
	if code := cmdList(paths, nil, &out, &errOut); code != 1 {
		t.Fatalf("list without daemon code=%d", code)
	}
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
	// Run when daemon is not running.
	out.Reset()
	errOut.Reset()
	if code := cmdRun(paths, []string{"/bin/echo"}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "install") {
		t.Fatalf("run without daemon code=%d err=%q", code, errOut.String())
	}
}

func TestWaitForDaemonHelpers(t *testing.T) {
	paths := testDaemonPaths(t)
	if _, err := waitForDaemon(paths, 100*time.Millisecond); err == nil {
		t.Fatal("waitForDaemon succeeded without daemon")
	}
	if err := waitForDaemonGone(paths, 100*time.Millisecond); err != nil {
		t.Fatalf("waitForDaemonGone without daemon: %v", err)
	}
	e := newTmuxTestEnv(t)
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
	e := newTmuxTestEnv(t)
	_ = e.startSession(t, "bind", 80, 12, "/bin/cat")
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	t.Setenv("PATH", "")
	// Missing tmux in PATH.
	if _, err := NewDaemon(paths, cfg); err == nil || !strings.Contains(err.Error(), "tmux not found") {
		t.Fatalf("missing tmux error = %v", err)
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
	d, err := newDaemon(paths, busyCfg, &daemonDeps{tmux: e.tm, logger: log.New(io.Discard, "", 0)})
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

func TestTmuxRunHelpersAndCleanup(t *testing.T) {
	e := newTmuxTestEnv(t)
	ctx := context.Background()
	// AttachSession rejects invalid IDs without touching tmux.
	if err := e.tm.AttachSession("bad id"); err == nil {
		t.Fatal("AttachSession accepted bad id")
	}
	if err := e.tm.MarkManaged(ctx, "bad"); err == nil {
		t.Fatal("MarkManaged accepted bad id")
	}
	if _, err := e.tm.SessionManaged(ctx, "bad"); err == nil {
		t.Fatal("SessionManaged accepted bad id")
	}
	// CreateSessionWithEnv validation.
	dir := shortTempDir(t)
	badCases := []struct {
		name, cwd, rcBin, envFile, command string
		args                               []string
	}{
		{"bad name!", dir, "/bin/true", filepath.Join(dir, "env-x"), "/bin/true", nil},
		{"ok", "relative", "/bin/true", filepath.Join(dir, "env-x"), "/bin/true", nil},
		{"ok", dir, "relative", filepath.Join(dir, "env-x"), "/bin/true", nil},
		{"ok", dir, "/bin/true", "relative", "/bin/true", nil},
		{"ok", dir, "/bin/true", filepath.Join(dir, "env-x"), "relative", nil},
		{"ok", dir, "/bin/true", filepath.Join(dir, "env-x"), "/bin/true", []string{"bad\narg"}},
	}
	for i, c := range badCases {
		if _, err := e.tm.CreateSessionWithEnv(ctx, c.name, c.cwd, c.rcBin, c.envFile, c.command, c.args); err == nil {
			t.Errorf("case %d accepted invalid CreateSessionWithEnv input", i)
		}
	}
	// sanitizeSessionBase and session name validation.
	if got := sanitizeSessionBase("My Agent/v2!!"); got != "my-agent-v2" {
		t.Fatalf("sanitizeSessionBase = %q", got)
	}
	if got := sanitizeSessionBase("!!!"); got != "session" {
		t.Fatalf("empty sanitize = %q", got)
	}
	// cleanupStaleEnvFiles removes only old env-* files.
	runDir := filepath.Join(dir, "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldFile := filepath.Join(runDir, "env-old")
	newFile := filepath.Join(runDir, "env-new")
	other := filepath.Join(runDir, "other")
	for _, f := range []string{oldFile, newFile, other} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(oldFile, oldTime, oldTime)
	_ = os.Chtimes(other, oldTime, oldTime)
	cleanupStaleEnvFiles(runDir, time.Hour)
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatal("stale env file not removed")
	}
	if _, err := os.Stat(newFile); err != nil {
		t.Fatal("new env file removed")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("non-env file removed")
	}
	// startOrReuseSession validation errors.
	paths := Paths{DataDir: dir, RunDir: runDir}
	if _, _, err := startOrReuseSession(ctx, e.tm, paths, "/bin/true", "bad name", dir, "/bin/true", nil, nil); err == nil {
		t.Fatal("bad --name accepted")
	}
	if _, _, err := startOrReuseSession(ctx, e.tm, paths, "relative", "", dir, "/bin/true", nil, nil); err == nil {
		t.Fatal("relative rcBin accepted")
	}
	if _, _, err := startOrReuseSession(ctx, e.tm, paths, "/bin/true", "relcmd", dir, "relative", nil, nil); err == nil {
		t.Fatal("relative command accepted")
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

func stubCLIEnv(t *testing.T, e *tmuxTestEnv, tty bool, stdin string) {
	t.Helper()
	oldTTY, oldStdin, oldTmux := stdinIsTTY, cliStdin, newLocalTmux
	stdinIsTTY = func() bool { return tty }
	cliStdin = strings.NewReader(stdin)
	newLocalTmux = func() (*Tmux, error) { return e.tm, nil }
	t.Cleanup(func() { stdinIsTTY, cliStdin, newLocalTmux = oldTTY, oldStdin, oldTmux })
}

func TestDiscoverAndListDistinguishShared(t *testing.T) {
	e := newTmuxTestEnv(t)
	alphaID := e.startSession(t, "alpha", 80, 12, "/bin/cat")
	e.startSession(t, "beta", 80, 12, "/bin/sleep", "30")
	paths := testDaemonPaths(t)
	stubCLIEnv(t, e, false, "")
	var out, errOut bytes.Buffer

	// Without a daemon, discovery works locally with unknown status.
	if code := cmdDiscover(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("discover without daemon code=%d err=%q", code, errOut.String())
	}
	if s := out.String(); !strings.Contains(s, "alpha") || !strings.Contains(s, "unknown") || !strings.Contains(s, "daemon not running") {
		t.Fatalf("discover without daemon out=%q", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := e.tm.ListSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range raw {
		if r.ID == alphaID {
			found = true
			if r.CurrentCommand != "cat" {
				t.Fatalf("alpha command = %q, want cat", r.CurrentCommand)
			}
		}
	}
	if !found {
		t.Fatal("alpha not in ListSessions")
	}

	_ = startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	out.Reset()
	errOut.Reset()
	if code := cmdAttach(paths, []string{"alpha"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "shared alpha") {
		t.Fatalf("attach by name code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := cmdDiscover(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("discover code=%d err=%q", code, errOut.String())
	}
	s := out.String()
	for _, want := range []string{"alpha", alphaID, "cat", "beta", "sleep", "not shared"} {
		if !strings.Contains(s, want) {
			t.Fatalf("discover missing %q in %q", want, s)
		}
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "alpha") && !strings.Contains(line, "shared") {
			t.Fatalf("alpha row not marked shared: %q", line)
		}
		if strings.Contains(line, "beta") && !strings.Contains(line, "not shared") {
			t.Fatalf("beta row not marked not shared: %q", line)
		}
	}
	out.Reset()
	if code := cmdList(paths, nil, &out, &errOut); code != 0 {
		t.Fatalf("list code=%d err=%q", code, errOut.String())
	}
	sharedPart, discoverPart, ok := strings.Cut(out.String(), "Discoverable tmux sessions")
	if !ok {
		t.Fatalf("list missing discoverable section: %q", out.String())
	}
	if !strings.Contains(sharedPart, "alpha") {
		t.Fatalf("shared section missing alpha: %q", sharedPart)
	}
	if strings.Contains(discoverPart, "alpha") {
		t.Fatalf("alpha leaked into discoverable: %q", discoverPart)
	}
	if !strings.Contains(discoverPart, "beta") {
		t.Fatalf("discoverable missing beta: %q", discoverPart)
	}
}

func TestAttachInteractiveSelection(t *testing.T) {
	e := newTmuxTestEnv(t)
	e.startSession(t, "alpha", 80, 12, "/bin/cat")
	e.startSession(t, "beta", 80, 12, "/bin/sleep", "30")
	paths := testDaemonPaths(t)
	_ = startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	var out, errOut bytes.Buffer

	stubCLIEnv(t, e, true, "2\n")
	if code := cmdAttach(paths, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "shared beta") {
		t.Fatalf("interactive by number code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	stubCLIEnv(t, e, true, "alpha\n")
	out.Reset()
	errOut.Reset()
	if code := cmdAttach(paths, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "shared alpha") {
		t.Fatalf("interactive by name code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	stubCLIEnv(t, e, true, "alpha\n")
	out.Reset()
	errOut.Reset()
	if code := cmdAttach(paths, nil, &out, &errOut); code != 0 || !strings.Contains(out.String(), "already shared") {
		t.Fatalf("interactive already shared code=%d out=%q err=%q", code, out.String(), errOut.String())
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
	e := newTmuxTestEnv(t)
	paths := testDaemonPaths(t)
	_ = startTestDaemon(t, e, paths, testDaemonConfig(freeTCPPort(t)))
	stubCLIEnv(t, e, true, "1\n")
	var out, errOut bytes.Buffer
	if code := cmdAttach(paths, nil, &out, &errOut); code != 1 || !strings.Contains(out.String(), "No tmux sessions found") {
		t.Fatalf("empty interactive code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

// Lifecycle commands take no arguments: extras (including --help) must be
// rejected with exit 2 instead of silently executing the command.
func TestLifecycleCommandsRejectExtraArgs(t *testing.T) {
	t.Setenv("RC_HOME", t.TempDir())
	t.Setenv("RC_BIN_DIR", t.TempDir())
	for _, cmd := range []string{"start", "stop", "restart", "status", "doctor", "version"} {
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
	e := newTmuxTestEnv(t)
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
	e := newTmuxTestEnv(t)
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
