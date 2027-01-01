package main

// Mandatory acceptance matrix (NATIVE.md §10, spec §12) with real
// subprocesses and full isolation: every test uses a unique temporary
// RC_HOME, exact PIDs captured from keeper metadata, and heartbeat
// counters in files (progress is measured by counter advance, never
// by mere process existence). No test touches ~/.rc, the default
// tmux socket, launchd, or any process it did not start itself.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func acceptanceRCBin(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func acceptanceEnv(rcHome string) []string {
	env := os.Environ()
	out := env[:0]
	for _, kv := range env {
		if strings.HasPrefix(kv, "RC_HOME=") || strings.HasPrefix(kv, "RC_AS_CLI=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "RC_HOME="+rcHome, "RC_AS_CLI=1", "TERM=xterm-256color")
}

func acceptancePaths(rcHome string) Paths {
	return Paths{
		DataDir:     rcHome,
		Config:      filepath.Join(rcHome, "config.json"),
		State:       filepath.Join(rcHome, "state.json"),
		RunDir:      filepath.Join(rcHome, "run"),
		Socket:      filepath.Join(rcHome, "rc.sock"),
		MacIdentity: filepath.Join(rcHome, "mac-identity.key"),
		Log:         filepath.Join(rcHome, "daemon.log"),
	}
}

func writeHeartbeatScript(t *testing.T, dir, counterPath string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "heartbeat.sh")
	content := "#!/bin/sh\ni=0\nwhile true; do i=$((i+1)); echo tick-$i; echo $i > \"" + counterPath + "\"; sleep 0.1; done\n"
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func readCounter(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	return n
}

func waitCounter(t *testing.T, path string, min int) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if got := readCounter(path); got >= min {
			return got
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("counter %s did not reach %d (at %d)", path, min, readCounter(path))
	return 0
}

func startDaemonProcess(t *testing.T, rcHome string) *exec.Cmd {
	t.Helper()
	paths := acceptancePaths(rcHome)
	cfg := testDaemonConfig(freeTCPPort(t))
	if err := saveConfig(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(acceptanceRCBin(t), "daemon")
	cmd.Env = acceptanceEnv(rcHome)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	cmd.Stdout = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
		}
	})
	// Wait until the admin API actually answers (a stale socket file
	// from a killed predecessor must not count as ready).
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cmd.ProcessState != nil {
			t.Fatalf("daemon exited early: %s", errBuf.String())
		}
		if client, err := newAdminClient(paths); err == nil {
			var status AdminStatus
			if err := client.do("GET", "/admin/status", nil, &status); err == nil {
				return cmd
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("daemon did not become ready: %s", errBuf.String())
	return nil
}

func killExact(t *testing.T, pid int, what string) {
	t.Helper()
	if pid <= 1 {
		t.Fatalf("refusing to kill %s pid %d", what, pid)
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		t.Fatalf("kill %s (%d): %v", what, pid, err)
	}
	t.Logf("SIGKILL %s pid=%d", what, pid)
}

// killExactVerified SIGKILLs a detached test keeper only after
// re-verifying pid+start-token identity against fresh metadata
// (never a bare pid from possibly stale data).
func killExactVerified(t *testing.T, pid int, started int64, what string) {
	t.Helper()
	if pid <= 1 || started == 0 {
		t.Fatalf("refusing unverified kill %s pid=%d token=%d", what, pid, started)
	}
	if pidStartToken(pid) != started {
		t.Fatalf("refusing kill %s pid=%d: start token mismatch (pid reused?)", what, pid)
	}
	killExact(t, pid, what)
}

func TestAcceptanceThreeKeepersServerKillAndRediscovery(t *testing.T) {
	rcHome := shortTempDir(t)
	paths := acceptancePaths(rcHome)
	counters := make([]string, 3)
	var childPIDs []int
	var names []string
	for i := 0; i < 3; i++ {
		counter := filepath.Join(rcHome, fmt.Sprintf("counter%d.txt", i))
		counters[i] = counter
		script := writeHeartbeatScript(t, rcHome, counter)
		name := fmt.Sprintf("acc%d", i)
		names = append(names, name)
		cmd := exec.Command(acceptanceRCBin(t), "run", "--detach", "--name", name, "--", "/bin/sh", script)
		cmd.Env = acceptanceEnv(rcHome)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("rc run %s: %v (%s)", name, err, out)
		}
		waitCounter(t, counter, 3)
	}
	sessions := discoverSessions(paths.RunDir)
	if len(sessions) != 3 {
		t.Fatalf("want 3 sessions, got %d", len(sessions))
	}
	byName := map[string]discoveredSession{}
	for _, s := range sessions {
		byName[s.Meta.Name] = s
		childPIDs = append(childPIDs, s.Meta.ChildPID)
		registerTestKeeper(s)
	}
	for _, n := range names {
		if _, ok := byName[n]; !ok {
			t.Fatalf("session %s missing", n)
		}
	}
	// Share all three with a daemon, then SIGKILL the daemon process.
	daemon := startDaemonProcess(t, rcHome)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		var resp AdminShareResponse
		req := struct {
			Session string `json:"session"`
		}{Session: n}
		if err := admin.do("POST", "/admin/share", req, &resp); err != nil {
			t.Fatalf("share %s: %v", n, err)
		}
	}
	before := make([]int, 3)
	for i, c := range counters {
		before[i] = readCounter(c)
	}
	if err := daemon.Process.Kill(); err != nil {
		t.Fatalf("kill daemon: %v", err)
	}
	_, _ = daemon.Process.Wait()
	// Heartbeats must keep advancing with the daemon dead, PIDs same.
	for i, c := range counters {
		waitCounter(t, c, before[i]+5)
	}
	after := discoverSessions(paths.RunDir)
	if len(after) != 3 {
		t.Fatalf("sessions after daemon kill: %d", len(after))
	}
	for _, s := range after {
		orig := byName[s.Meta.Name]
		if s.Meta.ChildPID != orig.Meta.ChildPID || s.Meta.KeeperPID != orig.Meta.KeeperPID {
			t.Fatalf("session %s identity changed across daemon kill", s.Meta.Name)
		}
	}
	// Restart daemon: rediscovery finds all three active.
	daemon2 := startDaemonProcess(t, rcHome)
	_ = daemon2
	admin2, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	var listResp struct {
		Sessions []AdminSession `json:"sessions"`
	}
	if err := admin2.do("GET", "/admin/sessions", nil, &listResp); err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, s := range listResp.Sessions {
		if s.Active {
			active++
		}
	}
	if active != 3 {
		t.Fatalf("rediscovered active shares = %d, want 3 (%+v)", active, listResp.Sessions)
	}
	t.Logf("childPIDs stable: %v", childPIDs)
	// Cleanup keeps everything exact: stop each session by name,
	// then verify the keeper processes are really gone (a stop
	// exiting 0 / temp-dir removal must not hide a live keeper).
	for _, n := range names {
		cmd := exec.Command(acceptanceRCBin(t), "stop", n)
		cmd.Env = acceptanceEnv(rcHome)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("stop %s: %v (%s)", n, err, out)
		}
		ensureKeeperStopped(t, byName[n])
	}
	_ = childPIDs
}

func startAcceptanceKeeper(t *testing.T, rcHome, name string) (discoveredSession, string) {
	t.Helper()
	counter := filepath.Join(rcHome, name+".counter")
	script := writeHeartbeatScript(t, rcHome, counter)
	cmd := exec.Command(acceptanceRCBin(t), "run", "--detach", "--name", name, "--", "/bin/sh", script)
	cmd.Env = acceptanceEnv(rcHome)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("rc run %s: %v (%s)", name, err, out)
	}
	// Register cleanup IMMEDIATELY after launch succeeds, before
	// any assertion that could fail: a leaked keeper from this
	// test must never survive it. The discovered identity is
	// captured before any stop attempt (delta5 D5-12): if the
	// stop removes metadata while the keeper lingers, cleanup
	// still owns the exact pid+token. A failed stop is an error,
	// never silently ignored.
	var launched *discoveredSession
	t.Cleanup(func() {
		stop := exec.Command(acceptanceRCBin(t), "stop", name)
		stop.Env = acceptanceEnv(rcHome)
		out, err := stop.CombinedOutput()
		if launched != nil {
			// A stop error is only a failure if the keeper is
			// actually still alive afterwards (delta5 D5-12):
			// tests that kill the keeper themselves legitimately
			// get "no such session" here.
			stillAlive := identityAlive(launched.Meta.KeeperPID, launched.Meta.KeeperStarted)
			if err != nil && stillAlive {
				t.Errorf("acceptance cleanup stop %s: %v (%s)", name, err, out)
			}
			ensureKeeperStopped(t, *launched)
		} else {
			if err != nil {
				t.Errorf("acceptance cleanup stop %s: %v (%s)", name, err, out)
			}
			ensureNamedKeeperStopped(t, acceptancePaths(rcHome).RunDir, name)
		}
	})
	waitCounter(t, counter, 3)
	paths := acceptancePaths(rcHome)
	for _, s := range discoverSessions(paths.RunDir) {
		if s.Meta.Name == name {
			registerTestKeeper(s)
			launched = &s
			return s, counter
		}
	}
	t.Fatalf("session %s not discovered", name)
	return discoveredSession{}, counter
}

func TestAcceptanceClientKillAndTerminalClose(t *testing.T) {
	rcHome := shortTempDir(t)
	paths := acceptancePaths(rcHome)
	sess, counter := startAcceptanceKeeper(t, rcHome, "victim")

	// SIGKILL the local attach client subprocess: child must survive.
	cmd := exec.Command(acceptanceRCBin(t), "attach", "victim")
	cmd.Env = acceptanceEnv(rcHome)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		s := discoverSessions(paths.RunDir)
		return len(s) == 1 && s[0].Meta.Attached == 1
	}, "subprocess client attached")
	before := readCounter(counter)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("kill attach client: %v", err)
	}
	_, _ = cmd.Process.Wait()
	stdinPipe.Close()
	waitCounter(t, counter, before+5)
	if !pidAlive(sess.Meta.ChildPID) {
		t.Fatal("child died with SIGKILLed attach client")
	}

	// Closing the terminal (master side) delivers SIGHUP to the
	// client; the child must still survive.
	pair, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	cmd2 := exec.Command(acceptanceRCBin(t), "attach", "victim")
	cmd2.Env = acceptanceEnv(rcHome)
	cmd2.Stdin = pair.slave
	cmd2.Stdout = pair.slave
	cmd2.Stderr = pair.slave
	if err := cmd2.Start(); err != nil {
		t.Fatal(err)
	}
	pair.closeSlave()
	waitFor(t, 5*time.Second, func() bool {
		s := discoverSessions(paths.RunDir)
		return len(s) == 1 && s[0].Meta.Attached == 1
	}, "pty client attached")
	before = readCounter(counter)
	pair.master.Close() // terminal window closed
	done := make(chan error, 1)
	go func() { done <- cmd2.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd2.Process.Kill()
		t.Fatal("pty client did not exit after terminal close")
	}
	waitCounter(t, counter, before+5)
	if !pidAlive(sess.Meta.ChildPID) {
		t.Fatal("child died after terminal close")
	}
}

func TestAcceptanceKillOneKeeperIsolatesOthers(t *testing.T) {
	rcHome := shortTempDir(t)
	paths := acceptancePaths(rcHome)
	s1, c1 := startAcceptanceKeeper(t, rcHome, "iso1")
	s2, c2 := startAcceptanceKeeper(t, rcHome, "iso2")
	_, c3 := startAcceptanceKeeper(t, rcHome, "iso3")
	_ = s1
	before2, before3 := readCounter(c2), readCounter(c3)
	// Kill the middle keeper with SIGKILL (verified pid+token).
	killExactVerified(t, s2.Meta.KeeperPID, s2.Meta.KeeperStarted, "keeper iso2")
	waitFor(t, 5*time.Second, func() bool {
		return !pidAlive(s2.Meta.ChildPID)
	}, "iso2 child death after keeper SIGKILL (documented)")
	waitFor(t, 8*time.Second, func() bool {
		return len(discoverSessions(paths.RunDir)) == 2
	}, "iso2 discovery removal")
	waitCounter(t, c1, readCounter(c1)+3)
	waitCounter(t, c2, before2) // c2 frozen at kill time; no assertion of advance
	waitCounter(t, c3, before3+5)
	c2AtKill := readCounter(c2)
	time.Sleep(600 * time.Millisecond)
	if got := readCounter(c2); got != c2AtKill {
		t.Fatalf("iso2 counter advanced after keeper death: %d -> %d", c2AtKill, got)
	}
}

func TestAcceptanceSlowReaderFloodBounded(t *testing.T) {
	rcHome := shortTempDir(t)
	paths := acceptancePaths(rcHome)
	flood := filepath.Join(rcHome, "flood.sh")
	// The flood is gated on a flag file the test creates only
	// AFTER the slow reader is registered as controller, so the
	// eviction path is exercised deterministically (no race
	// between flood completion and reader attach).
	content := "#!/bin/sh\nwhile [ ! -f \"$1\" ]; do sleep 0.05; done\ni=0\nwhile [ $i -lt 20000 ]; do echo flood-line-$i-aaaaaaaaaaaaaaaaaaaaaaaa; i=$((i+1)); done\necho FLOOD-DONE\nwhile true; do sleep 1; done\n"
	if err := os.WriteFile(flood, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	gate := filepath.Join(rcHome, "flood.go")
	cmd := exec.Command(acceptanceRCBin(t), "run", "--detach", "--name", "flood", "--", "/bin/sh", flood, gate)
	cmd.Env = acceptanceEnv(rcHome)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run flood: %v (%s)", out, err)
	}
	var floodSess *discoveredSession
	t.Cleanup(func() {
		stop := exec.Command(acceptanceRCBin(t), "stop", "flood")
		stop.Env = acceptanceEnv(rcHome)
		out, err := stop.CombinedOutput()
		if floodSess != nil {
			stillAlive := identityAlive(floodSess.Meta.KeeperPID, floodSess.Meta.KeeperStarted)
			if err != nil && stillAlive {
				t.Errorf("acceptance cleanup stop flood: %v (%s)", err, out)
			}
			ensureKeeperStopped(t, *floodSess)
		} else {
			if err != nil {
				t.Errorf("acceptance cleanup stop flood: %v (%s)", err, out)
			}
			ensureNamedKeeperStopped(t, paths.RunDir, "flood")
		}
	})
	sessions := discoverSessions(paths.RunDir)
	if len(sessions) != 1 {
		t.Fatalf("sessions=%d", len(sessions))
	}
	sess := sessions[0]
	registerTestKeeper(sess)
	floodSess = &sess
	// Slow reader: local-role conn that never reads.
	slow, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	if _, err := keeperHello(slow, "local", 80, 24); err != nil {
		t.Fatal(err)
	}
	b := &KeeperBackend{RunDir: paths.RunDir}
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Slow reader must be the registered controller BEFORE the
	// flood starts (gated above).
	waitFor(t, 5*time.Second, func() bool {
		m, err := b.Meta(ctx, sess.Meta.SID)
		return err == nil && m.Attached == 1
	}, "slow reader registered as controller")
	rssBefore := keeperRSS(t, sess.Meta.KeeperPID)
	if err := os.WriteFile(gate, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Flood must complete in the keeper despite the stuck reader:
	// snapshot (remote role) becomes responsive and contains the
	// completion marker; the slow conn is dropped by the keeper.
	waitFor(t, 15*time.Second, func() bool {
		snap, err := b.Snapshot(ctx, sess.Meta.SID, 50, 64<<10)
		return err == nil && strings.Contains(snap.Text, "FLOOD-DONE")
	}, "flood completion marker")
	if _, err := controlPing(sess.SocketPath); err != nil {
		t.Fatalf("keeper unresponsive after flood: %v", err)
	}
	// The slow conn must have been evicted (socket closed by the
	// keeper after its bounded queue filled): drain any buffered
	// frames and require a terminal read error.
	_ = slow.SetReadDeadline(time.Now().Add(5 * time.Second))
	evicted := false
	for i := 0; i < 200; i++ {
		if _, _, err := readFrame(slow); err != nil {
			evicted = true
			break
		}
	}
	if !evicted {
		t.Fatal("slow reader was not evicted by the keeper")
	}
	rssAfter := keeperRSS(t, sess.Meta.KeeperPID)
	t.Logf("keeper RSS before=%dKB after=%dKB", rssBefore, rssAfter)
	// The keeper is this test binary: under -race its RSS carries
	// detector shadow memory plus a much higher heap high-water
	// mark (measured ~300 MiB at the designed retention caps:
	// 10000 scrollback lines / 1M cells ≈ 48 MiB live). Production
	// keepers are not instrumented (~90 MiB after the same flood).
	// Bounds therefore differ by build; both still fail when RSS
	// tracks the flood size instead of plateauing at the caps.
	growthLimit := int64(64 << 10)
	ceilingKiB := int64(128 << 10)
	if raceBuild {
		growthLimit = 320 << 10
		ceilingKiB = 448 << 10
	}
	if rssBefore == 0 || rssAfter == 0 {
		t.Logf("RSS unavailable on this platform; skipping RSS bound assert")
	} else if rssAfter > rssBefore+growthLimit && rssAfter > ceilingKiB {
		t.Fatalf("keeper RSS grew unboundedly during flood: %d -> %d KB (limits +%d KiB growth, %d KiB ceiling)", rssBefore, rssAfter, growthLimit, ceilingKiB)
	}
}

func keeperRSS(t *testing.T, pid int) int64 {
	t.Helper()
	cmd := exec.Command("/bin/ps", "-o", "rss=", "-p", strconv.Itoa(pid))
	out, err := cmd.Output()
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return n
}

func TestAcceptanceResizeOwnershipAndTerminalRestore(t *testing.T) {
	rcHome := shortTempDir(t)
	paths := acceptancePaths(rcHome)
	sess, _ := startAcceptanceKeeper(t, rcHome, "rsz")
	b := &KeeperBackend{RunDir: paths.RunDir}
	defer b.Close()
	ctx := context.Background()

	snap, err := b.Snapshot(ctx, sess.Meta.SID, 10, 16<<10)
	if err != nil || snap.Width != 80 {
		t.Fatalf("initial snapshot: %+v err=%v", snap, err)
	}
	// Local controller resize wins.
	lconn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keeperHello(lconn, "local", 100, 30); err != nil {
		t.Fatal(err)
	}
	payload, _ := marshalFrame(resizeMsg{Cols: 120, Rows: 40})
	if err := writeFrame(lconn, frameResize, payload); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		s, err := b.Snapshot(ctx, sess.Meta.SID, 10, 16<<10)
		return err == nil && s.Width == 120 && s.Height == 40
	}, "local resize applied")
	// Remote resize is ignored while local owns the terminal.
	rconn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keeperHello(rconn, "remote", 0, 0); err != nil {
		t.Fatal(err)
	}
	payload, _ = marshalFrame(resizeMsg{Cols: 40, Rows: 10})
	_ = writeFrame(rconn, frameResize, payload)
	rconn.Close()
	time.Sleep(300 * time.Millisecond)
	snap, _ = b.Snapshot(ctx, sess.Meta.SID, 10, 16<<10)
	if snap.Width != 120 || snap.Height != 40 {
		t.Fatalf("remote resize leaked: %dx%d", snap.Width, snap.Height)
	}
	lconn.Close()
	_ = paths

	// Terminal restoration: raw mode applied by the client is undone
	// on detach (termios bytes identical before/after).
	pair, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer pair.master.Close()
	before, err := termGet(pair.slave)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		done <- runLocalClient(sess.SocketPath, "rsz", pair.slave, pair.slave, nil, io.Discard, io.Discard)
	}()
	time.Sleep(400 * time.Millisecond) // let client set raw mode
	if _, err := pair.master.Write([]byte{detachKeyByte}); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("detach client code=%d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not detach on Ctrl+\\")
	}
	after, err := termGet(pair.slave)
	if err != nil {
		t.Fatal(err)
	}
	if *before != *after {
		t.Fatalf("termios not restored:\nbefore=%+v\nafter =%+v", before, after)
	}
}

func TestAcceptanceUpgradeBinaryRediscovery(t *testing.T) {
	rcHome := shortTempDir(t)
	paths := acceptancePaths(rcHome)
	sess, counter := startAcceptanceKeeper(t, rcHome, "upg")
	// Atomically "install" a new binary at a different path (rename
	// of a fully written file, mirroring make install), then start a
	// new daemon from it: old keepers must be rediscovered untouched.
	exeBytes, err := os.ReadFile(acceptanceRCBin(t))
	if err != nil {
		t.Fatal(err)
	}
	tmpBin := filepath.Join(rcHome, "rc-new.tmp")
	finalBin := filepath.Join(rcHome, "rc-new")
	if err := os.WriteFile(tmpBin, exeBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpBin, finalBin); err != nil {
		t.Fatal(err)
	}
	cfg := testDaemonConfig(freeTCPPort(t))
	if err := saveConfig(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	daemon := exec.Command(finalBin, "daemon")
	daemon.Env = acceptanceEnv(rcHome)
	var errBuf bytes.Buffer
	daemon.Stderr = &errBuf
	daemon.Stdout = &errBuf
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if daemon.ProcessState == nil {
			_ = daemon.Process.Kill()
		}
	})
	waitFor(t, 10*time.Second, func() bool {
		_, err := newAdminClient(paths)
		return err == nil
	}, "upgraded daemon ready")
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	var resp AdminShareResponse
	req := struct {
		Session string `json:"session"`
	}{Session: "upg"}
	if err := admin.do("POST", "/admin/share", req, &resp); err != nil {
		t.Fatalf("upgraded daemon share: %v", err)
	}
	if resp.Share.KeeperPID != sess.Meta.KeeperPID {
		t.Fatalf("keeper identity changed across upgrade: %+v vs %d", resp.Share, sess.Meta.KeeperPID)
	}
	before := readCounter(counter)
	waitCounter(t, counter, before+3)
	if !pidAlive(sess.Meta.ChildPID) {
		t.Fatal("child died across binary upgrade")
	}
}
