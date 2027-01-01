package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func heartbeatScript(t *testing.T) string {
	t.Helper()
	dir := shortTempDir(t)
	path := filepath.Join(dir, "heartbeat.sh")
	content := "#!/bin/sh\necho READY\ni=0\nwhile true; do i=$((i+1)); echo tick-$i; sleep 0.1; done\n"
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func startTestKeeper(t *testing.T, name, command string, args ...string) (discoveredSession, string) {
	t.Helper()
	runDir := shortTempDir(t)
	rcBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := startKeeper(rcBin, runDir, name, command, args, runDir, os.Environ(), 80, 24)
	if err != nil {
		t.Fatalf("startKeeper: %v", err)
	}
	t.Cleanup(func() {
		_ = stopKeeper(sess.SocketPath)
		waitFor(t, 5*time.Second, func() bool {
			_, err := os.Stat(sess.Dir)
			return os.IsNotExist(err)
		}, "keeper cleanup")
		ensureKeeperStopped(t, sess)
	})
	return sess, runDir
}

func remoteSnapshot(t *testing.T, sess discoveredSession) snapshotMsg {
	t.Helper()
	conn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := keeperHello(conn, "remote", 0, 0); err != nil {
		t.Fatalf("hello: %v", err)
	}
	payload, _ := marshalFrame(snapshotReqMsg{MaxLines: 200, MaxBytes: 64 << 10})
	if err := writeFrame(conn, frameSnapshotReq, payload); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		typ, p, err := readFrame(conn)
		if err != nil {
			t.Fatalf("read snapshot: %v", err)
		}
		if typ == frameSnapshot {
			var snap snapshotMsg
			if err := json.Unmarshal(p, &snap); err != nil {
				t.Fatal(err)
			}
			return snap
		}
	}
}

func TestKeeperLifecycleAndOwnership(t *testing.T) {
	script := heartbeatScript(t)
	sess, runDir := startTestKeeper(t, "hb", "/bin/sh", script)

	found := discoverSessions(runDir)
	if len(found) != 1 || found[0].Meta.SID != sess.Meta.SID {
		t.Fatalf("discovery after start: %+v", found)
	}
	if found[0].Meta.ChildPID <= 1 || found[0].Meta.KeeperPID <= 1 {
		t.Fatalf("bad pids in meta: %+v", found[0].Meta)
	}
	waitFor(t, 3*time.Second, func() bool {
		return strings.Contains(remoteSnapshot(t, sess).Text, "tick-3")
	}, "heartbeat ticks in snapshot")

	// Local attach via pipes.
	stdinR, stdinW := io.Pipe()
	var stdoutBuf bytes.Buffer
	var mu sync.Mutex
	stdout := &lockedWriter{buf: &stdoutBuf, mu: &mu}
	clientDone := make(chan int, 1)
	go func() {
		clientDone <- runLocalClient(sess.SocketPath, "hb", stdinR, nil, nil, stdout, io.Discard)
	}()
	waitFor(t, 3*time.Second, func() bool {
		s := discoverSessions(runDir)
		return len(s) == 1 && s[0].Meta.Attached == 1
	}, "local attach registered")

	// Remote input accepted while local is attached (shared input).
	conn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keeperHello(conn, "remote", 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, frameInput, []byte("x")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	// Every input gets exactly one InputAck; skip any interleaved
	// frames.
	for {
		typ, payload, err := readFrame(conn)
		if err != nil {
			conn.Close()
			t.Fatalf("expected input ack, got err=%v", err)
		}
		if typ == frameInputAck {
			conn.Close()
			if len(payload) != 1 || payload[0] != inputAckAccepted {
				t.Fatalf("shared-input ack = %v, want accepted", payload)
			}
			break
		}
	}

	// Local stdin EOF detaches the client; keeper and child survive.
	stdinW.Close()
	select {
	case code := <-clientDone:
		if code != 0 {
			t.Fatalf("client exit code = %d, want 0 (detach)", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not exit after stdin EOF")
	}
	if !pidAlive(sess.Meta.ChildPID) {
		t.Fatal("child died with local client")
	}
	waitFor(t, 3*time.Second, func() bool {
		s := discoverSessions(runDir)
		return len(s) == 1 && s[0].Meta.Attached == 0
	}, "attach cleared after detach")

	// Output keeps draining with no clients attached.
	before := remoteSnapshot(t, sess).Text
	waitFor(t, 3*time.Second, func() bool {
		return remoteSnapshot(t, sess).Text != before
	}, "output progression without clients")

	// Graceful stop via control role removes the session.
	if err := stopKeeper(sess.SocketPath); err != nil {
		t.Fatalf("stopKeeper: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		return len(discoverSessions(runDir)) == 0
	}, "session gone after stop")
	waitFor(t, 3*time.Second, func() bool {
		return !pidAlive(sess.Meta.ChildPID)
	}, "child dead after stop")
}

// TestKeeperReplayToLateLocalAttach: output produced before any
// local client attaches is replayed from the bounded ring, so a
// prompt/banner drawn at startup is not lost.
func TestKeeperReplayToLateLocalAttach(t *testing.T) {
	sess, _ := startTestKeeper(t, "replay", "/bin/cat")
	// Remote input generates output (pty echo + cat) with no local attached.
	conn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keeperHello(conn, "remote", 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, frameInput, []byte("early-bird\n")); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	waitFor(t, 3*time.Second, func() bool {
		return strings.Contains(remoteSnapshot(t, sess).Text, "early-bird")
	}, "early output in snapshot")

	// Late local attach must receive the replay.
	lconn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer lconn.Close()
	if _, err := keeperHello(lconn, "local", 80, 24); err != nil {
		t.Fatal(err)
	}
	_ = lconn.SetReadDeadline(time.Now().Add(3 * time.Second))
	found := false
	for i := 0; i < 10 && !found; i++ {
		typ, payload, err := readFrame(lconn)
		if err != nil {
			t.Fatalf("read replay: %v", err)
		}
		if typ == frameOutput && strings.Contains(string(payload), "early-bird") {
			found = true
		}
	}
	if !found {
		t.Fatal("late local attach did not receive replay")
	}
}

// TestKeeperReplayIncludesScrollback: more lines than the screen
// holds before any local attach must reach the late local client
// through the rendered replay (scrollback portion), not just the
// visible screen — this is what a user scrolling up in their
// Mac terminal sees.
func TestKeeperReplayIncludesScrollback(t *testing.T) {
	sess, _ := startTestKeeper(t, "replay-scroll", "/bin/cat")
	conn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keeperHello(conn, "remote", 0, 0); err != nil {
		t.Fatal(err)
	}
	var in strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&in, "replay-line-%03d\n", i)
	}
	if err := writeFrame(conn, frameInput, []byte(in.String())); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	waitFor(t, 5*time.Second, func() bool {
		return strings.Contains(remoteSnapshot(t, sess).Text, "replay-line-199")
	}, "200 lines in snapshot")

	lconn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer lconn.Close()
	if _, err := keeperHello(lconn, "local", 80, 24); err != nil {
		t.Fatal(err)
	}
	_ = lconn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var replay []byte
	for i := 0; i < 40; i++ {
		typ, payload, err := readFrame(lconn)
		if err != nil {
			break
		}
		if typ == frameOutput {
			replay = append(replay, payload...)
			if strings.Contains(string(replay), "replay-line-000") && strings.Contains(string(replay), "replay-line-199") {
				break
			}
		}
	}
	if !strings.Contains(string(replay), "replay-line-000") {
		t.Fatalf("replay missing oldest scrollback line; got %q", replay)
	}
	if !strings.Contains(string(replay), "replay-line-199") {
		t.Fatalf("replay missing last line; got %q", replay)
	}
}

type lockedWriter struct {
	buf *bytes.Buffer
	mu  *sync.Mutex
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestDiscoveryRejectsStaleAndReused(t *testing.T) {
	runDir := shortTempDir(t)
	// Dead keeper pid with matching-but-fake token: pid does not exist.
	dead := discoveredSession{Dir: filepath.Join(runDir, "aaaaaaaaaaaaaaaaaaaaaaaa")}
	_ = dead
	sid := "aaaaaaaaaaaaaaaaaaaaaaaa"
	dir := filepath.Join(runDir, sid)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	meta := sessionMeta{V: 1, SID: sid, Name: "stale", KeeperPID: 1 << 30, KeeperStarted: 12345, ChildPID: 999999, Created: 1, Proto: 1}
	data, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, metaFileName()), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := discoverSessions(runDir); len(got) != 0 {
		t.Fatalf("stale meta discovered: %+v", got)
	}
	// Live pid (self) but wrong start token: PID-reuse style entry.
	meta.KeeperPID = os.Getpid()
	meta.KeeperStarted = 1
	data, _ = json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, metaFileName()), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := discoverSessions(runDir); len(got) != 0 {
		t.Fatalf("token-mismatched meta discovered: %+v", got)
	}
}

func TestDetachScanner(t *testing.T) {
	s := &detachScanner{}
	// Ctrl+\ inside bracketed paste is literal; outside detaches.
	fwd, detach := s.feed([]byte("\x1b[200~a\x1cb\x1b[201~tail"), true)
	if detach {
		t.Fatal("detach inside paste")
	}
	if string(fwd) != "\x1b[200~a\x1cb\x1b[201~tail" {
		t.Fatalf("paste bytes altered: %q", fwd)
	}
	fwd, detach = s.feed([]byte("abc\x1cdef"), true)
	if !detach || string(fwd) != "abc" {
		t.Fatalf("outside-paste detach: fwd=%q detach=%v", fwd, detach)
	}
	// Split marker across chunks.
	s2 := &detachScanner{}
	f1, d1 := s2.feed([]byte("x\x1b[20"), true)
	if d1 || string(f1) != "x" {
		t.Fatalf("split marker first chunk: %q %v", f1, d1)
	}
	f2, d2 := s2.feed([]byte("0~y\x1cz\x1b[201~"), true)
	if d2 {
		t.Fatal("detach inside split-marker paste")
	}
	if string(f2) != "\x1b[200~y\x1cz\x1b[201~" {
		t.Fatalf("split paste bytes: %q", f2)
	}
	// Non-TTY mode never detaches.
	s3 := &detachScanner{}
	if _, d := s3.feed([]byte("a\x1cb"), false); d {
		t.Fatal("detach without TTY mode")
	}
	// Kitty CSI-u encoding of Ctrl+\\ (ESC[92;5u) detaches; plain
	// backslash (ESC[92u) is ordinary input and is forwarded.
	s4 := &detachScanner{}
	fwd, detach = s4.feed([]byte("a\x1b[92;5ub"), true)
	if !detach || string(fwd) != "a" {
		t.Fatalf("kitty Ctrl+\\ detach: fwd=%q detach=%v", fwd, detach)
	}
	s5 := &detachScanner{}
	fwd, detach = s5.feed([]byte("\x1b[92u"), true)
	if detach || string(fwd) != "\x1b[92u" {
		t.Fatalf("plain backslash CSI-u forwarded: fwd=%q detach=%v", fwd, detach)
	}
	// modifyOtherKeys form (ESC[27;<mod>;92~) with ctrl detaches;
	// ctrl+shift (mod 6) too.
	s6 := &detachScanner{}
	if _, detach = s6.feed([]byte("\x1b[27;5;92~"), true); !detach {
		t.Fatal("modifyOtherKeys Ctrl+\\ did not detach")
	}
	s7 := &detachScanner{}
	if _, detach = s7.feed([]byte("\x1b[92;6u"), true); !detach {
		t.Fatal("kitty Ctrl+Shift+\\ did not detach")
	}
	// Split CSI-u across chunks: held as pending, detaches on completion.
	s8 := &detachScanner{}
	f1, d1 = s8.feed([]byte("x\x1b[9"), true)
	if d1 || string(f1) != "x" {
		t.Fatalf("split CSI-u first chunk: %q %v", f1, d1)
	}
	_, d2 = s8.feed([]byte("2;5u"), true)
	if !d2 {
		t.Fatal("split kitty Ctrl+\\ did not detach on completion")
	}
	// Kitty Ctrl+\\ inside bracketed paste stays literal.
	s9 := &detachScanner{}
	fwd, detach = s9.feed([]byte("\x1b[200~\x1b[92;5u\x1b[201~"), true)
	if detach || !strings.Contains(string(fwd), "\x1b[92;5u") {
		t.Fatalf("kitty detach inside paste: fwd=%q detach=%v", fwd, detach)
	}
	// Kitty event-type subparameters (press/repeat/release forms
	// ESC[92;5:<ev>u, sent when the child enables event reporting)
	// still detach instead of leaking codes into the child's input.
	for _, seq := range []string{"\x1b[92;5:1u", "\x1b[92;5:2u", "\x1b[92;5:3u", "\x1b[27;5:3;92~"} {
		sx := &detachScanner{}
		fwd, detach = sx.feed([]byte("a"+seq+"b"), true)
		if !detach || string(fwd) != "a" {
			t.Fatalf("kitty event-subparam detach %q: fwd=%q detach=%v", seq, fwd, detach)
		}
	}
	// Split inside the event subparameter: held, then detaches.
	s10 := &detachScanner{}
	f1, d1 = s10.feed([]byte("x\x1b[92;5:"), true)
	if d1 || string(f1) != "x" {
		t.Fatalf("split event-subparam first chunk: %q %v", f1, d1)
	}
	_, d2 = s10.feed([]byte("3u"), true)
	if !d2 {
		t.Fatal("split kitty event-subparam Ctrl+\\ did not detach on completion")
	}
	// Inside paste the event form stays literal.
	s11 := &detachScanner{}
	fwd, detach = s11.feed([]byte("\x1b[200~\x1b[92;5:3u\x1b[201~"), true)
	if detach || !strings.Contains(string(fwd), "\x1b[92;5:3u") {
		t.Fatalf("kitty event detach inside paste: fwd=%q detach=%v", fwd, detach)
	}
	// Idle flush may only forward a lone ESC. A longer held prefix
	// (possible paste marker or detach CSI split across reads)
	// must stay held: forwarding its head leaks escape codes into
	// the child's input when the tail arrives later.
	s12 := &detachScanner{}
	s12.feed([]byte("\x1b"), true)
	if !s12.canFlushPending() {
		t.Fatal("lone ESC must be flushable after idle")
	}
	s13 := &detachScanner{}
	s13.feed([]byte("\x1b[92;5"), true)
	if s13.canFlushPending() {
		t.Fatal("partial detach CSI must not flush after idle")
	}
	s14 := &detachScanner{}
	s14.feed([]byte("\x1b[20"), true)
	if s14.canFlushPending() {
		t.Fatal("partial paste marker must not flush after idle")
	}
}

func TestResolveSelector(t *testing.T) {
	mk := func(name, sid string, childPID, keeperPID int) discoveredSession {
		return discoveredSession{Meta: sessionMeta{Name: name, SID: sid, ChildPID: childPID, KeeperPID: keeperPID}}
	}
	sessions := []discoveredSession{
		mk("work", "aaaa1111bbbb2222cccc3333", 1001, 2001),
		mk("rc", "ffff1111eeee2222dddd3333", 1002, 2002),
	}
	cases := map[string]string{
		"work":               sessions[0].Meta.SID,
		"aaaa1111":           sessions[0].Meta.SID,
		"1001":               sessions[0].Meta.SID,
		"2002":               sessions[1].Meta.SID,
		sessions[1].Meta.SID: sessions[1].Meta.SID,
	}
	for sel, wantSID := range cases {
		got, err := resolveSelector(sessions, sel)
		if err != nil || got.Meta.SID != wantSID {
			t.Fatalf("sel %q: got %+v err=%v want sid %s", sel, got.Meta, err, wantSID)
		}
	}
	if _, err := resolveSelector(sessions, "nope"); err == nil {
		t.Fatal("unknown selector accepted")
	}
	if _, err := resolveSelector(sessions, "9999"); err == nil {
		t.Fatal("unmanaged pid selector accepted")
	}
	amb := []discoveredSession{mk("dup", "aaaa1111bbbb2222cccc3333", 1, 2), mk("dup", "bbbb1111cccc2222dddd3333", 3, 4)}
	if _, err := resolveSelector(amb, "dup"); err != errAmbiguousSession && !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("duplicate name err = %v", err)
	}
}

// Regression (B1): exit notification must follow full PTY drain — a
// fast-exiting child that printed then exited with code 42 must
// deliver its tail output before the Exited frame.
func TestKeeperExitTailBeforeExited(t *testing.T) {
	sess, _ := startTestKeeper(t, "tail", "/bin/sh", "-c", "seq 1 200; echo TAILMARK; exit 42")
	conn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := keeperHello(conn, "local", 80, 24); err != nil {
		t.Fatalf("hello: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var out strings.Builder
	code := -1
	for {
		typ, p, err := readFrame(conn)
		if err != nil {
			break
		}
		switch typ {
		case frameOutput:
			out.Write(p)
		case frameExited:
			var em exitedMsg
			_ = json.Unmarshal(p, &em)
			code = em.Code
		}
		if code >= 0 {
			break
		}
	}
	if code != 42 {
		t.Fatalf("exit code = %d, want 42 (output %d bytes)", code, out.Len())
	}
	if !strings.Contains(out.String(), "TAILMARK") || !strings.Contains(out.String(), "200") {
		t.Fatalf("exit tail lost: %q", out.String()[:min(200, out.Len())])
	}
}

// Regression (B2): a stolen controller's close must be delivered
// promptly (own goroutine), not after the next input write.
func TestKeeperStolenControllerClosedPromptly(t *testing.T) {
	script := heartbeatScript(t)
	sess, _ := startTestKeeper(t, "steal", "/bin/sh", script)
	a, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := keeperHello(a, "local", 80, 24); err != nil {
		t.Fatal(err)
	}
	b, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	// A new local attach steals control from the previous local one.
	if _, err := keeperHello(b, "local", 80, 24); err != nil {
		t.Fatal(err)
	}
	_ = a.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		typ, _, err := readFrame(a)
		if err != nil {
			t.Fatalf("stolen conn ended without close frame: %v", err)
		}
		if typ == frameError {
			return
		}
	}
}

// Regression (L5): paste payloads containing bracketed-paste markers
// are refused by the keeper itself (defense in depth behind server
// validation), never delivered to the child.
func TestKeeperPasteMarkerRefused(t *testing.T) {
	script := heartbeatScript(t)
	sess, _ := startTestKeeper(t, "pastemark", "/bin/sh", script)
	conn, err := dialKeeper(sess.SocketPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := keeperHello(conn, "remote", 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(conn, framePaste, []byte("hi\x1b[201~echo pwned\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		typ, p, err := readFrame(conn)
		if err != nil {
			t.Fatalf("reading ack: %v", err)
		}
		if typ == frameInputAck {
			if len(p) != 1 || p[0] != inputAckRefusedPaste {
				t.Fatalf("paste-marker ack = %v, want refusedPaste", p)
			}
			return
		}
	}
}

// Regression (M3): when the bounded input queue is full, input must
// be acked RefusedFull — never silently dropped as Accepted. Tested
// at unit level with a pre-filled queue (a wedged-PTY integration
// variant is OS-buffer-dependent: Darwin's line discipline absorbs
// megabytes of unread input).
// drainInputItems simulates the keeper's inputWriter for unit
// tests that construct a keeper without a PTY: items are
// forwarded to seen and write completion is reported success,
// so tracked paste/key acks exercise the real await path.
func drainInputItems(k *keeper) chan *inputItem {
	seen := make(chan *inputItem, 64)
	go func() {
		for item := range k.inputQueue {
			if item.done != nil {
				item.done <- true
			}
			seen <- item
		}
	}()
	return seen
}

// Closure M07 (delta2): a PTY write wedged behind a non-reading
// child must stop between chunks when the item is cancelled,
// instead of blocking in write(2) until the child reads/exits.
func TestWritePTYCancelledMidWrite(t *testing.T) {
	pair, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer pair.master.Close()
	defer pair.slave.Close()
	if err := unix.SetNonblock(pair.fd, true); err != nil {
		t.Skipf("nonblock unavailable: %v", err)
	}
	k := &keeper{pty: pair, ptyNonBlock: true}
	// Real agent CLIs run their stdin raw; raw mode is where a
	// wedged write actually blocks (canonical mode silently
	// discards overflow input and writes always complete).
	restore := makeRawTerminal(pair.slave)
	defer restore()
	item := &inputItem{data: bytes.Repeat([]byte("x"), 256<<10), done: make(chan bool, 1)}
	resCh := make(chan error, 1)
	go func() { resCh <- k.writePTYLocked(item) }()
	// Let the write wedge against the unread slave, then cancel.
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-resCh:
		t.Fatalf("test setup invalid: write finished early (err=%v) instead of wedging", err)
	default:
	}
	item.cancelled.Store(true)
	select {
	case err := <-resCh:
		if !errors.Is(err, errInputCancelled) {
			t.Fatalf("wedged write err=%v, want errInputCancelled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("wedged PTY write did not stop within 3s of cancellation (M07)")
	}
	// Success path: a reading slave lets the full write complete.
	pair2, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer pair2.master.Close()
	defer pair2.slave.Close()
	if err := unix.SetNonblock(pair2.fd, true); err != nil {
		t.Fatal(err)
	}
	k2 := &keeper{pty: pair2, ptyNonBlock: true}
	item2 := &inputItem{data: bytes.Repeat([]byte("y"), 64<<10), done: make(chan bool, 1)}
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, rerr := pair2.slave.Read(buf); rerr != nil {
				return
			}
		}
	}()
	if err := k2.writePTYLocked(item2); err != nil {
		t.Fatalf("readable PTY write err=%v, want nil", err)
	}
}

func TestKeeperInputQueueFullRefused(t *testing.T) {
	k := &keeper{inputQueue: make(chan *inputItem, 32)}
	for i := 0; i < 32; i++ {
		k.inputQueue <- &inputItem{data: []byte("x")}
	}
	c := &kconn{role: "remote", out: make(chan outFrame, 4), done: make(chan struct{})}
	k.handleInput(c, []byte("hello"))
	select {
	case f := <-c.out:
		if f.typ != frameInputAck || len(f.payload) != 1 || f.payload[0] != inputAckRefusedFull {
			t.Fatalf("full-queue ack = %v/%v, want RefusedFull", f.typ, f.payload)
		}
	default:
		t.Fatal("no ack enqueued")
	}
	// Paste path has the same contract.
	k.vt = NewVT(80, 24)
	k.handlePaste(c, []byte("paste-data"))
	select {
	case f := <-c.out:
		if f.typ != frameInputAck || len(f.payload) != 1 || f.payload[0] != inputAckRefusedFull {
			t.Fatalf("full-queue paste ack = %v/%v, want RefusedFull", f.typ, f.payload)
		}
	default:
		t.Fatal("no paste ack enqueued")
	}
}

// Regression (L7): RC_* variables never reach the managed child.
func TestFilterKeeperEnvStripsRC(t *testing.T) {
	got := filterKeeperEnv([]string{"RC_HOME=/run/rc", "RC_BIN_DIR=/run/bin", "RC_TOKEN=x", "TMUX=/tmp/x", "PATH=/bin", "TERM=xterm"})
	joined := strings.Join(got, "\n")
	// Instance selectors are preserved so a nested rc stays in
	// this instance instead of falling back to the default home.
	for _, want := range []string{"RC_HOME=/run/rc", "RC_BIN_DIR=/run/bin", "PATH=/bin", "TERM=xterm"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("kept var %q missing: %v", want, got)
		}
	}
	for _, bad := range []string{"RC_TOKEN", "TMUX"} {
		if strings.Contains(joined, bad+"=") {
			t.Fatalf("leaked into child env: %q in %v", bad, got)
		}
	}
}

// Regression: a multiline paste is refused by the keeper itself when
// the child has bracketed-paste mode off, even if the caller's
// snapshot check raced the mode flip.
func TestKeeperPasteRefusedWhenModeOff(t *testing.T) {
	k := &keeper{
		inputQueue: make(chan *inputItem, 32),
		vt:         NewVT(80, 24), // bracketed paste off by default
	}
	seen := drainInputItems(k)
	// Remote role with no local controller attached: paste path is
	// live, so the mode refusal (not ownership) decides.
	c := &kconn{role: "remote", out: make(chan outFrame, 4), done: make(chan struct{})}

	k.handlePaste(c, []byte("line1\nline2\n"))
	select {
	case f := <-c.out:
		if f.typ != frameInputAck || len(f.payload) != 1 || f.payload[0] != inputAckRefusedMode {
			t.Fatalf("multiline paste ack = %v/%v, want RefusedMode", f.typ, f.payload)
		}
	default:
		t.Fatal("no ack enqueued")
	}
	if len(k.inputQueue) != 0 {
		t.Fatal("refused paste reached the input queue")
	}
	// H15 regression: for REMOTE callers even a single trailing
	// LF is refused while the mode is off — delivering it raw
	// would submit the line the UI reported as not submitted.
	k.handlePaste(c, []byte("one line\n"))
	select {
	case f := <-c.out:
		if len(f.payload) != 1 || f.payload[0] != inputAckRefusedMode {
			t.Fatalf("trailing-LF remote paste ack = %v/%v, want RefusedMode", f.typ, f.payload)
		}
	default:
		t.Fatal("no ack for trailing-LF paste")
	}
	// Single-line paste without newline still flows when off.
	k.handlePaste(c, []byte("one line"))
	select {
	case f := <-c.out:
		if len(f.payload) != 1 || f.payload[0] != inputAckAccepted {
			t.Fatalf("single-line paste ack = %v/%v, want Accepted", f.typ, f.payload)
		}
	default:
		t.Fatal("no ack for single-line paste")
	}
	// Drain the single-line chunk accepted above. The drain
	// goroutine signals item.done before forwarding to seen,
	// so a default-branch select races its scheduling (lost
	// on slower/race-detector runners); wait boundedly.
	select {
	case <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("single-line paste not queued")
	}
	// With the mode on, multiline paste is wrapped and accepted.
	k.vt.Write([]byte("\x1b[?2004h"))
	k.handlePaste(c, []byte("a\nb\n"))
	select {
	case f := <-c.out:
		if len(f.payload) != 1 || f.payload[0] != inputAckAccepted {
			t.Fatalf("bracketed multiline paste ack = %v/%v, want Accepted", f.typ, f.payload)
		}
	default:
		t.Fatal("no ack for bracketed paste")
	}
	select {
	case item := <-seen:
		if string(item.data) != "\x1b[200~a\nb\n\x1b[201~" {
			t.Fatalf("wrapped paste = %q", item.data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accepted paste not queued")
	}
}

// Regression: the replay ring is a bounded circular buffer — appends
// never copy the whole suffix, snapshots linearize oldest-first,
// and eviction mid-UTF-8 drops lead continuation bytes.
func TestKeeperRingCircular(t *testing.T) {
	k := &keeper{}
	k.ringMu.Lock()
	k.ringAppendLocked([]byte("hello"))
	k.ringAppendLocked([]byte(" world"))
	if got := string(k.ringSnapshotLocked()); got != "hello world" {
		t.Fatalf("snapshot = %q", got)
	}
	k.ringMu.Unlock()

	// Wrap with a deterministic pattern and compare against the
	// simple suffix oracle.
	k2 := &keeper{}
	var history []byte
	k2.ringMu.Lock()
	for chunk := 0; chunk < 40; chunk++ {
		data := bytes.Repeat([]byte{byte('a' + chunk%26)}, 16<<10)
		history = append(history, data...)
		k2.ringAppendLocked(data)
	}
	snap := k2.ringSnapshotLocked()
	k2.ringMu.Unlock()
	want := history[len(history)-keeperRingCap:]
	if !bytes.Equal(snap, want) {
		t.Fatalf("wrapped snapshot mismatch: len=%d want suffix len=%d", len(snap), len(want))
	}
	if !k2.ringWrapped {
		t.Fatal("ringWrapped not set after eviction")
	}
	// Single oversized append keeps only the tail.
	k3 := &keeper{}
	k3.ringMu.Lock()
	big := bytes.Repeat([]byte("xy"), keeperRingCap)
	k3.ringAppendLocked(big)
	if got := k3.ringSnapshotLocked(); !bytes.Equal(got, big[len(big)-keeperRingCap:]) {
		t.Fatal("oversized append snapshot mismatch")
	}
	k3.ringMu.Unlock()
}

// Regression: terminal queries and side-effecting sequences are
// stripped from ring-bound bytes so replaying history cannot
// make a later-attached terminal answer stale queries into the
// child's stdin or re-execute clipboard/hyperlink setters (M14).
// Settings pass; live fanout is unaffected.
func TestStripTerminalQueries(t *testing.T) {
	in := []byte("a\x1b[6n" + "b\x1b[c" + "c\x1b[18t" + "d\x1b[?u" + "e\x1b[>q" +
		"f\x1b]11;?\x07" + "g\x1b[31mRED\x1b[?1049h\x1b[2Jh\x1b]8;;http://x\x1b\\link")
	want := "abcdefg\x1b[31mRED\x1b[?1049h\x1b[2Jhlink"
	if got := string(stripReplaySequences(in)); got != want {
		t.Fatalf("strip = %q\nwant %q", got, want)
	}
	// No-escape fast path returns input unchanged.
	plain := []byte("plain text")
	if got := stripReplaySequences(plain); string(got) != "plain text" {
		t.Fatalf("plain mangled: %q", got)
	}
	// Incomplete trailing sequence is DROPPED (closure M14):
	// the ring path holds split sequences out, so an
	// unterminated tail here is the pathological-flush case;
	// replaying it verbatim would re-execute the payload.
	partial := []byte("x\x1b[6")
	if got := string(stripReplaySequences(partial)); got != "x" {
		t.Fatalf("partial mangled: %q", got)
	}
	// UTF-8 C1 string introducers strip too (closure M14):
	// APC (C2 9F) / PM (C2 9E) / SOS (C2 98) payloads and the
	// UTF-8 OSC form of a clipboard setter never reach replay.
	utf8In := []byte("a\xc2\x9fPAYLOAD\xc2\x9cb\xc2\x9d52;c;QUJD\x07c")
	if got := string(stripReplaySequences(utf8In)); got != "abc" {
		t.Fatalf("utf8 strip = %q want %q", got, "abc")
	}
	// Legitimate OSC titles containing '?' must survive: only
	// query-capable commands with a literal "?" field strip.
	// (Hyperlinks now strip in replay: see drop cases below.)
	keep := []struct{ in, want string }{
		{"a\x1b]2;Ready?\ab", "a\x1b]2;Ready?\ab"},
		{"a\x1b]0;Title?\ab", "a\x1b]0;Title?\ab"},
	}
	for _, c := range keep {
		if got := string(stripReplaySequences([]byte(c.in))); got != c.want {
			t.Fatalf("strip corrupted legitimate OSC: got %q want %q", got, c.want)
		}
	}
	// Forms that must strip from replay: OSC 52 query AND setter,
	// OSC 8 hyperlinks, DCS XTGETTCAP (+q) / DECRQSS ($q) and DCS
	// responses, APC/PM strings, DECID (ESC Z), ESC ESC CSI, C1
	// CSI/OSC/DCS, and a query following an aborted CSI.
	drop := []struct{ in, want string }{
		{"a\x1b]52;pc;?\ab", "ab"},
		{"a\x1b]52;c;SGVsbG8=\x07b", "ab"}, // clipboard setter (M14)
		{"a\x1b]52;p;SGVsbG8=\x1b\\b", "ab"},
		{"a\x1b]8;;https://example.com/?q=1\x1b\\link\x1b]8;;\x1b\\b", "alinkb"},
		{"a\x1b]11;?\x07b", "ab"},
		{"a\x1bP+q544e\x1b\\b", "ab"},
		{"a\x1bP$qm\x1b\\b", "ab"},
		{"a\x1bP1$r\"x\x1b\\b", "ab"},       // DCS response stripped too (M14)
		{"a\x1b_Gi=1;payload\x1b\\b", "ab"}, // APC
		{"a\x1b^payload\x1b\\b", "ab"},      // PM
		{"a\x1bZb", "ab"},
		{"a\x1b\x1b[6nb", "ab"},
		{"a\xc2\x9b6nb", "ab"},
		{"a\xc2\x9d11;?\x07b", "ab"},
		{"a\xc2\x90+q544e\xc2\x9cb", "ab"},
		{"a\x1b[6\x1b[6nb", "a\x1b[6b"},
	}
	for _, c := range drop {
		if got := string(stripReplaySequences([]byte(c.in))); got != c.want {
			t.Fatalf("strip query form: got %q want %q (in %q)", got, c.want, c.in)
		}
	}
}

// Regression: snapshot frames always fit the IPC payload limit even
// for escape-dense content whose JSON encoding inflates raw bytes.
func TestRingAppendHoldsSplitQueries(t *testing.T) {
	// A terminal query split across drain chunks must never enter
	// the replay ring verbatim: replaying the fragment to a later
	// local terminal makes it answer a stale query into the
	// child's stdin (junk text in the child's input line).
	k := &keeper{ring: make([]byte, keeperRingCap)}
	snap := func() string {
		k.ringMu.Lock()
		defer k.ringMu.Unlock()
		return string(k.ringSnapshotLocked())
	}
	feed := func(s string) {
		k.ringMu.Lock()
		k.ringAppendChunkLocked([]byte(s))
		k.ringMu.Unlock()
	}
	// CPR query ESC[6n split across chunks: held, then stripped
	// once complete; surrounding text preserved.
	feed("hello\x1b[6")
	if got := snap(); got != "hello" {
		t.Fatalf("after partial query: ring=%q, want %q (fragment held out)", got, "hello")
	}
	feed("nworld")
	if got := snap(); got != "helloworld" {
		t.Fatalf("after completed query: ring=%q, want %q", got, "helloworld")
	}
	// OSC color query split across chunks.
	feed("A\x1b]11;?\x07B")
	if got := snap(); !strings.HasSuffix(got, "AB") {
		t.Fatalf("osc query strip: ring=%q, want suffix AB", got)
	}
	feed("C\x1b]11;rgb:00/00/00\x07D")
	if got := snap(); !strings.HasSuffix(got, "C\x1b]11;rgb:00/00/00\x07D") {
		t.Fatalf("non-query OSC must be kept verbatim: ring=%q", got)
	}
	// Non-query split sequence (SGR color) survives intact.
	feed("E\x1b[38;5;")
	feed("196mF")
	if got := snap(); !strings.HasSuffix(got, "E\x1b[38;5;196mF") {
		t.Fatalf("split SGR: ring=%q, want suffix intact sequence", got)
	}
}

// Closure M14 delta2 panic regression: a non-query OSC ending in
// a bare ESC on an exact-capacity buffer must not panic
// stripReplaySequences (end=j+2 exceeded len).
func TestStripReplayBareEscAtEndNoPanic(t *testing.T) {
	data := make([]byte, 4105)
	copy(data, "\x1b]0;")
	for i := 4; i < 4104; i++ {
		data[i] = 'a'
	}
	data[4104] = 0x1b
	got := stripReplaySequences(data) // must not panic
	if bytes.Contains(got, []byte("aaaa")) {
		t.Fatalf("unterminated OSC payload survived strip (len=%d)", len(got))
	}
}

// Closure M14 (Astra's exact payload shape): a >4096-byte OSC 52
// split across chunks must not leak into the ring via the
// pathological-tail flush, and a UTF-8 APC string must strip.
func TestRingSplitLongOSC52AndUTF8APC(t *testing.T) {
	k := &keeper{ring: make([]byte, keeperRingCap)}
	snap := func() string {
		k.ringMu.Lock()
		defer k.ringMu.Unlock()
		return string(k.ringSnapshotLocked())
	}
	feed := func(b []byte) {
		k.ringMu.Lock()
		k.ringAppendChunkLocked(b)
		k.ringMu.Unlock()
	}
	feed([]byte("\x1b]52;c;"))
	feed(bytes.Repeat([]byte("0"), 5000))
	if got := snap(); strings.Contains(got, "0000") {
		t.Fatalf("long split OSC52 payload leaked into ring (len=%d)", len(got))
	}
	// Closure M14 delta2: the string is still unterminated after
	// the oversized flush — following chunks of the SAME string
	// must be discarded until the terminator, not enter the ring.
	feed([]byte("MARK"))
	if got := snap(); strings.Contains(got, "MARK") {
		t.Fatalf("post-flush OSC52 continuation leaked into ring: %q", got[max(0, len(got)-40):])
	}
	feed([]byte("\x07THEEND"))
	if got := snap(); !strings.HasSuffix(got, "THEEND") {
		t.Fatalf("text after BEL terminator missing: ring suffix=%q", got[max(0, len(got)-16):])
	}
	// UTF-8 APC string (C2 9F ... C2 9C ST) strips entirely.
	feed([]byte("\xc2\x9fMARKER\xc2\x9c"))
	if got := snap(); strings.Contains(got, "MARKER") {
		t.Fatalf("UTF-8 APC payload leaked into ring: %q", got[max(0, len(got)-40):])
	}
}

func TestKeeperSnapshotFrameFitsLimit(t *testing.T) {
	k := &keeper{vt: NewVT(200, 50)}
	// Newline-separated '<' characters: each survives to the
	// snapshot text and JSON-expands 6x (\u003c), exercising the
	// shrink loop for real. (Repeated SGR collapses to one
	// sequence per line and never overflows.)
	k.vt.Write([]byte(strings.Repeat("<\r\n", 30000)))
	c := &kconn{role: "remote", out: make(chan outFrame, 4), done: make(chan struct{})}
	payload, _ := marshalFrame(snapshotReqMsg{MaxLines: 2000, MaxBytes: 256 << 10})
	k.handleSnapshotReq(c, payload)
	select {
	case f := <-c.out:
		if f.typ != frameSnapshot {
			t.Fatalf("frame = %v, want snapshot", f.typ)
		}
		if len(f.payload) > maxFrameBytes {
			t.Fatalf("snapshot payload %d bytes exceeds frame limit %d", len(f.payload), maxFrameBytes)
		}
		var sm snapshotMsg
		if err := json.Unmarshal(f.payload, &sm); err != nil {
			t.Fatalf("snapshot payload not decodable: %v", err)
		}
		if !sm.Truncated {
			t.Fatal("expected the shrink loop to truncate overflow content")
		}
	default:
		t.Fatal("no snapshot frame enqueued")
	}
}

// Regression: frameKey delivery resolves application-cursor mode
// in the keeper at delivery time; invalid keys are fatal without
// reaching the input queue.
func TestKeeperHandleKeyAtomicMode(t *testing.T) {
	k := &keeper{
		inputQueue: make(chan *inputItem, 32),
		vt:         NewVT(80, 24),
	}
	seen := drainInputItems(k)
	c := &kconn{role: "remote", out: make(chan outFrame, 4), done: make(chan struct{})}

	k.handleKey(c, []byte("up"))
	select {
	case f := <-c.out:
		if f.typ != frameInputAck || len(f.payload) != 1 || f.payload[0] != inputAckAccepted {
			t.Fatalf("key ack = %v/%v, want Accepted", f.typ, f.payload)
		}
	default:
		t.Fatal("no key ack")
	}
	select {
	case item := <-seen:
		if string(item.data) != "\x1b[A" {
			t.Fatalf("normal-mode up = %q, want ESC[A", item.data)
		}
	default:
		t.Fatal("key not queued")
	}

	// Application-cursor mode on: same key must produce ESC OA.
	k.vt.Write([]byte("\x1b[?1h"))
	k.handleKey(c, []byte("up"))
	select {
	case f := <-c.out:
		if len(f.payload) != 1 || f.payload[0] != inputAckAccepted {
			t.Fatalf("app-cursor key ack = %v/%v", f.typ, f.payload)
		}
	default:
		t.Fatal("no app-cursor key ack")
	}
	select {
	case item := <-seen:
		if string(item.data) != "\x1bOA" {
			t.Fatalf("app-cursor up = %q, want ESC OA", item.data)
		}
	default:
		t.Fatal("app-cursor key not queued")
	}

	// Bogus key: fatal error, conn closed, nothing queued.
	pipeA, pipeB := net.Pipe()
	defer pipeB.Close()
	bad := &kconn{conn: pipeA, role: "remote", out: make(chan outFrame, 4), done: make(chan struct{})}
	k.handleKey(bad, []byte("rm-rf"))
	select {
	case f := <-bad.out:
		if f.typ != frameError {
			t.Fatalf("bogus key frame = %v, want error", f.typ)
		}
	default:
		t.Fatal("no error frame for bogus key")
	}
	select {
	case <-bad.done:
	default:
		t.Fatal("conn not closed after bogus key")
	}
	if len(k.inputQueue) != 0 {
		t.Fatal("bogus key reached input queue")
	}
}

// Regression: discovery rejects session dirs/files with group/world
// permissions instead of silently accepting a loosened chmod.
func TestReadVerifiedMetaPerms(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	sid := "aaaaaaaaaaaaaaaaaaaaaaaa"
	dir := filepath.Join(root, sid)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tok := pidStartTokenRetry(os.Getpid())
	if tok == 0 {
		t.Skip("no start token for own pid on this platform")
	}
	meta := sessionMeta{
		V: 1, SID: sid, Name: "permtest",
		KeeperPID: os.Getpid(), KeeperStarted: tok,
		ChildPID: os.Getpid(), Created: 1, Proto: keeperProto,
	}
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	mpath := filepath.Join(dir, metaFileName())
	if err := os.WriteFile(mpath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readVerifiedMeta(dir, sid); !ok {
		t.Fatal("0700/0600 verified meta rejected")
	}
	if err := os.Chmod(mpath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := readVerifiedMeta(dir, sid); ok {
		t.Fatal("0644 meta.json accepted")
	}
	if err := os.Chmod(mpath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, ok := readVerifiedMeta(dir, sid); ok {
		t.Fatal("0755 session dir accepted")
	}
}

func TestPidStartTokenBasics(t *testing.T) {
	tok := pidStartToken(os.Getpid())
	if tok <= 0 {
		t.Fatalf("own pid token = %d, want > 0", tok)
	}
	if again := pidStartToken(os.Getpid()); again != tok {
		t.Fatalf("token unstable: %d vs %d", tok, again)
	}
	if pidStartToken(0) != 0 || pidStartToken(-1) != 0 {
		t.Fatal("nonpositive pid must yield 0")
	}
	if pidStartToken(2147483647) != 0 {
		t.Fatal("nonexistent pid must yield 0")
	}
}
