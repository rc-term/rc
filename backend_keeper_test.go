package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func keeperBackendForTest(t *testing.T, paths Paths, name, command string, args ...string) (*KeeperBackend, discoveredSession) {
	t.Helper()
	sess := startKeeperInPaths(t, paths, name, command, args...)
	b := &KeeperBackend{RunDir: paths.RunDir}
	t.Cleanup(b.Close)
	return b, sess
}

func TestKeeperBackendListMetaSnapshotPasteKeys(t *testing.T) {
	paths := testDaemonPaths(t)
	b, sess := keeperBackendForTest(t, paths, "bk", "/bin/cat")
	ctx := context.Background()

	list, err := b.List(ctx)
	if err != nil || len(list) != 1 || list[0].ID != sess.Meta.SID {
		t.Fatalf("List: %+v err=%v", list, err)
	}
	meta, err := b.Meta(ctx, sess.Meta.SID)
	if err != nil || meta.KeeperPID != sess.Meta.KeeperPID || meta.ChildPID != sess.Meta.ChildPID {
		t.Fatalf("Meta: %+v err=%v", meta, err)
	}
	if err := b.PasteText(ctx, sess.Meta.SID, "hello-keeper"); err != nil {
		t.Fatalf("PasteText: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		snap, err := b.Snapshot(ctx, sess.Meta.SID, 100, 16<<10)
		return err == nil && strings.Contains(snap.Text, "hello-keeper")
	}, "paste visible in snapshot")
	if err := b.SendKey(ctx, sess.Meta.SID, "tab"); err != nil {
		t.Fatalf("SendKey tab: %v", err)
	}
	if err := b.SendKey(ctx, sess.Meta.SID, "bogus-key"); err == nil {
		t.Fatal("SendKey bogus accepted")
	}
	if _, err := b.Meta(ctx, "ffffffffffffffffffffffff"); err == nil {
		t.Fatal("Meta unknown sid accepted")
	}
	if _, err := b.Meta(ctx, "../escape"); err == nil {
		t.Fatal("Meta invalid sid accepted")
	}
}

func TestKeeperBackendBracketedPasteWrap(t *testing.T) {
	paths := testDaemonPaths(t)
	b, sess := keeperBackendForTest(t, paths, "bp", "/bin/sh", "-c", "printf '\\033[?2004h'; exec cat")
	ctx := context.Background()
	waitFor(t, 3*time.Second, func() bool {
		m, err := b.Meta(ctx, sess.Meta.SID)
		return err == nil && m.BracketedPaste
	}, "bracketed paste mode on")
	if err := b.PasteText(ctx, sess.Meta.SID, "wrapped\n"); err != nil {
		t.Fatalf("PasteText: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		snap, err := b.Snapshot(ctx, sess.Meta.SID, 100, 16<<10)
		return err == nil && strings.Contains(snap.Text, "200~")
	}, "bracketed markers in echoed paste")
}

func TestKeeperBackendSharedInputWhileLocalAttached(t *testing.T) {
	paths := testDaemonPaths(t)
	b, sess := keeperBackendForTest(t, paths, "own", "/bin/cat")
	ctx := context.Background()

	stdinR, stdinW := io.Pipe()
	done := make(chan int, 1)
	go func() {
		done <- runLocalClient(sess.SocketPath, "own", stdinR, nil, nil, io.Discard, io.Discard)
	}()
	waitFor(t, 3*time.Second, func() bool {
		m, err := b.Meta(ctx, sess.Meta.SID)
		return err == nil && m.Attached == 1
	}, "local attached")
	// Shared input: remote paste/keys are accepted while the local
	// terminal stays attached (no detach required first).
	if err := b.PasteText(ctx, sess.Meta.SID, "remote-while-local"); err != nil {
		t.Fatalf("PasteText while local attached: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		snap, err := b.Snapshot(ctx, sess.Meta.SID, 100, 16<<10)
		return err == nil && strings.Contains(snap.Text, "remote-while-local")
	}, "remote paste visible while local attached")
	if err := b.SendKey(ctx, sess.Meta.SID, "enter"); err != nil {
		t.Fatalf("SendKey while local attached: %v", err)
	}
	stdinW.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("local client did not detach")
	}
	// The client exiting does not prove the keeper has processed
	// the socket EOF yet; observe the controller release itself.
	waitFor(t, 3*time.Second, func() bool {
		m, err := b.Meta(ctx, sess.Meta.SID)
		return err == nil && m.Attached == 0
	}, "keeper controller released")
	if err := b.PasteText(ctx, sess.Meta.SID, "now-ok"); err != nil {
		t.Fatalf("PasteText after detach: %v", err)
	}
}

func TestKeeperBackendResolveAndShareIdentity(t *testing.T) {
	paths := testDaemonPaths(t)
	b, sess := keeperBackendForTest(t, paths, "pinme", "/bin/cat")
	ctx := context.Background()
	for _, sel := range []string{"pinme", sess.Meta.SID, sess.Meta.SID[:10]} {
		got, err := b.ResolveSelector(ctx, sel)
		if err != nil || got.ID != sess.Meta.SID {
			t.Fatalf("ResolveSelector %q: %+v err=%v", sel, got, err)
		}
	}
	meta, err := b.Meta(ctx, sess.Meta.SID)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(paths.State, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, added, err := store.AddShare(meta); err != nil || !added {
		t.Fatalf("AddShare: added=%v err=%v", added, err)
	}
	if !store.MatchShare(meta) {
		t.Fatal("share does not match its keeper session")
	}
	// A restarted same-name keeper (new sid/pid) must not match the
	// old pin: migration fails closed.
	if err := stopKeeper(sess.SocketPath); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool {
		return len(discoverSessions(paths.RunDir)) == 0
	}, "first keeper gone")
	sess2 := startKeeperInPaths(t, paths, "pinme", "/bin/cat")
	meta2, err := b.Meta(ctx, sess2.Meta.SID)
	if err != nil {
		t.Fatal(err)
	}
	if store.MatchShare(meta2) {
		t.Fatal("stale pin matched restarted session")
	}
}

func TestKeeperDaemonAdminShare(t *testing.T) {
	paths := testDaemonPaths(t)
	cfg := testDaemonConfig(freeTCPPort(t))
	d, err := NewDaemon(paths, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := d.backend.(*KeeperBackend); !ok {
		t.Fatalf("default backend = %T, want KeeperBackend", d.backend)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Stop(context.Background()) })
	sess := startKeeperInPaths(t, paths, "adminshare", "/bin/cat")

	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	var resp AdminShareResponse
	req := struct {
		Session string `json:"session"`
	}{Session: "adminshare"}
	if err := admin.do(http.MethodPost, "/admin/share", req, &resp); err != nil || !resp.Added {
		t.Fatalf("admin share by name: %+v err=%v", resp, err)
	}
	if resp.Share.KeeperPID != sess.Meta.KeeperPID || resp.Share.SessionID != sess.Meta.SID {
		t.Fatalf("share identity: %+v", resp.Share)
	}
	var listResp struct {
		Sessions []AdminSession `json:"sessions"`
	}
	if err := admin.do(http.MethodGet, "/admin/sessions", nil, &listResp); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range listResp.Sessions {
		if s.ID == sess.Meta.SID && s.Active {
			found = true
		}
	}
	if !found {
		t.Fatalf("admin sessions missing active keeper share: %+v", listResp.Sessions)
	}
	// Share by managed child PID.
	_, _ = d.store.RemoveShare(sess.Meta.SID)
	pidReq := struct {
		PID int `json:"pid"`
	}{PID: sess.Meta.ChildPID}
	if err := admin.do(http.MethodPost, "/admin/share", pidReq, &resp); err != nil || !resp.Added {
		t.Fatalf("admin share by pid: %+v err=%v", resp, err)
	}
}

func TestKeeperHelloIncompatibleProto(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		// Consume hello, reply with incompatible ack proto.
		_, _, _ = readFrame(server)
		payload, _ := marshalFrame(ackMsg{SID: "aaaaaaaaaaaaaaaaaaaaaaaa", Proto: 99})
		_ = writeFrame(server, frameHelloAck, payload)
		time.Sleep(50 * time.Millisecond)
	}()
	if _, err := keeperHello(client, "remote", 0, 0); err == nil {
		t.Fatal("incompatible proto accepted")
	} else if !strings.Contains(err.Error(), "incompatible") {
		t.Fatalf("err = %v", err)
	}
	// Encoding sanity for the pipe helpers used above.
	if _, err := json.Marshal(ackMsg{}); err != nil {
		t.Fatal(err)
	}
	_ = os.Getpid
}

// Regression: the keeper capacity refusal must classify as
// backend-unavailable (transient), never protocol-incompatible.
func TestKeeperHelloCapacityNotIncompatible(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_, _, _ = readFrame(server)
		payload, _ := marshalFrame(errorMsg{Msg: errMsgTooManyConns, Fatal: true})
		_ = writeFrame(server, frameError, payload)
		time.Sleep(50 * time.Millisecond)
	}()
	_, err := keeperHello(client, "remote", 0, 0)
	if !errors.Is(err, errBackendUnavailable) {
		t.Fatalf("capacity err = %v, want errBackendUnavailable", err)
	}
	if errors.Is(err, errKeeperIncompatible) {
		t.Fatalf("capacity err misclassified as incompatible: %v", err)
	}
}

// Regression (S2): a dead keeper connection is pruned from the
// backend cache on List; Close is safe afterwards.
func TestKeeperBackendPrunesDeadSession(t *testing.T) {
	paths := testDaemonPaths(t)
	b, sess := keeperBackendForTest(t, paths, "gone-soon", "/bin/sh", "-c", "exit 0")
	ctx := context.Background()
	_ = sess
	waitFor(t, 10*time.Second, func() bool {
		list, err := b.List(ctx)
		return err == nil && len(list) == 0
	}, "dead session pruned from List")
	b.Close() // must not panic or hang (Cleanup also calls it)
}

// Regression (L5): backend PasteText itself refuses bracketed-paste
// markers, independently of server-side validation.
func TestKeeperBackendPasteMarkerRefused(t *testing.T) {
	paths := testDaemonPaths(t)
	b, sess := keeperBackendForTest(t, paths, "pb", "/bin/cat")
	ctx := context.Background()
	err := b.PasteText(ctx, sess.Meta.SID, "x\x1b[200~y")
	if err == nil || !strings.Contains(err.Error(), "markers") {
		t.Fatalf("marker paste err = %v, want markers refusal", err)
	}
	if err := b.PasteText(ctx, sess.Meta.SID, "clean"); err != nil {
		t.Fatalf("clean paste after refusal: %v", err)
	}
}

// Regression: explicit --pid resolution is strict. A pid that is one
// session's child and another's keeper is ambiguous and matches
// neither; a session merely named like a number is never matched.
func TestResolvePIDSelectorKinds(t *testing.T) {
	sessions := []backendSession{
		{ID: "aaaaaaaaaaaaaaaaaaaaaaaa", Name: "alpha", ChildPID: 1111, KeeperPID: 2222},
		{ID: "bbbbbbbbbbbbbbbbbbbbbbbb", Name: "beta", ChildPID: 2222, KeeperPID: 3333},
		{ID: "cccccccccccccccccccccccc", Name: "4444", ChildPID: 5555, KeeperPID: 6666},
	}
	if _, err := resolvePIDSelector(sessions, 2222); err == nil {
		t.Fatal("cross-kind pid 2222 (alpha keeper, beta child) resolved; want ambiguity refusal")
	}
	got, err := resolvePIDSelector(sessions, 3333)
	if err != nil || got.Name != "beta" {
		t.Fatalf("keeper pid 3333 = %v/%v, want beta", got.Name, err)
	}
	got, err = resolvePIDSelector(sessions, 5555)
	if err != nil || got.Name != "4444" {
		t.Fatalf("child pid 5555 = %v/%v, want session named 4444", got.Name, err)
	}
	if _, err := resolvePIDSelector(sessions, 4444); err == nil {
		t.Fatal("pid 4444 matched a session by name; want not-found")
	}
}

// Regression: a closed KeeperBackend must not resurrect connections.
func TestKeeperBackendClosedRefusesConns(t *testing.T) {
	b := &KeeperBackend{RunDir: t.TempDir()}
	b.Close()
	sess := discoveredSession{Meta: sessionMeta{SID: "aaaaaaaaaaaaaaaaaaaaaaaa", KeeperPID: 1}}
	if _, err := b.cachedConn(sess); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("cachedConn after Close = %v, want closed error", err)
	}
}

type failingWriter struct{ calls int }

func (w *failingWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls > 1 {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}

// Regression: a broken stdout (piped to head) ends the local
// attach promptly as a clean local detach instead of consuming
// frames until the session ends.
// Closure M15: with a wedged child (keeper input queue full,
// send queue full), Ctrl+\ must still detach the client within
// the drain grace — detach scanning must never block behind
// the send queue.
// Closure M15 delta3: on a HEALTHY keeper, EOF right after a
// write must never lose the buffered chunk to the
// inputClosedCh/sendQueue race (previously ~11% of trials
// silently dropped the line). The sender must drain sendQueue
// before honoring input closure.
func TestLocalClientEOFDeliversBufferedInput(t *testing.T) {
	paths := testDaemonPaths(t)
	b, sess := keeperBackendForTest(t, paths, "eoftest", "/bin/cat")
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		token := "eoftok" + strconv.Itoa(i) + "\n"
		stdinR, stdinW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderrBuf bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- runLocalClient(sess.SocketPath, "eoftest", stdinR, nil, nil, io.Discard, &stderrBuf)
		}()
		waitFor(t, 3*time.Second, func() bool {
			m, err := b.Meta(ctx, sess.Meta.SID)
			return err == nil && m.Attached == 1
		}, "local attached")
		if _, err := stdinW.WriteString(token); err != nil {
			t.Fatal(err)
		}
		stdinW.Close()
		select {
		case code := <-done:
			if code != 0 {
				t.Fatalf("trial %d: client code=%d stderr=%q", i, code, stderrBuf.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("trial %d: client did not exit on stdin EOF", i)
		}
		stdinR.Close()
		waitFor(t, 3*time.Second, func() bool {
			snap, err := b.Snapshot(ctx, sess.Meta.SID, 100, 16<<10)
			return err == nil && strings.Contains(snap.Text, strings.TrimSpace(token))
		}, "echoed token reaches keeper")
	}
}

// Closure M15: with a wedged child (keeper input queue full,
// send queue full), Ctrl+\ must still detach the client within
// the drain grace — detach scanning must never block behind
// the send queue.
func TestLocalClientDetachWhileWedged(t *testing.T) {
	paths := testDaemonPaths(t)
	_, sess := keeperBackendForTest(t, paths, "wedged", "/bin/sh", "-c", "exec sleep 30")
	pty, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	defer pty.master.Close()
	defer pty.slave.Close()
	var stderrBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runLocalClient(sess.SocketPath, "wedged", pty.slave, pty.slave, nil, io.Discard, &stderrBuf)
	}()
	// Let the client set raw mode before flooding.
	time.Sleep(300 * time.Millisecond)
	// Freeze this test's keeper (exact pid of the isolated
	// keeper started above): how much flood the client+socket
	// buffers absorb before dropping is OS-dependent (Linux
	// PTY/socket buffers are larger and 8KiB stdin reads
	// coalesce 256B writes, so a fixed-byte flood that macOS
	// drops can be fully absorbed on Linux), and a live
	// keeper adds its own queue/timing variance. A stopped
	// keeper deterministically saturates the client queues:
	// worst-case absorption is (64 pending + 64 send + 64
	// backlog + 4 reads) x 8KiB ~= 1.5MiB plus socket buffers,
	// and the 4MiB flood below exceeds it on every OS, so
	// drops (and the dropped-input notice) are certain.
	// The sender grace timer arms only after the detach byte
	// is scanned, so flood duration cannot race it. The
	// child sleeps 30s, so a trapped client cannot exit
	// within the assert window.
	kp, perr := os.FindProcess(sess.Meta.KeeperPID)
	if perr != nil {
		t.Fatalf("find test keeper: %v", perr)
	}
	if serr := kp.Signal(syscall.SIGSTOP); serr != nil {
		t.Fatalf("stop test keeper: %v", serr)
	}
	defer kp.Signal(syscall.SIGCONT)
	wrote := make(chan struct{})
	go func() {
		defer close(wrote)
		chunk := bytes.Repeat([]byte("x"), 256)
		for i := 0; i < 16384; i++ {
			if _, werr := pty.master.Write(chunk); werr != nil {
				return
			}
		}
		_, _ = pty.master.Write([]byte{0x1c}) // Ctrl+\
	}()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("wedged detach code=%d, want 0 (stderr %q)", code, stderrBuf.String())
		}
	case <-time.After(8 * time.Second):
		t.Fatal("client did not detach within grace behind wedged keeper (M15)")
	}
	<-wrote
	// Closure M15b delta4: with this much input wedged behind a
	// non-reading child, the detach report must admit dropped
	// input — a clean detach claim would be a silent loss.
	if !strings.Contains(stderrBuf.String(), "dropped") {
		t.Fatalf("wedged detach stderr=%q, want dropped-input notice", stderrBuf.String())
	}
}

func TestLocalClientStdoutBrokenDetaches(t *testing.T) {
	paths := testDaemonPaths(t)
	b, sess := keeperBackendForTest(t, paths, "brokenout", "/bin/cat")
	ctx := context.Background()

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdinR.Close()
	defer stdinW.Close()
	// Real pipe as stdout (not an erroring fake writer): after
	// the reader consumes the first echo and closes, writes hit
	// EPIPE. Go would normally kill the process with SIGPIPE on
	// fd 1/2 writes; runLocalClient ignores SIGPIPE so the error
	// path runs instead.
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outR.Close()
	var stderrBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runLocalClient(sess.SocketPath, "brokenout", stdinR, nil, nil, outW, &stderrBuf)
	}()
	go func() {
		buf := make([]byte, 64)
		for {
			n, rerr := outR.Read(buf)
			if rerr != nil || strings.Contains(string(buf[:n]), "one") {
				outR.Close()
				return
			}
		}
	}()
	waitFor(t, 3*time.Second, func() bool {
		m, err := b.Meta(ctx, sess.Meta.SID)
		return err == nil && m.Attached == 1
	}, "local attached")
	// Local stdin drives cat echoes: first stdout write succeeds,
	// the second fails and must detach the client promptly.
	if _, err := stdinW.WriteString("one\n"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		snap, err := b.Snapshot(ctx, sess.Meta.SID, 100, 16<<10)
		return err == nil && strings.Contains(snap.Text, "one")
	}, "first echo")
	if _, err := stdinW.WriteString("two\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("broken-stdout detach code=%d, want 0", code)
		}
		if !strings.Contains(stderrBuf.String(), "output closed") {
			t.Fatalf("expected clean detach message, got stderr %q", stderrBuf.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("local client did not detach on broken stdout")
	}
}

// Regression: an ack read failing after a successful write is
// indeterminate delivery, never a definite backend-unavailable,
// and maps to a 409 warning at the server layer.
func TestSendInputFrameUncertainDelivery(t *testing.T) {
	pipeA, pipeB := net.Pipe()
	defer pipeB.Close()
	sid := "aaaaaaaaaaaaaaaaaaaaaaaa"
	b := &KeeperBackend{RunDir: t.TempDir()}
	b.conns = map[string]*keeperCachedConn{sid: {conn: pipeA, sid: sid}}
	sess := discoveredSession{Meta: sessionMeta{SID: sid, KeeperPID: 1}}
	go func() {
		// Read the input frame, then vanish without acking.
		_, _, _ = readFrame(pipeB)
		pipeB.Close()
	}()
	err := b.sendInputFrame(context.Background(), sess, frameInput, []byte("half"))
	if !errors.Is(err, errDeliveryUncertain) {
		t.Fatalf("sendInputFrame err = %v, want errDeliveryUncertain", err)
	}
	status, msg := (&WebServer{}).sessionErrorStatus(err)
	if status != 409 || !strings.Contains(msg, "uncertain") {
		t.Fatalf("status mapping = %d %q, want 409 uncertain", status, msg)
	}
}

// Regression (delta D-M5): the detach mode-reset footer must never
// be written to redirected (non-TTY) stdout, even when stdin is a
// terminal. Here termFile is non-nil but stdout is a buffer: the
// footer must not appear in it.
func TestLocalClientDetachFooterNotInRedirectedStdout(t *testing.T) {
	paths := testDaemonPaths(t)
	_, sess := keeperBackendForTest(t, paths, "footercheck", "/bin/cat")
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdinR.Close()
	// Non-nil termFile (a regular file stands in for the TTY so
	// makeRawTerminal no-ops) with redirected stdout.
	termTmp, err := os.CreateTemp(t.TempDir(), "termfile")
	if err != nil {
		t.Fatal(err)
	}
	defer termTmp.Close()
	var stdoutBuf bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runLocalClient(sess.SocketPath, "footercheck", stdinR, termTmp, nil, &stdoutBuf, io.Discard)
	}()
	// Close stdin: input EOF ends the attach cleanly.
	_ = stdinW.Close()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("detach code=%d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("local client did not detach on stdin EOF")
	}
	if strings.Contains(stdoutBuf.String(), "\x1b[?1049l") || strings.Contains(stdoutBuf.String(), "\x1b[<u") {
		t.Fatalf("detach footer leaked into redirected stdout: %q", stdoutBuf.String())
	}
}
