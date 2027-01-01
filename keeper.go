package main

// Keeper: one detached OS process per session owning the PTY master,
// the child CLI, the VT emulator and the session IPC socket.
// See NATIVE.md sections 2, 5, 6.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type keeper struct {
	dir    string
	dirDev uint64
	dirIno uint64
	meta   sessionMeta
	pty    *ptyPair
	// ptyNonBlock records whether the master fd was set
	// O_NONBLOCK (closure M07): drain/write paths then poll
	// instead of blocking in read(2)/write(2).
	ptyNonBlock bool
	cmd         *exec.Cmd
	vt          *VT

	mu         sync.Mutex
	conns      map[*kconn]struct{}
	controller *kconn // local attach owning resize and local input, or nil; remote input is shared alongside it

	vtMu    sync.Mutex // serializes VT access (drain + snapshot/resize)
	inputMu sync.Mutex // serializes PTY master writes

	// Raw replay ring (bounded circular buffer), still fed by
	// fanout; late local attaches now replay a repaint rendered
	// from the VT emulator (buildLocalReplay) instead of this
	// ring's byte suffix. Guarded by ringMu, which also orders
	// attach replay against live fanout; lock order is always
	// ringMu before mu. ringHead is the oldest byte offset.
	ringMu      sync.Mutex
	ring        []byte
	ringHead    int
	ringLen     int
	ringWrapped bool
	ringHold    []byte // incomplete escape tail held out of the ring across chunks
	// ringDropKind/ringDropHold implement discard-until-terminator
	// for an oversized (>4096B) unterminated string flushed out of
	// ringHold (closure M14 delta2): following chunks of the SAME
	// string must not re-enter the ring. Kind is the introducer
	// byte ('[', ']', 'P', 'X', '^', '_'); 0 = not dropping.
	// ringDropHold carries a possible split terminator prefix
	// (trailing ESC or C2) into the next chunk.
	ringDropKind byte
	ringDropHold []byte
	childExited  bool
	exitCodeVal  int
	outputSeq    atomic.Uint64 // incremented per drained output chunk

	metaMu        sync.Mutex
	metaLastWrite time.Time
	metaTimer     *time.Timer
	metaClosed    bool // set in shutdown: no meta writes after this
	resizeMu      sync.Mutex

	listener  net.Listener
	stopOnce  sync.Once
	doneOnce  sync.Once
	childDone chan struct{} // closed when the child Wait returns
	exited    chan struct{}
	drainDone chan struct{}

	// Dedicated PTY input writer: check-and-enqueue is atomic under
	// inputMu, but the (potentially blocking) master write happens
	// only here, never on the drain loop.
	inputQueue chan *inputItem
	inputDone  chan struct{}
	pending    atomic.Int64 // accepted conns pre-hello (cap accounting)
}

// inputItem is one queued PTY write. Paste/key frames carry a
// done channel so their InputAck reports actual write
// completion, not queue admission (M07): done receives true only
// after writePTYLocked succeeds for the whole frame. A waiter
// that times out sets cancelled so a still-queued frame is
// skipped instead of executing later under a revoked/expired
// authorization.
type inputItem struct {
	data      []byte
	done      chan bool
	cancelled atomic.Bool
	// pasteWrapped marks a bracketed-paste frame: the writer
	// revalidates bracketed mode at dequeue time so a frame
	// queued while the mode was ON is never delivered (raw
	// markers + submitted lines) after the child turned it OFF
	// during the queue wait (closure H15/M07).
	pasteWrapped bool
}

type kconn struct {
	conn net.Conn
	role string
	out  chan outFrame
	done chan struct{}
	once sync.Once
}

type outFrame struct {
	typ     byte
	payload []byte
}

func (c *kconn) enqueue(typ byte, payload []byte) bool {
	select {
	case <-c.done:
		return false
	case c.out <- outFrame{typ: typ, payload: payload}:
		return true
	default:
		return false // slow consumer: caller drops the connection
	}
}

func (c *kconn) close() {
	c.once.Do(func() {
		close(c.done)
		c.conn.Close()
	})
}

func (c *kconn) writer() {
	for {
		select {
		case <-c.done:
			return
		case f := <-c.out:
			// Bounded write: a wedged reader must not hold this
			// goroutine (or its conn slot) forever.
			_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			err := writeFrame(c.conn, f.typ, f.payload)
			_ = c.conn.SetWriteDeadline(time.Time{})
			if err != nil {
				c.close()
				return
			}
		}
	}
}

func keeperErrFile(dir string, err error) {
	msg := err.Error()
	if len(msg) > 4096 {
		msg = msg[:4096]
	}
	_ = os.WriteFile(filepath.Join(dir, "err.txt"), []byte(msg), 0o600)
}

// cmdKeep is the __keep entry point: rc __keep <session-dir>
func cmdKeep(args []string, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "rc __keep: usage: __keep <session-dir>")
		return 2
	}
	dir, err := filepath.Abs(args[0])
	if err != nil {
		fmt.Fprintln(stderr, "rc __keep:", err)
		return 2
	}
	k, err := startKeeperProcess(dir)
	if err != nil {
		// Leave err.txt + dir for the launcher, which owns cleanup
		// of a failed partial startup.
		keeperErrFile(dir, err)
		fmt.Fprintf(stderr, "rc __keep: %v\n", err)
		return 1
	}
	return k.run()
}

func startKeeperProcess(dir string) (*keeper, error) {
	dinfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !dinfo.IsDir() || dinfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("unsafe session directory")
	}
	if uid, ok := fileOwnerUID(dinfo); !ok || int(uid) != os.Geteuid() {
		return nil, errors.New("session directory owner mismatch")
	}
	sid := filepath.Base(dir)
	if !keeperSIDRe.MatchString(sid) {
		return nil, errors.New("invalid session directory name")
	}
	launchPath := filepath.Join(dir, launchFileName())
	linfo, err := os.Lstat(launchPath)
	if err != nil {
		return nil, fmt.Errorf("read launch config: %w", err)
	}
	if !linfo.Mode().IsRegular() || linfo.Mode()&os.ModeSymlink != 0 || linfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("unsafe launch config")
	}
	if linfo.Size() > 8<<20 {
		return nil, errors.New("launch config too large")
	}
	data, err := os.ReadFile(launchPath)
	if err != nil {
		return nil, err
	}
	// One-shot: env/argv hand-off must not persist.
	_ = os.Remove(launchPath)
	var lc launchConfig
	if err := json.Unmarshal(data, &lc); err != nil {
		return nil, fmt.Errorf("parse launch config: %w", err)
	}
	if lc.SID != sid || lc.Name == "" || !filepath.IsAbs(lc.Command) || !filepath.IsAbs(lc.Cwd) {
		return nil, errors.New("invalid launch config")
	}
	env, err := decodeEnv([]byte(lc.Env))
	if err != nil {
		return nil, err
	}
	env = filterKeeperEnv(env)
	cols, rows := lc.Cols, lc.Rows
	if cols < 1 {
		cols = 80
	}
	if rows < 1 {
		rows = 24
	}
	pair, err := openPTY()
	if err != nil {
		return nil, err
	}
	// Closure M07: non-blocking master so input writes to a
	// wedged child can stop between chunks on cancellation
	// instead of blocking in write(2) indefinitely. Failure
	// falls back to blocking semantics (ptyNonBlock=false).
	ptyNonBlock := unix.SetNonblock(pair.fd, true) == nil
	if err := setWinsizeFd(pair.slave, cols, rows); err != nil {
		pair.master.Close()
		return nil, fmt.Errorf("set initial winsize: %w", err)
	}
	cmd := exec.Command(lc.Command, lc.Args...)
	cmd.Dir = lc.Cwd
	cmd.Env = env
	cmd.Stdin = pair.slave
	cmd.Stdout = pair.slave
	cmd.Stderr = pair.slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		pair.closeSlave()
		pair.master.Close()
		return nil, fmt.Errorf("start %s: %w", filepath.Base(lc.Command), err)
	}
	childPID := cmd.Process.Pid
	pair.closeSlave()
	keeperStarted := pidStartTokenRetry(os.Getpid())
	if keeperStarted == 0 {
		// Fail closed: without a start token discovery could not
		// distinguish this keeper from a future PID reuse.
		cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		pair.master.Close()
		return nil, errors.New("cannot determine keeper start token (ps unavailable?)")
	}
	childStarted := pidStartTokenRetry(childPID) // may be 0 if child already exited

	sockPath := filepath.Join(dir, socketFileName())
	if !socketPathValid(sockPath) {
		cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		pair.master.Close()
		return nil, fmt.Errorf("socket path too long (%d bytes)", len(sockPath))
	}
	ln, err := listenKeeperSocket(sockPath)
	if err != nil {
		cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		pair.master.Close()
		return nil, err
	}
	kDirDev, kDirIno, _ := dirFileID(dir)
	k := &keeper{
		dir: dir, dirDev: kDirDev, dirIno: kDirIno, pty: pair, ptyNonBlock: ptyNonBlock, cmd: cmd, vt: NewVT(cols, rows),
		conns:    make(map[*kconn]struct{}),
		listener: ln, exited: make(chan struct{}), drainDone: make(chan struct{}),
		inputQueue: make(chan *inputItem, 32), inputDone: make(chan struct{}),
		childDone: make(chan struct{}),
	}
	k.meta = sessionMeta{
		V: 1, SID: sid, Name: lc.Name, Command: filepath.Base(lc.Command),
		Cwd: lc.Cwd, KeeperPID: os.Getpid(), KeeperStarted: keeperStarted,
		ChildPID: childPID, ChildStarted: childStarted,
		Created: time.Now().Unix(), Cols: cols, Rows: rows,
		Attached: 0, Proto: keeperProto,
	}
	if err := k.writeMetaErr(true); err != nil {
		// An undiscoverable keeper must not report startup success:
		// stop the exact child just spawned and fail startup so the
		// launcher cleans up instead of substituting in-memory meta.
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		pair.master.Close()
		pair.slave.Close()
		ln.Close()
		return nil, fmt.Errorf("write session metadata: %w", err)
	}
	return k, nil
}

func listenKeeperSocket(path string) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		// Only ever remove a stale socket inside our own session dir.
		if info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("unsafe existing socket path")
		}
		if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
			return nil, errors.New("socket owner mismatch")
		}
		_ = os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

var sessionNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)

func sanitizeSessionBase(base string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(base) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-_")
	if s == "" {
		s = "session"
	}
	if len(s) > 36 {
		s = s[:36]
	}
	return s
}

// encodeEnv/decodeEnv serialize the child environment through the
// one-shot launch file (NUL-separated, control-char keys rejected).
func encodeEnv(env []string) ([]byte, error) {
	var b strings.Builder
	for _, kv := range env {
		key, _, ok := strings.Cut(kv, "=")
		if !ok || key == "" || strings.ContainsRune(kv, 0) || hasControl(key) || strings.ContainsAny(key, "= \t\r\n") {
			continue
		}
		b.WriteString(kv)
		b.WriteByte(0)
	}
	return []byte(b.String()), nil
}

func decodeEnv(data []byte) ([]string, error) {
	if len(data) > 4<<20 {
		return nil, errors.New("environment snapshot too large")
	}
	parts := strings.Split(string(data), "\x00")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		key, _, ok := strings.Cut(p, "=")
		if !ok || key == "" || strings.ContainsAny(key, "= \t\r\n") || hasControl(key) {
			return nil, errors.New("invalid environment entry")
		}
		out = append(out, p)
	}
	return out, nil
}

func filterKeeperEnv(env []string) []string {
	out := env[:0]
	// env slice is freshly decoded; in-place filter is safe.
	hasTerm := false
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "RC_") {
			// Strip RC's own configuration overrides from the
			// managed CLI environment — EXCEPT the instance
			// selectors RC_HOME/RC_BIN_DIR. Dropping RC_HOME
			// made a nested rc silently fall back to the
			// DEFAULT ~/.rc instance (wrong-home writes);
			// preserving the selectors keeps nested rc inside
			// this managed CLI's own instance.
			if key != "RC_HOME" && key != "RC_BIN_DIR" {
				continue
			}
		}
		switch key {
		case "TMUX", "TMUX_PANE", "TMUX_TMPDIR":
			continue
		case "TERM":
			hasTerm = true
		}
		out = append(out, kv)
	}
	if !hasTerm {
		out = append(out, "TERM=xterm-256color")
	}
	return out
}

func (k *keeper) run() int {
	signal.Ignore(syscall.SIGHUP)
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)
	go func() {
		for range sigCh {
			k.initiateStop()
		}
	}()

	go k.acceptLoop()
	go k.drainLoop()
	go k.inputWriter()

	waitCh := make(chan int, 1)
	go func() {
		err := k.cmd.Wait()
		waitCh <- exitCodeOf(k.cmd.ProcessState, err)
	}()

	code := <-waitCh
	close(k.childDone)
	k.mu.Lock()
	k.childExited = true
	k.exitCodeVal = code
	k.mu.Unlock()
	// Drain BEFORE broadcasting Exited: the final output chunk must
	// reach every conn queue ahead of the exit frame (a client that
	// breaks on Exited would otherwise drop the tail). EOF arrives
	// when the last slave fd closes; grandchildren holding the slave
	// can delay it, hence the bounded wait.
	select {
	case <-k.drainDone:
	case <-time.After(3 * time.Second):
	}
	k.broadcastExited(code)
	// Short grace with the listener still open so a launcher or
	// attacher racing a fast-exiting child can complete its
	// handshake (ack + replay + Exited).
	select {
	case <-time.After(time.Second):
	}
	k.shutdown()
	<-k.exited
	return code
}

// broadcastExited delivers the exit frame with a bounded retry per
// conn (a slow reader's queue may be full of output; the exit code
// is priority data). Conns that stay wedged are closed.
func (k *keeper) broadcastExited(code int) {
	payload, _ := marshalFrame(exitedMsg{Code: code})
	k.mu.Lock()
	conns := make([]*kconn, 0, len(k.conns))
	for c := range k.conns {
		conns = append(conns, c)
	}
	k.mu.Unlock()
	// Fan out concurrently under one global deadline: sequential
	// 2s-per-conn retries could delay shutdown by ~2s × conn count.
	deadline := time.Now().Add(2 * time.Second)
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func(c *kconn) {
			defer wg.Done()
			for {
				if c.enqueue(frameExited, payload) {
					return
				}
				if time.Now().After(deadline) {
					c.close()
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}(c)
	}
	wg.Wait()
}

func (k *keeper) inputWriter() {
	for {
		select {
		case <-k.inputDone:
			return
		case item := <-k.inputQueue:
			k.processInputItem(item)
		}
	}
}

// processInputItem writes one queued item (sole PTY writer).
// A bracketed-paste frame whose mode turned OFF while queued
// is refused here — never delivered — even though enqueue
// authorized it under mode ON.
func (k *keeper) processInputItem(item *inputItem) {
	if item.cancelled.Load() {
		if item.done != nil {
			item.done <- false
		}
		return
	}
	if item.pasteWrapped && k.vt != nil {
		k.vtMu.Lock()
		on := k.vt.BracketedPaste()
		k.vtMu.Unlock()
		if !on {
			if item.done != nil {
				item.done <- false
			}
			return
		}
	}
	// With a wedged child this waits in short poll slices
	// (never stalling the drain loop) and stops between chunks
	// on cancellation (closure M07); partial delivery is then
	// reported uncertain by callers.
	err := k.writePTYLocked(item)
	if item.done != nil {
		item.done <- err == nil
	}
}

// inputWriteWaitTimeout bounds how long a paste/key handler
// waits for its frame's actual PTY write before cancelling the
// queued item and reporting delivery uncertain.
const inputWriteWaitTimeout = 10 * time.Second

// awaitInputWrite waits for a tracked frame's write completion
// (or conn death / timeout). On timeout the item is cancelled:
// if still queued it will be skipped, never executed late.
func awaitInputWrite(c *kconn, item *inputItem) bool {
	t := time.NewTimer(inputWriteWaitTimeout)
	defer t.Stop()
	select {
	case ok := <-item.done:
		return ok
	case <-c.done:
		item.cancelled.Store(true)
		return false
	case <-t.C:
		item.cancelled.Store(true)
		return false
	}
}

// enqueueInputLocked queues one input frame; inputMu must be held so
// check-and-enqueue stays atomic and frames stay in order. Drops
// (returns false) when the bounded queue is full.
func (k *keeper) enqueueInputLocked(data []byte) bool {
	_, ok := k.enqueueTrackedLocked(data, nil)
	return ok
}

// enqueueTrackedLocked is enqueueInputLocked for callers that
// need write-completion reporting: done (buffered 1) receives
// the write outcome. Empty data reports immediate success.
func (k *keeper) enqueueTrackedLocked(data []byte, done chan bool, pasteWrapped ...bool) (*inputItem, bool) {
	if len(data) == 0 {
		if done != nil {
			done <- true
		}
		return nil, true
	}
	cp := append([]byte{}, data...)
	item := &inputItem{data: cp, done: done}
	if len(pasteWrapped) > 0 {
		item.pasteWrapped = pasteWrapped[0]
	}
	select {
	case k.inputQueue <- item:
		return item, true
	default:
		return nil, false
	}
}

func exitCodeOf(state *os.ProcessState, err error) int {
	if state == nil {
		return 1
	}
	if state.Exited() {
		return state.ExitCode()
	}
	// Signaled: mirror shell convention 128+signal.
	if ws, ok := state.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	_ = err
	return 1
}

func (k *keeper) acceptLoop() {
	for {
		conn, err := k.listener.Accept()
		if err != nil {
			return
		}
		k.pending.Add(1)
		k.mu.Lock()
		full := int64(len(k.conns))+k.pending.Load()-1 >= maxConnsPerKeeper
		k.mu.Unlock()
		if full {
			k.pending.Add(-1)
			payload, _ := marshalFrame(errorMsg{Msg: errMsgTooManyConns, Fatal: true})
			_ = writeFrame(conn, frameError, payload)
			conn.Close()
			continue
		}
		go k.handleConn(conn)
	}
}

// pollFd waits up to timeoutMs for events on fd. Returns the
// revents mask (0 on timeout) or a poll error.
func pollFd(fd int, events int16, timeoutMs int) (int16, error) {
	fds := []unix.PollFd{{Fd: int32(fd), Events: events}}
	for {
		n, err := unix.Poll(fds, timeoutMs)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n > 0 {
			return fds[0].Revents, nil
		}
		return 0, nil
	}
}

func (k *keeper) drainLoop() {
	defer close(k.drainDone)
	buf := make([]byte, 8192)
	for {
		if k.ptyNonBlock {
			// Closure M07: poll before reading the
			// non-blocking master; a closed master
			// (shutdown) surfaces as poll/read error.
			rev, perr := pollFd(k.pty.fd, unix.POLLIN, 100)
			if perr != nil {
				return
			}
			if rev == 0 {
				continue
			}
		}
		n, err := unix.Read(k.pty.fd, buf)
		if err != nil && errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil && errors.Is(err, syscall.EAGAIN) {
			continue
		}
		if err == nil && n == 0 {
			// EOF: last slave fd closed (child exited).
			// A blocking read surfaced this as an error;
			// the poll+nonblock path returns (0, nil)
			// forever (HUP stays readable) — without this
			// exit, run() burned its full 3s drain wait
			// (closure M07 delta2 regression).
			return
		}
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			k.vtMu.Lock()
			k.vt.Write(chunk)
			responses := k.vt.TakeResponses()
			k.vtMu.Unlock()
			if len(responses) > 0 {
				// Answer queries only with no local controller.
				// Check-and-write is atomic under inputMu (the
				// local-register steal takes inputMu too), so a
				// racing attach cannot produce duplicate answers.
				k.inputMu.Lock()
				k.mu.Lock()
				hasController := k.controller != nil
				k.mu.Unlock()
				// Reserve at least half the input queue for user
				// input: a child flooding terminal queries must
				// not starve remote Ctrl-C/keystrokes. Excess
				// responses are dropped (queries are advisory).
				if !hasController {
					for _, r := range responses {
						if len(k.inputQueue) >= cap(k.inputQueue)/2 {
							break
						}
						k.enqueueInputLocked(r)
					}
				}
				k.inputMu.Unlock()
			}
			k.outputSeq.Add(1)
			k.fanoutOutput(chunk)
		}
		if err != nil {
			return
		}
	}
}

const keeperRingCap = 256 << 10

// Late local attach replays a repaint rendered from the VT
// emulator (see buildLocalReplay), not the raw ring suffix: a
// fresh terminal lacks the stream state a mid-stream suffix
// assumes, so cursor-relative updates paint over whatever the
// pane showed before attach. The scrollback portion is
// tail-bounded; every screen row is always included so cursor
// math stays exact. Frames are chunked well under the out-queue
// depth so a healthy client drains them without drops.
const (
	replayScrollBudget = 512 << 10
	replayChunkBytes   = 128 << 10
)

// buildLocalReplay renders the late-attach repaint for a terminal
// of cols×rows: the emulator is resized first (no rewrapping of
// retained lines happens on resize), then history+screen (or the
// alternate grid, preceded by alt-screen entry) is joined with
// CRLF and the cursor placed at the emulator cursor. Caller must
// hold ringMu so no live Output can interleave with the replay.
func (k *keeper) buildLocalReplay(cols, rows int) [][]byte {
	k.vtMu.Lock()
	if cols >= 1 && rows >= 1 {
		k.vt.Resize(cols, rows)
	}
	lines, cx, cy, srows, alt := k.vt.Replay(replayScrollBudget)
	k.vtMu.Unlock()
	var b []byte
	if alt {
		b = append(b, "\x1b[?1049h"...)
	}
	for i, ln := range lines {
		if i > 0 {
			b = append(b, "\r\n"...)
		}
		b = append(b, ln...)
	}
	if up := (srows - 1) - cy; up > 0 {
		b = append(b, fmt.Sprintf("\x1b[%dA", up)...)
	}
	b = append(b, fmt.Sprintf("\x1b[%dG\x1b[0m", cx+1)...)
	var frames [][]byte
	for len(b) > replayChunkBytes {
		frames = append(frames, b[:replayChunkBytes])
		b = b[replayChunkBytes:]
	}
	return append(frames, b)
}

// ringAppendLocked appends data to the circular replay ring,
// evicting the oldest bytes. ringMu must be held.
func (k *keeper) ringAppendLocked(data []byte) {
	if len(data) == 0 {
		return
	}
	if k.ring == nil {
		k.ring = make([]byte, keeperRingCap)
	}
	if len(data) > keeperRingCap {
		// Oversized append evicts everything before it.
		k.ringWrapped = true
	}
	if len(data) >= keeperRingCap {
		data = data[len(data)-keeperRingCap:]
	}
	if evict := len(data) - (keeperRingCap - k.ringLen); evict > 0 {
		k.ringHead = (k.ringHead + evict) % keeperRingCap
		k.ringLen -= evict
		k.ringWrapped = true
	}
	pos := (k.ringHead + k.ringLen) % keeperRingCap
	n := copy(k.ring[pos:], data)
	copy(k.ring, data[n:])
	k.ringLen += len(data)
}

// ringSnapshotLocked linearizes the ring oldest-first for replay,
// dropping leading UTF-8 continuation bytes left by eviction.
// ringMu must be held.
func (k *keeper) ringSnapshotLocked() []byte {
	if k.ringLen == 0 {
		return nil
	}
	out := make([]byte, 0, k.ringLen)
	first := min(k.ringLen, keeperRingCap-k.ringHead)
	out = append(out, k.ring[k.ringHead:k.ringHead+first]...)
	out = append(out, k.ring[:k.ringLen-first]...)
	for len(out) > 0 && out[0]&0xC0 == 0x80 {
		out = out[1:]
	}
	return out
}

// stripReplaySequences removes complete terminal QUERY sequences
// (cursor position report, device attributes, window ops, Kitty
// keyboard query, XTVERSION, OSC queries) AND side-effecting
// string sequences (OSC 52 clipboard writes, OSC 8 hyperlinks,
// DCS/APC/PM/SOS strings) from bytes destined for the replay
// ring: replaying queries verbatim to a later local terminal
// makes it answer stale queries into the child's stdin, and
// replaying clipboard/hyperlink/graphics setters re-executes
// output the child produced while nobody was attached (M14).
// Live fanout is NOT stripped — the attached owner's terminal
// is trusted live. Incomplete sequences at chunk boundaries are
// held out of the ring by ringAppendChunkLocked, so only
// complete bytes reach this function from the ring path.
func stripReplaySequences(data []byte) []byte {
	// IndexByte (not ContainsRune): 0xc2 is a raw lead byte here,
	// not the rune U+00C2.
	if bytes.IndexByte(data, 0x1b) < 0 && bytes.IndexByte(data, 0xc2) < 0 {
		return data
	}
	out := make([]byte, 0, len(data))
	// oscIsQuery reports whether an OSC payload (without the
	// introducer/terminator) must be stripped from replay:
	// clipboard writes (52) and hyperlinks (8) ALWAYS (setter
	// forms included — replay must not re-execute them), plus
	// query-capable commands with a literal "?" field. Titles
	// (OSC 0/1/2) and URLs containing '?' are never stripped.
	oscIsQuery := func(p []byte) bool {
		cmd := 0
		i := 0
		for i < len(p) && p[i] >= '0' && p[i] <= '9' {
			cmd = cmd*10 + int(p[i]-'0')
			i++
		}
		if cmd == 52 || cmd == 8 {
			return true
		}
		switch cmd {
		case 4, 10, 11, 12, 17, 19, 104, 110, 111, 112, 116, 117:
		default:
			return false
		}
		for ; i < len(p); i++ {
			if p[i] == ';' && i+1 < len(p) && p[i+1] == '?' &&
				(i+2 >= len(p) || p[i+2] == ';') {
				return true
			}
		}
		return false
	}
	csiQuery := func(priv byte, final byte) bool {
		return final == 'n' || final == 'c' || final == 't' ||
			final == 'x' || (priv == '?' && final == 'u') ||
			(priv == '>' && final == 'q')
	}
	for i := 0; i < len(data); {
		// UTF-8 C1 introducers: CSI 9B, OSC 9D, DCS 90, SOS 98,
		// PM 9E, APC 9F (closure M14: the SOS/PM/APC forms were
		// missing from this gate and leaked into replay).
		if data[i] == 0xc2 && i+1 < len(data) {
			switch data[i+1] {
			case 0x9b, 0x9d, 0x90, 0x98, 0x9e, 0x9f:
				// handled below with a 2-byte introducer
			default:
				out = append(out, data[i])
				i++
				continue
			}
		} else if data[i] != 0x1b || i+1 >= len(data) {
			out = append(out, data[i])
			i++
			continue
		}
		kind := byte(0)
		if data[i] == 0xc2 {
			switch data[i+1] {
			case 0x9b:
				kind = '['
			case 0x9d:
				kind = ']'
			case 0x90:
				kind = 'P'
			case 0x98:
				kind = 'X'
			case 0x9e:
				kind = '^'
			case 0x9f:
				kind = '_'
			}
		} else {
			kind = data[i+1]
		}
		switch kind {
		case '[': // CSI: params/intermediates until final 0x40-0x7e
			j := i + 2
			priv := byte(0)
			if j < len(data) && (data[j] == '?' || data[j] == '>' || data[j] == '<' || data[j] == '=') {
				priv = data[j]
				j++
			}
			for j < len(data) && data[j] >= 0x20 && data[j] <= 0x3f {
				j++
			}
			if j >= len(data) {
				// Unterminated sequence at end of replay-bound
				// data: drop it (closure M14). The normal path
				// holds such tails out of the ring; only the
				// pathological >4096B flush reaches here, and
				// replaying the partial payload verbatim would
				// re-execute it in the next terminal.
				return out
			}
			if data[j] < 0x40 || data[j] > 0x7e {
				// Aborted sequence: keep the partial bytes and
				// resume scanning at the abort point.
				out = append(out, data[i:j]...)
				i = j
				continue
			}
			if !csiQuery(priv, data[j]) {
				out = append(out, data[i:j+1]...)
			}
			i = j + 1
		case ']': // OSC until BEL or ESC backslash
			j := i + 2
			payloadStart := j
			aborted := false
			for j < len(data) {
				if data[j] == 0x07 {
					break
				}
				if data[j] == 0x1b {
					if j+1 < len(data) && data[j+1] == '\\' {
						break
					}
					if j+1 >= len(data) {
						// Bare ESC as the final byte:
						// unterminated OSC — drop it
						// (closure M14 delta2: end=j+2
						// here exceeded len(data) and
						// panicked the keeper).
						return out
					}
					aborted = true
					break
				}
				if data[j] == 0xc2 && j+1 < len(data) && data[j+1] == 0x9c {
					break
				}
				j++
			}
			if j >= len(data) {
				// Unterminated sequence at end of replay-bound
				// data: drop it (closure M14). The normal path
				// holds such tails out of the ring; only the
				// pathological >4096B flush reaches here, and
				// replaying the partial payload verbatim would
				// re-execute it in the next terminal.
				return out
			}
			if aborted {
				out = append(out, data[i:j]...)
				i = j
				continue
			}
			end := j + 1
			if data[j] == 0x1b {
				end = j + 2
			} else if data[j] == 0xc2 {
				end = j + 2
			}
			if !oscIsQuery(data[payloadStart:j]) {
				out = append(out, data[i:end]...)
			}
			i = end
		case 'P', 'X', '^', '_': // DCS/SOS/PM/APC strings: stripped from replay entirely
			// (queries, responses and graphics payloads alike —
			// replaying them re-executes stale side effects).
			j := i + 2
			for j < len(data) {
				if data[j] == 0x1b && j+1 < len(data) && data[j+1] == '\\' {
					break
				}
				if data[j] == 0xc2 && j+1 < len(data) && data[j+1] == 0x9c {
					break
				}
				j++
			}
			if j >= len(data) {
				// Unterminated sequence at end of replay-bound
				// data: drop it (closure M14). The normal path
				// holds such tails out of the ring; only the
				// pathological >4096B flush reaches here, and
				// replaying the partial payload verbatim would
				// re-execute it in the next terminal.
				return out
			}
			i = j + 2
		case 'Z': // DECID query
			i += 2
		case 0x1b: // ESC ESC: drop the first ESC, rescan from the second
			i++
		default:
			if data[i] == 0xc2 {
				out = append(out, data[i])
				i++
			} else {
				out = append(out, data[i], data[i+1])
				i += 2
			}
		}
	}
	return out
}

// ringAppendChunkLocked appends one drained chunk to the replay
// ring, holding back an incomplete escape sequence at the chunk
// boundary (prepended to the next chunk) so a terminal query split
// across reads never enters the ring verbatim: replaying it to a
// later local terminal makes that terminal answer a stale query
// into the child's stdin. ringMu must be held.
func (k *keeper) ringAppendChunkLocked(chunk []byte) {
	data := chunk
	// Discard-until-terminator state from a previously flushed
	// oversized string tail (closure M14 delta2): bytes of the
	// same string in later chunks never enter the ring.
	if k.ringDropKind != 0 {
		if len(k.ringDropHold) > 0 {
			data = append(append([]byte{}, k.ringDropHold...), chunk...)
			k.ringDropHold = nil
		}
		rest, done, hold := consumeDropString(k.ringDropKind, data)
		if !done {
			k.ringDropHold = hold
			return
		}
		k.ringDropKind = 0
		data = rest
	}
	if len(k.ringHold) > 0 {
		data = append(append([]byte{}, k.ringHold...), data...)
		k.ringHold = nil
	}
	complete, tail := splitIncompleteEscape(data)
	if len(tail) > 4096 {
		// Pathological unterminated run: flush rather than hold
		// unbounded state, and remember the string kind so its
		// continuation in later chunks is discarded until the
		// terminator (closure M14 delta2 — previously the tail
		// bytes leaked into replay verbatim).
		k.ringDropKind = tailStringKind(tail)
		complete, tail = data, nil
	}
	k.ringHold = append([]byte{}, tail...)
	if len(complete) > 0 {
		k.ringAppendLocked(stripReplaySequences(complete))
	}
}

// tailStringKind returns the escape-sequence kind byte for an
// unterminated tail starting at its introducer ('[', ']',
// 'P', 'X', '^', '_'), or 0 for non-string tails.
func tailStringKind(tail []byte) byte {
	if len(tail) < 2 {
		return 0
	}
	if tail[0] == 0x1b {
		switch tail[1] {
		case '[', ']', 'P', 'X', '^', '_':
			return tail[1]
		}
		return 0
	}
	if tail[0] == 0xc2 {
		switch tail[1] {
		case 0x9b:
			return '['
		case 0x9d:
			return ']'
		case 0x90:
			return 'P'
		case 0x98:
			return 'X'
		case 0x9e:
			return '^'
		case 0x9f:
			return '_'
		}
	}
	return 0
}

// consumeDropString discards bytes belonging to an unterminated
// string of the given kind. It returns the bytes after the
// terminator (done=true; an aborting ESC is returned unconsumed
// for rescanning), or done=false with hold set to a possible
// split-terminator prefix (trailing ESC or C2) to prepend to the
// next chunk. OSC strings terminate at BEL or ST; DCS/SOS/PM/APC
// at ST only; CSI at its final byte (0x40-0x7e).
func consumeDropString(kind byte, data []byte) (rest []byte, done bool, hold []byte) {
	for i := 0; i < len(data); i++ {
		if kind == ']' && data[i] == 0x07 {
			return data[i+1:], true, nil
		}
		if data[i] == 0x1b {
			if i+1 >= len(data) {
				return nil, false, data[i:]
			}
			if data[i+1] == '\\' {
				return data[i+2:], true, nil
			}
			// New escape aborts the string: rescan from it.
			return data[i:], true, nil
		}
		if data[i] == 0xc2 {
			if i+1 >= len(data) {
				return nil, false, data[i:]
			}
			if data[i+1] == 0x9c {
				return data[i+2:], true, nil
			}
			continue
		}
		if kind == '[' && data[i] >= 0x40 && data[i] <= 0x7e {
			return data[i+1:], true, nil
		}
	}
	return nil, false, nil
}

// splitIncompleteEscape splits data at the start of the first
// escape sequence that does not terminate within data (CSI without
// a final byte, unterminated OSC/DCS/APC/PM/SOS string, trailing
// ESC or C2). Aborted sequences (interrupted by a new ESC or an
// out-of-range byte) count as complete, mirroring
// stripReplaySequences.
func splitIncompleteEscape(data []byte) (complete, tail []byte) {
	for i := 0; i < len(data); {
		b := data[i]
		var intro int // bytes of introducer consumed
		var kind byte
		switch {
		case b == 0x1b:
			if i+1 >= len(data) {
				return data[:i], data[i:]
			}
			intro = 2
			kind = data[i+1]
		case b == 0xc2:
			if i+1 >= len(data) {
				return data[:i], data[i:]
			}
			switch data[i+1] {
			case 0x9b:
				intro, kind = 2, '['
			case 0x9d:
				intro, kind = 2, ']'
			case 0x90:
				intro, kind = 2, 'P'
			case 0x98:
				intro, kind = 2, 'X'
			case 0x9e:
				intro, kind = 2, '^'
			case 0x9f:
				intro, kind = 2, '_'
			default:
				i++
				continue
			}
		default:
			i++
			continue
		}
		switch kind {
		case '[': // CSI
			j := i + intro
			for j < len(data) && data[j] >= 0x20 && data[j] <= 0x3f {
				j++
			}
			if j >= len(data) {
				return data[:i], data[i:]
			}
			i = j + 1 // final byte, or abort byte: sequence ended
		case ']', 'P', 'X', '^', '_': // string sequences until ST
			j := i + intro
			terminated := false
			for j < len(data) {
				if data[j] == 0x07 && kind == ']' {
					j++
					terminated = true
					break
				}
				if data[j] == 0x1b {
					if j+1 >= len(data) {
						return data[:i], data[i:]
					}
					if data[j+1] == '\\' {
						j += 2
						terminated = true
					}
					break // ST or aborted by a new escape
				}
				if data[j] == 0xc2 && j+1 < len(data) && data[j+1] == 0x9c {
					j += 2
					terminated = true
					break
				}
				j++
			}
			if !terminated && j >= len(data) {
				return data[:i], data[i:]
			}
			if j < i+intro {
				j = i + intro
			}
			i = j
		default: // ESC + intermediates + final, or C1 two-byte form
			j := i + intro
			for j < len(data) && data[j] >= 0x20 && data[j] <= 0x2f {
				j++
			}
			if j >= len(data) {
				return data[:i], data[i:]
			}
			i = j + 1
		}
	}
	return data, nil
}

func (k *keeper) fanoutOutput(chunk []byte) {
	k.ringMu.Lock()
	k.ringAppendChunkLocked(chunk)
	k.mu.Lock()
	// Only the current controller receives live output: a stolen
	// (not yet closed) predecessor must not keep streaming.
	var targets []*kconn
	if k.controller != nil {
		targets = append(targets, k.controller)
	}
	k.mu.Unlock()
	for _, c := range targets {
		if !c.enqueue(frameOutput, chunk) {
			c.close() // slow local client: drop it, never block the PTY
		}
	}
	k.ringMu.Unlock()
}

var errInputCancelled = errors.New("pty write cancelled before completion")

// writePTYLocked writes the item's data to the master; inputMu
// must be held. With a non-blocking master (closure M07), a
// wedged child yields EAGAIN: the write then waits for
// writability in short poll slices and stops between chunks as
// soon as the item is cancelled (conn death / waiter timeout),
// instead of blocking in write(2) indefinitely. Partial
// delivery is possible and reported as uncertain by callers.
func (k *keeper) writePTYLocked(item *inputItem) error {
	data := item.data
	fd := k.pty.fd
	for len(data) > 0 {
		// Raw unix.Write, not os.File.Write: the Go runtime
		// poller can park a blocking os.File write on a PTY fd
		// indefinitely, bypassing EAGAIN entirely (closure M07
		// delta2 probe). Kernel EAGAIN is what makes the
		// cancel-between-chunks loop below reachable.
		n, err := unix.Write(fd, data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil && errors.Is(err, syscall.EINTR) {
			continue
		}
		if err == nil {
			continue
		}
		if errors.Is(err, syscall.EAGAIN) && k.ptyNonBlock {
			for {
				if item.cancelled.Load() {
					return errInputCancelled
				}
				rev, perr := pollFd(fd, unix.POLLOUT, 50)
				if perr != nil {
					return perr
				}
				if rev != 0 {
					break
				}
			}
			continue
		}
		return err
	}
	return nil
}

func (k *keeper) initiateStop() {
	k.stopOnce.Do(func() {
		go k.escalateStop()
	})
}

func (k *keeper) escalateStop() {
	pid := k.meta.ChildPID
	if pid <= 1 || k.meta.ChildStarted == 0 {
		return
	}
	// Never signal a process group whose leader identity no longer
	// verifies (PID-reuse guard; a token of 0 means the child was
	// already gone when recorded, so there is nothing to signal).
	// Identity is re-verified before EVERY signal: the leader may
	// exit and its PID be recycled during the escalation waits, and
	// a stale-token group kill would hit an unrelated process group.
	// Once the leader is reaped the group can no longer be verified,
	// so escalation stops there; remaining group members still get
	// SIGHUP from the kernel when this keeper closes the PTY master.
	verified := func() bool { return pidStartToken(pid) == k.meta.ChildStarted }
	if !verified() {
		return
	}
	killGroup(pid, syscall.SIGHUP)
	if waitExited(k.childDone, 3*time.Second) {
		return
	}
	if !verified() {
		return
	}
	killGroup(pid, syscall.SIGTERM)
	if waitExited(k.childDone, 2*time.Second) {
		return
	}
	if !verified() {
		return
	}
	killGroup(pid, syscall.SIGKILL)
}

func killGroup(pid int, sig syscall.Signal) {
	// Child is a session leader: -pid targets exactly its group.
	_ = syscall.Kill(-pid, sig)
}

func waitExited(ch <-chan struct{}, d time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(d):
		return false
	}
}

func (k *keeper) shutdown() {
	k.doneOnce.Do(func() {
		k.listener.Close()
		k.mu.Lock()
		conns := make([]*kconn, 0, len(k.conns))
		for c := range k.conns {
			conns = append(conns, c)
		}
		k.mu.Unlock()
		// Exited was already broadcast by run() after the drain
		// finished; give writer goroutines a brief flush window,
		// then close the master (unblocks drain + input writer).
		// Closing the master discards unread kernel buffer, which
		// is why run() drains to EOF before reaching here.
		time.Sleep(150 * time.Millisecond)
		k.pty.master.Close()
		close(k.inputDone)
		select {
		case <-k.drainDone:
		case <-time.After(time.Second):
		}
		// Stop metadata publication before closing conns (their
		// handleConn defers write meta) and before RemoveAll, so
		// no writer recreates files inside the removed directory.
		k.metaMu.Lock()
		k.metaClosed = true
		if k.metaTimer != nil {
			k.metaTimer.Stop()
			k.metaTimer = nil
		}
		k.metaMu.Unlock()
		for _, c := range conns {
			c.close()
		}
		_ = os.Remove(filepath.Join(k.dir, socketFileName()))
		close(k.exited)
		removeOwnSessionDir(k.dir, k.meta.SID, k.dirDev, k.dirIno)
	})
}

func (k *keeper) handleConn(conn net.Conn) {
	registered := false
	defer func() {
		if !registered {
			k.pending.Add(-1)
		}
	}()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	typ, payload, err := readFrame(conn)
	if err != nil || typ != frameHello {
		conn.Close()
		return
	}
	var hello helloMsg
	if err := json.Unmarshal(payload, &hello); err != nil {
		conn.Close()
		return
	}
	if hello.Proto < keeperProtoMin || hello.Proto > keeperProtoMax {
		em, _ := marshalFrame(errorMsg{Msg: fmt.Sprintf("incompatible protocol %d (keeper supports %d-%d)", hello.Proto, keeperProtoMin, keeperProtoMax), Fatal: true})
		_ = writeFrame(conn, frameError, em)
		conn.Close()
		return
	}
	if hello.Role != "local" && hello.Role != "remote" && hello.Role != "control" {
		em, _ := marshalFrame(errorMsg{Msg: "invalid role", Fatal: true})
		_ = writeFrame(conn, frameError, em)
		conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	c := &kconn{conn: conn, role: hello.Role, out: make(chan outFrame, 64), done: make(chan struct{})}
	isLocal := hello.Role == "local"
	go c.writer()

	// Ordering invariants for the handshake on this connection:
	//  1. HelloAck (and replay, for local) are queued before any
	//     live Output can be: ringMu blocks fanoutOutput for the
	//     copy+enqueue below, and the conn is not yet in the
	//     broadcast set, so a fast child exit cannot overtake
	//     the ack with an Exited frame.
	//  2. Registration happens after ack+replay are queued,
	//     atomically (under mu) w.r.t. broadcastExited: if the
	//     broadcast already ran we missed it and the exited
	//     capture at registration queues Exited behind replay;
	//     if it runs later it lands after replay in FIFO order.
	// ringMu is released before resize/meta writes so fanout
	// never stalls behind an fsync or a winsize ioctl.
	if isLocal {
		k.ringMu.Lock()
		// Controller assignment is serialized with input
		// check-and-writes and query answering under inputMu
		// (lock order: ringMu -> inputMu -> mu).
		k.inputMu.Lock()
	}
	var stolen *kconn
	if isLocal {
		k.mu.Lock()
		if k.controller != nil && k.controller != c {
			stolen = k.controller
		}
		k.controller = c
		k.meta.Attached = 1
		k.mu.Unlock()
		k.inputMu.Unlock()
	}
	if stolen != nil {
		em, _ := marshalFrame(errorMsg{Msg: "replaced by another local attach", Fatal: true})
		stolen.enqueue(frameError, em)
		// Close promptly (after a flush beat for the Error frame) —
		// never deferred: this handler lives as long as the NEW conn.
		go func(c *kconn) {
			time.Sleep(50 * time.Millisecond)
			c.close()
		}(stolen)
	}

	k.mu.Lock()
	ack := ackMsg{SID: k.meta.SID, Name: k.meta.Name, Proto: keeperProto,
		KeeperPID: k.meta.KeeperPID, ChildPID: k.meta.ChildPID,
		Cols: k.meta.Cols, Rows: k.meta.Rows}
	k.mu.Unlock()
	ackPayload, _ := marshalFrame(ack)
	c.enqueue(frameHelloAck, ackPayload)
	if isLocal {
		// Rendered repaint (see buildLocalReplay); still under
		// ringMu so no live Output can overtake it. A failed
		// enqueue means the client is wedged: drop the attach
		// (fanout policy) rather than leave a hole mid-repaint.
		for _, chunk := range k.buildLocalReplay(hello.Cols, hello.Rows) {
			if !c.enqueue(frameOutput, chunk) {
				c.close()
				break
			}
		}
	}

	k.mu.Lock()
	k.conns[c] = struct{}{}
	registered = true
	k.pending.Add(-1)
	childExited := k.childExited
	exitCodeVal := k.exitCodeVal
	k.mu.Unlock()

	if isLocal {
		k.ringMu.Unlock()
		k.applyControllerResize(c, hello.Cols, hello.Rows)
		k.writeMeta(true) // attach transitions are rare: never throttle
		// Always nudge the child to redraw at the attaching
		// terminal's size: the rendered replay carries
		// screen+scrollback state but not the child's dynamic
		// modes (mouse reporting, bracketed paste, cursor
		// visibility), which a redraw re-emits.
		k.mu.Lock()
		verified := k.meta.ChildPID > 1 && k.meta.ChildStarted != 0 && pidStartToken(k.meta.ChildPID) == k.meta.ChildStarted && !k.childExited
		childPID := k.meta.ChildPID
		k.mu.Unlock()
		if verified {
			killGroup(childPID, syscall.SIGWINCH)
		}
	}
	if childExited {
		payload, _ := marshalFrame(exitedMsg{Code: exitCodeVal})
		c.enqueue(frameExited, payload)
		go func() {
			time.Sleep(300 * time.Millisecond)
			c.close()
		}()
	}

	defer func() {
		k.mu.Lock()
		delete(k.conns, c)
		if k.controller == c {
			k.controller = nil
			k.meta.Attached = 0
			k.mu.Unlock()
			k.writeMeta(true)
		} else {
			k.mu.Unlock()
		}
		c.close()
	}()

	for {
		typ, payload, err := readFrame(conn)
		if err != nil {
			return
		}
		switch typ {
		case frameInput:
			k.handleInput(c, payload)
		case framePaste:
			k.handlePaste(c, payload)
		case frameKey:
			k.handleKey(c, payload)
		case frameResize:
			var rm resizeMsg
			if err := json.Unmarshal(payload, &rm); err == nil && c.role == "local" {
				k.applyControllerResize(c, rm.Cols, rm.Rows)
			}
		case framePing:
			c.enqueue(framePong, nil)
		case frameSnapshotReq:
			k.handleSnapshotReq(c, payload)
		case frameMetaReq:
			k.handleMetaReq(c)
		case frameStop:
			if c.role == "control" {
				k.initiateStop()
			} else {
				em, _ := marshalFrame(errorMsg{Msg: "stop requires control role"})
				c.enqueue(frameError, em)
			}
		default:
			em, _ := marshalFrame(errorMsg{Msg: "unknown frame"})
			c.enqueue(frameError, em)
		}
	}
}

func (k *keeper) handleInput(c *kconn, payload []byte) {
	if len(payload) > maxInputBytes {
		em, _ := marshalFrame(errorMsg{Msg: "input too large", Fatal: true})
		c.enqueue(frameError, em)
		c.close()
		return
	}
	// Check-and-enqueue is atomic under inputMu, so frames from
	// the local controller and remote clients serialize on the PTY
	// queue and cannot interleave mid-write. Every input gets
	// exactly one InputAck.
	k.inputMu.Lock()
	k.mu.Lock()
	isController := k.controller == c
	k.mu.Unlock()
	status := byte(inputAckRefusedRole)
	switch c.role {
	case "local":
		if isController {
			if k.enqueueInputLocked(payload) {
				status = inputAckAccepted
			} else {
				status = inputAckRefusedFull
			}
		}
	case "remote":
		// Shared input: accepted alongside a local controller.
		// Concurrent typing from both sides can still interleave
		// at frame granularity; that is the caller's choice.
		if k.enqueueInputLocked(payload) {
			status = inputAckAccepted
		} else {
			status = inputAckRefusedFull
		}
	}
	k.inputMu.Unlock()
	c.enqueue(frameInputAck, []byte{status})
}

// handlePaste atomically wraps bracketed paste: the emulator mode is
// read and the frame enqueued under vtMu+inputMu, so the mode cannot
// flip between check and delivery. Ownership follows handleInput.
func (k *keeper) handlePaste(c *kconn, payload []byte) {
	if len(payload) > maxInputBytes {
		em, _ := marshalFrame(errorMsg{Msg: "paste too large", Fatal: true})
		c.enqueue(frameError, em)
		c.close()
		return
	}
	k.vtMu.Lock()
	bracketed := k.vt.BracketedPaste()
	k.inputMu.Lock()
	k.mu.Lock()
	isController := k.controller == c
	k.mu.Unlock()
	status := byte(inputAckRefusedRole)
	var data []byte
	switch c.role {
	case "local":
		if isController {
			data = payload
			status = inputAckAccepted
		}
	case "remote":
		// Shared input: accepted alongside a local controller
		// (see handleInput).
		data = payload
		status = inputAckAccepted
	}
	var item *inputItem
	if status == inputAckAccepted {
		// Defense in depth, keeper is the last line: the wrap
		// below must never be broken out of by marker bytes in
		// the payload itself, and a genuinely multiline paste
		// must not be delivered raw when the child turned
		// bracketed-paste mode off after the caller's snapshot
		// check (that would submit it line by line). For REMOTE
		// callers ANY CR/LF is refused while bracketed mode is
		// off — including a single trailing LF: allowing it
		// here would let a mode flip between the server's check
		// and this enqueue submit a line the remote UI reported
		// as not submitted (H15). The local controller keeps
		// the paste+submit trailing-newline convenience.
		switch {
		case bytes.Contains(payload, pasteStartMarker) || bytes.Contains(payload, pasteEndMarker):
			status = inputAckRefusedPaste
		case !bracketed && c.role == "remote" && bytes.ContainsAny(payload, "\n\r"):
			status = inputAckRefusedMode
		case !bracketed && c.role != "remote" && isMultilinePaste(payload):
			status = inputAckRefusedMode
		default:
			if bracketed {
				wrapped := make([]byte, 0, len(data)+12)
				wrapped = append(wrapped, []byte("\x1b[200~")...)
				wrapped = append(wrapped, data...)
				wrapped = append(wrapped, []byte("\x1b[201~")...)
				data = wrapped
			}
			var ok bool
			item, ok = k.enqueueTrackedLocked(data, make(chan bool, 1), bracketed)
			if !ok {
				status = inputAckRefusedFull
			}
		}
	}
	k.inputMu.Unlock()
	k.vtMu.Unlock()
	// M07: Accepted means the bytes reached the PTY master, not
	// merely the queue. Timeout cancels the still-queued item
	// so it cannot execute late under a changed authorization.
	if item != nil && status == inputAckAccepted {
		if !awaitInputWrite(c, item) {
			status = inputAckWriteFailed
		}
	}
	c.enqueue(frameInputAck, []byte{status})
}

// handleKey delivers one whitelisted key. The application-cursor
// mode is read under vtMu+inputMu at delivery time, so the byte
// sequence can never be chosen from a stale mode snapshot (the
// old metaCall-then-input pair raced mode toggles).
func (k *keeper) handleKey(c *kconn, payload []byte) {
	key := string(payload)
	if !ValidKey(key) {
		em, _ := marshalFrame(errorMsg{Msg: "invalid key", Fatal: true})
		c.enqueue(frameError, em)
		c.close()
		return
	}
	k.vtMu.Lock()
	appCursor := k.vt.AppCursorKeys()
	k.inputMu.Lock()
	k.mu.Lock()
	isController := k.controller == c
	k.mu.Unlock()
	status := byte(inputAckRefusedRole)
	switch c.role {
	case "local":
		if isController {
			status = inputAckAccepted
		}
	case "remote":
		// Shared input: accepted alongside a local controller
		// (see handleInput).
		status = inputAckAccepted
	}
	var item *inputItem
	if status == inputAckAccepted {
		data, ok := keyBytes(key, appCursor)
		if !ok {
			status = inputAckRefusedRole
		} else {
			var enq bool
			item, enq = k.enqueueTrackedLocked(data, make(chan bool, 1))
			if !enq {
				status = inputAckRefusedFull
			}
		}
	}
	k.inputMu.Unlock()
	k.vtMu.Unlock()
	if item != nil && status == inputAckAccepted {
		if !awaitInputWrite(c, item) {
			status = inputAckWriteFailed
		}
	}
	c.enqueue(frameInputAck, []byte{status})
}

// isMultilinePaste reports whether payload would submit more than
// one line when delivered raw: a newline anywhere except a single
// trailing one (the paste+submit shape).
func isMultilinePaste(payload []byte) bool {
	if n := len(payload); n > 0 && payload[n-1] == '\n' {
		payload = payload[:n-1]
	}
	return bytes.ContainsAny(payload, "\n\r")
}

func (k *keeper) handleSnapshotReq(c *kconn, payload []byte) {
	var req snapshotReqMsg
	if err := json.Unmarshal(payload, &req); err != nil {
		em, _ := marshalFrame(errorMsg{Msg: "invalid snapshot request"})
		c.enqueue(frameError, em)
		return
	}
	maxLines := req.MaxLines
	if maxLines < 1 {
		maxLines = 2000
	}
	if maxLines > 10000 {
		maxLines = 10000
	}
	maxBytes := req.MaxBytes
	// Accept up to the server's capture ceiling (maxCaptureBytes
	// = maxFrameBytes): the fit loop below shrinks the render
	// budget until the JSON-encoded frame fits, so a larger
	// request can never overrun the frame cap — it used to be
	// clamped to 256 KiB here, silently nullifying any larger
	// server configuration.
	if maxBytes < (4<<10) || maxBytes > (1<<20) {
		maxBytes = 256 << 10
	}
	// Fit the JSON-encoded frame under the IPC payload limit:
	// escaping can inflate ESC-dense text several-fold past the
	// raw byte budget, and an oversized frame drops the conn.
	// Shrink the render budget until it fits, marking truncated.
	k.vtMu.Lock()
	defer k.vtMu.Unlock()
	cols, rows := k.vt.Size()
	bracketed := k.vt.BracketedPaste()
	var resp []byte
	for _, budget := range []int{maxBytes, 512 << 10, 256 << 10, 128 << 10, 64 << 10, 32 << 10, 16 << 10} {
		if budget > maxBytes {
			continue
		}
		text, truncated := k.vt.Snapshot(maxLines, budget)
		if budget < maxBytes {
			truncated = true
		}
		payload, _ := marshalFrame(snapshotMsg{Text: text, Width: cols, Height: rows, BracketedPaste: bracketed, Truncated: truncated})
		resp = payload
		if len(payload) <= maxFrameBytes-(4<<10) {
			break
		}
	}
	c.enqueue(frameSnapshot, resp)
}

func (k *keeper) handleMetaReq(c *kconn) {
	k.vtMu.Lock()
	resp := metaRespMsg{
		BracketedPaste: k.vt.BracketedPaste(),
		AppCursorKeys:  k.vt.AppCursorKeys(),
		InAltScreen:    k.vt.InAltScreen(),
	}
	resp.Cols, resp.Rows = k.vt.Size()
	k.vtMu.Unlock()
	k.mu.Lock()
	resp.AttachedLocal = k.controller != nil
	resp.ChildPID = k.meta.ChildPID
	for c := range k.conns {
		if c.role == "remote" {
			resp.AttachedRemote++
		}
	}
	k.mu.Unlock()
	resp.OutputSeq = k.outputSeq.Load()
	payload, _ := marshalFrame(resp)
	c.enqueue(frameMeta, payload)
}

// applyControllerResize applies dimensions only if c is still the
// input controller (nil = unconditional, used right after a local
// hello registers c as controller).
func (k *keeper) applyControllerResize(c *kconn, cols, rows int) {
	k.resizeMu.Lock()
	defer k.resizeMu.Unlock()
	k.applyResizeLocked(c, cols, rows)
}

func (k *keeper) applyResizeLocked(c *kconn, cols, rows int) {
	if cols < 1 || rows < 1 {
		return
	}
	cols, rows = clampSize(cols, rows)
	k.mu.Lock()
	if c != nil && k.controller != c {
		k.mu.Unlock()
		return
	}
	same := k.meta.Cols == cols && k.meta.Rows == rows
	k.mu.Unlock()
	if same {
		return
	}
	if err := k.pty.resize(cols, rows); err != nil {
		return
	}
	k.vtMu.Lock()
	k.vt.Resize(cols, rows)
	k.vtMu.Unlock()
	k.mu.Lock()
	k.meta.Cols, k.meta.Rows = cols, rows
	k.mu.Unlock()
	k.writeMeta(false)
}

func (k *keeper) writeMeta(force bool) { _ = k.writeMetaErr(force) }

// writeMetaErr persists session metadata atomically. The initial
// startup write must surface errors (see startKeeperProcess);
// throttled/periodic writes stay fire-and-forget via writeMeta.
func (k *keeper) writeMetaErr(force bool) error {
	k.metaMu.Lock()
	defer k.metaMu.Unlock()
	if k.metaClosed {
		return nil
	}
	now := time.Now()
	if !force && now.Sub(k.metaLastWrite) < time.Second {
		// Throttled: schedule one trailing write at window expiry
		// (coalesced) so the final resize is never lost.
		if k.metaTimer == nil {
			k.metaTimer = time.AfterFunc(time.Second-now.Sub(k.metaLastWrite), func() {
				k.metaMu.Lock()
				k.metaTimer = nil
				k.metaMu.Unlock()
				k.writeMeta(true)
			})
		}
		return nil
	}
	if k.metaTimer != nil {
		k.metaTimer.Stop()
		k.metaTimer = nil
	}
	k.mu.Lock()
	meta := k.meta
	k.mu.Unlock()
	data, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	// Unique temp file (O_EXCL, 0600): a fixed-name temp in the
	// session dir could be pre-planted as a symlink to a foreign
	// file that rename would then replace.
	f, err := os.CreateTemp(k.dir, ".meta-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Sync()
	f.Close()
	if err := os.Rename(tmp, filepath.Join(k.dir, metaFileName())); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	k.metaLastWrite = now
	return nil
}

// removeOwnSessionDir recursively removes dir only when it is
// still the exact directory this process created: SID-named,
// non-symlink, and matching the dev+inode captured at creation
// (closure M02 — a replacement directory at the same path must
// never be removed). Zero identity fails closed.
func removeOwnSessionDir(dir, sid string, dev, ino uint64) {
	if sid == "" || filepath.Base(dir) != sid || !keeperSIDRe.MatchString(sid) {
		return
	}
	if dev == 0 && ino == 0 {
		return
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != dev || st.Ino != ino {
		return
	}
	_ = os.RemoveAll(dir)
}

// dirFileID returns the dev+inode identity of a path (Lstat).
func dirFileID(path string) (uint64, uint64, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(st.Dev), st.Ino, true
}

// ---- launcher (rc run side) ----

// startKeeper creates a session directory, hands the launch config to
// a detached keeper process and waits until it answers IPC. On any
// failure only the exact keeper process just started (and its fresh
// session dir) are cleaned up.
// testKeeperSpawnHook, when non-nil (set only by TestMain in test
// builds), observes each successful keeper spawn so tests can
// own every keeper they spawned — including in-process cmdRun
// spawns that bypass the test helpers (delta5 D5-12). Always nil
// in production binaries.
var testKeeperSpawnHook func(discoveredSession)

func startKeeper(rcBin, runDir, name, command string, args []string, cwd string, env []string, cols, rows int) (discoveredSession, error) {
	if err := ensurePrivateDir(runDir); err != nil {
		return discoveredSession{}, err
	}
	envData, err := encodeEnv(env)
	if err != nil {
		return discoveredSession{}, err
	}
	var dir, sid string
	lc := launchConfig{Name: name, Command: command, Args: args, Cwd: cwd,
		Env: string(envData), Cols: cols, Rows: rows, Proto: keeperProto}
	for attempt := 0; attempt < 3; attempt++ {
		sid, err = newSessionID()
		if err != nil {
			return discoveredSession{}, err
		}
		dir = filepath.Join(runDir, sid)
		if err := os.Mkdir(dir, 0o700); err == nil {
			break
		} else if !os.IsExist(err) {
			return discoveredSession{}, err
		}
		dir = ""
	}
	if dir == "" {
		return discoveredSession{}, errors.New("could not allocate session id")
	}
	lc.SID = sid
	dirDev, dirIno, _ := dirFileID(dir)
	cleanupDir := func() { removeOwnSessionDir(dir, sid, dirDev, dirIno) }
	launchPath := filepath.Join(dir, launchFileName())
	f, err := os.OpenFile(launchPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		cleanupDir()
		return discoveredSession{}, err
	}
	data, _ := json.Marshal(lc)
	if _, err := f.Write(data); err != nil {
		f.Close()
		cleanupDir()
		return discoveredSession{}, err
	}
	_ = f.Chmod(0o600)
	_ = f.Sync()
	if err := f.Close(); err != nil {
		cleanupDir()
		return discoveredSession{}, err
	}
	sockPath := filepath.Join(dir, socketFileName())
	if !socketPathValid(sockPath) {
		cleanupDir()
		return discoveredSession{}, fmt.Errorf("socket path too long (%d bytes); RC_HOME must be shorter", len(sockPath))
	}
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		cleanupDir()
		return discoveredSession{}, err
	}
	defer devnull.Close()
	cmd := exec.Command(rcBin, "__keep", dir)
	cmd.Stdin = devnull
	cmd.Stdout = devnull
	cmd.Stderr = devnull
	cmd.Env = keeperProcessEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		cleanupDir()
		return discoveredSession{}, fmt.Errorf("start keeper: %w", err)
	}
	procDone := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(procDone)
	}()
	fail := func(err error) (discoveredSession, error) {
		// Verify identity BEFORE killing the keeper (verification
		// needs the live pid), then kill only exact processes.
		meta, metaOK := readVerifiedMeta(dir, sid)
		_ = cmd.Process.Kill()
		<-procDone
		// Token 0 means identity unverifiable (child already gone
		// when recorded): never group-kill on a guess — PID reuse
		// could make an unrelated group the target. Killing the
		// keeper closes the PTY master and the child gets SIGHUP.
		if metaOK && meta.ChildPID > 1 && meta.ChildStarted != 0 &&
			pidStartToken(meta.ChildPID) == meta.ChildStarted {
			_ = syscall.Kill(-meta.ChildPID, syscall.SIGKILL)
		}
		cleanupDir()
		return discoveredSession{}, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-procDone:
			if msg, rerr := os.ReadFile(filepath.Join(dir, "err.txt")); rerr == nil && len(msg) > 0 {
				cleanupDir()
				return discoveredSession{}, fmt.Errorf("keeper failed: %s", strings.TrimSpace(string(msg)))
			}
			cleanupDir()
			return discoveredSession{}, errors.New("keeper exited during startup")
		default:
		}
		if ack, herr := controlPing(sockPath); herr == nil && ack.SID == sid {
			sess := discoveredSession{Dir: dir, SocketPath: sockPath}
			if meta, ok := readVerifiedMeta(dir, sid); ok {
				if ack.KeeperPID != meta.KeeperPID {
					time.Sleep(25 * time.Millisecond)
					continue // identity mismatch: keep polling bounded by deadline
				}
				sess.Meta = meta
			} else {
				sess.Meta = sessionMeta{SID: sid, Name: ack.Name, KeeperPID: ack.KeeperPID,
					KeeperStarted: pidStartToken(ack.KeeperPID), ChildPID: ack.ChildPID,
					Cols: ack.Cols, Rows: ack.Rows, Proto: ack.Proto, Created: time.Now().Unix()}
			}
			if testKeeperSpawnHook != nil {
				testKeeperSpawnHook(sess)
			}
			return sess, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fail(errors.New("keeper did not become ready within 5s"))
}

func keeperProcessEnv() []string {
	// Minimal keeper environment: the keeper needs no user env
	// (child env travels in the one-shot launch file), and not
	// inheriting the launcher's full environment avoids leaking
	// secrets into a long-lived process's /proc environ.
	out := []string{}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GOMEMLIMIT=") {
			out = append(out, kv)
			break
		}
	}
	if len(out) == 0 {
		// Soft heap ceiling: scrollback/ring caps bound the live
		// set well below this; the limit stops GC retention of churn.
		out = append(out, "GOMEMLIMIT=256MiB")
	}
	return out
}

// stopKeeper asks a keeper (control role) to stop its child gracefully.
// It never signals any PID directly.
func stopKeeper(socketPath string) error {
	conn, err := dialKeeper(socketPath, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := keeperHello(conn, "control", 0, 0); err != nil {
		return err
	}
	return writeFrame(conn, frameStop, nil)
}
