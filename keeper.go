package main

// Keeper: one detached OS process per session owning the PTY master,
// the child CLI, the VT emulator and the session IPC socket.
// See NATIVE.md sections 2, 5, 6.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type keeper struct {
	dir  string
	meta sessionMeta
	pty  *ptyPair
	cmd  *exec.Cmd
	vt   *VT

	mu         sync.Mutex
	conns      map[*kconn]struct{}
	controller *kconn // local attach owning input, or nil

	vtMu    sync.Mutex // serializes VT access (drain + snapshot/resize)
	inputMu sync.Mutex // serializes PTY master writes

	// Raw replay ring for late local attaches (bounded). Guarded by
	// ringMu; lock order is always ringMu before mu.
	ringMu      sync.Mutex
	ring        []byte
	childExited bool
	exitCodeVal int

	metaMu        sync.Mutex
	metaLastWrite time.Time

	listener  net.Listener
	stopOnce  sync.Once
	doneOnce  sync.Once
	exited    chan struct{}
	exitCode  int
	drainDone chan struct{}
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
			if err := writeFrame(c.conn, f.typ, f.payload); err != nil {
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
	k := &keeper{
		dir: dir, pty: pair, cmd: cmd, vt: NewVT(cols, rows),
		conns:    make(map[*kconn]struct{}),
		listener: ln, exited: make(chan struct{}), drainDone: make(chan struct{}),
	}
	k.meta = sessionMeta{
		V: 1, SID: sid, Name: lc.Name, Command: filepath.Base(lc.Command),
		Cwd: lc.Cwd, KeeperPID: os.Getpid(), KeeperStarted: pidStartToken(os.Getpid()),
		ChildPID: childPID, Created: time.Now().Unix(), Cols: cols, Rows: rows,
		Attached: 0, Proto: keeperProto,
	}
	k.writeMeta(true)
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

func filterKeeperEnv(env []string) []string {
	out := env[:0]
	// env slice is freshly decoded; in-place filter is safe.
	hasTerm := false
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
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

	waitCh := make(chan int, 1)
	go func() {
		err := k.cmd.Wait()
		waitCh <- exitCodeOf(k.cmd.ProcessState, err)
	}()

	code := <-waitCh
	// Broadcast exit now, then keep the listener + ring alive for a
	// short grace window so a launcher/attacher racing a fast-exiting
	// child still completes its handshake (ack + replay + Exited).
	k.mu.Lock()
	k.childExited = true
	k.exitCodeVal = code
	conns := make([]*kconn, 0, len(k.conns))
	for c := range k.conns {
		conns = append(conns, c)
	}
	k.mu.Unlock()
	payload, _ := marshalFrame(exitedMsg{Code: code})
	for _, c := range conns {
		c.enqueue(frameExited, payload)
	}
	select {
	case <-time.After(2 * time.Second):
	}
	k.shutdown(code)
	<-k.exited
	return code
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
		k.mu.Lock()
		full := len(k.conns) >= maxConnsPerKeeper
		k.mu.Unlock()
		if full {
			payload, _ := marshalFrame(errorMsg{Msg: "too many connections", Fatal: true})
			_ = writeFrame(conn, frameError, payload)
			conn.Close()
			continue
		}
		go k.handleConn(conn)
	}
}

func (k *keeper) drainLoop() {
	defer close(k.drainDone)
	buf := make([]byte, 8192)
	for {
		n, err := k.pty.master.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			k.vtMu.Lock()
			k.vt.Write(chunk)
			var responses [][]byte
			k.mu.Lock()
			hasController := k.controller != nil
			k.mu.Unlock()
			if !hasController {
				responses = k.vt.TakeResponses()
			} else {
				k.vt.TakeResponses() // local terminal answers; discard
			}
			k.vtMu.Unlock()
			for _, r := range responses {
				k.writePTY(r)
			}
			k.fanoutOutput(chunk)
		}
		if err != nil {
			return
		}
	}
}

const keeperRingCap = 256 << 10

func (k *keeper) fanoutOutput(chunk []byte) {
	k.ringMu.Lock()
	k.ring = append(k.ring, chunk...)
	if len(k.ring) > keeperRingCap {
		k.ring = append([]byte{}, k.ring[len(k.ring)-keeperRingCap:]...)
	}
	k.mu.Lock()
	targets := make([]*kconn, 0, len(k.conns))
	for c := range k.conns {
		if c.role == "local" {
			targets = append(targets, c)
		}
	}
	k.mu.Unlock()
	for _, c := range targets {
		if !c.enqueue(frameOutput, chunk) {
			c.close() // slow local client: drop it, never block the PTY
		}
	}
	k.ringMu.Unlock()
}

func (k *keeper) writePTY(data []byte) {
	if len(data) == 0 {
		return
	}
	k.inputMu.Lock()
	defer k.inputMu.Unlock()
	for len(data) > 0 {
		n, err := k.pty.master.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return
		}
	}
}

func (k *keeper) initiateStop() {
	k.stopOnce.Do(func() {
		go k.escalateStop()
	})
}

func (k *keeper) escalateStop() {
	pid := k.meta.ChildPID
	if pid <= 1 {
		return
	}
	killGroup(pid, syscall.SIGHUP)
	if waitExited(k.exited, 3*time.Second) {
		return
	}
	killGroup(pid, syscall.SIGTERM)
	if waitExited(k.exited, 2*time.Second) {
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

func (k *keeper) shutdown(code int) {
	k.doneOnce.Do(func() {
		k.exitCode = code
		k.listener.Close()
		payload, _ := marshalFrame(exitedMsg{Code: code})
		k.mu.Lock()
		conns := make([]*kconn, 0, len(k.conns))
		for c := range k.conns {
			conns = append(conns, c)
		}
		k.mu.Unlock()
		for _, c := range conns {
			c.enqueue(frameExited, payload)
		}
		// Brief grace for the Exited frame to flush, then drain the
		// master tail before closing it (closing discards buffers).
		time.Sleep(150 * time.Millisecond)
		k.pty.master.Close()
		select {
		case <-k.drainDone:
		case <-time.After(time.Second):
		}
		for _, c := range conns {
			c.close()
		}
		_ = os.Remove(filepath.Join(k.dir, socketFileName()))
		close(k.exited)
		_ = os.RemoveAll(k.dir)
	})
}

func (k *keeper) handleConn(conn net.Conn) {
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
	if isLocal {
		// Hold ringMu across register+replay so the replay snapshot
		// and the live fanout stream cannot interleave or duplicate.
		// Released explicitly after the replay enqueue below (never
		// deferred: fanout needs it for the conn's whole lifetime).
		k.ringMu.Lock()
	}

	k.mu.Lock()
	k.conns[c] = struct{}{}
	var stolen *kconn
	if isLocal {
		if k.controller != nil && k.controller != c {
			stolen = k.controller
		}
		k.controller = c
		k.meta.Attached = 1
	}
	childExited := k.childExited
	exitCodeVal := k.exitCodeVal
	k.mu.Unlock()
	if stolen != nil {
		em, _ := marshalFrame(errorMsg{Msg: "replaced by another local attach", Fatal: true})
		stolen.enqueue(frameError, em)
		defer stolen.close()
	}
	if isLocal {
		k.applyResize(hello.Cols, hello.Rows)
		k.writeMeta(true) // attach transitions are rare: never throttle
	}
	go c.writer()

	k.mu.Lock()
	ack := ackMsg{SID: k.meta.SID, Name: k.meta.Name, Proto: keeperProto,
		KeeperPID: k.meta.KeeperPID, ChildPID: k.meta.ChildPID,
		Cols: k.meta.Cols, Rows: k.meta.Rows}
	k.mu.Unlock()
	ackPayload, _ := marshalFrame(ack)
	c.enqueue(frameHelloAck, ackPayload)
	if isLocal && len(k.ring) > 0 {
		replay := append([]byte{}, k.ring...)
		c.enqueue(frameOutput, replay)
	}
	if childExited {
		payload, _ := marshalFrame(exitedMsg{Code: exitCodeVal})
		c.enqueue(frameExited, payload)
		go func() {
			time.Sleep(300 * time.Millisecond)
			c.close()
		}()
	}
	if isLocal {
		k.ringMu.Unlock()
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
		case frameResize:
			var rm resizeMsg
			if err := json.Unmarshal(payload, &rm); err == nil {
				k.mu.Lock()
				isController := k.controller == c
				k.mu.Unlock()
				if c.role == "local" && isController {
					k.applyResize(rm.Cols, rm.Rows)
				}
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
	k.mu.Lock()
	isController := k.controller == c
	hasController := k.controller != nil
	k.mu.Unlock()
	switch c.role {
	case "local":
		if isController {
			k.writePTY(payload)
		}
	case "remote":
		if hasController {
			em, _ := marshalFrame(errorMsg{Msg: errInputOwned.Error()})
			c.enqueue(frameError, em)
			return
		}
		k.writePTY(payload)
	case "control":
		em, _ := marshalFrame(errorMsg{Msg: "control role cannot send input"})
		c.enqueue(frameError, em)
	}
}

func (k *keeper) handleSnapshotReq(c *kconn, payload []byte) {
	var req snapshotReqMsg
	if err := json.Unmarshal(payload, &req); err != nil {
		em, _ := marshalFrame(errorMsg{Msg: "invalid snapshot request"})
		c.enqueue(frameError, em)
		return
	}
	maxLines := req.MaxLines
	if maxLines < 1 || maxLines > 10000 {
		maxLines = 2000
	}
	maxBytes := req.MaxBytes
	if maxBytes < (4<<10) || maxBytes > (1<<20) {
		maxBytes = 256 << 10
	}
	k.vtMu.Lock()
	text, truncated := k.vt.Snapshot(maxLines, maxBytes)
	cols, rows := k.vt.Size()
	bracketed := k.vt.BracketedPaste()
	k.vtMu.Unlock()
	resp, _ := marshalFrame(snapshotMsg{Text: text, Width: cols, Height: rows, BracketedPaste: bracketed, Truncated: truncated})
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
	k.mu.Unlock()
	payload, _ := marshalFrame(resp)
	c.enqueue(frameMeta, payload)
}

func (k *keeper) applyResize(cols, rows int) {
	if cols < 1 || rows < 1 {
		return
	}
	cols, rows = clampSize(cols, rows)
	k.mu.Lock()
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

func (k *keeper) writeMeta(force bool) {
	k.metaMu.Lock()
	defer k.metaMu.Unlock()
	now := time.Now()
	if !force && now.Sub(k.metaLastWrite) < time.Second {
		return
	}
	k.mu.Lock()
	meta := k.meta
	k.mu.Unlock()
	data, err := json.Marshal(meta)
	if err != nil {
		return
	}
	tmp := filepath.Join(k.dir, ".meta.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return
	}
	_ = f.Chmod(0o600)
	_ = f.Sync()
	f.Close()
	if err := os.Rename(tmp, filepath.Join(k.dir, metaFileName())); err == nil {
		k.metaLastWrite = now
	}
}

// ---- launcher (rc run side) ----

// startKeeper creates a session directory, hands the launch config to
// a detached keeper process and waits until it answers IPC. On any
// failure only the exact keeper process just started (and its fresh
// session dir) are cleaned up.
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
		dir = filepath.Join(runDir, keeperDirName(sid))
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
	cleanupDir := func() { _ = os.RemoveAll(dir) }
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
		// Kill only the exact process we just started.
		_ = cmd.Process.Kill()
		<-procDone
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
				sess.Meta = meta
			} else {
				sess.Meta = sessionMeta{SID: sid, Name: ack.Name, KeeperPID: ack.KeeperPID,
					KeeperStarted: pidStartToken(ack.KeeperPID), ChildPID: ack.ChildPID,
					Cols: ack.Cols, Rows: ack.Rows, Proto: ack.Proto, Created: time.Now().Unix()}
			}
			return sess, nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fail(errors.New("keeper did not become ready within 5s"))
}

func keeperProcessEnv() []string {
	env := os.Environ()
	out := env[:0]
	hasMemLimit := false
	for _, kv := range env {
		key, _, _ := strings.Cut(kv, "=")
		if key == "TMUX" || key == "TMUX_PANE" || key == "TMUX_TMPDIR" {
			continue
		}
		if key == "GOMEMLIMIT" {
			hasMemLimit = true
		}
		out = append(out, kv)
	}
	if !hasMemLimit {
		// Soft heap ceiling for the long-lived keeper process only:
		// scrollback/ring caps bound the live set well below this;
		// the limit just stops GC retention from hoarding churn.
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
