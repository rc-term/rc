package main

// Keeper IPC: length-prefixed binary frames over a per-session Unix
// socket, plus decentralized discovery (scan run dir, verify keeper
// PID + start token). See NATIVE.md sections 5-7.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"
	"time"
)

const (
	keeperProto       = 1
	keeperProtoMin    = 1
	keeperProtoMax    = 1
	maxFrameBytes     = 1 << 20
	maxInputBytes     = 128 << 10
	maxConnsPerKeeper = 32
)

const (
	frameHello       byte = 1
	frameInput       byte = 2
	frameResize      byte = 3
	framePing        byte = 4
	frameStop        byte = 5
	frameSnapshotReq byte = 6
	frameMetaReq     byte = 7
	framePaste       byte = 8
	frameKey         byte = 9 // whitelisted key name; keeper resolves cursor modes atomically
	frameHelloAck    byte = 16
	frameOutput      byte = 17
	frameSnapshot    byte = 18
	frameExited      byte = 19
	frameError       byte = 20
	framePong        byte = 21
	frameMeta        byte = 22
	frameInputAck    byte = 23
)

// InputAck status bytes.
const (
	inputAckAccepted = 0
	// RefusedOwned is no longer emitted by current keepers (remote
	// input is shared with a local controller); kept on the wire
	// because a pre-change keeper still running under proto 1 can
	// send it, and the backend maps it to errInputOwned.
	inputAckRefusedOwned = 1
	inputAckRefusedRole  = 2
	inputAckRefusedFull  = 3 // bounded input queue full; nothing dropped silently
	inputAckRefusedPaste = 4 // payload contains bracketed-paste markers
	inputAckRefusedMode  = 5 // multiline paste but bracketed-paste mode turned off
	// WriteFailed: the frame was admitted but the PTY write did
	// not complete (error, or cancelled on ack-wait timeout).
	// Delivery is uncertain — partial writes may have landed.
	inputAckWriteFailed = 6
)

var keeperSIDRe = regexp.MustCompile(`^[0-9a-f]{24}$`)

type helloMsg struct {
	Proto int    `json:"proto"`
	Role  string `json:"role"` // "local" | "remote" | "control"
	Cols  int    `json:"cols,omitempty"`
	Rows  int    `json:"rows,omitempty"`
}

type ackMsg struct {
	SID       string `json:"sid"`
	Name      string `json:"name"`
	Proto     int    `json:"proto"`
	KeeperPID int    `json:"keeper_pid"`
	ChildPID  int    `json:"child_pid"`
	Cols      int    `json:"cols"`
	Rows      int    `json:"rows"`
}

type resizeMsg struct {
	Cols int `json:"cols"`
	Rows int `json:"rows"`
}

type snapshotReqMsg struct {
	MaxLines int `json:"max_lines"`
	MaxBytes int `json:"max_bytes"`
}

type snapshotMsg struct {
	Text           string `json:"text"`
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	BracketedPaste bool   `json:"bracketed_paste"`
	Truncated      bool   `json:"truncated"`
}

type metaRespMsg struct {
	BracketedPaste bool   `json:"bracketed_paste"`
	AppCursorKeys  bool   `json:"app_cursor_keys"`
	InAltScreen    bool   `json:"in_alt_screen"`
	Cols           int    `json:"cols"`
	Rows           int    `json:"rows"`
	AttachedLocal  bool   `json:"attached_local"`
	AttachedRemote int    `json:"attached_remote"` // additive within proto 1; older keepers omit (0)
	ChildPID       int    `json:"child_pid"`
	OutputSeq      uint64 `json:"output_seq,omitempty"`
}

type exitedMsg struct {
	Code int `json:"code"`
}

type errorMsg struct {
	Msg   string `json:"msg"`
	Fatal bool   `json:"fatal"`
}

// errMsgTooManyConns is the keeper's capacity refusal. It is a
// transient capacity signal, NOT a protocol incompatibility, and
// keeperHello classifies it accordingly (single producer/consumer
// pair, matched on this constant's value via the typed wrapper).
const errMsgTooManyConns = "too many connections"

// sessionMeta is the keeper-written discovery record (meta.json).
// It never contains environment values or terminal content.
type sessionMeta struct {
	V             int    `json:"v"`
	SID           string `json:"sid"`
	Name          string `json:"name"`
	Command       string `json:"command"` // argv0 basename only
	Cwd           string `json:"cwd"`
	KeeperPID     int    `json:"keeper_pid"`
	KeeperStarted int64  `json:"keeper_started"`
	ChildPID      int    `json:"child_pid"`
	ChildStarted  int64  `json:"child_started,omitempty"`
	Created       int64  `json:"created"`
	Cols          int    `json:"cols"`
	Rows          int    `json:"rows"`
	Attached      int    `json:"attached"`
	Proto         int    `json:"proto"`
}

// launchConfig is the one-shot 0600 hand-off to a starting keeper.
// The keeper deletes it after reading.
type launchConfig struct {
	SID     string   `json:"sid"`
	Name    string   `json:"name"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
	Cwd     string   `json:"cwd"`
	Env     string   `json:"env"` // NUL-joined KEY=VALUE (encodeEnv)
	Cols    int      `json:"cols"`
	Rows    int      `json:"rows"`
	Proto   int      `json:"proto"`
}

func writeFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > maxFrameBytes {
		return errors.New("frame payload too large")
	}
	var hdr [5]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > maxFrameBytes {
		return 0, nil, errors.New("frame too large")
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return hdr[0], payload, nil
}

func marshalFrame(v any) ([]byte, error) { return json.Marshal(v) }

func newSessionID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func socketFileName() string { return "s" }
func metaFileName() string   { return "meta.json" }
func launchFileName() string { return "launch.json" }

func socketPathValid(path string) bool { return len(path) < 100 }

// ---- discovery ----

type discoveredSession struct {
	Meta       sessionMeta
	Dir        string
	SocketPath string
}

var (
	errSessionNotFound    = errors.New("session not found")
	errAmbiguousSession   = errors.New("session selector is ambiguous")
	errKeeperIncompatible = errors.New("incompatible keeper protocol")
	errInputOwned         = errors.New("local terminal attached; remote input refused")
)

// discoverSessions scans runDir and returns only live sessions whose
// keeper PID start-token still matches (PID-reuse safe). Stale or
// malformed entries are skipped, never acted on.
func discoverSessions(runDir string) []discoveredSession {
	out, _ := discoverSessionsCore(runDir, false)
	return out
}

// discoverSessionsStrict is discoverSessions for destructive
// preflights (uninstall --purge): a missing runDir means zero
// sessions, but any unreadable entry or invalid SID metadata is
// an error — purge must fail closed rather than treat
// undiscovered keepers as absent.
func discoverSessionsStrict(runDir string) ([]discoveredSession, error) {
	return discoverSessionsCore(runDir, true)
}

func discoverSessionsCore(runDir string, strict bool) ([]discoveredSession, error) {
	entries, err := os.ReadDir(runDir)
	if err != nil {
		if strict && !os.IsNotExist(err) {
			return nil, fmt.Errorf("read run dir: %w", err)
		}
		return nil, nil
	}
	var out []discoveredSession
	for _, e := range entries {
		name := e.Name()
		if !keeperSIDRe.MatchString(name) {
			continue
		}
		dir := filepath.Join(runDir, name)
		meta, ok := readVerifiedMeta(dir, name)
		if !ok {
			// Closure H14: a briefly-invalid entry during keeper
			// startup/cleanup (e.g. PID token not yet visible to
			// ps) must not abort strict discovery. Retry once
			// after a short pause; only a persistently invalid
			// entry fails strict mode.
			time.Sleep(120 * time.Millisecond)
			meta, ok = readVerifiedMeta(dir, name)
		}
		if !ok {
			if strict {
				return nil, fmt.Errorf("invalid or unverifiable session entry %s", name)
			}
			continue
		}
		out = append(out, discoveredSession{
			Meta: meta, Dir: dir,
			SocketPath: filepath.Join(dir, socketFileName()),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta.Name < out[j].Meta.Name })
	return out, nil
}

func readVerifiedMeta(dir, sid string) (sessionMeta, bool) {
	dinfo, err := os.Lstat(dir)
	if err != nil || !dinfo.IsDir() || dinfo.Mode()&os.ModeSymlink != 0 {
		return sessionMeta{}, false
	}
	if uid, ok := fileOwnerUID(dinfo); !ok || int(uid) != os.Geteuid() {
		return sessionMeta{}, false
	}
	if dinfo.Mode().Perm()&0o077 != 0 {
		return sessionMeta{}, false
	}
	mpath := filepath.Join(dir, metaFileName())
	minfo, err := os.Lstat(mpath)
	if err != nil || !minfo.Mode().IsRegular() || minfo.Mode()&os.ModeSymlink != 0 {
		return sessionMeta{}, false
	}
	if uid, ok := fileOwnerUID(minfo); !ok || int(uid) != os.Geteuid() {
		return sessionMeta{}, false
	}
	if minfo.Mode().Perm()&0o077 != 0 {
		return sessionMeta{}, false
	}
	if minfo.Size() > 64<<10 {
		return sessionMeta{}, false
	}
	data, err := os.ReadFile(mpath)
	if err != nil {
		return sessionMeta{}, false
	}
	var meta sessionMeta
	if err := json.Unmarshal(data, &meta); err != nil {
		return sessionMeta{}, false
	}
	if meta.SID != sid || meta.KeeperPID <= 0 || meta.Name == "" {
		return sessionMeta{}, false
	}
	// PID-reuse guard: keeper start token must exist and still match.
	// Token 0 is never accepted (fail closed): a keeper that cannot
	// establish its token refuses to start (see startKeeperProcess).
	if meta.KeeperStarted == 0 || pidStartToken(meta.KeeperPID) != meta.KeeperStarted {
		return sessionMeta{}, false
	}
	return meta, true
}

// pidStartTokenRetry polls pidStartToken briefly (a just-forked
// process can be momentarily invisible to ps). Returns 0 on failure.
func pidStartTokenRetry(pid int) int64 {
	for i := 0; i < 10; i++ {
		if tok := pidStartToken(pid); tok != 0 {
			return tok
		}
		if !pidAlive(pid) {
			return 0
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 0
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

// resolveSelector maps a user selector (name, session id or prefix,
// child/keeper PID) to exactly one live session.
// resolveSelector adapts discovered sessions to the shared backend
// selector resolution (exact name, exact/prefix id, managed PID)
// so CLI and backend paths cannot drift apart.
func resolveSelector(sessions []discoveredSession, sel string) (discoveredSession, error) {
	converted := make([]backendSession, 0, len(sessions))
	for _, s := range sessions {
		converted = append(converted, keeperToBackend(s))
	}
	match, err := resolveBackendSelector(converted, sel)
	if err != nil {
		return discoveredSession{}, err
	}
	for _, s := range sessions {
		if s.Meta.SID == match.ID {
			return s, nil
		}
	}
	return discoveredSession{}, errSessionNotFound
}

func parseDecimalPID(s string) (int, error) {
	if s == "" || len(s) > 8 {
		return 0, errors.New("not a pid")
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errors.New("not a pid")
		}
		n = n*10 + int(c-'0')
	}
	if n <= 1 {
		return 0, errors.New("not a pid")
	}
	return n, nil
}

// ---- client helpers (launcher, local client, server backend) ----

func dialKeeper(socketPath string, timeout time.Duration) (net.Conn, error) {
	if !socketPathValid(socketPath) {
		return nil, fmt.Errorf("keeper socket path too long (%d bytes): %s", len(socketPath), socketPath)
	}
	return net.DialTimeout("unix", socketPath, timeout)
}

// keeperHello performs the hello handshake and returns the ack.
// A fatal keeper Error frame becomes errKeeperIncompatible (proto
// mismatch) or a descriptive error; the keeper is never harmed.
func keeperHello(conn net.Conn, role string, cols, rows int) (ackMsg, error) {
	payload, err := marshalFrame(helloMsg{Proto: keeperProto, Role: role, Cols: cols, Rows: rows})
	if err != nil {
		return ackMsg{}, err
	}
	if err := writeFrame(conn, frameHello, payload); err != nil {
		return ackMsg{}, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	typ, payload, err := readFrame(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return ackMsg{}, err
	}
	if typ == frameError {
		var em errorMsg
		_ = json.Unmarshal(payload, &em)
		if em.Msg == errMsgTooManyConns {
			return ackMsg{}, fmt.Errorf("%w: %s", errBackendUnavailable, em.Msg)
		}
		if em.Fatal {
			return ackMsg{}, fmt.Errorf("%w: %s", errKeeperIncompatible, em.Msg)
		}
		return ackMsg{}, errors.New(em.Msg)
	}
	if typ != frameHelloAck {
		return ackMsg{}, fmt.Errorf("unexpected hello reply frame %d", typ)
	}
	var ack ackMsg
	if err := json.Unmarshal(payload, &ack); err != nil {
		return ackMsg{}, err
	}
	if ack.Proto < keeperProtoMin || ack.Proto > keeperProtoMax {
		return ackMsg{}, fmt.Errorf("%w: keeper proto %d, rc supports %d-%d", errKeeperIncompatible, ack.Proto, keeperProtoMin, keeperProtoMax)
	}
	return ack, nil
}

// controlPing dials with the control role, pings, and returns the ack.
func controlPing(socketPath string) (ackMsg, error) {
	conn, err := dialKeeper(socketPath, 2*time.Second)
	if err != nil {
		return ackMsg{}, err
	}
	defer conn.Close()
	ack, err := keeperHello(conn, "control", 0, 0)
	if err != nil {
		return ackMsg{}, err
	}
	if err := writeFrame(conn, framePing, nil); err != nil {
		return ackMsg{}, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	for {
		typ, _, err := readFrame(conn)
		if err != nil {
			return ackMsg{}, err
		}
		// A keeper whose child already exited queues Exited right
		// after the ack; that still proves a live, responding keeper.
		if typ == framePong || typ == frameExited {
			return ack, nil
		}
		if typ == frameError {
			return ackMsg{}, errors.New("keeper ping refused")
		}
	}
}
