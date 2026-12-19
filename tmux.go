package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	defaultTmuxTimeout = 5 * time.Second
	maxTmuxStderr      = 4 << 10
	maxTmuxStdout      = 64 << 10
)

var (
	sessionIDRe = regexp.MustCompile(`^\$[0-9]+$`)
	paneIDRe    = regexp.MustCompile(`^%[0-9]+$`)
	bufferSeq   atomic.Uint64
)

var (
	errNotFound          = errors.New("tmux target not found")
	errInvalidID         = errors.New("invalid tmux id")
	errInvalidKey        = errors.New("invalid key")
	errCopyModeSelection = errors.New("tmux copy mode with active selection")
)

// Tmux is a thin, argv-only wrapper around the tmux binary. It never invokes a
// shell and never changes session lifecycle or window dimensions.
type Tmux struct {
	Bin      string
	Env      []string // nil inherits the process environment
	Timeout  time.Duration
	DebugLog func(string)
}

type SessionMeta struct {
	SessionID      string
	Name           string
	PaneID         string
	Width          int
	Height         int
	BracketedPaste bool
	Created        int64
	ServerPID      int
}

type RawSession struct {
	ID             string
	Name           string
	Attached       int
	Windows        int
	Created        int64
	ServerPID      int
	Width          int
	Height         int
	CurrentCommand string
}

type tmuxError struct {
	stderr string
	err    error
}

func (e *tmuxError) Error() string {
	msg := strings.TrimSpace(e.stderr)
	if msg == "" {
		return "tmux: " + e.err.Error()
	}
	return "tmux: " + msg
}

func (e *tmuxError) Unwrap() error { return e.err }

func (t *Tmux) timeout() time.Duration {
	if t.Timeout <= 0 {
		return defaultTmuxTimeout
	}
	return t.Timeout
}

func classifyTmuxError(err error, stderr string) error {
	if err == nil {
		return nil
	}
	low := strings.ToLower(stderr)
	notFoundMarkers := []string{
		"no server running",
		"no sessions",
		"error connecting to",
		"can't find session",
		"session not found",
		"can't find pane",
		"pane not found",
		"no such session",
		"no such pane",
		"no current session",
	}
	for _, m := range notFoundMarkers {
		if strings.Contains(low, m) {
			return fmt.Errorf("%w: %v", errNotFound, err)
		}
	}
	return &tmuxError{stderr: stderr, err: err}
}

// capWriter keeps at most limit bytes and records overflow without failing writes.
type capWriter struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	remaining := w.limit - w.buf.Len()
	if remaining <= 0 {
		if len(p) > 0 {
			w.overflow = true
		}
		return len(p), nil
	}
	if len(p) > remaining {
		w.buf.Write(p[:remaining])
		w.overflow = true
		return len(p), nil
	}
	return w.buf.Write(p)
}

// tailBuffer keeps the last limit bytes written, bounding memory for captures.
type tailBuffer struct {
	buf       []byte
	limit     int
	truncated bool
}

func (w *tailBuffer) Write(p []byte) (int, error) {
	if w.limit <= 0 {
		w.truncated = w.truncated || len(p) > 0
		return len(p), nil
	}
	if len(p) >= w.limit {
		if len(w.buf) > 0 || len(p) > w.limit {
			w.truncated = true
		}
		w.buf = append(w.buf[:0], p[len(p)-w.limit:]...)
		return len(p), nil
	}
	if len(w.buf)+len(p) > w.limit {
		drop := len(w.buf) + len(p) - w.limit
		w.buf = append(w.buf[:0], w.buf[drop:]...)
		w.truncated = true
	}
	w.buf = append(w.buf, p...)
	return len(p), nil
}

func (w *tailBuffer) String() string {
	if w.truncated {
		// Drop an incomplete UTF-8 lead after trimming the head, then keep output valid.
		b := w.buf
		for len(b) > 0 && !utf8.RuneStart(b[0]) {
			b = b[1:]
		}
		return strings.ToValidUTF8(string(b), "\uFFFD")
	}
	return strings.ToValidUTF8(string(w.buf), "\uFFFD")
}

func redactDebugArgs(args []string) string {
	out := append([]string(nil), args...)
	for i := 0; i < len(out); i++ {
		if out[i] == "-e" && i+1 < len(out) {
			if k, _, ok := strings.Cut(out[i+1], "="); ok {
				out[i+1] = k + "=***"
			}
		}
		if out[i] == "__exec" {
			if i+1 < len(out) {
				out[i+1] = "<env-file>"
			}
			for j := i + 3; j < len(out); j++ {
				out[j] = "***"
			}
		}
	}
	return strings.Join(out, " ")
}

func (t *Tmux) newCmd(ctx context.Context, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, t.Bin, args...)
	if t.Env != nil {
		cmd.Env = t.Env
	}
	cmd.WaitDelay = time.Second
	return cmd
}

// run executes one tmux command with bounded output and a timeout.
func (t *Tmux) run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	if t.DebugLog != nil {
		t.DebugLog(redactDebugArgs(args))
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout())
	defer cancel()
	cmd := t.newCmd(ctx, args)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out := &capWriter{limit: maxTmuxStdout}
	errb := &capWriter{limit: maxTmuxStderr}
	cmd.Stdout = out
	cmd.Stderr = errb
	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("tmux: %w", ctx.Err())
		}
		return nil, classifyTmuxError(err, errb.buf.String())
	}
	if out.overflow {
		return nil, errors.New("tmux: output exceeded limit")
	}
	return out.buf.Bytes(), nil
}

func (t *Tmux) SessionMeta(ctx context.Context, sessionID string) (SessionMeta, error) {
	if !sessionIDRe.MatchString(sessionID) {
		return SessionMeta{}, errInvalidID
	}
	// Fields are pipe-separated with the session name last: tmux replaces
	// control characters such as tab in format output under the C locale
	// (for example a launchd daemon without LANG), which would corrupt
	// tab-separated parsing, and names may themselves contain pipes.
	format := "#{pane_id}|#{pane_width}|#{pane_height}|#{bracket_paste_flag}|#{session_created}|#{pid}|#{session_name}"
	out, err := t.run(ctx, nil, "display-message", "-p", "-t", sessionID, format)
	if err != nil {
		return SessionMeta{}, err
	}
	line := strings.TrimSuffix(string(out), "\n")
	parts := strings.SplitN(line, "|", 7)
	if len(parts) != 7 || parts[6] == "" || !paneIDRe.MatchString(parts[0]) {
		// tmux display-message can exit 0 with empty fields for a missing target.
		return SessionMeta{}, fmt.Errorf("%w: session metadata empty", errNotFound)
	}
	w, err := strconv.Atoi(parts[1])
	if err != nil || w < 1 {
		return SessionMeta{}, errors.New("tmux: invalid pane width")
	}
	h, err := strconv.Atoi(parts[2])
	if err != nil || h < 1 {
		return SessionMeta{}, errors.New("tmux: invalid pane height")
	}
	created, err := strconv.ParseInt(parts[4], 10, 64)
	if err != nil || created <= 0 {
		return SessionMeta{}, errors.New("tmux: invalid session creation time")
	}
	serverPID, err := strconv.Atoi(parts[5])
	if err != nil || serverPID <= 0 {
		return SessionMeta{}, errors.New("tmux: invalid server pid")
	}
	return SessionMeta{
		SessionID:      sessionID,
		Name:           parts[6],
		PaneID:         parts[0],
		Width:          w,
		Height:         h,
		BracketedPaste: parts[3] == "1",
		Created:        created,
		ServerPID:      serverPID,
	}, nil
}

func (t *Tmux) ListSessions(ctx context.Context) ([]RawSession, error) {
	out, err := t.run(ctx, nil, "list-sessions", "-F", "#{session_id}|#{session_attached}|#{session_windows}|#{session_created}|#{pid}|#{session_name}")
	if err != nil {
		if errors.Is(err, errNotFound) {
			return []RawSession{}, nil
		}
		return nil, err
	}
	var sessions []RawSession
	byID := make(map[string]int)
	for _, line := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 6)
		if len(parts) != 6 || !sessionIDRe.MatchString(parts[0]) {
			return nil, errors.New("tmux: malformed session list")
		}
		attached, err1 := strconv.Atoi(parts[1])
		windows, err2 := strconv.Atoi(parts[2])
		created, err3 := strconv.ParseInt(parts[3], 10, 64)
		serverPID, err4 := strconv.Atoi(parts[4])
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || created <= 0 || serverPID <= 0 {
			return nil, errors.New("tmux: malformed session list")
		}
		byID[parts[0]] = len(sessions)
		sessions = append(sessions, RawSession{ID: parts[0], Name: parts[5], Attached: attached, Windows: windows, Created: created, ServerPID: serverPID})
	}
	if len(sessions) == 0 {
		return []RawSession{}, nil
	}
	pout, err := t.run(ctx, nil, "list-panes", "-a", "-F", "#{session_id}|#{window_active}|#{pane_active}|#{pane_width}|#{pane_height}|#{pane_current_command}")
	if err != nil {
		if errors.Is(err, errNotFound) {
			return sessions, nil
		}
		return nil, err
	}
	gotActive := make(map[string]bool)
	gotAny := make(map[string]bool)
	gotCmdActive := make(map[string]bool)
	gotCmdAny := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSuffix(string(pout), "\n"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 6)
		if len(parts) != 6 || !sessionIDRe.MatchString(parts[0]) {
			return nil, errors.New("tmux: malformed pane list")
		}
		idx, ok := byID[parts[0]]
		if !ok {
			continue
		}
		w, err1 := strconv.Atoi(parts[3])
		h, err2 := strconv.Atoi(parts[4])
		if err1 != nil || err2 != nil || w < 1 || h < 1 {
			return nil, errors.New("tmux: malformed pane list")
		}
		if parts[1] == "1" && parts[2] == "1" && !gotActive[parts[0]] {
			sessions[idx].Width, sessions[idx].Height = w, h
			gotActive[parts[0]] = true
		}
		if !gotAny[parts[0]] && sessions[idx].Width == 0 {
			sessions[idx].Width, sessions[idx].Height = w, h
			gotAny[parts[0]] = true
		}
		if parts[1] == "1" && parts[2] == "1" && !gotCmdActive[parts[0]] {
			sessions[idx].CurrentCommand = parts[5]
			gotCmdActive[parts[0]] = true
		}
		if !gotCmdAny[parts[0]] && sessions[idx].CurrentCommand == "" {
			sessions[idx].CurrentCommand = parts[5]
			gotCmdAny[parts[0]] = true
		}
	}
	return sessions, nil
}

// ResolveSessionName finds an existing tmux session by exact name using
// tmux-derived IDs; the name is never interpolated into a command argument.
func (t *Tmux) ResolveSessionName(ctx context.Context, name string) (SessionMeta, error) {
	if name == "" || hasControl(name) {
		return SessionMeta{}, errNotFound
	}
	raw, err := t.ListSessions(ctx)
	if err != nil {
		return SessionMeta{}, err
	}
	for _, s := range raw {
		if s.Name != name {
			continue
		}
		meta, err := t.SessionMeta(ctx, s.ID)
		if err != nil {
			return SessionMeta{}, err
		}
		if meta.Name != name || meta.Created != s.Created {
			return SessionMeta{}, errNotFound
		}
		return meta, nil
	}
	return SessionMeta{}, errNotFound
}

func (t *Tmux) ResolveSessionPID(ctx context.Context, pid int) (SessionMeta, error) {
	if pid <= 1 {
		return SessionMeta{}, errors.New("invalid pid")
	}
	out, err := t.run(ctx, nil, "list-panes", "-a", "-F", "#{session_id}|#{pane_pid}")
	if err != nil {
		if errors.Is(err, errNotFound) {
			return SessionMeta{}, errNotFound
		}
		return SessionMeta{}, err
	}
	paneSessions := make(map[int]string)
	for _, line := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 || !sessionIDRe.MatchString(parts[0]) {
			return SessionMeta{}, errors.New("tmux: malformed pane list")
		}
		panePID, err := strconv.Atoi(parts[1])
		if err != nil || panePID <= 0 {
			return SessionMeta{}, errors.New("tmux: malformed pane pid")
		}
		paneSessions[panePID] = parts[0]
	}
	cur := pid
	seen := make(map[int]bool)
	for depth := 0; depth < 128; depth++ {
		if seen[cur] {
			break
		}
		seen[cur] = true
		if sid, ok := paneSessions[cur]; ok {
			meta, err := t.SessionMeta(ctx, sid)
			if err != nil {
				return SessionMeta{}, err
			}
			return meta, nil
		}
		parent, err := processParentPID(ctx, cur)
		if err != nil {
			return SessionMeta{}, err
		}
		if parent <= 1 || parent == cur {
			break
		}
		cur = parent
	}
	return SessionMeta{}, errNotFound
}

func processParentPID(ctx context.Context, pid int) (int, error) {
	psBin, err := exec.LookPath("ps")
	if err != nil {
		return 0, errors.New("ps not found in PATH")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, psBin, "-o", "ppid=", "-p", strconv.Itoa(pid))
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return 0, fmt.Errorf("ps: %w", ctx.Err())
		}
		return 0, fmt.Errorf("%w: process not found", errNotFound)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 1 {
		return 0, errors.New("ps: malformed output")
	}
	ppid, err := strconv.Atoi(fields[0])
	if err != nil || ppid < 0 {
		return 0, errors.New("ps: invalid ppid")
	}
	return ppid, nil
}

// Capture returns tmux-rendered text for paneID including ANSI SGR styling
// (capture-pane -e), bounded to maxLines of scrollback/visible output and
// maxBytes (tail-preserving). The client renders styling safely; the raw
// snapshot remains the verbatim source for plain-text copy.
func (t *Tmux) Capture(ctx context.Context, paneID string, maxLines, maxBytes int) (string, bool, error) {
	if !paneIDRe.MatchString(paneID) {
		return "", false, errInvalidID
	}
	if maxLines < 1 || maxBytes < 1 {
		return "", false, errors.New("invalid capture limits")
	}
	ctx, cancel := context.WithTimeout(ctx, t.timeout())
	defer cancel()
	cmd := t.newCmd(ctx, []string{"capture-pane", "-p", "-e", "-t", paneID, "-S", "-" + strconv.Itoa(maxLines)})
	tb := &tailBuffer{limit: maxBytes}
	errb := &capWriter{limit: maxTmuxStderr}
	cmd.Stdout = tb
	cmd.Stderr = errb
	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return "", false, fmt.Errorf("tmux: %w", ctx.Err())
		}
		return "", false, classifyTmuxError(err, errb.buf.String())
	}
	text := tb.String()
	trimmedText := trimTailLines(text, maxLines)
	return trimmedText, tb.truncated || trimmedText != text, nil
}

// trimTailLines keeps at most max terminal rows from the end of s, preserving
// the trailing newline emitted by capture-pane.
func trimTailLines(s string, max int) string {
	if max <= 0 || s == "" {
		return ""
	}
	end := len(s)
	if strings.HasSuffix(s, "\n") {
		end--
	}
	count := 1
	for i := end - 1; i >= 0; i-- {
		if s[i] == '\n' {
			if count == max {
				return s[i+1:]
			}
			count++
		}
	}
	return s
}

func nextBufferName() string {
	return fmt.Sprintf("rc-%d-%d", os.Getpid(), bufferSeq.Add(1))
}

// guardCopyModeInput keeps remote input out of tmux copy mode. A pane in
// copy mode without a selection is exited so input reaches the program;
// with an active local selection the input is refused instead of being
// interpreted as copy-mode keystrokes or destroying the selection.
func (t *Tmux) guardCopyModeInput(ctx context.Context, paneID string) error {
	out, err := t.run(ctx, nil, "display-message", "-p", "-t", paneID, "#{pane_in_mode}|#{selection_active}")
	if err != nil {
		return err
	}
	parts := strings.Split(strings.TrimSuffix(string(out), "\n"), "|")
	if len(parts) != 2 {
		return errors.New("tmux: malformed pane mode")
	}
	if parts[0] != "1" {
		return nil
	}
	if parts[1] == "1" {
		return errCopyModeSelection
	}
	_, err = t.run(ctx, nil, "copy-mode", "-t", paneID, "-q")
	return err
}

// Paste loads text through stdin into a uniquely named tmux buffer and pastes
// it literally with bracketed paste semantics when supported, preserving LF.
// No Enter is appended and tmux control-character sanitization is kept enabled.
func (t *Tmux) Paste(ctx context.Context, paneID, text string) error {
	if !paneIDRe.MatchString(paneID) {
		return errInvalidID
	}
	if err := t.guardCopyModeInput(ctx, paneID); err != nil {
		return err
	}
	name := nextBufferName()
	if _, err := t.run(ctx, []byte(text), "load-buffer", "-b", name, "-"); err != nil {
		return err
	}
	_, err := t.run(ctx, nil, "paste-buffer", "-p", "-r", "-d", "-b", name, "-t", paneID)
	if err != nil {
		// Cleanup must not depend on the request context; best effort only.
		cctx, cancel := context.WithTimeout(context.Background(), t.timeout())
		_, _ = t.run(cctx, nil, "delete-buffer", "-b", name)
		cancel()
	}
	return err
}

var keyNames = map[string]string{
	"enter":  "Enter",
	"escape": "Escape",
	"ctrl-c": "C-c",
	"tab":    "Tab",
	"up":     "Up",
	"down":   "Down",
	"left":   "Left",
	"right":  "Right",
}

func ValidKey(key string) bool {
	_, ok := keyNames[key]
	return ok
}

func (t *Tmux) SendKey(ctx context.Context, paneID, key string) error {
	if !paneIDRe.MatchString(paneID) {
		return errInvalidID
	}
	name, ok := keyNames[key]
	if !ok {
		return errInvalidKey
	}
	if err := t.guardCopyModeInput(ctx, paneID); err != nil {
		return err
	}
	_, err := t.run(ctx, nil, "send-keys", "-t", paneID, name)
	return err
}
