package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// FakeBackend is an in-memory Backend for server/daemon/E2EE tests
// that previously drove real tmux sessions. It mimics keeper-backend
// semantics: pasted input echoes into the scrollback (like cat),
// sessions disappear from List once exited, and snapshots are
// tail-truncated SGR-free text.
type FakeBackend struct {
	mu       sync.Mutex
	sessions map[string]*fakeSession
	order    []string
	nextPID  int

	// Failure injection (nil = healthy).
	ListErr     error
	SnapshotErr error

	// Paste blocking hook (delta D-N4 test): when PasteEntered is
	// set, the first PasteText call signals entry and blocks until
	// PasteRelease is closed.
	PasteEntered chan struct{}
	PasteRelease chan struct{}
	pasteCalls   atomic.Int64

	// CreateErr, when set, makes CreateSession fail with it.
	CreateErr error
	// createdOpts records every CreateSession call's opts.
	createdOpts []CreateSessionOpts
}

type fakeSession struct {
	meta   backendSession
	text   string
	exited bool
	inputs []string
	keys   []string
}

func NewFakeBackend() *FakeBackend {
	return &FakeBackend{sessions: make(map[string]*fakeSession), nextPID: 910000}
}

func fakeSID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// AddSession registers a session and returns its metadata. initial is
// the pre-existing scrollback content; command (optional) is shown
// as the current command basename, like a real session's argv[0].
func (f *FakeBackend) AddSession(name string, width, height int, initial string, command ...string) backendSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextPID++
	cmdName := "fake"
	if len(command) > 0 && command[0] != "" {
		cmdName = path.Base(command[0])
	}
	meta := backendSession{
		ID:            fakeSID(),
		Name:          name,
		Width:         width,
		Height:        height,
		Created:       time.Now().Unix(),
		Command:       cmdName,
		Cwd:           "/tmp",
		KeeperPID:     f.nextPID,
		KeeperStarted: time.Now().Unix(),
		ChildPID:      f.nextPID + 500000,
	}
	f.sessions[meta.ID] = &fakeSession{meta: meta, text: initial}
	f.order = append(f.order, meta.ID)
	return meta
}

func (f *FakeBackend) lookupLocked(idOrName string) *fakeSession {
	if s, ok := f.sessions[idOrName]; ok {
		return s
	}
	for _, s := range f.sessions {
		if s.meta.Name == idOrName {
			return s
		}
	}
	return nil
}

func (f *FakeBackend) SetBracketedPaste(idOrName string, on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.lookupLocked(idOrName); s != nil {
		s.meta.BracketedPaste = on
	}
}

func (f *FakeBackend) AppendOutput(idOrName, text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.lookupLocked(idOrName); s != nil {
		s.text += text
	}
}

func (f *FakeBackend) SetText(idOrName, text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.lookupLocked(idOrName); s != nil {
		s.text = text
	}
}

func (f *FakeBackend) Remove(idOrName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.lookupLocked(idOrName)
	if s == nil {
		return
	}
	delete(f.sessions, s.meta.ID)
	for i, id := range f.order {
		if id == s.meta.ID {
			f.order = append(f.order[:i], f.order[i+1:]...)
			break
		}
	}
}

func (f *FakeBackend) Rename(idOrName, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.lookupLocked(idOrName); s != nil {
		s.meta.Name = name
	}
}

func (f *FakeBackend) SetExited(idOrName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.lookupLocked(idOrName); s != nil {
		s.exited = true
	}
}

func (f *FakeBackend) Inputs(idOrName string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.lookupLocked(idOrName); s != nil {
		return append([]string{}, s.inputs...)
	}
	return nil
}

func (f *FakeBackend) Keys(idOrName string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.lookupLocked(idOrName); s != nil {
		return append([]string{}, s.keys...)
	}
	return nil
}

func (f *FakeBackend) Timeout() time.Duration { return time.Second }

func (f *FakeBackend) List(ctx context.Context) ([]backendSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ListErr != nil {
		return nil, f.ListErr
	}
	out := make([]backendSession, 0, len(f.order))
	for _, id := range f.order {
		s := f.sessions[id]
		if s != nil && !s.exited {
			out = append(out, s.meta)
		}
	}
	return out, nil
}

func (f *FakeBackend) Meta(ctx context.Context, id string) (backendSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.sessions[id]; ok && !s.exited {
		out := s.meta
		// Mimic the keeper output-sequence contract: changes
		// whenever session content changes.
		out.OutputSeq = uint64(len(s.text) + len(s.keys))
		return out, nil
	}
	return backendSession{}, errSessionNotFound
}

func (f *FakeBackend) ResolveSelector(ctx context.Context, selector string) (backendSession, error) {
	list, err := f.List(ctx)
	if err != nil {
		return backendSession{}, err
	}
	return resolveBackendSelector(list, selector)
}

func (f *FakeBackend) ResolvePID(ctx context.Context, pid int) (backendSession, error) {
	list, err := f.List(ctx)
	if err != nil {
		return backendSession{}, err
	}
	return resolvePIDSelector(list, pid)
}

func fakeTruncate(text string, maxLines, maxBytes int) (string, bool) {
	if maxLines < 1 {
		maxLines = 1
	}
	if maxBytes < 1 {
		maxBytes = 1 << 20
	}
	lines := strings.Split(text, "\n")
	truncated := false
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
		truncated = true
	}
	out := strings.Join(lines, "\n")
	for len(out) > maxBytes && len(lines) > 1 {
		lines = lines[1:]
		out = strings.Join(lines, "\n")
		truncated = true
	}
	if len(out) > maxBytes {
		out = out[:maxBytes]
		for len(out) > 0 && !utf8.ValidString(out) {
			out = out[:len(out)-1]
		}
		truncated = true
	}
	return out, truncated
}

func (f *FakeBackend) Snapshot(ctx context.Context, id string, maxLines, maxBytes int) (Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.SnapshotErr != nil {
		return Snapshot{}, f.SnapshotErr
	}
	s, ok := f.sessions[id]
	if !ok || s.exited {
		return Snapshot{}, errSessionNotFound
	}
	text, trunc := fakeTruncate(s.text, maxLines, maxBytes)
	return Snapshot{
		SessionID:      s.meta.ID,
		SessionName:    s.meta.Name,
		Width:          s.meta.Width,
		Height:         s.meta.Height,
		BracketedPaste: s.meta.BracketedPaste,
		Text:           text,
		Truncated:      trunc,
		UpdatedAt:      time.Now().UnixMilli(),
	}, nil
}

func (f *FakeBackend) PasteText(ctx context.Context, id, text string) error {
	if f.PasteEntered != nil && f.pasteCalls.Add(1) == 1 {
		select {
		case f.PasteEntered <- struct{}{}:
		default:
		}
		<-f.PasteRelease
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	if !ok || s.exited {
		return errSessionNotFound
	}
	recorded := text
	if s.meta.BracketedPaste {
		// Mirror the keeper's atomic wrap so tests can assert the
		// exact bytes a bracketed-paste child would receive.
		recorded = "\x1b[200~" + text + "\x1b[201~"
	}
	s.inputs = append(s.inputs, recorded)
	s.text += recorded // echo, like a cooked-mode cat
	return nil
}

var fakeKeyText = map[string]string{
	"enter": "\n", "tab": "\t", "escape": "\x1b", "ctrl-c": "\x03",
	"up": "\x1b[A", "down": "\x1b[B", "right": "\x1b[C", "left": "\x1b[D",
}

func (f *FakeBackend) SendKey(ctx context.Context, id, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	if !ok || s.exited {
		return errSessionNotFound
	}
	if !ValidKey(key) {
		return fmt.Errorf("invalid key %q", key)
	}
	s.keys = append(s.keys, key)
	if b, ok := fakeKeyText[strings.ToLower(key)]; ok && b != "" {
		s.inputs = append(s.inputs, b)
		s.text += b
	}
	return nil
}

// CreateSession registers a fake session like AddSession, deriving
// a name when empty and refusing duplicate live names (mirroring
// the keeper backend's reservation outcome).
func (f *FakeBackend) CreateSession(ctx context.Context, opts CreateSessionOpts) (backendSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createdOpts = append(f.createdOpts, opts)
	if f.CreateErr != nil {
		return backendSession{}, f.CreateErr
	}
	name := opts.Name
	if name == "" {
		name = "created"
		for i := 2; ; i++ {
			taken := false
			for _, s := range f.sessions {
				if !s.exited && s.meta.Name == name {
					taken = true
					break
				}
			}
			if !taken {
				break
			}
			name = fmt.Sprintf("created-%d", i)
		}
	} else {
		for _, s := range f.sessions {
			if !s.exited && s.meta.Name == name {
				return backendSession{}, fmt.Errorf("%w: %q", errSessionNameTaken, name)
			}
		}
	}
	cmdName := "shell"
	if opts.Command != "" {
		if fields := strings.Fields(opts.Command); len(fields) > 0 {
			cmdName = path.Base(fields[0])
		}
	}
	f.nextPID++
	meta := backendSession{
		ID:            fakeSID(),
		Name:          name,
		Width:         opts.Cols,
		Height:        opts.Rows,
		Created:       time.Now().Unix(),
		Command:       cmdName,
		Cwd:           opts.Cwd,
		KeeperPID:     f.nextPID,
		KeeperStarted: time.Now().Unix(),
		ChildPID:      f.nextPID + 500000,
	}
	f.sessions[meta.ID] = &fakeSession{meta: meta}
	f.order = append(f.order, meta.ID)
	return meta, nil
}

// CreatedOpts returns every CreateSession opts seen, in order.
func (f *FakeBackend) CreatedOpts() []CreateSessionOpts {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]CreateSessionOpts{}, f.createdOpts...)
}

func (f *FakeBackend) StopSession(ctx context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	if !ok || s.exited {
		return errSessionNotFound
	}
	s.exited = true
	return nil
}

func (f *FakeBackend) Close() {}
