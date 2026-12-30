package main

// Terminal backend seam between the remote server (HTTP/SSE/E2EE) and
// session providers. The keeper backend is the only production
// backend (see NATIVE.md); tests substitute FakeBackend.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// sessionIDRe also accepts legacy tmux-style ids ("$12") so state
// files written before the native runtime still load; such shares
// simply never resolve (fail closed) and are cleared by `rc off`.
var sessionIDRe = regexp.MustCompile(`^\$[0-9]+$`)

var (
	errNotFound   = errors.New("session not found")
	errInvalidID  = errors.New("invalid session id")
	errInvalidKey = errors.New("invalid key")
)

const defaultBackendTimeout = 5 * time.Second

// backendSession is the backend-neutral session identity used for
// share pinning and API listing.
type backendSession struct {
	ID             string
	Name           string
	Width          int
	Height         int
	BracketedPaste bool
	Created        int64
	Attached       int
	AttachedRemote int
	Windows        int
	Command        string
	Cwd            string

	// Keeper identity: the per-session keeper process and its child.
	KeeperPID     int
	KeeperStarted int64
	ChildPID      int
	// OutputSeq is the keeper's monotonic output-chunk counter
	// (live Meta only; 0 for list/metadata-file views and fakes).
	OutputSeq uint64
}

type Backend interface {
	Timeout() time.Duration
	// List returns live sessions known to this backend.
	List(ctx context.Context) ([]backendSession, error)
	// Meta returns one session by exact backend ID.
	Meta(ctx context.Context, id string) (backendSession, error)
	// ResolveSelector resolves name / id / id-prefix / managed PID.
	ResolveSelector(ctx context.Context, selector string) (backendSession, error)
	// ResolvePID resolves an explicit --pid selector. It matches a
	// managed child PID or a keeper PID only (never a session name),
	// and refuses cross-kind ambiguity: a pid that is one session's
	// child and another's keeper matches neither.
	ResolvePID(ctx context.Context, pid int) (backendSession, error)
	// Snapshot renders styled text (SGR-only escapes) for a session.
	Snapshot(ctx context.Context, id string, maxLines, maxBytes int) (Snapshot, error)
	// PasteText delivers text as one atomic input unit. Callers have
	// already validated text and the bracketed-paste multiline rule;
	// implementations wrap with bracketed-paste markers when the
	// target enabled that mode.
	PasteText(ctx context.Context, id, text string) error
	// SendKey delivers one whitelisted key (see ValidKey).
	SendKey(ctx context.Context, id, key string) error
	// CreateSession starts a new session: it runs Command (argv
	// words, no shell) in Cwd, or the user's shell when Command is
	// empty. Name is derived from Cwd/Command when empty. The
	// returned session is NOT shared yet; the caller shares it.
	CreateSession(ctx context.Context, opts CreateSessionOpts) (backendSession, error)
	// StopSession asks the session's keeper to stop gracefully.
	// Used to undo a creation whose share step failed.
	StopSession(ctx context.Context, id string) error
	// Close releases backend resources (cached keeper connections).
	Close()
}

// CreateSessionOpts carries the validated web "new session" fields.
// Empty Cwd means the user's home directory; empty Command means
// the user's shell; empty Name is derived by the backend.
type CreateSessionOpts struct {
	Name    string
	Cwd     string
	Command string
	Cols    int
	Rows    int
}

var (
	errInvalidSessionName = errors.New("invalid session name")
	errSessionNameTaken   = errors.New("session name already exists")
	errInvalidCwd         = errors.New("invalid folder")
	errInvalidCommand     = errors.New("invalid command")
	errCommandNotFound    = errors.New("command not found")
)

func validBackendSessionID(id string) bool {
	return keeperSIDRe.MatchString(id) || sessionIDRe.MatchString(id)
}

// resolveBackendSelector is the shared name/id/prefix/pid resolution
// over a backend session list (keeper backend path).
func resolveBackendSelector(sessions []backendSession, selector string) (backendSession, error) {
	if selector == "" {
		return backendSession{}, errSessionNotFound
	}
	// Exact full-ID match BEATS a name match (H14): a session
	// NAMED with another session's 24-hex SID must never divert
	// an ID-addressed share/attach to itself. Weaker forms
	// (prefix) still lose to names below.
	for _, s := range sessions {
		if s.ID == selector {
			return s, nil
		}
	}
	var byName []backendSession
	for _, s := range sessions {
		if s.Name == selector {
			byName = append(byName, s)
		}
	}
	if len(byName) == 1 {
		return byName[0], nil
	}
	if len(byName) > 1 {
		return backendSession{}, fmt.Errorf("%w: %q matches %d sessions", errAmbiguousSession, selector, len(byName))
	}
	if len(selector) >= 6 {
		var byPrefix []backendSession
		for _, s := range sessions {
			if strings.HasPrefix(s.ID, selector) {
				byPrefix = append(byPrefix, s)
			}
		}
		if len(byPrefix) == 1 {
			return byPrefix[0], nil
		}
		if len(byPrefix) > 1 {
			return backendSession{}, fmt.Errorf("%w: %q matches %d sessions", errAmbiguousSession, selector, len(byPrefix))
		}
	}
	if pid, err := parseDecimalPID(selector); err == nil {
		var matches []backendSession
		for _, s := range sessions {
			if s.ChildPID == pid || s.KeeperPID == pid {
				matches = append(matches, s)
			}
		}
		if len(matches) == 1 {
			return matches[0], nil
		}
		if len(matches) > 1 {
			return backendSession{}, fmt.Errorf("%w: pid %d matches multiple sessions", errAmbiguousSession, pid)
		}
	}
	return backendSession{}, errSessionNotFound
}

// resolvePIDSelector is the strict explicit-PID resolution shared
// by ResolvePID implementations. Exactly one child-PID match and/or
// exactly one keeper-PID match; if both kinds match different
// sessions the pid is ambiguous and resolves to neither.
func resolvePIDSelector(sessions []backendSession, pid int) (backendSession, error) {
	var child, keeper *backendSession
	nChild, nKeeper := 0, 0
	for i := range sessions {
		s := &sessions[i]
		if s.ChildPID == pid {
			nChild++
			child = s
		}
		if s.KeeperPID == pid {
			nKeeper++
			keeper = s
		}
	}
	if nChild > 1 || nKeeper > 1 {
		return backendSession{}, fmt.Errorf("%w: pid %d matches multiple sessions", errAmbiguousSession, pid)
	}
	if child != nil && keeper != nil && child.ID != keeper.ID {
		return backendSession{}, fmt.Errorf("%w: pid %d is the child of one session and the keeper of another", errAmbiguousSession, pid)
	}
	if child != nil {
		return *child, nil
	}
	if keeper != nil {
		return *keeper, nil
	}
	return backendSession{}, errSessionNotFound
}

var errBackendUnavailable = errors.New("session backend unavailable")

// errDeliveryUncertain means input bytes may already have reached
// the keeper/child when the failure was observed, so the caller
// must not blindly resend (risk of doubled input).
var errDeliveryUncertain = errors.New("input delivery uncertain")
