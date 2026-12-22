package main

// Temporary tmux adapter satisfying Backend. Exists only to keep the
// pre-existing suites green during the migration sequence; deleted
// with tmux.go at Phase 5 (see NATIVE.md). Do not extend.

import (
	"context"
	"strconv"
	"strings"
	"time"
)

type TmuxBackend struct {
	Tm *Tmux
}

func (b *TmuxBackend) Timeout() time.Duration { return b.Tm.timeout() }
func (b *TmuxBackend) Close()                 {}

func tmuxMetaToBackend(m SessionMeta) backendSession {
	return backendSession{
		ID: m.SessionID, Name: m.Name, PaneID: m.PaneID,
		Width: m.Width, Height: m.Height, BracketedPaste: m.BracketedPaste,
		Created: m.Created, ServerPID: m.ServerPID, Windows: 1,
	}
}

func (b *TmuxBackend) List(ctx context.Context) ([]backendSession, error) {
	raw, err := b.Tm.ListSessions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]backendSession, 0, len(raw))
	for _, r := range raw {
		out = append(out, backendSession{
			ID: r.ID, Name: r.Name, Created: r.Created,
			ServerPID: r.ServerPID, Width: r.Width, Height: r.Height,
			Attached: r.Attached, Windows: r.Windows, Command: r.CurrentCommand,
		})
	}
	return out, nil
}

func (b *TmuxBackend) Meta(ctx context.Context, id string) (backendSession, error) {
	m, err := b.Tm.SessionMeta(ctx, id)
	if err != nil {
		return backendSession{}, err
	}
	return tmuxMetaToBackend(m), nil
}

func (b *TmuxBackend) ResolveSelector(ctx context.Context, selector string) (backendSession, error) {
	if strings.HasPrefix(selector, "$") {
		return b.Meta(ctx, selector)
	}
	if pid, err := strconv.Atoi(selector); err == nil && pid > 1 {
		m, err := b.Tm.ResolveSessionPID(ctx, pid)
		if err != nil {
			return backendSession{}, err
		}
		return tmuxMetaToBackend(m), nil
	}
	m, err := b.Tm.ResolveSessionName(ctx, selector)
	if err != nil {
		return backendSession{}, err
	}
	return tmuxMetaToBackend(m), nil
}

func (b *TmuxBackend) Snapshot(ctx context.Context, id string, maxLines, maxBytes int) (Snapshot, error) {
	meta, err := b.Meta(ctx, id)
	if err != nil {
		return Snapshot{}, err
	}
	text, truncated, err := b.Tm.Capture(ctx, meta.PaneID, maxLines, maxBytes)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{
		SessionID: id, SessionName: meta.Name, PaneID: meta.PaneID,
		Width: meta.Width, Height: meta.Height,
		BracketedPaste: meta.BracketedPaste,
		Text:           text, Truncated: truncated,
	}, nil
}

func (b *TmuxBackend) PasteText(ctx context.Context, id, text string) error {
	meta, err := b.Meta(ctx, id)
	if err != nil {
		return err
	}
	return b.Tm.Paste(ctx, meta.PaneID, text)
}

func (b *TmuxBackend) SendKey(ctx context.Context, id, key string) error {
	meta, err := b.Meta(ctx, id)
	if err != nil {
		return err
	}
	return b.Tm.SendKey(ctx, meta.PaneID, key)
}
