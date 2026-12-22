package main

// Keeper backend: stateless discovery per call plus one cached IPC
// connection per subscribed session for snapshot polling. The server
// stays disposable — keepers are never owned, started or stopped here
// (no process-launch API exists on this path).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

type KeeperBackend struct {
	RunDir    string
	OpTimeout time.Duration

	mu    sync.Mutex
	conns map[string]*keeperCachedConn
}

type keeperCachedConn struct {
	conn net.Conn
	mu   sync.Mutex // serializes request/response exchanges
	sid  string
	sock string
}

func (b *KeeperBackend) timeout() time.Duration {
	if b.OpTimeout > 0 {
		return b.OpTimeout
	}
	return defaultBackendTimeout
}

func (b *KeeperBackend) Timeout() time.Duration { return b.timeout() }

func (b *KeeperBackend) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		c.conn.Close()
	}
	b.conns = nil
}

func keeperToBackend(s discoveredSession) backendSession {
	return backendSession{
		ID: s.Meta.SID, Name: s.Meta.Name,
		Width: s.Meta.Cols, Height: s.Meta.Rows,
		Created: s.Meta.Created, Attached: s.Meta.Attached,
		Command: s.Meta.Command, Cwd: s.Meta.Cwd,
		KeeperPID: s.Meta.KeeperPID, KeeperStarted: s.Meta.KeeperStarted,
		ChildPID: s.Meta.ChildPID, Windows: 1,
	}
}

func (b *KeeperBackend) List(ctx context.Context) ([]backendSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	found := discoverSessions(b.RunDir)
	out := make([]backendSession, 0, len(found))
	for _, s := range found {
		out = append(out, keeperToBackend(s))
	}
	return out, nil
}

func (b *KeeperBackend) find(id string) (discoveredSession, error) {
	if !keeperSIDRe.MatchString(id) {
		return discoveredSession{}, errInvalidID
	}
	for _, s := range discoverSessions(b.RunDir) {
		if s.Meta.SID == id {
			return s, nil
		}
	}
	return discoveredSession{}, errNotFound
}

func (b *KeeperBackend) Meta(ctx context.Context, id string) (backendSession, error) {
	sess, err := b.find(id)
	if err != nil {
		return backendSession{}, err
	}
	out := keeperToBackend(sess)
	// Live bracketed-paste state comes from the keeper emulator.
	if meta, merr := b.metaCall(ctx, sess); merr == nil {
		out.BracketedPaste = meta.BracketedPaste
		out.Width, out.Height = meta.Cols, meta.Rows
		if meta.AttachedLocal {
			out.Attached = 1
		} else {
			out.Attached = 0
		}
	}
	return out, nil
}

func (b *KeeperBackend) ResolveSelector(ctx context.Context, selector string) (backendSession, error) {
	list, err := b.List(ctx)
	if err != nil {
		return backendSession{}, err
	}
	sess, err := resolveBackendSelector(list, selector)
	if err != nil {
		return backendSession{}, err
	}
	return b.Meta(ctx, sess.ID)
}

// cachedConn returns ( dialing if needed ) the per-session remote conn.
func (b *KeeperBackend) cachedConn(sess discoveredSession) (*keeperCachedConn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conns == nil {
		b.conns = make(map[string]*keeperCachedConn)
	}
	if c, ok := b.conns[sess.Meta.SID]; ok {
		return c, nil
	}
	conn, err := dialKeeper(sess.SocketPath, b.timeout())
	if err != nil {
		return nil, err
	}
	if _, err := keeperHello(conn, "remote", 0, 0); err != nil {
		conn.Close()
		if errors.Is(err, errKeeperIncompatible) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", errBackendUnavailable, err)
	}
	c := &keeperCachedConn{conn: conn, sid: sess.Meta.SID, sock: sess.SocketPath}
	b.conns[sess.Meta.SID] = c
	return c, nil
}

func (b *KeeperBackend) dropConn(c *keeperCachedConn) {
	b.mu.Lock()
	if cur, ok := b.conns[c.sid]; ok && cur == c {
		delete(b.conns, c.sid)
	}
	b.mu.Unlock()
	c.conn.Close()
}

// call performs one request/response exchange on the session conn,
// redialing once on transport failure. Exited frames map to errNotFound
// (the session ended during the call).
func (b *KeeperBackend) call(ctx context.Context, sess discoveredSession, reqTyp byte, payload []byte, wantTyp byte) ([]byte, error) {
	c, err := b.cachedConn(sess)
	if err != nil {
		return nil, err
	}
	out, err := b.callOn(ctx, c, reqTyp, payload, wantTyp)
	if err == nil {
		return out, nil
	}
	if errors.Is(err, errKeeperIncompatible) || errors.Is(err, errNotFound) || errors.Is(err, errInputOwned) {
		return nil, err
	}
	// Transport failure: drop and retry once on a fresh connection.
	b.dropConn(c)
	c2, err := b.cachedConn(sess)
	if err != nil {
		return nil, err
	}
	out, err = b.callOn(ctx, c2, reqTyp, payload, wantTyp)
	if err != nil && !errors.Is(err, errKeeperIncompatible) && !errors.Is(err, errNotFound) && !errors.Is(err, errInputOwned) {
		b.dropConn(c2)
		return nil, fmt.Errorf("%w: %v", errBackendUnavailable, err)
	}
	return out, err
}

func (b *KeeperBackend) callOn(ctx context.Context, c *keeperCachedConn, reqTyp byte, payload []byte, wantTyp byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(deadline)
		defer c.conn.SetDeadline(time.Time{})
	} else {
		_ = c.conn.SetDeadline(time.Now().Add(b.timeout()))
		defer c.conn.SetDeadline(time.Time{})
	}
	if err := writeFrame(c.conn, reqTyp, payload); err != nil {
		return nil, err
	}
	for {
		typ, p, err := readFrame(c.conn)
		if err != nil {
			return nil, err
		}
		switch typ {
		case wantTyp:
			return p, nil
		case frameExited:
			return nil, errNotFound
		case frameError:
			var em errorMsg
			_ = json.Unmarshal(p, &em)
			if strings.Contains(em.Msg, errInputOwned.Error()) {
				// Stale refusal for an earlier input frame (its
				// poll window elapsed); not this call's result.
				continue
			}
			if em.Fatal {
				return nil, fmt.Errorf("%w: %s", errKeeperIncompatible, em.Msg)
			}
			return nil, errors.New(em.Msg)
		default:
			// Unexpected frame for a remote conn: keep reading until
			// the wanted reply or deadline (bounded by conn deadline).
			continue
		}
	}
}

func (b *KeeperBackend) metaCall(ctx context.Context, sess discoveredSession) (metaRespMsg, error) {
	payload, err := b.call(ctx, sess, frameMetaReq, nil, frameMeta)
	if err != nil {
		return metaRespMsg{}, err
	}
	var meta metaRespMsg
	if err := json.Unmarshal(payload, &meta); err != nil {
		return metaRespMsg{}, err
	}
	return meta, nil
}

func (b *KeeperBackend) Snapshot(ctx context.Context, id string, maxLines, maxBytes int) (Snapshot, error) {
	sess, err := b.find(id)
	if err != nil {
		return Snapshot{}, err
	}
	req, _ := marshalFrame(snapshotReqMsg{MaxLines: maxLines, MaxBytes: maxBytes})
	payload, err := b.call(ctx, sess, frameSnapshotReq, req, frameSnapshot)
	if err != nil {
		return Snapshot{}, err
	}
	var sm snapshotMsg
	if err := json.Unmarshal(payload, &sm); err != nil {
		return Snapshot{}, err
	}
	return Snapshot{
		SessionID: id, SessionName: sess.Meta.Name, PaneID: id,
		Width: sm.Width, Height: sm.Height,
		BracketedPaste: sm.BracketedPaste,
		Text:           sm.Text, Truncated: sm.Truncated,
	}, nil
}

func (b *KeeperBackend) PasteText(ctx context.Context, id, text string) error {
	sess, err := b.find(id)
	if err != nil {
		return err
	}
	data := []byte(text)
	if meta, merr := b.metaCall(ctx, sess); merr == nil && meta.BracketedPaste {
		data = append([]byte("\x1b[200~"), data...)
		data = append(data, []byte("\x1b[201~")...)
	}
	return b.sendInput(ctx, sess, data)
}

// sendInput writes one input frame and briefly polls for an ownership
// refusal (the keeper has no success reply for input).
func (b *KeeperBackend) sendInput(ctx context.Context, sess discoveredSession, data []byte) error {
	c, err := b.cachedConn(sess)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(deadline)
		defer c.conn.SetDeadline(time.Time{})
	}
	if err := writeFrame(c.conn, frameInput, data); err != nil {
		b.dropConn(c)
		return fmt.Errorf("%w: %v", errBackendUnavailable, err)
	}
	// The keeper answers ownership refusals with an immediate Error
	// frame; poll briefly for one without blocking the common path.
	// A refusal arriving after this window is skipped by callOn.
	_ = c.conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	typ, p, rerr := readFrame(c.conn)
	_ = c.conn.SetReadDeadline(time.Time{})
	if rerr != nil {
		return nil // timeout = accepted (no reply expected)
	}
	if typ == frameError {
		var em errorMsg
		_ = json.Unmarshal(p, &em)
		if strings.Contains(em.Msg, errInputOwned.Error()) {
			return errInputOwned
		}
		return errors.New(em.Msg)
	}
	if typ == frameExited {
		return errNotFound
	}
	// Any other frame (e.g. delayed Pong) is not expected on this
	// conn; treat as transport desync and redial next time.
	b.dropConn(c)
	return errBackendUnavailable
}

func keyBytes(key string, appCursor bool) ([]byte, bool) {
	switch key {
	case "enter":
		return []byte("\r"), true
	case "escape":
		return []byte("\x1b"), true
	case "ctrl-c":
		return []byte{0x03}, true
	case "tab":
		return []byte("\t"), true
	case "up":
		if appCursor {
			return []byte("\x1bOA"), true
		}
		return []byte("\x1b[A"), true
	case "down":
		if appCursor {
			return []byte("\x1bOB"), true
		}
		return []byte("\x1b[B"), true
	case "left":
		if appCursor {
			return []byte("\x1bOD"), true
		}
		return []byte("\x1b[D"), true
	case "right":
		if appCursor {
			return []byte("\x1bOC"), true
		}
		return []byte("\x1b[C"), true
	}
	return nil, false
}

func (b *KeeperBackend) SendKey(ctx context.Context, id, key string) error {
	sess, err := b.find(id)
	if err != nil {
		return err
	}
	appCursor := false
	if meta, merr := b.metaCall(ctx, sess); merr == nil {
		appCursor = meta.AppCursorKeys
	}
	data, ok := keyBytes(key, appCursor)
	if !ok {
		return errInvalidKey
	}
	return b.sendInput(ctx, sess, data)
}
