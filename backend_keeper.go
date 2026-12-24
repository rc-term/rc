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

	mu     sync.Mutex
	conns  map[string]*keeperCachedConn
	closed bool
}

type keeperCachedConn struct {
	conn net.Conn
	mu   sync.Mutex // serializes request/response exchanges
	sid  string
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
	b.closed = true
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
	live := make(map[string]bool, len(found))
	out := make([]backendSession, 0, len(found))
	for _, s := range found {
		live[s.Meta.SID] = true
		out = append(out, keeperToBackend(s))
	}
	// Prune cached conns for sessions that no longer exist.
	b.mu.Lock()
	for sid, c := range b.conns {
		if !live[sid] {
			delete(b.conns, sid)
			c.conn.Close()
		}
	}
	b.mu.Unlock()
	return out, nil
}

func (b *KeeperBackend) find(id string) (discoveredSession, error) {
	if !keeperSIDRe.MatchString(id) {
		return discoveredSession{}, errInvalidID
	}
	// Verify only the target session (one ps token check, not N).
	dir := b.RunDir + "/" + id
	meta, ok := readVerifiedMeta(dir, id)
	if !ok {
		return discoveredSession{}, errNotFound
	}
	return discoveredSession{Meta: meta, Dir: dir, SocketPath: dir + "/" + socketFileName()}, nil
}

func (b *KeeperBackend) Meta(ctx context.Context, id string) (backendSession, error) {
	sess, err := b.find(id)
	if err != nil {
		return backendSession{}, err
	}
	out := keeperToBackend(sess)
	// Live bracketed-paste state comes from the keeper emulator.
	meta, merr := b.metaCall(ctx, sess)
	if merr == nil {
		out.BracketedPaste = meta.BracketedPaste
		out.Width, out.Height = meta.Cols, meta.Rows
		out.OutputSeq = meta.OutputSeq
		if meta.AttachedLocal {
			out.Attached = 1
		} else {
			out.Attached = 0
		}
		out.AttachedRemote = meta.AttachedRemote
	} else if errors.Is(merr, errKeeperIncompatible) {
		// An old keeper that cannot speak this protocol must not
		// masquerade as a healthy stale-metadata session.
		return backendSession{}, merr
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

// ResolvePID resolves an explicit --pid selector strictly (see the
// Backend contract): child-PID or keeper-PID match only, with
// cross-kind ambiguity refused.
func (b *KeeperBackend) ResolvePID(ctx context.Context, pid int) (backendSession, error) {
	list, err := b.List(ctx)
	if err != nil {
		return backendSession{}, err
	}
	sess, err := resolvePIDSelector(list, pid)
	if err != nil {
		return backendSession{}, err
	}
	return b.Meta(ctx, sess.ID)
}

// cachedConn returns (dialing if needed) the per-session remote
// conn. Dial+hello happen outside b.mu so one slow keeper cannot
// stall every other session; the hello ack is bound to the
// discovered identity (SID + keeper PID) before caching.
func (b *KeeperBackend) cachedConn(sess discoveredSession) (*keeperCachedConn, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, fmt.Errorf("%w: backend closed", errBackendUnavailable)
	}
	if b.conns == nil {
		b.conns = make(map[string]*keeperCachedConn)
	}
	if c, ok := b.conns[sess.Meta.SID]; ok {
		b.mu.Unlock()
		return c, nil
	}
	b.mu.Unlock()

	conn, err := dialKeeper(sess.SocketPath, b.timeout())
	if err != nil {
		return nil, err
	}
	ack, err := keeperHello(conn, "remote", 0, 0)
	if err != nil {
		conn.Close()
		if errors.Is(err, errKeeperIncompatible) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", errBackendUnavailable, err)
	}
	if ack.SID != sess.Meta.SID || ack.KeeperPID != sess.Meta.KeeperPID {
		conn.Close()
		return nil, fmt.Errorf("%w: keeper identity mismatch for session %s", errBackendUnavailable, sess.Meta.SID)
	}
	c := &keeperCachedConn{conn: conn, sid: sess.Meta.SID}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		conn.Close()
		return nil, fmt.Errorf("%w: backend closed", errBackendUnavailable)
	}
	if existing, ok := b.conns[sess.Meta.SID]; ok {
		b.mu.Unlock()
		conn.Close()
		return existing, nil
	}
	b.conns[sess.Meta.SID] = c
	b.mu.Unlock()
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
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
		case frameInputAck:
			continue // stale ack for an earlier input on this conn
		case frameExited:
			// Drop the conn (see sendInputFrame): a late ack must
			// never satisfy a later write on a redialed stream.
			b.dropConn(c)
			return nil, errNotFound
		case frameError:
			var em errorMsg
			_ = json.Unmarshal(p, &em)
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
	// Defense in depth (server validates too): markers in the text
	// would break out of the keeper's bracketed-paste wrap.
	if strings.Contains(text, "\x1b[200~") || strings.Contains(text, "\x1b[201~") {
		return errors.New("bracketed-paste markers not allowed in text")
	}
	sess, err := b.find(id)
	if err != nil {
		return err
	}
	// framePaste: the keeper reads bracketed state and wraps
	// atomically under vtMu+inputMu (no metaCall TOCTOU).
	return b.sendInputFrame(ctx, sess, framePaste, []byte(text))
}

// sendInputFrame writes one input/paste frame and waits for its
// InputAck. Outcomes are exact: accepted, refused-owned (only a
// pre-change keeper still emits it), refused-role, session-gone,
// or transport failure (conn dropped).
func (b *KeeperBackend) sendInputFrame(ctx context.Context, sess discoveredSession, typ byte, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c, err := b.cachedConn(sess)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(deadline)
		defer c.conn.SetDeadline(time.Time{})
	} else {
		_ = c.conn.SetDeadline(time.Now().Add(b.timeout()))
		defer c.conn.SetDeadline(time.Time{})
	}
	if err := writeFrame(c.conn, typ, data); err != nil {
		b.dropConn(c)
		// A failed write may still have delivered (partial
		// frame): the result is indeterminate.
		return fmt.Errorf("%w: %v", errDeliveryUncertain, err)
	}
	for {
		rtyp, p, rerr := readFrame(c.conn)
		if rerr != nil {
			b.dropConn(c)
			return fmt.Errorf("%w: %v", errDeliveryUncertain, rerr)
		}
		switch rtyp {
		case frameInputAck:
			if len(p) == 0 {
				b.dropConn(c)
				return errDeliveryUncertain
			}
			switch p[0] {
			case inputAckAccepted:
				return nil
			case inputAckRefusedOwned:
				return errInputOwned
			case inputAckRefusedFull:
				return errors.New("keeper input queue full; retry")
			case inputAckRefusedPaste:
				return errors.New("bracketed-paste markers not allowed in text")
			case inputAckRefusedMode:
				return errors.New("multiline paste refused: terminal paste mode changed")
			case inputAckWriteFailed:
				// The PTY write did not complete after
				// admission (error or ack-wait cancel):
				// partial delivery is possible, so this is
				// uncertain, never a clean retry.
				return fmt.Errorf("%w: keeper PTY write incomplete", errDeliveryUncertain)
			default:
				return errors.New("keeper refused input (role)")
			}
		case frameExited:
			// Drop the conn so a late ack queued after Exited can
			// never be misread as the next write's result.
			b.dropConn(c)
			return errNotFound
		case frameError:
			var em errorMsg
			_ = json.Unmarshal(p, &em)
			if em.Fatal {
				b.dropConn(c)
				return fmt.Errorf("%w: %s", errKeeperIncompatible, em.Msg)
			}
			return errors.New(em.Msg)
		default:
			// The frame was already written; an unexpected reply
			// means delivery is indeterminate, not unavailable.
			b.dropConn(c)
			return errDeliveryUncertain
		}
	}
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
	if !ValidKey(key) {
		return errInvalidKey
	}
	// The keeper resolves application-cursor mode atomically
	// under vtMu+inputMu at delivery time (frameKey), instead of
	// a racy metaCall-then-input pair from here.
	return b.sendInputFrame(ctx, sess, frameKey, []byte(key))
}
