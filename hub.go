package main

import (
	"context"
	"sync"
	"time"
)

type Snapshot struct {
	SessionID      string `json:"sessionId"`
	SessionName    string `json:"sessionName"`
	PaneID         string `json:"paneId"`
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	BracketedPaste bool   `json:"bracketedPaste"`
	Text           string `json:"text"`
	Truncated      bool   `json:"truncated"`
	UpdatedAt      int64  `json:"updatedAt"`
	// shareGen is the store share generation this capture was
	// authorized under (0 = unenforced, e.g. test pollers).
	// Publishers and subscribers revalidate it at use time so
	// captures authorized before an unshare cannot be delivered
	// after that unshare returned.
	shareGen uint64
}

type snapshotEvent struct {
	Snapshot    Snapshot
	Unavailable bool
}

func eventsEqual(a, b snapshotEvent) bool {
	if a.Unavailable != b.Unavailable {
		return false
	}
	if a.Unavailable {
		return true
	}
	x, y := a.Snapshot, b.Snapshot
	return x.SessionID == y.SessionID &&
		x.SessionName == y.SessionName &&
		x.PaneID == y.PaneID &&
		x.Width == y.Width &&
		x.Height == y.Height &&
		x.BracketedPaste == y.BracketedPaste &&
		x.Text == y.Text &&
		x.Truncated == y.Truncated
}

// hub polls shared sessions only while at least one SSE subscriber exists.
// Subscribers receive the latest event through a size-1 channel; intermediate
// snapshots are coalesced.
type hub struct {
	mu       sync.Mutex
	subs     map[string]map[chan snapshotEvent]struct{}
	last     map[string]snapshotEvent
	wake     chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	interval time.Duration
	timeout  time.Duration
	poll     func(context.Context, string) (Snapshot, error)
	// shareLive, when set, revalidates a captured snapshot's
	// share generation before publication.
	shareLive func(sessionID string, gen uint64) bool
}

func newHub(interval, timeout time.Duration, poll func(context.Context, string) (Snapshot, error)) *hub {
	ctx, cancel := context.WithCancel(context.Background())
	h := &hub{
		subs:     make(map[string]map[chan snapshotEvent]struct{}),
		last:     make(map[string]snapshotEvent),
		wake:     make(chan struct{}, 1),
		ctx:      ctx,
		cancel:   cancel,
		done:     make(chan struct{}),
		interval: interval,
		timeout:  timeout,
		poll:     poll,
	}
	go h.run()
	return h
}

func (h *hub) signal() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

func (h *hub) subscribe(sessionID string) (<-chan snapshotEvent, func()) {
	ch := make(chan snapshotEvent, 1)
	h.mu.Lock()
	m := h.subs[sessionID]
	if m == nil {
		m = make(map[chan snapshotEvent]struct{})
		h.subs[sessionID] = m
	}
	m[ch] = struct{}{}
	if ev, ok := h.last[sessionID]; ok && !ev.Unavailable {
		// Cached snapshot must still be within its grant: an
		// unshare(+re-share) since capture invalidates it for
		// the new subscriber instead of replaying the old
		// grant's bytes (closure H09). Generation 0 snapshots
		// (test pollers) are unenforced.
		if ev.Snapshot.shareGen == 0 || h.shareLive == nil || h.shareLive(sessionID, ev.Snapshot.shareGen) {
			sendLatestLocked(ch, ev)
		}
	}
	h.mu.Unlock()
	h.signal()
	var once sync.Once
	unsubscribe := func() {
		once.Do(func() { h.unsubscribe(sessionID, ch) })
	}
	return ch, unsubscribe
}

// subscriberCount reports live subscribers for a session (0 when none).
func (h *hub) subscriberCount(sessionID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs[sessionID])
}

func (h *hub) unsubscribe(sessionID string, ch chan snapshotEvent) {
	h.mu.Lock()
	if m := h.subs[sessionID]; m != nil {
		delete(m, ch)
		if len(m) == 0 {
			delete(h.subs, sessionID)
			delete(h.last, sessionID)
		}
	}
	h.mu.Unlock()
	h.signal()
}

// closeContext cancels polling and waits for the hub goroutine to exit, bounded
// by ctx.
func (h *hub) closeContext(ctx context.Context) error {
	h.cancel()
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *hub) run() {
	defer close(h.done)
	for {
		h.mu.Lock()
		hasSubs := len(h.subs) > 0
		h.mu.Unlock()
		if h.ctx.Err() != nil {
			return
		}
		if !hasSubs {
			select {
			case <-h.ctx.Done():
				return
			case <-h.wake:
				continue
			}
		}
		h.tick()
		select {
		case <-h.ctx.Done():
			return
		case <-h.wake:
		case <-time.After(h.interval):
		}
	}
}

func (h *hub) tick() {
	h.mu.Lock()
	ids := make([]string, 0, len(h.subs))
	for id := range h.subs {
		ids = append(ids, id)
	}
	h.mu.Unlock()

	for _, id := range ids {
		if h.ctx.Err() != nil {
			return
		}
		ctx, cancel := context.WithTimeout(h.ctx, h.timeout)
		snap, err := h.poll(ctx, id)
		cancel()

		// An unshare landing between capture and publication
		// invalidates the capture: publish Unavailable instead.
		if err == nil && h.shareLive != nil && snap.shareGen != 0 && !h.shareLive(id, snap.shareGen) {
			err = errForbidden
		}
		ev := snapshotEvent{}
		if err != nil {
			ev.Unavailable = true
			ev.Snapshot = Snapshot{SessionID: id}
		} else {
			ev.Snapshot = snap
		}

		h.mu.Lock()
		m := h.subs[id]
		if m == nil {
			h.mu.Unlock()
			continue
		}
		prev, hadPrev := h.last[id]
		if hadPrev && eventsEqual(prev, ev) {
			h.mu.Unlock()
			continue
		}
		if !ev.Unavailable {
			ev.Snapshot.UpdatedAt = time.Now().UnixMilli()
		}
		for ch := range m {
			sendLatestLocked(ch, ev)
		}
		h.last[id] = ev
		h.mu.Unlock()
	}
}

func sendLatestLocked(ch chan snapshotEvent, ev snapshotEvent) {
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- ev:
	default:
	}
}
