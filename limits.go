package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

func sanitizeLogLine(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		s = s[:300]
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// keyedMutex serializes input operations per session ID without leaking entries.
type keyedMutex struct {
	mu    sync.Mutex
	locks map[string]*keyedEntry
}

type keyedEntry struct {
	mu   sync.Mutex
	refs int
}

func newKeyedMutex() *keyedMutex {
	return &keyedMutex{locks: make(map[string]*keyedEntry)}
}

func (k *keyedMutex) lock(key string) func() {
	k.mu.Lock()
	e := k.locks[key]
	if e == nil {
		e = &keyedEntry{}
		k.locks[key] = e
	}
	e.refs++
	k.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(k.locks, key)
		}
		k.mu.Unlock()
	}
}

// rateLimiter is a bounded fixed-window limiter keyed by purpose/device.
type rateLimiter struct {
	mu      sync.Mutex
	entries map[string]*rateEntry
	max     int
	now     func() time.Time
}

type rateEntry struct {
	start time.Time
	count int
}

func newRateLimiter(max int) *rateLimiter {
	if max <= 0 {
		max = 1024
	}
	return &rateLimiter{entries: make(map[string]*rateEntry), max: max, now: time.Now}
}

// Allow records one attempt and reports whether it is within limit per window.
func (l *rateLimiter) Allow(key string, limit int, window time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if e := l.entries[key]; e != nil && now.Sub(e.start) < window {
		e.count++
		return e.count <= limit
	}
	if len(l.entries) >= l.max {
		l.pruneLocked(now, window)
		if len(l.entries) >= l.max {
			return false
		}
	}
	l.entries[key] = &rateEntry{start: now, count: 1}
	return limit >= 1
}

func (l *rateLimiter) pruneLocked(now time.Time, window time.Duration) {
	for k, e := range l.entries {
		if now.Sub(e.start) >= window {
			delete(l.entries, k)
		}
	}
}

var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)

var (
	errDedupeBusy     = errors.New("too many pending input requests")
	errDedupeConflict = errors.New("request id reused with different input")
)

// inputFingerprint binds an idempotency key to the action, session and payload.
func inputFingerprint(action, sessionID string, payload []byte) string {
	h := sha256.New()
	h.Write([]byte(action))
	h.Write([]byte{0})
	h.Write([]byte(sessionID))
	h.Write([]byte{0})
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}

// requestDeduper prevents duplicate execution for the same device/request id
// within a bounded TTL. Concurrent duplicates wait and observe the first result.
type requestDeduper struct {
	mu      sync.Mutex
	entries map[string]*dedupeEntry
	ttl     time.Duration
	max     int
	now     func() time.Time
}

type dedupeEntry struct {
	done        chan struct{}
	completed   bool
	expires     time.Time
	fingerprint string
}

func newRequestDeduper() *requestDeduper {
	return &requestDeduper{
		entries: make(map[string]*dedupeEntry),
		ttl:     10 * time.Minute,
		max:     512,
		now:     time.Now,
	}
}

func (d *requestDeduper) pruneLocked(now time.Time) {
	for k, e := range d.entries {
		if e.completed && !now.Before(e.expires) {
			delete(d.entries, k)
		}
	}
}

// WaitOrReserve reserves key or waits for an in-flight request. If the request
// already completed successfully, duplicate is true and fn must not run.
func (d *requestDeduper) WaitOrReserve(ctx context.Context, key, fingerprint string) (finish func(success bool), duplicate bool, err error) {
	for {
		d.mu.Lock()
		now := d.now()
		d.pruneLocked(now)
		if e, ok := d.entries[key]; ok {
			if e.fingerprint != fingerprint {
				d.mu.Unlock()
				return nil, false, errDedupeConflict
			}
			if e.completed {
				d.mu.Unlock()
				return nil, true, nil
			}
			done := e.done
			d.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, false, ctx.Err()
			}
		}
		if len(d.entries) >= d.max {
			d.mu.Unlock()
			return nil, false, errDedupeBusy
		}
		e := &dedupeEntry{done: make(chan struct{}), fingerprint: fingerprint}
		d.entries[key] = e
		d.mu.Unlock()
		var once sync.Once
		finish = func(success bool) {
			once.Do(func() {
				d.mu.Lock()
				if success {
					e.completed = true
					e.expires = d.now().Add(d.ttl)
				} else {
					if cur := d.entries[key]; cur == e {
						delete(d.entries, key)
					}
				}
				close(e.done)
				d.mu.Unlock()
			})
		}
		return finish, false, nil
	}
}

type revocationReg struct {
	deviceID string
	ch       chan struct{}
}

// revocationHub closes active authenticated streams immediately on revocation.
type revocationHub struct {
	mu   sync.Mutex
	next uint64
	regs map[uint64]revocationReg
}

func newRevocationHub() *revocationHub {
	return &revocationHub{regs: make(map[uint64]revocationReg)}
}

func (r *revocationHub) register(deviceID string) (uint64, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.next++
	id := r.next
	ch := make(chan struct{})
	r.regs[id] = revocationReg{deviceID: deviceID, ch: ch}
	return id, ch
}

func (r *revocationHub) unregister(id uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.regs, id)
}

func (r *revocationHub) revokeDevice(deviceID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, reg := range r.regs {
		if reg.deviceID == deviceID {
			delete(r.regs, id)
			close(reg.ch)
		}
	}
}

func (r *revocationHub) revokeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, reg := range r.regs {
		delete(r.regs, id)
		close(reg.ch)
	}
}

// limitListener bounds concurrent accepted connections; excess connections are
// closed immediately rather than queued indefinitely.
type limitListener struct {
	net.Listener
	sem chan struct{}
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func newLimitListener(ln net.Listener, sem chan struct{}) net.Listener {
	return &limitListener{Listener: ln, sem: sem}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
		default:
			_ = c.Close()
		}
	}
}
