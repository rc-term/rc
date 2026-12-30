package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

type daemonDeps struct {
	backend Backend
	logger  *log.Logger
}

type Daemon struct {
	paths   Paths
	cfg     Config
	backend Backend
	store   *Store
	web     *WebServer
	logger  *log.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu             sync.Mutex
	startedAt      time.Time
	adminSrv       *http.Server
	httpSrv        *http.Server
	adminLn        net.Listener
	httpLn         net.Listener
	exposeGate     *gatedListener // primary exposure gate (E2EE listener); disabled at start
	e2eeSrv        *http.Server
	e2eeLn         net.Listener
	exposeGateE2EE *gatedListener // loopback ciphertext listener (E2EE mode), shares the gate state
	publisher      *bundlePublisher
	e2ee           *E2EEServer
	// Exposure TTL state (guarded by mu): a generation counter makes
	// manual on/off supersede any pending expiry timer.
	exposeTimer *time.Timer
	exposeUntil time.Time
	exposeGen   uint64
	// exposeCancel is closed on every exposure transition (guarded
	// by mu) so a tunnel-readiness wait holding tunnelOpMu can
	// abort promptly when off/expiry lands instead of delaying
	// the very shutdown that is waiting for the mutex.
	exposeCancel chan struct{}
	// Managed cloudflared child (tunnel_mode=managed), guarded by
	// mu; nil unless exposure is on with a managing tunnel.
	// tunnelOpMu serializes start/stop transitions (lock order:
	// tunnelOpMu before mu) so off/on can never overlap children.
	tunnel        *managedTunnel
	tunnelReady   atomic.Bool // local E2EE probe passed for the current managed tunnel
	tunnelOpMu    sync.Mutex
	tunnelStateMu sync.Mutex // serializes tunnel.json write/clear
	stopping      bool       // set by Stop under mu; rejects new exposure
	httpAddr      string
	stopOnce      sync.Once
	stopErr       error
	stopDone      chan struct{} // closed once when Stop completes
	fatalCh       chan error
	started       bool
	ownsSocket    bool
	lock          *daemonLock
}

// selfRcBin returns the absolute path of the running rc
// executable ("" when it cannot be determined, which fails web
// session creation closed).
func selfRcBin() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	abs, err := filepath.Abs(exe)
	if err != nil {
		return ""
	}
	return abs
}

func NewDaemon(paths Paths, cfg Config) (*Daemon, error) {
	return newDaemon(paths, cfg, nil)
}

func newDaemon(paths Paths, cfg Config, deps *daemonDeps) (*Daemon, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	if err := ensurePrivateDir(paths.DataDir); err != nil {
		return nil, err
	}
	logger := log.New(os.Stderr, "rc: ", log.LstdFlags)
	var backend Backend
	if deps != nil {
		if deps.logger != nil {
			logger = deps.logger
		}
		backend = deps.backend
	}
	if backend == nil {
		backend = &KeeperBackend{RunDir: paths.RunDir, RcBin: selfRcBin()}
	}
	deviceTTL := time.Duration(cfg.DeviceTTLDays) * 24 * time.Hour
	store, err := NewStore(paths.State, deviceTTL)
	if err != nil {
		return nil, err
	}
	store.SetMaxDevices(cfg.MaxDevices)
	if cfg.E2EEListen != "" {
		changed, err := store.ReconcileSingleOwner(cfg.MaxDevices, 30*24*time.Hour)
		if err != nil {
			return nil, fmt.Errorf("reconcile device state: %w", err)
		}
		if changed {
			logger.Printf("rc: single-owner reconciliation trimmed legacy device state (excess devices revoked, expiries clamped to 30d)")
		}
	}
	var macIdentity ed25519.PrivateKey
	if paths.MacIdentity != "" {
		macIdentity, err = loadOrCreateMacIdentity(paths.MacIdentity)
		if err != nil {
			return nil, err
		}
	} else {
		_, macIdentity, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate mac identity: %w", err)
		}
	}
	web, err := NewWebServer(WebOptions{Config: cfg, Backend: backend, Store: store, Logger: logger, MacIdentity: macIdentity})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{
		paths:    paths,
		cfg:      cfg,
		backend:  backend,
		store:    store,
		web:      web,
		logger:   logger,
		ctx:      ctx,
		cancel:   cancel,
		fatalCh:  make(chan error, 4),
		stopDone: make(chan struct{}),
	}
	if cfg.E2EEListen != "" {
		d.publisher = newBundlePublisher(macIdentity, store)
		if _, err := d.publisher.ensurePublished(); err != nil {
			web.Close()
			return nil, fmt.Errorf("publish E2EE bundle: %w", err)
		}
		e2eeSrv, err := NewE2EEServer(web, d.publisher, macIdentity, cfg)
		if err != nil {
			web.Close()
			return nil, err
		}
		d.e2ee = e2eeSrv
	}
	d.web.readOnlyHook = func() bool {
		// Deny whenever a gate exists and the window is read-only,
		// past its wall deadline, or not currently enabled: a write
		// queued across the end of a read-only window must not slip
		// through on the flag being cleared as exposure turns off.
		// One locked snapshot: never a torn mix of two windows.
		if d.exposeGate == nil {
			return false
		}
		enabled, readOnly, dl, _ := d.exposeGate.state().policy()
		if !enabled || readOnly {
			return true
		}
		if dl != 0 && time.Now().UnixNano() > dl {
			return true
		}
		return false
	}
	d.web.exposureHook = func() bool {
		if d.exposeGate == nil {
			return true // local-only mode: no gate to outlive
		}
		enabled, _, dl, _ := d.exposeGate.state().policy()
		if !enabled {
			return false
		}
		if dl != 0 && time.Now().UnixNano() > dl {
			return false
		}
		return true
	}
	d.web.exposureGenHook = func() uint64 {
		if d.exposeGate == nil {
			return 0
		}
		_, _, _, gen := d.exposeGate.state().policy()
		return gen
	}
	return d, nil
}

func (d *Daemon) Fatal() <-chan error { return d.fatalCh }

// Done is closed when Stop completes, however Stop was initiated
// (signal, /admin/shutdown RPC, test). The daemon main loop
// selects on it so RPC stops exit the process instead of
// leaking a socket-less zombie.
func (d *Daemon) Done() <-chan struct{} { return d.stopDone }

func (d *Daemon) HTTPAddr() string { return d.httpAddr }
func (d *Daemon) Socket() string   { return d.paths.Socket }

func prepareSocket(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("existing path %s is not a socket", path)
	}
	if conn, err := net.DialTimeout("unix", path, 250*time.Millisecond); err == nil {
		conn.Close()
		return errors.New("daemon already running for this data directory")
	}
	return os.Remove(path)
}

// gatedListener owns the underlying socket of a remote listener: while
// exposure is off the socket is closed (not merely refusing accepts),
// so a configured listener is unreachable — no SYN-ACK, no TLS bytes —
// until the owner explicitly enables it with `rc expose on`, including
// after daemon restarts and machine reboots (gate starts off). The
// underlying listener is (re)bound lazily by Accept while enabled.
// gateState is the shared enable/TTL/read-only/tracked-connection
// state behind the gated E2EE listener. Toggling it terminates
// accepted connections and closes the underlying socket.
type gateState struct {
	enabled atomic.Bool
	// readOnly, when true, server-enforces monitoring-only exposure:
	// paste/keys are refused under the auth gate.
	readOnly atomic.Bool
	// wallDeadline is the TTL wall-clock expiry (unix nano, 0 = none).
	// Monotonic timers freeze while macOS sleeps, so Accept also
	// checks the wall deadline: no connection is admitted past it
	// after wake.
	wallDeadline atomic.Int64

	// gen mirrors the daemon exposure generation, set on every
	// setExposure transition. onWallDisable, when set, runs
	// (without the gate mutex held) after an Accept-time
	// wall-deadline disable with the captured generation, so the
	// daemon can run the full exposure teardown (TTL/timer/tunnel)
	// only if that generation is still current.
	gen           atomic.Uint64
	onWallDisable func(gen uint64)

	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	listeners map[*gatedListener]struct{}
	// changed is closed and recreated on every enable toggle to wake
	// Accept loops waiting for exposure to turn on.
	changed chan struct{}
}

// changedChanLocked returns the current wakeup channel; caller holds mu.
func (s *gateState) changedChanLocked() chan struct{} {
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	return s.changed
}

// policy returns one consistent (enabled, readOnly, wallDeadline,
// gen) snapshot under mu. Authorization hooks must never read the
// atomics separately: a transition interleaved between reads could
// admit a write under a torn (enabled, !readOnly) pair that no
// single exposure window ever published.
func (s *gateState) policy() (enabled, readOnly bool, wallDeadline int64, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled.Load(), s.readOnly.Load(), s.wallDeadline.Load(), s.gen.Load()
}

// broadcastLocked wakes every Accept waiter; caller holds mu.
func (s *gateState) broadcastLocked() {
	ch := s.changedChanLocked()
	close(ch)
	s.changed = make(chan struct{})
}

type gatedListener struct {
	gate *gateState
	bind func() (net.Listener, error)
	stop <-chan struct{}
	done chan struct{}

	mu     sync.Mutex
	ln     net.Listener // nil while disabled or closed
	addr   net.Addr     // last bound address (startup-verified)
	closed bool
}

func newGatedListener(bind func() (net.Listener, error), gate *gateState, stop <-chan struct{}) *gatedListener {
	if gate == nil {
		gate = &gateState{}
	}
	g := &gatedListener{gate: gate, bind: bind, stop: stop, done: make(chan struct{})}
	gate.mu.Lock()
	if gate.listeners == nil {
		gate.listeners = map[*gatedListener]struct{}{}
	}
	gate.listeners[g] = struct{}{}
	gate.mu.Unlock()
	return g
}

func (g *gatedListener) state() *gateState { return g.gate }

// snapshotLocked returns tracked conns; caller holds s.mu.
func (s *gateState) snapshotLocked() []net.Conn {
	live := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		live = append(live, c)
	}
	return live
}

// closeUnderlyings closes the underlying socket of every listener
// sharing this gate (called outside s.mu after a disable).
func (s *gateState) closeUnderlyings() {
	s.mu.Lock()
	ls := make([]*gatedListener, 0, len(s.listeners))
	for l := range s.listeners {
		ls = append(ls, l)
	}
	s.mu.Unlock()
	for _, l := range ls {
		l.closeUnderlying()
	}
}

func (g *gatedListener) closeUnderlying() {
	g.mu.Lock()
	ln := g.ln
	g.ln = nil
	g.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

// trackedConn unregisters itself from the gate on close so SetEnabled
// (false) can terminate every live connection, including keep-alive
// HTTP connections and open SSE streams.
type trackedConn struct {
	net.Conn
	gate *gateState
	once sync.Once
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.gate.unregister(c) })
	return err
}

// registerLocked adds c to the tracked set; caller must hold s.mu.
func (s *gateState) registerLocked(c net.Conn) {
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.conns[c] = struct{}{}
}

func (s *gateState) unregister(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, c)
}

func (g *gatedListener) Accept() (net.Conn, error) {
	st := g.state()
	for {
		// Ensure an underlying listener exists while enabled; while
		// disabled its socket stays closed and we wait for the next
		// enable broadcast (or shutdown).
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			return nil, http.ErrServerClosed
		}
		if !st.enabled.Load() {
			ln := g.ln
			g.ln = nil
			g.mu.Unlock()
			if ln != nil {
				_ = ln.Close()
			}
			// Capture the wakeup channel and re-check enabled
			// atomically under st.mu: a toggle landing between the
			// enabled check above and the capture would otherwise
			// park this loop on the NEXT channel while exposure is
			// already on (missed wakeup — socket never rebinds,
			// status reports exposed on a dead port).
			st.mu.Lock()
			ch := st.changedChanLocked()
			stillDisabled := !st.enabled.Load()
			st.mu.Unlock()
			if !stillDisabled {
				continue
			}
			select {
			case <-ch:
				continue
			case <-g.done:
				return nil, http.ErrServerClosed
			case <-g.stop:
				return nil, http.ErrServerClosed
			}
		}
		if g.ln == nil {
			ln, err := g.bind()
			if err != nil {
				g.mu.Unlock()
				// Transient bind failure (port still settling on
				// re-enable): wait briefly or for the next toggle,
				// then retry instead of failing the HTTP server.
				st.mu.Lock()
				ch := st.changedChanLocked()
				st.mu.Unlock()
				select {
				case <-time.After(250 * time.Millisecond):
					continue
				case <-ch:
					continue
				case <-g.done:
					return nil, http.ErrServerClosed
				case <-g.stop:
					return nil, http.ErrServerClosed
				}
			}
			g.ln = ln
			g.addr = ln.Addr()
		}
		ln := g.ln
		g.mu.Unlock()

		c, err := ln.Accept()
		if err != nil {
			g.mu.Lock()
			// intentional: the socket was closed under us by a
			// disable (or replaced by a rebind) while Accept was
			// blocked. Returning that ErrClosed to http.Server
			// would kill the serve loop permanently; loop instead
			// and re-evaluate the gate (which may already be back on).
			intentional := g.ln != ln
			closed := g.closed
			temporary := false
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				temporary = true
			}
			cleared := false
			if !intentional && !closed && !temporary && g.ln == ln {
				g.ln = nil
				cleared = true
			}
			g.mu.Unlock()
			if cleared {
				// We took exclusive ownership by clearing g.ln:
				// close now, before any continue path can orphan
				// the bound socket (closeUnderlying would find nil).
				_ = ln.Close()
			}
			if closed {
				return nil, http.ErrServerClosed
			}
			if intentional || !st.enabled.Load() {
				continue
			}
			if temporary {
				// Serve backs off and retries Accept: keep g.ln
				// bound so the retry reuses this socket instead of
				// leaking it (rebind would hit EADDRINUSE forever,
				// and disable could no longer close it).
				return nil, err
			}
			return nil, err
		}
		// Check-and-register atomically with respect to
		// SetEnabled(false)'s store-and-snapshot (same mutex): a
		// connection must never slip between the enabled check and
		// the kill snapshot.
		st.mu.Lock()
		if st.enabled.Load() {
			if dl := st.wallDeadline.Load(); dl != 0 && time.Now().UnixNano() > dl {
				// TTL wall deadline passed (e.g. the Mac slept
				// through the monotonic timer): disable now and
				// close every tracked connection, then run the
				// daemon teardown hook (timer/tunnel) outside the lock.
				gen := st.gen.Load()
				st.enabled.Store(false)
				st.wallDeadline.Store(0)
				st.broadcastLocked()
				live := st.snapshotLocked()
				st.mu.Unlock()
				if st.onWallDisable != nil {
					st.onWallDisable(gen)
				}
				for _, cc := range live {
					_ = cc.Close()
				}
				_ = c.Close()
				st.closeUnderlyings()
				continue
			}
		}
		if st.enabled.Load() {
			tc := &trackedConn{Conn: c, gate: st}
			st.registerLocked(tc)
			st.mu.Unlock()
			return tc, nil
		}
		st.mu.Unlock()
		_ = c.Close()
	}
}

func (g *gatedListener) Close() error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	ln := g.ln
	g.ln = nil
	g.mu.Unlock()
	close(g.done)
	g.gate.mu.Lock()
	delete(g.gate.listeners, g)
	g.gate.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (g *gatedListener) Addr() net.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.addr != nil {
		return g.addr
	}
	return &net.TCPAddr{}
}

func (g *gatedListener) Enabled() bool { return g.state().enabled.Load() }

// applyExposure atomically publishes a full exposure transition
// (enabled, generation, wall deadline, read-only) under s.mu, so an
// Accept-time wall-deadline teardown can never observe a torn
// (gen, deadline) pair and kill a newer window. Caller serializes
// transitions (daemon.mu); connection/socket teardown runs outside
// the lock like setEnabled.
func (s *gateState) applyExposure(enabled bool, gen uint64, deadline time.Time, readOnly bool) {
	s.mu.Lock()
	if enabled {
		// Publish gen/deadline/readOnly BEFORE enabled so lock-free
		// observers (write gate) never see (enabled && !readOnly)
		// torn from an OFF -> RO transition.
		s.gen.Store(gen)
		if deadline.IsZero() {
			s.wallDeadline.Store(0)
		} else {
			s.wallDeadline.Store(deadline.UnixNano())
		}
		s.readOnly.Store(readOnly)
		s.enabled.Store(true)
	} else {
		s.enabled.Store(false)
		s.gen.Store(gen)
		s.wallDeadline.Store(0)
		s.readOnly.Store(readOnly)
	}
	s.broadcastLocked()
	var live []net.Conn
	if !enabled {
		live = s.snapshotLocked()
	}
	s.mu.Unlock()
	for _, c := range live {
		_ = c.Close()
	}
	if !enabled {
		s.closeUnderlyings()
	}
}

// Exposure windows are finite by default: `rc expose on` without an
// explicit --ttl lasts defaultExposeTTL, and no window may exceed
// maxExposeTTL. There is no indefinite-exposure path.
const (
	defaultExposeTTL = 24 * time.Hour
	maxExposeTTL     = 24 * time.Hour
)

// setExposure toggles the shared remote-listener gate (the E2EE
// listener lifecycle) with a
// mandatory finite TTL: zero means defaultExposeTTL. The expiry timer
// is generation-guarded: any later manual toggle or new TTL
// supersedes it, so a stale timer can never disable a newer exposure
// window. Expiry closes live connections and underlying sockets
// immediately (trackedConn termination in SetEnabled).
// boolPtr returns a pointer to b (explicit read-only choices).
func boolPtr(b bool) *bool { return &b }

// setExposure transitions exposure. readOnly nil means "retain
// the gate's current read-only policy", resolved UNDER d.mu at
// transition time — never by a caller-side pre-read that a
// concurrent explicit enable can stale (closure H07). The CLI
// always passes an explicit pointer; the dashboard passes nil.
func (d *Daemon) setExposure(enabled bool, ttl time.Duration, readOnly *bool) error {
	if d.exposeGate == nil {
		return errors.New("no remote listener is configured (e2ee_listen)")
	}
	if ttl < 0 {
		return fmt.Errorf("expose ttl %s must not be negative", ttl)
	}
	if enabled && ttl == 0 {
		ttl = defaultExposeTTL
	}
	if enabled && ttl > maxExposeTTL {
		return fmt.Errorf("expose ttl %s exceeds maximum %s", ttl, maxExposeTTL)
	}
	if !enabled {
		// Abort any in-flight startup BEFORE taking tunnelOpMu:
		// the readiness wait holds it, and OFF must not queue
		// behind up to the full readiness timeout.
		d.cancelExposureStartup(0)
		d.tunnelOpMu.Lock()
		defer d.tunnelOpMu.Unlock()
		d.mu.Lock()
		d.setExposureLocked(false, 0, false)
		mt := d.takeTunnelLocked()
		d.mu.Unlock()
		if mt != nil {
			d.stopTunnel(mt, tunnelStopGrace)
		}
		return nil
	}
	d.tunnelOpMu.Lock()
	defer d.tunnelOpMu.Unlock()
	// Preflight managed mode BEFORE flipping the gate: a bad
	// binary/config must never open the listener even briefly.
	if d.cfg.TunnelMode == "managed" {
		if _, err := resolveCloudflaredBin(d.cfg.CloudflaredPath); err != nil {
			return err
		}
		if err := validateTunnelConfigFile(d.cfg.TunnelConfig, d.cfg); err != nil {
			return err
		}
	}
	d.mu.Lock()
	if d.stopping || (d.ctx != nil && d.ctx.Err() != nil) {
		d.mu.Unlock()
		return errors.New("daemon is shutting down")
	}
	ro := false
	if readOnly != nil {
		ro = *readOnly
	} else {
		_, ro, _, _ = d.exposeGate.state().policy()
	}
	d.setExposureLocked(true, ttl, ro)
	gen := d.exposeGen
	exposeCancel := d.exposeCancel
	var mt *managedTunnel
	if d.cfg.TunnelMode == "managed" {
		if d.tunnel != nil && d.tunnel.alive() {
			mt = d.tunnel
			mt.gen = gen
		} else {
			m, serr := d.startTunnelLocked(gen)
			if serr != nil {
				d.setExposureLocked(false, 0, false)
				d.mu.Unlock()
				return serr
			}
			mt = m
		}
	}
	d.mu.Unlock()
	if mt != nil {
		if rerr := d.waitTunnelReady(mt, gen); rerr != nil {
			// Roll back only if this generation still owns the
			// tunnel; a newer manual toggle supersedes and its
			// (possibly reused) tunnel must not be stopped.
			// Closure M23 delta3: a cancel bumped exposeGen
			// WITHOUT touching exposeGate, so exposeGen != gen
			// no longer proves supersession. While tunnelOpMu
			// is held no newer enable can have taken over —
			// if our tunnel is still the live handle for this
			// generation, rollback must close the gate itself
			// BEFORE stopTunnel, never leaving exposure live
			// (and exposureGenHook reporting the old gen) for
			// the whole stop window.
			d.mu.Lock()
			var dead *managedTunnel
			if d.rollbackMustDisableLocked(gen, mt) {
				d.setExposureLocked(false, 0, false)
			}
			if d.tunnel == mt && mt.gen == gen {
				dead = d.peekTunnelLocked()
			}
			d.mu.Unlock()
			if dead != nil {
				grace := tunnelStopGrace
				if d.ctx != nil && d.ctx.Err() != nil {
					grace = 2 * time.Second
				}
				if serr := d.stopTunnel(dead, grace); serr != nil {
					d.logger.Printf("tunnel rollback stop incomplete: %v", serr)
				}
			}
			return rerr
		}
	}
	// Restore-on-enable (delta5 D5-05): a revoking OFF recorded
	// the exact share identities it cleared; restore precisely
	// those that still match a live keeper, through the same
	// exact-identity AddShare path as `rc share`. Sessions that
	// were explicitly unshared or never shared are NOT touched.
	// Generation- and cancellation-scoped (D5-06/D5-07): a cancel
	// (off/expiry) aborts discovery promptly so tunnelOpMu — and
	// with it emergency off — is never held hostage by it.
	d.restorePendingShares(gen, exposeCancel)
	return nil
}

// restorePendingShares re-registers shares for the exact session
// identities a previous revoking Off() recorded (delta5 D5-05),
// still-matching live keepers only, via the exact-identity
// AddShare path. Each commit is serialized with /admin/unshare on
// authGate and re-verifies that this exposure generation is still
// current and enabled (D5-06); discovery aborts promptly on cancel
// so emergency off never waits on it (D5-07). Dead or mismatched
// pending identities are forgotten. Best-effort: never fails the
// enable itself.
func (d *Daemon) restorePendingShares(gen uint64, exposeCancel <-chan struct{}) {
	if d.backend == nil || d.store == nil {
		return
	}
	pendings := d.store.PendingReshares()
	if len(pendings) == 0 {
		return
	}
	ctx := context.Background()
	if d.ctx != nil {
		ctx = d.ctx
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if exposeCancel != nil {
		// Capture only locals: ctx/cancel must never be
		// reassigned while this goroutine can read them.
		done := ctx.Done()
		go func() {
			select {
			case <-exposeCancel:
				cancel()
			case <-done:
			}
		}()
	}
	ctx, cancelTimeout := context.WithTimeout(ctx, 3*time.Second)
	defer cancelTimeout()

	var restored, drop int
	var dropIDs []string
loop:
	for _, p := range pendings {
		if ctx.Err() != nil {
			break
		}
		// Backend Meta is not ctx-interruptible (dial+hello bounded
		// by the backend timeout): run it behind a select so cancel
		// (emergency off) aborts discovery promptly instead of
		// holding tunnelOpMu for the full backend timeout (D5-07).
		// The buffered channel lets the goroutine always finish.
		type metaResult struct {
			meta backendSession
			err  error
		}
		metaCh := make(chan metaResult, 1)
		go func() {
			m, e := d.backend.Meta(ctx, p.SessionID)
			metaCh <- metaResult{m, e}
		}()
		var meta backendSession
		var err error
		select {
		case r := <-metaCh:
			meta, err = r.meta, r.err
		case <-ctx.Done():
			break loop
		}
		if err != nil {
			dropIDs = append(dropIDs, p.SessionID)
			continue
		}
		if meta.ID != p.SessionID || meta.Name != p.Name || meta.Created != p.Created ||
			meta.KeeperPID != p.KeeperPID || meta.KeeperStarted != p.KeeperStarted {
			// Recreated/renamed keeper: the recorded identity is
			// gone; never resurrect a lookalike (D5-05).
			dropIDs = append(dropIDs, p.SessionID)
			continue
		}
		// Serialize with unshare/revoke (authGate) and verify this
		// generation is still the live exposure before committing.
		if d.web != nil {
			d.web.authGate.Lock()
		}
		d.mu.Lock()
		current := !d.stopping && gen == d.exposeGen && d.exposeGate != nil && d.exposeGate.Enabled()
		d.mu.Unlock()
		if !current {
			if d.web != nil {
				d.web.authGate.Unlock()
			}
			break loop
		}
		// Atomic pending-consume + share commit (delta6 D5-06):
		// if a concurrent unshare removed the pending record
		// after our snapshot, RestoreShare commits nothing.
		_, committed, aerr := d.store.RestoreShare(meta)
		if d.web != nil {
			d.web.authGate.Unlock()
		}
		if aerr != nil {
			d.logger.Printf("restore on enable: session %s skipped: %v", meta.ID, aerr)
			continue
		}
		if committed {
			restored++
		}
	}
	if len(dropIDs) > 0 {
		if err := d.store.DropPendingReshares(dropIDs...); err != nil {
			d.logger.Printf("restore on enable: forget dead pending shares failed: %v", err)
		} else {
			drop = len(dropIDs)
		}
	}
	if restored > 0 || drop > 0 {
		d.logger.Printf("restore on enable: %d session(s) re-shared, %d stale pending forgotten", restored, drop)
	}
}

// rollbackMustDisableLocked reports whether a failed/cancelled
// startup must close the gate itself. Caller holds d.mu (and
// tunnelOpMu via setExposure). True when the generation is still
// current, or when the startup's tunnel is still the live handle
// for that generation (cancel bumped exposeGen but left
// exposeGate enabled — closure M23 delta3).
func (d *Daemon) rollbackMustDisableLocked(gen uint64, mt *managedTunnel) bool {
	if d.exposeGen == gen {
		return true
	}
	return mt != nil && d.tunnel == mt && mt.gen == gen
}

// disableIfGen disables exposure only if gen is still the current
// exposure generation, atomically under d.mu: a stale TTL timer or
// watchdog can never disable a newer manual enable (no TOCTOU gap
// between the check and the disable).
func (d *Daemon) disableIfGen(gen uint64) {
	if d.exposeGate == nil {
		return
	}
	cancelled, afterGen := d.cancelExposureStartup(gen)
	if !cancelled {
		return // stale TTL timer: a newer generation owns exposure
	}
	d.tunnelOpMu.Lock()
	defer d.tunnelOpMu.Unlock()
	d.mu.Lock()
	// Closure M23: the cancel itself bumped the generation, so
	// the disable proceeds only if NOBODY transitioned since
	// (exposeGen still equals the post-cancel value).
	if d.exposeGen != afterGen {
		d.mu.Unlock()
		return
	}
	d.setExposureLocked(false, 0, false)
	mt := d.peekTunnelLocked()
	d.mu.Unlock()
	if mt != nil {
		if err := d.stopTunnel(mt, tunnelStopGrace); err != nil {
			d.logger.Printf("tunnel stop on ttl expiry incomplete: %v", err)
		}
	}
	d.logger.Printf("remote exposure auto-disabled (ttl expired)")
}

// emergencyOff disables exposure and revokes all remote access
// atomically under d.mu, so a concurrent /admin/expose cannot land
// between the gate flip and the revoke (admin requests run
// concurrently; the gate drop stays first and unconditional).
func (d *Daemon) emergencyOff() (int, int, error) {
	d.cancelExposureStartup(0)
	d.tunnelOpMu.Lock()
	defer d.tunnelOpMu.Unlock()
	d.mu.Lock()
	if d.exposeGate != nil {
		d.setExposureLocked(false, 0, false)
	}
	mt := d.peekTunnelLocked()
	devices, shares, err := d.web.Off()
	d.mu.Unlock()
	if mt != nil {
		if terr := d.stopTunnel(mt, tunnelStopGrace); terr != nil && err == nil {
			err = terr
		}
	}
	return devices, shares, err
}

// rotateExposureCancelLocked closes the previous startup-cancel
// channel and installs a fresh one for the new generation. Caller
// holds d.mu.
func (d *Daemon) rotateExposureCancelLocked() {
	if d.exposeCancel != nil {
		close(d.exposeCancel)
	}
	d.exposeCancel = make(chan struct{})
}

// cancelExposureStartup aborts any in-flight tunnel-readiness wait
// WITHOUT taking tunnelOpMu, so off/expiry can interrupt a startup
// that currently holds it. gen == 0 cancels unconditionally; a
// nonzero gen cancels only while it is still the current exposure
// generation (a stale TTL timer must not abort a newer startup).
// A successful cancel BUMPS exposeGen (closure M23): a waiter that
// captures its channel only after this call must still observe the
// invalidation via the generation check, never a nil channel +
// unchanged gen false-success. Returns whether the current
// generation was cancelled and the exposeGen value resulting from
// the operation (post-bump when cancelled).
func (d *Daemon) cancelExposureStartup(gen uint64) (bool, uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if gen != 0 && d.exposeGen != gen {
		return false, d.exposeGen
	}
	d.exposeGen++
	if d.exposeCancel != nil {
		close(d.exposeCancel)
		d.exposeCancel = nil
	}
	return true, d.exposeGen
}

// setExposureLocked performs the exposure transition; caller holds
// d.mu and has validated ttl bounds.
func (d *Daemon) setExposureLocked(enabled bool, ttl time.Duration, readOnly bool) {
	d.exposeGen++
	gen := d.exposeGen
	d.rotateExposureCancelLocked()
	if d.exposeTimer != nil {
		d.exposeTimer.Stop()
		d.exposeTimer = nil
	}
	d.exposeUntil = time.Time{}
	var deadline time.Time
	if enabled && ttl > 0 {
		until := time.Now().Add(ttl)
		deadline = until
		d.exposeUntil = until
		d.exposeTimer = time.AfterFunc(ttl, func() { d.disableIfGen(gen) })
		// Wall-clock watchdog: monotonic timers may not fire
		// promptly when the Mac sleeps through the deadline, so
		// poll the generation + wall deadline proactively. The
		// Accept-time wall check in the gate remains as the
		// admission backstop.
		go func(gen uint64, until time.Time) {
			t := time.NewTicker(5 * time.Second)
			defer t.Stop()
			var done <-chan struct{}
			if d.ctx != nil {
				done = d.ctx.Done()
			}
			for {
				select {
				case <-done:
					return
				case <-t.C:
				}
				d.mu.Lock()
				cur := d.exposeGen
				d.mu.Unlock()
				if cur != gen {
					return
				}
				if time.Now().UnixNano() >= until.UnixNano() {
					d.disableIfGen(gen)
					return
				}
			}
		}(gen, until)
	}
	// Publish the transition atomically first: closing tracked
	// connections/sockets unblocks any stalled in-flight response,
	// so draining below cannot stall `rc expose off` behind a slow
	// client (the previous drain-first order could block past the
	// admin timeout while still reporting exposed). Writers queued
	// behind inputLocks re-check readOnly()/enabled under authGate
	// and are refused; writers already executing were admitted
	// under the old window and drain here before we return.
	//
	// The read-only POLICY is retained across disable: the gate
	// stores the last explicitly requested mode while off, so a
	// later bare enable (dashboard O, which omits read_only)
	// restores exactly that policy instead of silently becoming
	// writable. Explicit enables always pass their requested mode.
	policyRO := readOnly
	if !enabled {
		_, policyRO, _, _ = d.exposeGate.state().policy()
	}
	d.exposeGate.state().applyExposure(enabled, gen, deadline, policyRO)
	if !enabled && d.web != nil {
		// Outstanding PoP challenges belong to the window that just
		// ended; queued writes re-check authorization under the gate
		// and queued reads die with their connections.
		d.web.clearPoPChallenges()
	}
	if d.web != nil {
		d.web.authGate.Lock()
		d.web.authGate.Unlock()
	}
}

// exposedUntil returns the scheduled auto-off instant, or the zero
// time when exposure is off or has no TTL.
func (d *Daemon) exposedUntil() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.exposeGate == nil || !d.exposeGate.Enabled() {
		return time.Time{}
	}
	return d.exposeUntil
}

func verifyLoopbackListener(ln net.Listener) error {
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		return fmt.Errorf("refusing non-loopback listener %s", ln.Addr())
	}
	return nil
}

func (d *Daemon) Start() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.started {
		return errors.New("daemon already started")
	}
	if err := ensurePrivateDir(d.paths.DataDir); err != nil {
		return err
	}
	// Reuse a lock taken by the caller before construction
	// (cmdDaemon); only acquire here when Start is used standalone.
	if d.lock == nil {
		lock, err := acquireDaemonLock(d.paths.DataDir)
		if err != nil {
			return err
		}
		d.lock = lock
	}
	// Reap a verified orphan tunnel from a killed previous
	// daemon only now that the daemon lock is held (a second
	// Start or a lock-losing daemon must never signal the live
	// daemon's tunnel). Exposure itself never auto-starts.
	d.cleanupOrphanTunnel()
	if err := prepareSocket(d.paths.Socket); err != nil {
		d.lock.Close()
		d.lock = nil
		return err
	}
	cleanup := func() {
		if d.lock != nil {
			d.lock.Close()
			d.lock = nil
		}
		if d.adminLn != nil {
			_ = d.adminLn.Close()
			if d.ownsSocket {
				_ = os.Remove(d.paths.Socket)
				d.ownsSocket = false
			}
			d.adminLn = nil
		}
		if d.httpLn != nil {
			_ = d.httpLn.Close()
			d.httpLn = nil
		}
		if d.e2eeLn != nil {
			_ = d.e2eeLn.Close()
			d.e2eeLn = nil
		}
		d.adminSrv = nil
		d.httpSrv = nil
		d.e2eeSrv = nil
		d.exposeGate = nil
		d.exposeGateE2EE = nil
	}

	adminLn, err := net.Listen("unix", d.paths.Socket)
	if err != nil {
		cleanup()
		return fmt.Errorf("listen unix socket: %w", err)
	}
	d.adminLn = adminLn
	d.ownsSocket = true
	if err := os.Chmod(d.paths.Socket, 0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod socket: %w", err)
	}
	adminLimited := newLimitListener(adminLn, make(chan struct{}, 8))
	d.adminSrv = &http.Server{
		Handler:           d.adminHandler(),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      25 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          d.logger,
		BaseContext:       func(net.Listener) context.Context { return d.ctx },
	}

	// The plain HTTP loopback listener is bound only in local-only
	// mode. When a remote TLS listener is configured it is not bound
	// at all: no ungated parallel web server, no non-Secure cookie
	// path, and `rc expose off` leaves zero web endpoints reachable.
	// Local administration remains available on the Unix socket.
	remoteTLS := d.cfg.E2EEListen != ""
	var httpSrv *http.Server
	loopbackSem := make(chan struct{}, d.cfg.MaxConnections)
	publicSem := make(chan struct{}, d.cfg.MaxConnections)
	if !remoteTLS {
		tcpLn, err := net.Listen("tcp", d.cfg.Listen)
		if err != nil {
			cleanup()
			return fmt.Errorf("listen %s: %w", d.cfg.Listen, err)
		}
		if err := verifyLoopbackListener(tcpLn); err != nil {
			tcpLn.Close()
			cleanup()
			return err
		}
		d.httpLn = tcpLn
		d.httpAddr = tcpLn.Addr().String()
		httpSrv = &http.Server{
			Handler:           d.web,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          d.logger,
			BaseContext:       func(net.Listener) context.Context { return d.ctx },
		}
		d.httpSrv = httpSrv
	}

	type tlsEntry struct {
		srv *http.Server
		ln  net.Listener
		sem chan struct{}
	}
	var plainEntries []tlsEntry
	if d.cfg.E2EEListen != "" {
		raw, err := net.Listen("tcp", d.cfg.E2EEListen)
		if err != nil {
			cleanup()
			return fmt.Errorf("listen e2ee %s: %w", d.cfg.E2EEListen, err)
		}
		if err := verifyLoopbackListener(raw); err != nil {
			raw.Close()
			cleanup()
			return err
		}
		gate := &gateState{onWallDisable: func(gen uint64) { d.disableIfGen(gen) }}
		bindE2EE := func() (net.Listener, error) {
			ln, lerr := net.Listen("tcp", d.cfg.E2EEListen)
			if lerr != nil {
				return nil, lerr
			}
			if verr := verifyLoopbackListener(ln); verr != nil {
				ln.Close()
				return nil, verr
			}
			return ln, nil
		}
		gated := newGatedListener(bindE2EE, gate, d.ctx.Done())
		gated.addr = raw.Addr()
		_ = raw.Close()
		d.exposeGateE2EE = gated
		d.e2eeLn = gated
		d.exposeGate = gated
		d.e2eeSrv = &http.Server{
			Handler:           d.e2ee.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          d.logger,
			BaseContext:       func(net.Listener) context.Context { return d.ctx },
		}
		plainEntries = append(plainEntries, tlsEntry{srv: d.e2eeSrv, ln: gated, sem: publicSem})
	}

	d.startedAt = time.Now()
	d.started = true

	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		err := d.adminSrv.Serve(adminLimited)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.reportFatal(fmt.Errorf("admin server: %w", err))
		}
	}()

	if d.httpLn != nil {
		httpLimited := newLimitListener(d.httpLn, loopbackSem)
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			err := httpSrv.Serve(httpLimited)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				d.reportFatal(fmt.Errorf("http server: %w", err))
			}
		}()
	}

	for _, e := range plainEntries {
		limited := newLimitListener(e.ln, e.sem)
		d.wg.Add(1)
		go func(srv *http.Server, ln net.Listener) {
			defer d.wg.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				d.reportFatal(fmt.Errorf("e2ee server: %w", err))
			}
		}(e.srv, limited)
	}

	return nil
}

func (d *Daemon) reportFatal(err error) {
	select {
	case d.fatalCh <- err:
	default:
	}
}

// shutdownHTTPServer attempts a short graceful drain, then force-closes the
// server so daemon shutdown is always bounded. Daemon stop never needs to keep
// HTTP clients connected; keeper sessions are unaffected either way.
func shutdownHTTPServer(s *http.Server, ctx context.Context) {
	s.SetKeepAlivesEnabled(false)
	if err := ctx.Err(); err != nil {
		_ = s.Close()
		return
	}
	grace := 750 * time.Millisecond
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			_ = s.Close()
			return
		}
		if half := remaining / 2; half < grace {
			grace = half
		}
	}
	gctx, cancel := context.WithTimeout(ctx, grace)
	defer cancel()
	if err := s.Shutdown(gctx); err != nil {
		_ = s.Close()
	}
}

func (d *Daemon) Stop(ctx context.Context) error {
	d.stopOnce.Do(func() {
		d.cancel()
		servers := []*http.Server{}
		var adminSrv *http.Server
		d.mu.Lock()
		if d.exposeTimer != nil {
			d.exposeTimer.Stop()
			d.exposeTimer = nil
		}
		// Reject new exposure spawns and invalidate the watchdog
		// generation so a late tick can never resurrect teardown
		// on a stopped daemon.
		d.stopping = true
		d.exposeGen++
		d.rotateExposureCancelLocked()
		if d.adminSrv != nil {
			adminSrv = d.adminSrv
		}
		if d.httpSrv != nil {
			servers = append(servers, d.httpSrv)
		}
		if d.e2eeSrv != nil {
			servers = append(servers, d.e2eeSrv)
		}
		socket := d.paths.Socket
		d.mu.Unlock()

		// Shut the admin server down before touching the
		// tunnel, so an in-flight expose request cannot
		// spawn a cloudflared
		// after shutdown (setExposure also refuses while
		// stopping, but closing the admin surface first makes
		// the race structurally impossible).
		if adminSrv != nil {
			shutdownHTTPServer(adminSrv, ctx)
		}
		d.tunnelOpMu.Lock()
		d.mu.Lock()
		mt := d.peekTunnelLocked()
		d.mu.Unlock()
		if mt != nil {
			if err := d.stopTunnel(mt, 2*time.Second); err != nil {
				d.logger.Printf("tunnel stop during shutdown incomplete: %v", err)
			}
		}
		d.tunnelOpMu.Unlock()

		errCh := make(chan error, len(servers)+4)
		var shutdownWG sync.WaitGroup
		for _, srv := range servers {
			shutdownWG.Add(1)
			go func(s *http.Server) {
				defer shutdownWG.Done()
				shutdownHTTPServer(s, ctx)
			}(srv)
		}

		// Close the web layer/hub in parallel; it is bounded by ctx.
		if err := d.web.CloseContext(ctx); err != nil {
			errCh <- err
		}
		shutdownWG.Wait()

		serveDone := make(chan struct{})
		go func() {
			d.wg.Wait()
			close(serveDone)
		}()
		select {
		case <-serveDone:
		case <-ctx.Done():
			errCh <- ctx.Err()
		}

		// Persist state while the flock is still held so a successor cannot load
		// the file and then be overwritten by this instance's pending flush.
		if err := d.store.Flush(); err != nil {
			errCh <- err
		}
		d.mu.Lock()
		if d.ownsSocket {
			_ = os.Remove(socket)
			d.ownsSocket = false
		}
		if d.lock != nil {
			d.lock.Close()
			d.lock = nil
		}
		d.mu.Unlock()
		close(errCh)
		for err := range errCh {
			if err != nil && d.stopErr == nil {
				d.stopErr = err
			}
		}
		// Wake the daemon main loop: an RPC-initiated Stop never
		// arrives via signal/Fatal, and without this the process
		// would sleep forever after releasing socket+lock,
		// leaking a zombie daemon per isolated stop (closure
		// review NEW-shutdown). Done is closed exactly once by
		// stopOnce.
		if d.stopDone != nil {
			close(d.stopDone)
		}
	})
	return d.stopErr
}
