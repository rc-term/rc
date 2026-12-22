package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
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
	tlsCfg  *tls.Config
	logger  *log.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu             sync.Mutex
	startedAt      time.Time
	adminSrv       *http.Server
	httpSrv        *http.Server
	tlsSrv         *http.Server
	tlsSrvV4       *http.Server
	adminLn        net.Listener
	httpLn         net.Listener
	tlsLn          net.Listener
	tlsLnV4        net.Listener
	exposeGate     *gatedListener // primary direct listener; disabled at start
	pcp            *pcpManager    // non-nil only with pcp_enabled; mappings follow the gate
	exposeGateV4   *gatedListener // optional IPv4 companion, shares the primary gate state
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
	// Managed cloudflared child (tunnel_mode=managed), guarded by
	// mu; nil unless exposure is on with a managing tunnel.
	// tunnelOpMu serializes start/stop transitions (lock order:
	// tunnelOpMu before mu) so off/on can never overlap children.
	tunnel        *managedTunnel
	tunnelOpMu    sync.Mutex
	tunnelStateMu sync.Mutex // serializes tunnel.json write/clear
	stopping      bool       // set by Stop under mu; rejects new exposure
	httpAddr      string
	tlsAddr       string
	stopOnce      sync.Once
	stopErr       error
	fatalCh       chan error
	started       bool
	ownsSocket    bool
	lock          *daemonLock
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
		backend = &KeeperBackend{RunDir: paths.RunDir}
	}
	deviceTTL := time.Duration(cfg.DeviceTTLDays) * 24 * time.Hour
	store, err := NewStore(paths.State, deviceTTL)
	if err != nil {
		return nil, err
	}
	store.SetMaxDevices(cfg.MaxDevices)
	if cfg.TLSListen != "" || cfg.DirectListen != "" || cfg.DirectListenV4 != "" || cfg.E2EEListen != "" {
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
	var tlsCfg *tls.Config
	if cfg.TLSListen != "" || cfg.DirectListen != "" || cfg.DirectListenV4 != "" {
		tlsCfg, err = loadTLS(cfg, logger.Printf)
		if err != nil {
			web.Close()
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{
		paths:   paths,
		cfg:     cfg,
		backend: backend,
		store:   store,
		web:     web,
		tlsCfg:  tlsCfg,
		logger:  logger,
		ctx:     ctx,
		cancel:  cancel,
		fatalCh: make(chan error, 4),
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
		if d.exposeGate == nil {
			return false
		}
		st := d.exposeGate.state()
		if !st.enabled.Load() || st.readOnly.Load() {
			return true
		}
		if dl := st.wallDeadline.Load(); dl != 0 && time.Now().UnixNano() > dl {
			return true
		}
		return false
	}
	d.web.exposureHook = func() bool {
		if d.exposeGate == nil {
			return true // local-only mode: no gate to outlive
		}
		st := d.exposeGate.state()
		if !st.enabled.Load() {
			return false
		}
		if dl := st.wallDeadline.Load(); dl != 0 && time.Now().UnixNano() > dl {
			return false
		}
		return true
	}
	if cfg.PCPEnabled {
		if nonces, nerr := loadOrCreatePCPNonces(paths.DataDir); nerr != nil {
			logger.Printf("rc: pcp disabled: %v", nerr)
		} else {
			d.pcp = &pcpManager{
				nonces:     nonces,
				specs:      d.pcpSpecs,
				gatewayFor: pcpGateway,
				enabled:    func() bool { return d.exposeGate != nil && d.exposeGate.Enabled() },
				logf:       logger.Printf,
			}
		}
	}
	return d, nil
}

func (d *Daemon) Fatal() <-chan error { return d.fatalCh }

func (d *Daemon) HTTPAddr() string { return d.httpAddr }
func (d *Daemon) TLSAddr() string  { return d.tlsAddr }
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
// state behind one or two gated listeners (dual-stack direct, or the
// single tls_listen behind a relay). Toggling it terminates
// connections accepted through any listener and closes every
// underlying socket.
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
	// daemon can run the full exposure teardown (TTL/timer/PCP)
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
				// daemon teardown hook (timer/PCP) outside the lock.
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
	defaultExposeTTL = 4 * time.Hour
	maxExposeTTL     = 24 * time.Hour
)

// setExposure toggles the shared remote-listener gate (direct IPv4/
// IPv6 and tls_listen behind a relay share this one lifecycle) with a
// mandatory finite TTL: zero means defaultExposeTTL. The expiry timer
// is generation-guarded: any later manual toggle or new TTL
// supersedes it, so a stale timer can never disable a newer exposure
// window. Expiry closes live connections and underlying sockets
// immediately (trackedConn termination in SetEnabled).
func (d *Daemon) setExposure(enabled bool, ttl time.Duration, readOnly bool) error {
	if d.exposeGate == nil {
		return errors.New("no remote listener is configured (tls_listen/direct_listen/direct_listen_v4/e2ee_listen)")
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
	d.setExposureLocked(true, ttl, readOnly)
	gen := d.exposeGen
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
			d.mu.Lock()
			var dead *managedTunnel
			if d.exposeGen == gen {
				d.setExposureLocked(false, 0, false)
			}
			if d.tunnel == mt && mt.gen == gen {
				dead = d.takeTunnelLocked()
			}
			d.mu.Unlock()
			if dead != nil {
				grace := tunnelStopGrace
				if d.ctx != nil && d.ctx.Err() != nil {
					grace = 2 * time.Second
				}
				d.stopTunnel(dead, grace)
			}
			return rerr
		}
	}
	return nil
}

// disableIfGen disables exposure only if gen is still the current
// exposure generation, atomically under d.mu: a stale TTL timer or
// watchdog can never disable a newer manual enable (no TOCTOU gap
// between the check and the disable).
func (d *Daemon) disableIfGen(gen uint64) {
	if d.exposeGate == nil {
		return
	}
	d.tunnelOpMu.Lock()
	defer d.tunnelOpMu.Unlock()
	d.mu.Lock()
	if d.exposeGen != gen {
		d.mu.Unlock()
		return
	}
	d.setExposureLocked(false, 0, false)
	mt := d.takeTunnelLocked()
	d.mu.Unlock()
	if mt != nil {
		d.stopTunnel(mt, tunnelStopGrace)
	}
	d.logger.Printf("remote exposure auto-disabled (ttl expired)")
}

// emergencyOff disables exposure and revokes all remote access
// atomically under d.mu, so a concurrent /admin/expose cannot land
// between the gate flip and the revoke (admin requests run
// concurrently; the gate drop stays first and unconditional).
func (d *Daemon) emergencyOff() (int, int, error) {
	d.tunnelOpMu.Lock()
	defer d.tunnelOpMu.Unlock()
	d.mu.Lock()
	if d.exposeGate != nil {
		d.setExposureLocked(false, 0, false)
	}
	mt := d.takeTunnelLocked()
	devices, shares, err := d.web.Off()
	d.mu.Unlock()
	if mt != nil {
		d.stopTunnel(mt, tunnelStopGrace)
	}
	return devices, shares, err
}

// setExposureLocked performs the exposure transition; caller holds
// d.mu and has validated ttl bounds.
func (d *Daemon) setExposureLocked(enabled bool, ttl time.Duration, readOnly bool) {
	d.exposeGen++
	gen := d.exposeGen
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
	d.exposeGate.state().applyExposure(enabled, gen, deadline, enabled && readOnly)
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
	if d.pcp != nil {
		if enabled {
			d.pcp.Start(d.exposeUntil)
		} else {
			d.pcp.Stop()
		}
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

// verifyDirectListener accepts only the IPv6 wildcard or a global IPv6
// bind, matching validateDirectListen (defense in depth at bind time).
func verifyDirectListener(ln net.Listener) error {
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("refusing non-TCP direct listener %s", ln.Addr())
	}
	ip := tcp.IP
	if ip == nil {
		return fmt.Errorf("refusing direct listener without IP %s", ln.Addr())
	}
	if ip.IsUnspecified() && ip.To4() == nil {
		return nil // [::] IPv6 wildcard (validation only permits this form)
	}
	if ip.To4() != nil {
		if ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return fmt.Errorf("refusing non-routable direct listener %s", ln.Addr())
		}
		return nil
	}
	if !isGlobalIPv6(ip) {
		return fmt.Errorf("refusing non-global direct listener %s", ln.Addr())
	}
	return nil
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
		if d.tlsLn != nil {
			_ = d.tlsLn.Close()
			d.tlsLn = nil
		}
		if d.tlsLnV4 != nil {
			_ = d.tlsLnV4.Close()
			d.tlsLnV4 = nil
		}
		if d.e2eeLn != nil {
			_ = d.e2eeLn.Close()
			d.e2eeLn = nil
		}
		d.adminSrv = nil
		d.httpSrv = nil
		d.tlsSrv = nil
		d.tlsSrvV4 = nil
		d.e2eeSrv = nil
		d.exposeGate = nil
		d.exposeGateE2EE = nil
		d.exposeGateV4 = nil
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
	remoteTLS := d.cfg.TLSListen != "" || d.cfg.DirectListen != "" || d.cfg.DirectListenV4 != "" || d.cfg.E2EEListen != ""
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
	var tlsEntries []tlsEntry
	makeTLSSrv := func() *http.Server {
		cfg := d.tlsCfg.Clone()
		cfg.NextProtos = []string{"http/1.1"}
		return &http.Server{
			Handler:           d.web,
			TLSConfig:         cfg,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          d.logger,
			BaseContext:       func(net.Listener) context.Context { return d.ctx },
		}
	}
	bindTLS := func(addr, network string, direct bool) (net.Listener, error) {
		lc := net.ListenConfig{}
		if host, _, herr := net.SplitHostPort(addr); herr == nil && host == "::" {
			// [::] must be IPv6-only, not Go's dual-stack default.
			lc.Control = func(network, address string, c syscall.RawConn) error {
				var serr error
				cerr := c.Control(func(fd uintptr) {
					serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1)
				})
				if serr != nil {
					return serr
				}
				return cerr
			}
		}
		raw, err := lc.Listen(context.Background(), network, addr)
		if err != nil {
			return nil, fmt.Errorf("listen TLS %s: %w", addr, err)
		}
		if direct {
			if err := verifyDirectListener(raw); err != nil {
				raw.Close()
				return nil, err
			}
		} else if err := verifyLoopbackListener(raw); err != nil {
			raw.Close()
			return nil, err
		}
		return raw, nil
	}
	directMode := d.cfg.DirectListen != "" || d.cfg.DirectListenV4 != ""
	if directMode {
		// Exposure starts disabled at every daemon start; the owner
		// enables it explicitly with `rc expose on` (admin socket).
		// Both listeners share one gate state and one public
		// connection budget; toggling exposure affects both.
		gate := &gateState{onWallDisable: func(gen uint64) { d.disableIfGen(gen) }}
		type tlsBind struct{ addr, network string }
		binds := []tlsBind{}
		if d.cfg.DirectListen != "" {
			binds = append(binds, tlsBind{d.cfg.DirectListen, "tcp"})
		}
		if d.cfg.DirectListenV4 != "" {
			binds = append(binds, tlsBind{d.cfg.DirectListenV4, "tcp4"})
		}
		for _, b := range binds {
			raw, err := bindTLS(b.addr, b.network, true)
			if err != nil {
				if d.tlsLn != nil {
					d.tlsLn.Close()
				}
				if d.tlsLnV4 != nil {
					d.tlsLnV4.Close()
				}
				cleanup()
				return err
			}
			// Startup bind above verified the address; the socket is
			// closed again immediately and reopened lazily only while
			// exposure is on (gate starts disabled at every boot).
			gated := newGatedListener(func() (net.Listener, error) { return bindTLS(b.addr, b.network, true) }, gate, d.ctx.Done())
			gated.addr = raw.Addr()
			_ = raw.Close()
			srv := makeTLSSrv()
			if d.exposeGate == nil {
				d.exposeGate = gated
				d.tlsLn = gated
				d.tlsAddr = raw.Addr().String()
				d.tlsSrv = srv
			} else {
				d.exposeGateV4 = gated
				d.tlsLnV4 = gated
				d.tlsSrvV4 = srv
			}
			tlsEntries = append(tlsEntries, tlsEntry{srv: srv, ln: gated, sem: publicSem})
		}
	} else if d.cfg.TLSListen != "" {
		raw, err := bindTLS(d.cfg.TLSListen, "tcp", false)
		if err != nil {
			cleanup()
			return err
		}
		// tls_listen (behind an opaque relay/SSH tunnel) shares the
		// one authoritative exposure lifecycle with the direct
		// listeners: same gate, same TTL, same read-only switch, and
		// the socket stays closed while exposure is off. Starting
		// the connector process alone therefore exposes nothing.
		gate := &gateState{onWallDisable: func(gen uint64) { d.disableIfGen(gen) }}
		gated := newGatedListener(func() (net.Listener, error) { return bindTLS(d.cfg.TLSListen, "tcp", false) }, gate, d.ctx.Done())
		gated.addr = raw.Addr()
		_ = raw.Close()
		d.exposeGate = gated
		d.tlsLn = gated
		d.tlsAddr = raw.Addr().String()
		srv := makeTLSSrv()
		d.tlsSrv = srv
		// tls_listen is the public-facing termination point behind
		// the relay/SSH/tunnel: count it against the public budget
		// so a remote flood there cannot starve local loopback HTTP.
		tlsEntries = append(tlsEntries, tlsEntry{srv: srv, ln: gated, sem: publicSem})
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
		var gate *gateState
		if d.exposeGate != nil {
			gate = d.exposeGate.state()
		} else {
			gate = &gateState{onWallDisable: func(gen uint64) { d.disableIfGen(gen) }}
		}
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
		if d.exposeGate == nil {
			d.exposeGate = gated
		}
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

	for _, e := range tlsEntries {
		limited := newLimitListener(e.ln, e.sem)
		tlsListener := tls.NewListener(limited, e.srv.TLSConfig)
		d.wg.Add(1)
		go func(srv *http.Server, ln net.Listener) {
			defer d.wg.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				d.reportFatal(fmt.Errorf("https server: %w", err))
			}
		}(e.srv, tlsListener)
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
		if d.adminSrv != nil {
			adminSrv = d.adminSrv
		}
		if d.httpSrv != nil {
			servers = append(servers, d.httpSrv)
		}
		if d.tlsSrv != nil {
			servers = append(servers, d.tlsSrv)
		}
		if d.tlsSrvV4 != nil {
			servers = append(servers, d.tlsSrvV4)
		}
		if d.e2eeSrv != nil {
			servers = append(servers, d.e2eeSrv)
		}
		socket := d.paths.Socket
		d.mu.Unlock()

		// Shut the admin server down before touching PCP or the
		// tunnel, so an in-flight expose request cannot race
		// pcp.Start against pcp.Wait or spawn a cloudflared
		// after shutdown (setExposure also refuses while
		// stopping, but closing the admin surface first makes
		// the race structurally impossible).
		if adminSrv != nil {
			shutdownHTTPServer(adminSrv, ctx)
		}
		d.tunnelOpMu.Lock()
		d.mu.Lock()
		mt := d.takeTunnelLocked()
		d.mu.Unlock()
		if mt != nil {
			d.stopTunnel(mt, 2*time.Second)
		}
		d.tunnelOpMu.Unlock()
		if d.pcp != nil {
			d.pcp.Stop()
			d.pcp.Wait(3 * time.Second)
		}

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
	})
	return d.stopErr
}
