package main

// E2EE ciphertext listener: WebSocket + signed-bundle endpoints behind
// the shared exposure gate on a loopback bind. The tunnel in front
// (Cloudflare Tunnel / ngrok TCP / opaque relay) sees only ciphertext
// and public signed bundle bytes; all authorization (device identity,
// revocation, exposure TTL, read-only, session sharing) is enforced
// server-side inside the authenticated channel, reusing the exact
// cores the HTTP paths use.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/flynn/noise"
	"sync/atomic"
)

const (
	e2eeHandshakeTimeout = 15 * time.Second
	e2eePendingCap       = 8
	e2eeMaxAuthedConns   = 16
	e2eeOpQueueCap       = 32
	e2eeReadIdleTimeout  = 30 * time.Second
	e2eePingTimeout      = 10 * time.Second
	e2eeMaxSubsPerConn   = 16
	e2eeMaxOpJSON        = 256 << 10
	// e2eeWriteTimeout bounds every frame write that arrives
	// without a caller deadline: a peer that stops reading must
	// never pin writeMu (and with it revocation accounting)
	// forever.
	e2eeWriteTimeout = 15 * time.Second
)

type E2EEServer struct {
	web            *WebServer
	pub            *bundlePublisher
	macPriv        ed25519.PrivateKey
	verifierOrigin string
	publicHost     string
	pending        chan struct{}
	authed         chan struct{}
	lastHandshake  atomic.Int64 // unix nano of last authenticated handshake
	// Registered post-authentication connections (enrollment
	// re-checked) for live frame-counter snapshots, guarded by
	// connsMu and bounded by the authed semaphore cap.
	connsMu sync.Mutex
	conns   map[*e2eeConn]struct{}
	// readIdleDur overrides the keepalive ping interval when >0
	// (tests); zero uses e2eeReadIdleTimeout.
	readIdleDur time.Duration
}

// authedCount reports currently authenticated E2EE connections.
func (e *E2EEServer) authedCount() int { return len(e.authed) }

func (e *E2EEServer) registerConn(c *e2eeConn) {
	e.connsMu.Lock()
	defer e.connsMu.Unlock()
	if e.conns == nil {
		e.conns = make(map[*e2eeConn]struct{})
	}
	e.conns[c] = struct{}{}
}

func (e *E2EEServer) unregisterConn(c *e2eeConn) {
	e.connsMu.Lock()
	defer e.connsMu.Unlock()
	delete(e.conns, c)
}

// liveSnapshot reports currently registered (fully authenticated,
// enrollment re-checked) connections in one consistent pass:
// count, last handshake time, post-ready authenticated frames
// in/out summed across them, and whether any single connection
// has carried frames in BOTH directions. Per-connection
// attribution matters: summed counters across connections must
// never manufacture bidirectionality. rc verify Level C and
// Daemon.status consume this. The ready frame is excluded from
// outbound counts (see writeFrameMode).
func (e *E2EEServer) liveSnapshot() (clients int, lastHandshake time.Time, framesIn, framesOut int64, bidirectional bool) {
	e.connsMu.Lock()
	defer e.connsMu.Unlock()
	for c := range e.conns {
		in, out := c.framesIn.Load(), c.framesOut.Load()
		framesIn += in
		framesOut += out
		if in > 0 && out > 0 {
			bidirectional = true
		}
	}
	return len(e.conns), e.lastHandshakeAt(), framesIn, framesOut, bidirectional
}

// lastHandshakeAt returns the last successful authenticated
// handshake time, or the zero time if none yet.
func (e *E2EEServer) lastHandshakeAt() time.Time {
	n := e.lastHandshake.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

func (e *E2EEServer) readIdleTimeout() time.Duration {
	if e.readIdleDur > 0 {
		return e.readIdleDur
	}
	return e2eeReadIdleTimeout
}

func NewE2EEServer(web *WebServer, pub *bundlePublisher, macPriv ed25519.PrivateKey, cfg Config) (*E2EEServer, error) {
	origin, err := verifierOrigin(cfg)
	if err != nil {
		return nil, err
	}
	e := &E2EEServer{
		web:            web,
		pub:            pub,
		macPriv:        macPriv,
		verifierOrigin: origin,
		pending:        make(chan struct{}, e2eePendingCap),
		authed:         make(chan struct{}, e2eeMaxAuthedConns),
	}
	if u, perr := parsePublicURL(cfg.PublicURL); perr == nil {
		e.publicHost = hostFromURL(u)
	}
	return e, nil
}

func (e *E2EEServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", e.handleWS)
	mux.HandleFunc("/bundle/manifest.json", e.handleManifest)
	mux.HandleFunc("/bundle/app.js", e.handleBundleApp)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeGenericNotFound(w)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// The relay listener must only ever face the configured
		// public hostname (the tunnel preserves Host). Local
		// processes probing the loopback bind get the same generic
		// 404 as any other unauthorized request.
		if e.publicHost != "" && !e2eeHostMatches(r.Host, e.publicHost) {
			writeGenericNotFound(w)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// e2eeHostMatches compares request Host against the configured public
// hostname, ignoring case and any port (tunnels preserve the public
// Host, which may carry an explicit port).
func e2eeHostMatches(reqHost, publicHost string) bool {
	h, ok := hostPart(reqHost)
	return ok && strings.EqualFold(h, publicHost)
}

func (e *E2EEServer) handleManifest(w http.ResponseWriter, r *http.Request) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
	if r.Method != http.MethodGet {
		writeGenericNotFound(w)
		return
	}
	b, err := e.pub.manifestJSON()
	if err != nil {
		writeGenericNotFound(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	_, _ = w.Write(b)
}

func (e *E2EEServer) handleBundleApp(w http.ResponseWriter, r *http.Request) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
	if r.Method != http.MethodGet {
		writeGenericNotFound(w)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	_, _ = w.Write(e.pub.appBytes())
}

// --- connection ---

type e2eeConn struct {
	e        *E2EEServer
	ws       *websocket.Conn
	sendCS   *noise.CipherState
	recvCS   *noise.CipherState
	writeMu  sync.Mutex
	deviceID string

	// Post-authentication AEAD frame counters for liveSnapshot.
	// framesOut excludes the initial ready frame.
	framesIn  atomic.Int64
	framesOut atomic.Int64

	opQueue chan func(context.Context)

	subMu sync.Mutex
	subs  map[string]*e2eeSub
}

type e2eeSub struct {
	cancel func()
}

func (c *e2eeConn) writeFrame(ctx context.Context, plain []byte) error {
	return c.writeFrameMode(ctx, plain, true)
}

// writeFrameMode writes one encrypted frame. countOut records
// the frame in the post-ready outbound counter; the ready frame
// is written uncounted so counters only prove traffic beyond
// handshake completion.
func (c *e2eeConn) writeFrameMode(ctx context.Context, plain []byte, countOut bool) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, e2eeWriteTimeout)
		defer cancel()
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	// Never consume a nonce for a frame that will not be sent:
	// cancelling before Encrypt must leave the stream in sync.
	if err := ctx.Err(); err != nil {
		return err
	}
	ct, err := c.sendCS.Encrypt(nil, nil, plain)
	if err != nil {
		return err
	}
	if err := c.ws.Write(ctx, websocket.MessageBinary, ct); err != nil {
		// The nonce is spent but the peer never got the frame:
		// the transport cipher state can no longer stay in
		// sync, so tear the connection down instead of
		// desynchronizing every subsequent frame.
		c.ws.CloseNow()
		return err
	}
	if countOut {
		c.framesOut.Add(1)
	}
	return nil
}

func (c *e2eeConn) writeJSON(ctx context.Context, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(ctx, b)
}

func (c *e2eeConn) readFrame(ctx context.Context) ([]byte, error) {
	_, data, err := c.ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > e2eeMaxFrameByte {
		return nil, errE2EEHandshake
	}
	pt, err := c.recvCS.Decrypt(nil, nil, data)
	if err != nil {
		return nil, errE2EEHandshake
	}
	c.framesIn.Add(1)
	return pt, nil
}

func (e *E2EEServer) handleWS(w http.ResponseWriter, r *http.Request) {
	// Closure H08 delta3: bind this connection to the exposure
	// generation observed at ADMISSION (before Flight 1). An
	// OFF->ON turnover during the handshake must not let a
	// flight-3 enrollment captured under the old window commit
	// into the new one — authenticateFlight3 enforces entryGen.
	entryGen := e.exposureGenOf()
	// Bound concurrent unauthenticated handshakes; failures before a
	// completed handshake are indistinguishable generic 404s. The
	// pending slot is released as soon as the handshake authenticates
	// (authed connections get their own cap below) — holding it for
	// the whole connection let 8 sessions exhaust handshakes.
	releasePending := func() {}
	select {
	case e.pending <- struct{}{}:
		var once sync.Once
		releasePending = func() { once.Do(func() { <-e.pending }) }
		defer releasePending()
	default:
		writeGenericNotFound(w)
		return
	}
	// Explicit browser-Origin policy BEFORE upgrade: coder/
	// websocket would also accept an Origin whose host equals the
	// request Host (the relay origin itself). A present Origin
	// must be exactly the configured verifier origin (normalized:
	// case, trailing dot and default port insensitive). A missing
	// Origin is the non-browser diagnostic client path and stays
	// allowed — it gains nothing without flight-3 authentication.
	if origin := r.Header.Get("Origin"); origin != "" {
		ou, perr := url.Parse(origin)
		vu, verr := url.Parse(e.verifierOrigin)
		if perr != nil || verr != nil || ou.Scheme == "" || ou.Host == "" || normalizedOrigin(ou) != normalizedOrigin(vu) {
			writeGenericNotFound(w)
			return
		}
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		OriginPatterns:  []string{e.verifierOrigin},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return // coder/websocket already replied (403 for bad Origin)
	}
	defer ws.CloseNow()
	ws.SetReadLimit(e2eeMaxFrameByte)

	ctx := r.Context()
	defer func() {
		// Any peer-visible close reason stays generic.
		_ = ws.Close(websocket.StatusPolicyViolation, "unauthorized")
	}()

	hsCtx, hsCancel := context.WithTimeout(ctx, e2eeHandshakeTimeout)
	defer hsCancel()

	resp, err := newE2EEResponder(e.macPriv)
	if err != nil {
		return
	}
	// Flight 1: exactly the 32-byte ephemeral public key, binary.
	_, flight1, err := ws.Read(hsCtx)
	if err != nil || len(flight1) != 32 {
		return
	}
	if err := resp.readFlight1(flight1); err != nil {
		return
	}
	flight2, err := resp.flight2()
	if err != nil {
		return
	}
	if err := ws.Write(hsCtx, websocket.MessageBinary, flight2); err != nil {
		return
	}
	sendCS, recvCS := resp.transport()
	conn := &e2eeConn{e: e, ws: ws, sendCS: sendCS, recvCS: recvCS, subs: make(map[string]*e2eeSub), opQueue: make(chan func(context.Context), e2eeOpQueueCap)}

	// Flight 3: first transport frame authenticates (or enrolls).
	_, f3raw, err := ws.Read(hsCtx)
	if err != nil {
		return
	}
	f3plain, err := recvCS.Decrypt(nil, nil, f3raw)
	if err != nil || len(f3plain) > e2eeMaxOpJSON {
		return
	}
	device, ok := e.authenticateFlight3(f3plain, resp.hFinalDigestInput(), entryGen)
	if !ok {
		return
	}
	conn.deviceID = device.ID
	e.web.store.TouchDevice(device.ID)

	// Authenticated-connection cap (separate from pending), then
	// release the pending handshake slot.
	select {
	case e.authed <- struct{}{}:
		defer func() { <-e.authed }()
		releasePending()
	default:
		return
	}

	// Revocation/exposure watcher: same hub the SSE streams use.
	// Re-verify enrollment and register atomically under authGate
	// so a revoke landing between flight-3 authentication and
	// registration cannot leave a live channel for a dead device.
	e.web.authGate.RLock()
	_, stillEnrolled := e.web.store.DeviceByID(device.ID)
	if stillEnrolled && e.web.exposureHook != nil && !e.web.exposureHook() {
		stillEnrolled = false
	}
	var regID uint64
	var revoked <-chan struct{}
	if stillEnrolled {
		regID, revoked = e.web.revocations.register(device.ID)
	}
	e.web.authGate.RUnlock()
	if !stillEnrolled {
		return
	}
	e.lastHandshake.Store(time.Now().UnixNano())
	// Register only now: enrollment re-checked above, so status
	// snapshots never attribute a pre-registration connection's
	// (nonexistent) counters or a revoked device's window.
	e.registerConn(conn)
	defer e.unregisterConn(conn)
	defer e.web.revocations.unregister(regID)
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-revoked:
			_ = ws.CloseNow()
		case <-e.web.done:
			_ = ws.CloseNow()
		case <-watchDone:
		}
	}()

	readyJSON, _ := json.Marshal(map[string]any{"type": "ready", "deviceId": device.ID})
	if err := conn.writeFrameMode(ctx, readyJSON, false); err != nil {
		return
	}
	conn.serveOps(ctx, revoked)
}

// exposureGenOf returns the current exposure generation (0
// when no gate hook is installed, i.e. local-only mode).
func (e *E2EEServer) exposureGenOf() uint64 {
	if e.web.exposureGenHook != nil {
		return e.web.exposureGenHook()
	}
	return 0
}

func (e *E2EEServer) authenticateFlight3(plain []byte, hFinal []byte, entryGen uint64) (Device, bool) {
	// Handshake commit must not land past the exposure deadline:
	// neither enrollment redemption nor re-authentication may
	// complete in a dead window (wall jump / wake before the
	// gate teardown runs).
	if e.web.exposureHook != nil && !e.web.exposureHook() {
		return Device{}, false
	}
	_, minVersion := e.web.store.BundleVersions()
	var probe struct {
		Enroll bool `json:"enroll"`
	}
	if err := json.Unmarshal(plain, &probe); err != nil {
		return Device{}, false
	}
	if probe.Enroll {
		// Closure H08 (delta3): bind the enrollment to the
		// exposure generation captured at WebSocket admission
		// (entryGen). windowOK requires BOTH generation
		// equality with entryGen AND a live window (enabled +
		// within wall deadline — the deadline path has no
		// generation bump until teardown runs). A gate without
		// a generation hook fails closed instead of silently
		// skipping the binding.
		windowOK := func() bool {
			if e.web.exposureGenHook == nil {
				return e.web.exposureHook == nil
			}
			if e.exposureGenOf() != entryGen {
				return false
			}
			return e.web.exposureHook == nil || e.web.exposureHook()
		}
		var f flight3Enroll
		if err := json.Unmarshal(plain, &f); err != nil {
			return Device{}, false
		}
		if err := verifyFlight3EnrollSig(f, hFinal, minVersion); err != nil {
			return Device{}, false
		}
		// Enrollment-retry idempotence: if this exact key is
		// already enrolled (its first redemption consumed the
		// capability but the "ready" frame or the phone-side
		// durable save was lost), recover that same device
		// instead of stranding the phone at the cap. The
		// signature above already proves possession of the key.
		if dev, ok := e.web.store.DeviceByPubkey(f.SPKI); ok {
			if !windowOK() {
				return Device{}, false
			}
			return dev, true
		}
		if !windowOK() {
			// Window turned over or expired before spending
			// the capability: fail without consuming it.
			return Device{}, false
		}
		// Only spend the shared enrollment budget on capabilities
		// that actually exist (mirrors the HTTP enrollment check);
		// otherwise self-signed junk exhausts it for the owner.
		if !e.web.store.ValidEnrollment(f.Capability) {
			return Device{}, false
		}
		if !e.web.limiter.Allow("enroll", enrollRateLimit, enrollRateWindow) {
			return Device{}, false
		}
		// Closure H08 delta3: the commit is gated atomically
		// inside the store (allow evaluated under s.mu right
		// before consume+persist) — no commit-then-revoke
		// window, no persistence-failure rollback gap, and the
		// capability is not spent when the window turned over.
		dev, _, err := e.web.store.ConsumeEnrollmentWithPubkeyGated(f.Capability, f.Secret, f.DeviceName, f.SPKI, windowOK)
		if err != nil {
			if errors.Is(err, errEnrollmentWindow) {
				e.web.logger.Printf("e2ee enrollment refused: exposure window changed before commit")
			} else if !errors.Is(err, errInvalidEnrollment) && !errors.Is(err, errDeviceLimit) {
				e.web.logger.Printf("e2ee enrollment failed: %v", err)
			}
			return Device{}, false
		}
		return dev, true
	}
	var f flight3Auth
	if err := json.Unmarshal(plain, &f); err != nil {
		return Device{}, false
	}
	e.web.authGate.RLock()
	defer e.web.authGate.RUnlock()
	dev, ok := e.web.store.DeviceByID(f.DeviceID)
	if !ok {
		return Device{}, false
	}
	if err := verifyFlight3Auth(dev, f, hFinal, minVersion); err != nil {
		return Device{}, false
	}
	return dev, true
}

type e2eeOp struct {
	Op        string `json:"op"`
	RID       string `json:"rid"`
	SessionID string `json:"sessionId"`
	Text      string `json:"text"`
	Key       string `json:"key"`
	RequestID string `json:"requestId"`
	Name      string `json:"name"`
	Cwd       string `json:"cwd"`
	Command   string `json:"command"`
}

// reauth revalidates BOTH enrollment and the live exposure
// window (enabled + wall-clock deadline). Exposure expiry must
// be complete on already-open channels: an authenticated socket
// that outlives its window (sleep/wake, wall jump before
// teardown) must not fetch state, subscribe, or write.
func (c *e2eeConn) reauth() (Device, bool) {
	if c.e.web.exposureHook != nil && !c.e.web.exposureHook() {
		return Device{}, false
	}
	return c.e.web.store.DeviceByID(c.deviceID)
}

func (c *e2eeConn) serveOps(ctx context.Context, revoked <-chan struct{}) {
	defer c.closeSubs()
	// Keepalive: coder/websocket closes the connection when a
	// Read context times out, so idle reaping must NOT use timed
	// reads. The read below stays untimed (concurrently active,
	// which Ping requires to receive Pong) and a ticker goroutine
	// pings; a failed ping reaps half-open peers.
	kaDone := make(chan struct{})
	defer close(kaDone)
	go func() {
		t := time.NewTicker(c.e.readIdleTimeout())
		defer t.Stop()
		for {
			select {
			case <-kaDone:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pcancel := context.WithTimeout(ctx, e2eePingTimeout)
				err := c.ws.Ping(pctx)
				pcancel()
				if err != nil {
					c.ws.CloseNow()
					return
				}
			}
		}
	}()
	// Serialized worker for write ops: paste/keys execute in
	// arrival order on one goroutine with a bounded queue, instead
	// of an unbounded goroutine per op racing nonce allocation.
	// Queued jobs carry opCtx: disconnect/revocation cancels it and
	// pending jobs are skipped, never executed after the slot is
	// released.
	opCtx, opCancel := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		for job := range c.opQueue {
			job(opCtx)
		}
	}()
	defer func() {
		opCancel()
		close(c.opQueue)
		<-workerDone
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-revoked:
			return
		default:
		}
		plain, err := c.readFrame(ctx)
		if err != nil {
			return
		}
		if len(plain) > e2eeMaxOpJSON {
			return
		}
		var op e2eeOp
		if err := json.Unmarshal(plain, &op); err != nil {
			c.writeOpError(ctx, "", http.StatusBadRequest, "invalid op")
			continue
		}
		switch op.Op {
		case "ping":
			if _, ok := c.reauth(); !ok {
				return
			}
			_ = c.writeJSON(ctx, map[string]any{"type": "pong"})
		case "list":
			c.opList(ctx, op.RID)
		case "snapshot":
			c.opSnapshot(ctx, op)
		case "subscribe":
			c.opSubscribe(ctx, op, revoked)
		case "unsubscribe":
			c.opUnsubscribe(op.SessionID)
		case "paste":
			// Bind the queued job to the exposure generation at
			// admission: a job admitted under one window must
			// never execute under a later policy (OFF->ON or
			// read-only flips in between invalidate it).
			gen := c.exposureGen()
			select {
			case c.opQueue <- func(jobCtx context.Context) { c.opPaste(jobCtx, op, gen) }:
			default:
				c.writeOpError(ctx, op.RID, http.StatusTooManyRequests, "busy")
			}
		case "keys":
			gen := c.exposureGen()
			select {
			case c.opQueue <- func(jobCtx context.Context) { c.opKeys(jobCtx, op, gen) }:
			default:
				c.writeOpError(ctx, op.RID, http.StatusTooManyRequests, "busy")
			}
		case "create":
			gen := c.exposureGen()
			select {
			case c.opQueue <- func(jobCtx context.Context) { c.opCreate(jobCtx, op, gen) }:
			default:
				c.writeOpError(ctx, op.RID, http.StatusTooManyRequests, "busy")
			}
		default:
			c.writeOpError(ctx, op.RID, http.StatusBadRequest, "unknown op")
		}
	}
}

func (c *e2eeConn) writeOpError(ctx context.Context, rid string, status int, msg string) {
	_ = c.writeJSON(ctx, map[string]any{"type": "result", "rid": rid, "ok": false, "status": status, "error": msg})
}

func (c *e2eeConn) opList(ctx context.Context, rid string) {
	opCtx, cancel := context.WithTimeout(ctx, c.e.web.backend.Timeout())
	defer cancel()
	out, status, msg := c.e.web.listExec(opCtx, c.reauth)
	if status != http.StatusOK {
		c.writeOpError(ctx, rid, status, msg)
		return
	}
	c.e.web.store.TouchDevice(c.deviceID)
	_ = c.writeJSON(ctx, map[string]any{
		"type": "result", "rid": rid, "ok": true, "sessions": out,
		"server": map[string]any{
			"version": buildInfo(),
			"commit":  BuildCommit,
			"date":    BuildDate,
		},
	})
}

func (c *e2eeConn) opSnapshot(ctx context.Context, op e2eeOp) {
	// Hold the gate across re-auth + capture only, NEVER across
	// the network write: a non-reading peer must not delay
	// revocation (which needs the exclusive gate) behind a
	// stalled socket. The write runs on a bounded context after
	// the gate is released; the revocation watcher closes the
	// socket under a revoked write.
	c.e.web.authGate.RLock()
	_, ok := c.reauth()
	var snap Snapshot
	var err error
	if ok {
		snapCtx, cancel := context.WithTimeout(ctx, c.e.web.backend.Timeout())
		snap, err = c.e.web.captureShared(snapCtx, op.SessionID)
		cancel()
	}
	c.e.web.authGate.RUnlock()
	if !ok {
		c.writeOpError(ctx, op.RID, http.StatusUnauthorized, "authentication required")
		return
	}
	if err != nil {
		status, msg := c.e.web.sessionErrorStatus(err)
		c.writeOpError(ctx, op.RID, status, msg)
		return
	}
	snap.UpdatedAt = time.Now().UnixMilli()
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_ = c.writeJSON(wctx, map[string]any{"type": "result", "rid": op.RID, "ok": true, "snapshot": snap})
}

// exposureGen returns the current exposure generation (0 when
// no gate hook is installed, i.e. local-only mode).
func (c *e2eeConn) exposureGen() uint64 {
	if c.e.web.exposureGenHook != nil {
		return c.e.web.exposureGenHook()
	}
	return 0
}

// jobGenStale reports whether the exposure generation moved
// since a write job was admitted to the op queue.
func (c *e2eeConn) jobGenStale(gen uint64) bool {
	return c.exposureGen() != gen
}

func (c *e2eeConn) opPaste(ctx context.Context, op e2eeOp, gen uint64) {
	if c.jobGenStale(gen) {
		c.writeOpError(ctx, op.RID, http.StatusConflict, "exposure changed; resend")
		return
	}
	if status, msg := validatePasteText(op.Text); status != 0 {
		c.writeOpError(ctx, op.RID, status, msg)
		return
	}
	if op.RequestID != "" && !requestIDRe.MatchString(op.RequestID) {
		c.writeOpError(ctx, op.RID, http.StatusBadRequest, "invalid request id")
		return
	}
	status, msg, dup := c.e.web.pasteExec(ctx, c.deviceID, c.reauth, op.SessionID, op.Text, op.RequestID)
	if dup {
		_ = c.writeJSON(ctx, map[string]any{"type": "result", "rid": op.RID, "ok": true, "duplicate": true})
		return
	}
	if status != http.StatusOK {
		c.writeOpError(ctx, op.RID, status, msg)
		return
	}
	c.e.web.store.TouchDevice(c.deviceID)
	_ = c.writeJSON(ctx, map[string]any{"type": "result", "rid": op.RID, "ok": true})
}

func (c *e2eeConn) opKeys(ctx context.Context, op e2eeOp, gen uint64) {
	if c.jobGenStale(gen) {
		c.writeOpError(ctx, op.RID, http.StatusConflict, "exposure changed; resend")
		return
	}
	if !ValidKey(op.Key) {
		c.writeOpError(ctx, op.RID, http.StatusBadRequest, "invalid key")
		return
	}
	if op.RequestID != "" && !requestIDRe.MatchString(op.RequestID) {
		c.writeOpError(ctx, op.RID, http.StatusBadRequest, "invalid request id")
		return
	}
	status, msg, dup := c.e.web.keysExec(ctx, c.deviceID, c.reauth, op.SessionID, op.Key, op.RequestID)
	if dup {
		_ = c.writeJSON(ctx, map[string]any{"type": "result", "rid": op.RID, "ok": true, "duplicate": true})
		return
	}
	if status != http.StatusOK {
		c.writeOpError(ctx, op.RID, status, msg)
		return
	}
	c.e.web.store.TouchDevice(c.deviceID)
	_ = c.writeJSON(ctx, map[string]any{"type": "result", "rid": op.RID, "ok": true})
}

// opCreate starts a new session (web "new session" over the E2EE
// channel). It shares the HTTP create core (createExec): same
// validation, per-device rate limit, request-id dedupe,
// serialization, read-only refusal, and share-by-exact-identity.
func (c *e2eeConn) opCreate(ctx context.Context, op e2eeOp, gen uint64) {
	if c.jobGenStale(gen) {
		c.writeOpError(ctx, op.RID, http.StatusConflict, "exposure changed; resend")
		return
	}
	if op.RequestID != "" && !requestIDRe.MatchString(op.RequestID) {
		c.writeOpError(ctx, op.RID, http.StatusBadRequest, "invalid request id")
		return
	}
	if !c.e.web.limiter.Allow("create-session:"+c.deviceID, createRateLimit, createRateWindow) {
		c.writeOpError(ctx, op.RID, http.StatusTooManyRequests, "too many session creations; try again shortly")
		return
	}
	name := strings.TrimSpace(op.Name)
	cwd := strings.TrimSpace(op.Cwd)
	command := strings.TrimSpace(op.Command)
	if msg := validateCreateFields(name, cwd, command); msg != "" {
		c.writeOpError(ctx, op.RID, http.StatusBadRequest, msg)
		return
	}
	opts := CreateSessionOpts{Name: name, Cwd: cwd, Command: command, Cols: createDefaultCols, Rows: createDefaultRows}
	status, msg, meta, dup := c.e.web.createExec(ctx, c.deviceID, c.reauth, opts, op.RequestID)
	if dup {
		c.writeOpError(ctx, op.RID, http.StatusConflict, "request already processed; refresh the session list")
		return
	}
	if status != http.StatusCreated {
		c.writeOpError(ctx, op.RID, status, msg)
		return
	}
	c.e.web.store.TouchDevice(c.deviceID)
	_ = c.writeJSON(ctx, map[string]any{
		"type": "result", "rid": op.RID, "ok": true,
		"id": meta.ID, "name": meta.Name, "cwd": meta.Cwd, "command": meta.Command,
	})
}

func (c *e2eeConn) opSubscribe(ctx context.Context, op e2eeOp, revoked <-chan struct{}) {
	// Re-authenticate like every other op: subscribe must not be an
	// existence oracle for revoked devices.
	c.e.web.authGate.RLock()
	_, enrolled := c.reauth()
	c.e.web.authGate.RUnlock()
	if !enrolled {
		c.writeOpError(ctx, op.RID, http.StatusUnauthorized, "authentication required")
		return
	}
	c.subMu.Lock()
	if _, exists := c.subs[op.SessionID]; exists {
		c.subMu.Unlock()
		_ = c.writeJSON(ctx, map[string]any{"type": "result", "rid": op.RID, "ok": true})
		return
	}
	if len(c.subs) >= e2eeMaxSubsPerConn {
		c.subMu.Unlock()
		c.writeOpError(ctx, op.RID, http.StatusServiceUnavailable, "too many subscribers")
		return
	}
	c.subMu.Unlock()

	authCtx, cancel := context.WithTimeout(ctx, c.e.web.backend.Timeout())
	_, shareGen, err := c.e.web.authorizeMetaGen(authCtx, op.SessionID)
	cancel()
	if err != nil {
		status, msg := c.e.web.sessionErrorStatus(err)
		c.writeOpError(ctx, op.RID, status, msg)
		return
	}
	ch, unsubscribe := c.e.web.hub.subscribe(op.SessionID)
	subCtx, subCancel := context.WithCancel(ctx)
	sub := &e2eeSub{cancel: subCancel}
	c.subMu.Lock()
	c.subs[op.SessionID] = sub
	c.subMu.Unlock()
	_ = c.writeJSON(ctx, map[string]any{"type": "result", "rid": op.RID, "ok": true})
	go func() {
		defer unsubscribe()
		defer func() {
			c.subMu.Lock()
			if c.subs[op.SessionID] == sub {
				delete(c.subs, op.SessionID)
			}
			c.subMu.Unlock()
		}()
		for {
			select {
			case <-subCtx.Done():
				return
			case <-revoked:
				return
			case <-c.e.web.done:
				return
			case ev := <-ch:
				if !c.sessionLive() {
					return
				}
				// Unshare (or unshare+re-share) since subscribe
				// ends this subscription: no event captured
				// under the old grant may be delivered after.
				if !c.e.web.store.ShareGenLive(op.SessionID, shareGen) {
					return
				}
				// Writes use the connection context, never the
				// per-subscription ctx: cancelling subCtx must
				// not consume a Noise nonce or tear down the
				// shared WebSocket (writeFrame guards both).
				if subCtx.Err() != nil {
					return
				}
				if ev.Unavailable {
					_ = c.writeJSON(ctx, map[string]any{"type": "unavailable", "sessionId": op.SessionID})
					return
				}
				_ = c.writeJSON(ctx, map[string]any{"type": "snapshot", "sessionId": op.SessionID, "snapshot": ev.Snapshot})
			}
		}
	}()
}

func (c *e2eeConn) sessionLive() bool {
	select {
	case <-c.e.web.done:
		return false
	default:
	}
	if c.e.web.exposureHook != nil && !c.e.web.exposureHook() {
		return false
	}
	_, ok := c.reauth()
	return ok
}

func (c *e2eeConn) opUnsubscribe(sessionID string) {
	c.subMu.Lock()
	sub, ok := c.subs[sessionID]
	if ok {
		delete(c.subs, sessionID)
	}
	c.subMu.Unlock()
	if ok {
		sub.cancel()
	}
}

func (c *e2eeConn) closeSubs() {
	c.subMu.Lock()
	defer c.subMu.Unlock()
	for id, sub := range c.subs {
		sub.cancel()
		delete(c.subs, id)
	}
}
