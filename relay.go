package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Opaque TCP relay (signal-and-dial):
//   phone browser --TLS--> relay public port (raw TCP, no termination)
//   <-- OPEN id -- control TLS channel -- connector (on the Mac)
//   connector dials back with a fresh stream connection + dials the
//   Mac loopback TLS listener; relay splices phone <-> stream.
//
// The relay never terminates the phone's TLS (end-to-end to rc on the
// Mac), never sees application plaintext, and keeps no payload logs.
// The control channel is TLS-terminated at the relay with a pinned
// certificate fingerprint and HMAC challenge-response authentication
// (pre-shared token from the environment, never argv/logs).

const (
	relayMaxPending      = 64
	relayMaxStreams      = 64
	relayMaxPendingPerIP = 4  // one source cannot pin every pending slot
	relayMaxStreamsPerIP = 16 // promoted streams per source IP (of 64 global)
	relayMaxPreAuth      = 32 // unauthenticated control-handshake slots
	relayLineLimit       = 512
	relayDialTimeout     = 10 * time.Second
)

func relayMAC(token, msg string) []byte {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func relayHexMAC(token, msg string) string {
	return hex.EncodeToString(relayMAC(token, msg))
}

func readRelayLine(r *bufio.Reader) (string, error) {
	// Bounded: error as soon as the limit is exceeded, without
	// accumulating an unbounded line (ReadString would buffer until
	// newline/EOF — a memory-exhaustion vector for unauthenticated peers).
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > relayLineLimit+1 {
			return "", errors.New("relay line too long")
		}
		buf = append(buf, frag...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(buf), "\r\n"), nil
	}
}

func writeRelayLine(conn net.Conn, mu *sync.Mutex, line string) error {
	mu.Lock()
	defer mu.Unlock()
	// A stalled control connection must not block the writer forever
	// while holding wmu (all stream setups serialize on it).
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := io.WriteString(conn, line+"\n")
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

// bufferedConn drains bytes already read into a bufio.Reader past the
// handshake line before reading more from the underlying connection, so
// pipelined stream bytes are never silently dropped at splice time.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite/CloseRead delegate to the underlying connection: embedding
// the net.Conn interface alone would hide them, silently breaking
// splice half-close propagation through this wrapper.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *bufferedConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func validRelayStreamID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// spliceRelays copies bidirectionally with true half-close propagation:
// EOF in one direction CloseWrites the peer and the other direction
// keeps flowing until its own EOF/idle; both conns close only after both
// directions finish. Idleness is tracked across BOTH directions: rc
// streams are unidirectional (SSE server→phone), so a per-direction read
// deadline would kill a healthy stream whose request direction is idle
// while output flows the other way. Reads poll in short slices and stop
// only when neither direction has moved for the full idle window.
func spliceRelays(a, b net.Conn, idle time.Duration, ctx context.Context) {
	// Context cancellation (connector shutdown) closes both sides
	// promptly instead of lingering until peer EOF or idle expiry.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = a.Close()
			_ = b.Close()
		case <-stopWatch:
		}
	}()
	var lastActivity atomic.Int64 // unix nano of last successful read/write either way
	lastActivity.Store(time.Now().UnixNano())
	touch := func() { lastActivity.Store(time.Now().UnixNano()) }
	idleSince := func() bool {
		return time.Since(time.Unix(0, lastActivity.Load())) >= idle
	}
	var wg sync.WaitGroup
	wg.Add(2)
	copyDir := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			slice := idle
			if slice > 30*time.Second {
				slice = 30 * time.Second
			}
			_ = src.SetReadDeadline(time.Now().Add(slice))
			n, err := src.Read(buf)
			if n > 0 {
				touch()
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
				touch()
			} else if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() && !idleSince() {
					continue // peer direction is active; keep waiting
				}
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyDir(a, b)
	go copyDir(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// --- Relay server ---------------------------------------------------------

type relayOptions struct {
	publicListen   string
	controlListen  string
	certFile       string
	keyFile        string
	token          string
	pendingTimeout time.Duration
	idleTimeout    time.Duration
	ready          func(publicAddr, controlAddr string)
}

type relayPending struct {
	conn  net.Conn
	timer *time.Timer
}

type relayServer struct {
	opts  relayOptions
	ctx   context.Context // serve lifetime; cancels splices on shutdown
	fails *relayFailLimiter
	// controlIPs counts concurrent unauthenticated control handshakes
	// per limiter key (guarded by mu); bounds the check-then-fail
	// burst window a single source can use against the limiter.
	controlIPs map[string]int

	mu            sync.Mutex
	pending       map[string]*relayPending
	pendingIPs    map[string]int
	activeIPs     map[string]int
	streams       int
	controlConn   net.Conn
	controlWriter net.Conn
	controlMu     *sync.Mutex
}

func runRelayServe(ctx context.Context, opts relayOptions) error {
	if !relayTokenStrongEnough(opts.token) {
		return errors.New("relay token too weak: need 32 bytes of material (e.g. openssl rand -base64 32)")
	}
	if opts.pendingTimeout <= 0 {
		opts.pendingTimeout = 10 * time.Second
	}
	if opts.idleTimeout <= 0 {
		opts.idleTimeout = 5 * time.Minute
	}
	if err := validateTLSPrivateKey(opts.keyFile); err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(opts.certFile, opts.keyFile)
	if err != nil {
		return fmt.Errorf("load relay TLS: %w", err)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	controlLn, err := tls.Listen("tcp", opts.controlListen, tlsCfg)
	if err != nil {
		return fmt.Errorf("relay control listen: %w", err)
	}
	defer controlLn.Close()
	publicLn, err := net.Listen("tcp", opts.publicListen)
	if err != nil {
		return fmt.Errorf("relay public listen: %w", err)
	}
	defer publicLn.Close()
	s := &relayServer{opts: opts, ctx: ctx, fails: newRelayFailLimiter(), pending: make(map[string]*relayPending), pendingIPs: make(map[string]int), activeIPs: make(map[string]int)}
	if opts.ready != nil {
		opts.ready(publicLn.Addr().String(), controlLn.Addr().String())
	}
	go func() {
		<-ctx.Done()
		_ = controlLn.Close()
		_ = publicLn.Close()
	}()
	// Pre-auth slots are released the moment a connection
	// authenticates, so an unauthenticated flood on the control
	// port cannot starve legitimate stream/control handshakes.
	// Authenticated streams are bounded by s.streams instead.
	preAuthSem := make(chan struct{}, relayMaxPreAuth)
	go func() {
		for {
			conn, err := controlLn.Accept()
			if err != nil {
				return
			}
			select {
			case preAuthSem <- struct{}{}:
				go func() {
					var once sync.Once
					release := func() { once.Do(func() { <-preAuthSem }) }
					defer release()
					s.handleControl(conn, release)
				}()
			default:
				_ = conn.Close()
			}
		}
	}()
	for {
		conn, err := publicLn.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("relay public accept: %w", err)
		}
		go s.handlePublic(conn)
	}
}

func connSourceIP(c net.Conn) string {
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
		return ta.IP.String()
	}
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err == nil {
		return host
	}
	return ""
}

// deletePendingLocked removes id and its per-IP pending count;
// caller must hold s.mu. Returns the removed entry, or nil.
func (s *relayServer) deletePendingLocked(id string) *relayPending {
	p, ok := s.pending[id]
	if !ok {
		return nil
	}
	delete(s.pending, id)
	if ip := relayRemoteIP(p.conn); ip != "" && s.pendingIPs[ip] > 0 {
		s.pendingIPs[ip]--
		if s.pendingIPs[ip] == 0 {
			delete(s.pendingIPs, ip)
		}
	}
	return p
}

func (s *relayServer) handlePublic(conn net.Conn) {
	s.mu.Lock()
	srcIP := relayRemoteIP(conn)
	if s.controlConn == nil || s.streams+len(s.pending) >= relayMaxStreams ||
		(srcIP != "" && s.pendingIPs[srcIP] >= relayMaxPendingPerIP) {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	id := hex.EncodeToString(idBytes)
	p := &relayPending{conn: conn}
	p.timer = time.AfterFunc(s.opts.pendingTimeout, func() {
		s.mu.Lock()
		if cur := s.deletePendingLocked(id); cur == p {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.mu.Unlock()
	})
	s.pending[id] = p
	if s.pendingIPs == nil {
		s.pendingIPs = make(map[string]int)
	}
	if srcIP != "" {
		s.pendingIPs[srcIP]++
	}
	writer, wmu := s.controlWriter, s.controlMu
	s.mu.Unlock()

	if err := writeRelayLine(writer, wmu, "OPEN "+id); err != nil {
		// The entry may already have been promoted by a stream conn
		// that raced ahead; only fail the phone side if it is still
		// pending (same ownership check as the expiry timer).
		s.mu.Lock()
		stillPending := s.deletePendingLocked(id) == p
		s.mu.Unlock()
		p.timer.Stop()
		if stillPending {
			_ = conn.Close()
		}
	}
}

// admitPromotionLocked checks the global and per-IP stream caps
// and, on success, promotes the pending entry. Caller holds s.mu
// and has verified pending[id] == p.
func (s *relayServer) admitPromotionLocked(id string, p *relayPending) (string, bool) {
	if s.streams >= relayMaxStreams {
		return "", false
	}
	srcIP := relayRemoteIP(p.conn)
	if srcIP != "" && s.activeIPs[srcIP] >= relayMaxStreamsPerIP {
		return "", false
	}
	s.deletePendingLocked(id)
	s.streams++
	if srcIP != "" {
		if s.activeIPs == nil {
			s.activeIPs = map[string]int{}
		}
		s.activeIPs[srcIP]++
	}
	return srcIP, true
}

// releasePromotionLocked undoes admitPromotionLocked. Caller holds s.mu.
func (s *relayServer) releasePromotionLocked(srcIP string) {
	s.streams--
	if srcIP != "" && s.activeIPs[srcIP] > 0 {
		s.activeIPs[srcIP]--
		if s.activeIPs[srcIP] == 0 {
			delete(s.activeIPs, srcIP)
		}
	}
}

func (s *relayServer) handleControl(conn net.Conn, releasePreAuth func()) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	srcIP := relayRemoteIP(conn)
	recordFail := func() {
		if s.fails != nil {
			s.fails.fail(srcIP)
		}
	}
	if s.fails != nil && s.fails.blocked(srcIP) {
		return
	}
	// Bound concurrent pre-auth connections per source at entry:
	// one IP must not be able to park all global pre-auth slots in
	// the first-line read. Denial is silent (no failure recorded);
	// the connector's authenticated address gets the global budget
	// (see acquireControlSlot) and its stream dials pace + retry.
	if !s.acquireControlSlot(srcIP) {
		return
	}
	slotHeld := true
	releaseSlot := func() {
		if slotHeld {
			s.releaseControlSlot(srcIP)
			slotHeld = false
		}
	}
	defer releaseSlot()
	r := bufio.NewReader(conn)
	first, err := readRelayLine(r)
	if err != nil {
		recordFail()
		return
	}
	if strings.HasPrefix(first, "HELLO stream v1 ") {
		parts := strings.Fields(first)
		if len(parts) != 5 {
			recordFail()
			return
		}
		id, macHex := parts[3], parts[4]
		if !validRelayStreamID(id) {
			recordFail()
			return
		}
		expected := relayHexMAC(s.opts.token, "rc-relay-stream-v1\n"+id)
		got, err := hex.DecodeString(macHex)
		exp, _ := hex.DecodeString(expected)
		if err != nil || !hmac.Equal(got, exp) {
			recordFail()
			return
		}
		if s.fails != nil {
			s.fails.succeed(srcIP)
		}
		releaseSlot()
		releasePreAuth() // authenticated from here on
		s.mu.Lock()
		p, ok := s.pending[id]
		srcIP := ""
		if ok {
			// Re-check caps at promotion: pending entries admitted
			// earlier must not push active streams past the maxima.
			// On refusal the entry stays pending; its timer expires it.
			srcIP, ok = s.admitPromotionLocked(id, p)
		}
		s.mu.Unlock()
		if !ok {
			return
		}
		p.timer.Stop()
		_ = conn.SetDeadline(time.Time{})
		spliceRelays(p.conn, &bufferedConn{Conn: conn, r: r}, s.opts.idleTimeout, s.ctx)
		s.mu.Lock()
		s.releasePromotionLocked(srcIP)
		s.mu.Unlock()
		return
	}
	if first != "HELLO control v1" {
		recordFail()
		return
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return
	}
	nonce := hex.EncodeToString(nonceBytes)
	if _, err := io.WriteString(conn, "CHAL "+nonce+"\n"); err != nil {
		return
	}
	line, err := readRelayLine(r)
	if err != nil {
		recordFail()
		return
	}
	parts := strings.Fields(line)
	if len(parts) != 2 || parts[0] != "AUTH" {
		recordFail()
		return
	}
	got, err := hex.DecodeString(parts[1])
	if err != nil || !hmac.Equal(got, relayMAC(s.opts.token, "rc-relay-v1\n"+nonce)) {
		recordFail()
		return
	}
	if s.fails != nil {
		s.fails.succeed(srcIP)
	}
	releaseSlot()
	if _, err := io.WriteString(conn, "OK\n"); err != nil {
		return
	}
	releasePreAuth() // authenticated from here on
	_ = conn.SetDeadline(time.Time{})
	// Register as the (single) connector, replacing any previous one.
	wmu := &sync.Mutex{}
	s.mu.Lock()
	old := s.controlConn
	s.controlConn = conn
	s.controlWriter = conn
	s.controlMu = wmu
	s.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	defer func() {
		s.mu.Lock()
		if s.controlConn == conn {
			s.controlConn = nil
			s.controlWriter = nil
		}
		s.mu.Unlock()
	}()
	// Block until the connector disconnects (TCP keepalive detects loss).
	buf := make([]byte, 64)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(24 * time.Hour))
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// --- Connector ------------------------------------------------------------

type relayConnectOptions struct {
	relayAddr   string
	token       string
	fingerprint string // lowercase hex SHA-256 of relay cert DER
	target      string
	// dialSem paces concurrent stream dials (TLS handshake + HELLO)
	// so bursts cannot exceed what the relay admits per source.
	dialSem chan struct{}
	// targetAddrs are the startup-pinned IP:port dial addresses
	// (resolved once, so per-stream dials cannot be rebound by DNS
	// to a different host). Computed by runRelayConnect when nil.
	targetAddrs []string
	idleTimeout time.Duration
	logf        func(format string, args ...any)
}

// relayLookupHost resolves target hostnames for pinning; a package
// variable so tests can stub resolution outcomes.
var relayLookupHost = net.LookupHost

// pinRelayTarget validates and resolves the target in a SINGLE
// lookup to literal IP:port addresses. Per-stream dials use only
// these pinned addresses, closing the validate-now/dial-by-name
// DNS rebinding window. Every resolved address (including for
// "localhost") must be loopback: the connector is a loopback-only
// splice and must never become a LAN pivot. There is deliberately
// no override flag.
func pinRelayTarget(target string) ([]string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid relay target %q: %w", target, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() {
			return nil, fmt.Errorf("relay target %q is not loopback", target)
		}
		return []string{net.JoinHostPort(ip.String(), port)}, nil
	}
	ips, err := relayLookupHost(host)
	if err != nil {
		return nil, fmt.Errorf("relay target %q: %w", target, err)
	}
	out := []string{}
	for _, s := range ips {
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		if !ip.IsLoopback() {
			return nil, fmt.Errorf("relay target %q does not resolve only to loopback", target)
		}
		out = append(out, net.JoinHostPort(ip.String(), port))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("relay target %q resolved to no addresses", target)
	}
	return out, nil
}

// validateRelayTarget refuses non-loopback connector targets: with a
// LAN target the relay would become a pivot to that one service.
// Hostnames must resolve entirely to loopback addresses. There is
// deliberately no override.
func validateRelayTarget(target string) error {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid relay target %q: %w", target, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("relay target %q is not loopback", target)
	}
	ips, err := relayLookupHost(host)
	if err != nil {
		return fmt.Errorf("relay target %q: %w", target, err)
	}
	for _, s := range ips {
		ip := net.ParseIP(s)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("relay target %q does not resolve only to loopback", target)
		}
	}
	return nil
}

// relayDialTLS is a var so tests can inject dial failures.
var relayDialTLS = func(addr, fingerprint string) (*tls.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	want, err := hex.DecodeString(strings.ToLower(fingerprint))
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("invalid relay fingerprint (want 64 hex chars)")
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         host,
		InsecureSkipVerify: true, // replaced by fingerprint pinning below (documented pattern)
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("relay presented no certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			if !hmac.Equal(sum[:], want) {
				return errors.New("relay certificate fingerprint mismatch")
			}
			return nil
		},
	}
	d := &net.Dialer{Timeout: relayDialTimeout}
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func runRelayConnect(ctx context.Context, opts relayConnectOptions) error {
	if opts.targetAddrs == nil {
		pinned, err := pinRelayTarget(opts.target)
		if err != nil {
			return err
		}
		opts.targetAddrs = pinned
	} else {
		// Preset addresses must still be loopback literals: the
		// connector is a loopback-only splice with no pivot path,
		// whoever computed the list.
		if len(opts.targetAddrs) == 0 {
			return errors.New("relay target resolved to no addresses")
		}
		for _, a := range opts.targetAddrs {
			host, _, err := net.SplitHostPort(a)
			ip := net.ParseIP(host)
			if err != nil || ip == nil || !ip.IsLoopback() {
				return fmt.Errorf("preset relay target %q is not a loopback IP:port", a)
			}
		}
	}
	if !relayTokenStrongEnough(opts.token) {
		return errors.New("relay token too weak: need 32 bytes of material (e.g. openssl rand -base64 32)")
	}
	if opts.idleTimeout <= 0 {
		opts.idleTimeout = 5 * time.Minute
	}
	logf := opts.logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	backoff := time.Second
	// Connector-wide stream budget: slots are held until each splice
	// ends, across reconnects, so a relay churning control sessions
	// cannot exceed relayMaxStreams concurrent streams.
	streamSem := make(chan struct{}, relayMaxStreams)
	if opts.dialSem == nil {
		opts.dialSem = make(chan struct{}, relayMaxPreAuthPerIP)
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		authed := false
		func() {
			conn, err := relayDialTLS(opts.relayAddr, opts.fingerprint)
			if err != nil {
				logf("relay connect: dial: %v", err)
				return
			}
			defer conn.Close()
			done := make(chan struct{})
			defer close(done)
			go func() {
				select {
				case <-ctx.Done():
					_ = conn.Close()
				case <-done:
				}
			}()
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
			if _, err := io.WriteString(conn, "HELLO control v1\n"); err != nil {
				return
			}
			r := bufio.NewReader(conn)
			line, err := readRelayLine(r)
			if err != nil || !strings.HasPrefix(line, "CHAL ") {
				logf("relay connect: bad challenge")
				return
			}
			nonce := strings.TrimSpace(strings.TrimPrefix(line, "CHAL "))
			mac := relayHexMAC(opts.token, "rc-relay-v1\n"+nonce)
			if _, err := io.WriteString(conn, "AUTH "+mac+"\n"); err != nil {
				return
			}
			line, err = readRelayLine(r)
			if err != nil || line != "OK" {
				logf("relay connect: authentication rejected")
				return
			}
			authed = true
			_ = conn.SetDeadline(time.Time{})
			logf("relay connect: authenticated to %s, forwarding to %s", opts.relayAddr, opts.target)
			for {
				line, err := readRelayLine(r)
				if err != nil {
					return
				}
				if strings.HasPrefix(line, "OPEN ") {
					id := strings.TrimSpace(strings.TrimPrefix(line, "OPEN "))
					if !validRelayStreamID(id) {
						logf("relay connect: ignoring malformed stream id")
						continue
					}
					select {
					case streamSem <- struct{}{}:
						go func() {
							defer func() { <-streamSem }()
							opts.handleOpen(ctx, id)
						}()
					default:
						logf("relay connect: dropping stream %s (at capacity)", id)
					}
				}
			}
		}()
		if ctx.Err() != nil {
			return nil
		}
		if authed {
			backoff = time.Second
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (o relayConnectOptions) handleOpen(ctx context.Context, id string) {
	if !validRelayStreamID(id) {
		return
	}
	// Pace concurrent stream dials: the relay admits only a bounded
	// number of pre-auth handshakes per source, and this connector
	// presents one source address. The semaphore is held only across
	// dial+HELLO, never across the splice.
	semHeld := false
	if o.dialSem != nil {
		select {
		case o.dialSem <- struct{}{}:
			semHeld = true
		case <-ctx.Done():
			return
		}
	}
	releaseSem := func() {
		if semHeld {
			<-o.dialSem
			semHeld = false
		}
	}
	defer releaseSem()

	dialer := net.Dialer{Timeout: relayDialTimeout}
	var targetConn net.Conn
	var streamConn *tls.Conn
	var lastErr error
	// Retry transient dial/HELLO failures (relay pre-auth slots can
	// momentarily fill under burst): the relay keeps the pending
	// stream for its timeout, far longer than these attempts.
	for attempt := 0; attempt < 3 && streamConn == nil; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(attempt) * 100 * time.Millisecond):
			}
		}
		targetConn = nil
		for _, addr := range o.targetAddrs {
			c, derr := dialer.DialContext(ctx, "tcp", addr)
			if derr == nil {
				targetConn = c
				break
			}
			lastErr = derr
		}
		if targetConn == nil {
			continue
		}
		sc, err := relayDialTLS(o.relayAddr, o.fingerprint)
		if err != nil {
			lastErr = err
			_ = targetConn.Close()
			targetConn = nil
			continue
		}
		mac := relayHexMAC(o.token, "rc-relay-stream-v1\n"+id)
		_ = sc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		_, werr := io.WriteString(sc, "HELLO stream v1 "+id+" "+mac+"\n")
		_ = sc.SetWriteDeadline(time.Time{})
		if werr != nil {
			lastErr = werr
			_ = sc.Close()
			_ = targetConn.Close()
			targetConn = nil
			continue
		}
		streamConn = sc
	}
	releaseSem()
	if streamConn == nil {
		if o.logf != nil {
			o.logf("relay stream %s: dial: %v", id, lastErr)
		}
		if targetConn != nil {
			_ = targetConn.Close()
		}
		return
	}
	spliceRelays(streamConn, targetConn, o.idleTimeout, ctx)
}

// --- CLI ------------------------------------------------------------------

func parseRelayFlags(args []string, allowed map[string]bool) (map[string]string, error) {
	out := map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			return nil, fmt.Errorf("unexpected argument %q", a)
		}
		name := a[2:]
		val := ""
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			val = name[eq+1:]
			name = name[:eq]
		} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			val = args[i+1]
			i++
		}
		if !allowed[name] {
			return nil, fmt.Errorf("unknown flag --%s", name)
		}
		out[name] = val
	}
	return out, nil
}

// relayTokenStrongEnough enforces a minimum-entropy floor: the token
// is an HMAC key an online attacker can guess against the control
// port, so it must carry at least 32 bytes of decoded key material
// (hex or base64). Passphrases and short encodings are refused.
func relayTokenStrongEnough(tok string) bool {
	if tok == "" || hasControl(tok) {
		return false
	}
	// Hex-shaped tokens are judged as hex only, regardless of parity:
	// 32 hex chars are 16 bytes of material and must not sneak
	// through the base64 path (Go's decoder ignores \r/\n, hence the
	// control rejection above).
	hexShaped := true
	for _, c := range []byte(tok) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			hexShaped = false
			break
		}
	}
	if hexShaped {
		b, err := hex.DecodeString(tok)
		return err == nil && len(b) >= 32
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(tok); err == nil && len(b) >= 32 {
			return true
		}
	}
	return false
}

func relayTokenFromEnv(name string) (string, error) {
	if name == "" {
		name = "RC_RELAY_TOKEN"
	}
	tok := os.Getenv(name)
	if tok == "" {
		return "", fmt.Errorf("relay token environment variable %s is not set", name)
	}
	if !relayTokenStrongEnough(tok) {
		return "", fmt.Errorf("relay token in %s is too weak: generate 32 random bytes (e.g. openssl rand -base64 32)", name)
	}
	return tok, nil
}

// relayFailLimiter rate-limits control-port authentication failures
// per source IP: after relayFailMax failures inside the window the
// IP is blocked for relayFailBlock. The map is hard-capped; expired
// entries are swept before evicting live ones.
type relayFailLimiter struct {
	mu sync.Mutex
	m  map[string]*relayFailEnt
}

type relayFailEnt struct {
	count        int
	first        time.Time
	blockedUntil time.Time
}

const (
	relayFailMax        = 5
	relayFailWindow     = time.Minute
	relayFailBlock      = time.Minute
	relayFailMaxEntries = 4096
)

func newRelayFailLimiter() *relayFailLimiter {
	return &relayFailLimiter{m: make(map[string]*relayFailEnt)}
}

func (l *relayFailLimiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[ip]
	return ok && time.Now().Before(e.blockedUntil)
}

func (l *relayFailLimiter) fail(ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[ip]
	if !ok {
		if len(l.m) >= relayFailMaxEntries {
			l.sweepLocked(now)
		}
		e = &relayFailEnt{first: now}
		l.m[ip] = e
	}
	if now.After(e.blockedUntil) && now.Sub(e.first) > relayFailWindow {
		e.count = 0
		e.first = now
		e.blockedUntil = time.Time{}
	}
	e.count++
	if e.count >= relayFailMax {
		e.blockedUntil = now.Add(relayFailBlock)
	}
}

func (l *relayFailLimiter) succeed(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, ip)
}

func (l *relayFailLimiter) sweepLocked(now time.Time) {
	for ip, e := range l.m {
		if !now.Before(e.blockedUntil) && now.Sub(e.first) > relayFailWindow {
			delete(l.m, ip)
		}
	}
	// Still full of live entries: evict the oldest UNBLOCKED entry
	// first so a spray cannot evict actively blocked attackers.
	for len(l.m) >= relayFailMaxEntries {
		var victim string
		var victimFirst time.Time
		for pass := 0; pass < 2 && victim == ""; pass++ {
			for ip, e := range l.m {
				blocked := now.Before(e.blockedUntil)
				if pass == 0 && blocked {
					continue
				}
				if victim == "" || e.first.Before(victimFirst) {
					victim, victimFirst = ip, e.first
				}
			}
		}
		if victim == "" {
			return
		}
		delete(l.m, victim)
	}
}

const relayMaxPreAuthPerIP = 4

func (s *relayServer) acquireControlSlot(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.controlIPs == nil {
		s.controlIPs = make(map[string]int)
	}
	limit := relayMaxPreAuthPerIP
	if s.controlConn != nil && relayRemoteIP(s.controlConn) == ip {
		// The authenticated connector's own address: its stream
		// dials are already token-authenticated, so the parking cap
		// must not drop legitimate >4 bursts. The global pre-auth
		// semaphore still bounds total concurrent handshakes. (A
		// hostile host sharing the connector's public NAT address
		// would share this allowance — unavoidable at this layer;
		// it gains only handshake slots, never authentication.)
		limit = relayMaxPreAuth
	}
	if s.controlIPs[ip] >= limit {
		return false
	}
	s.controlIPs[ip]++
	return true
}

func (s *relayServer) releaseControlSlot(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.controlIPs[ip] <= 1 {
		delete(s.controlIPs, ip)
	} else {
		s.controlIPs[ip]--
	}
}

// relayRemoteIP returns the rate-limit key for a peer: the IPv4
// address, or for IPv6 the /64 prefix (one host rotating privacy
// addresses inside its prefix shares one bucket).
func relayRemoteIP(conn net.Conn) string {
	ipStr := connSourceIP(conn)
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ipStr
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	if ip16 := ip.To16(); ip16 != nil {
		return "v6/" + hex.EncodeToString(ip16[:8])
	}
	return ipStr
}

func cmdRelayServe(args []string, stdout, stderr io.Writer) int {
	flags, err := parseRelayFlags(args, map[string]bool{
		"public-listen": true, "control-listen": true, "tls-cert": true, "tls-key": true, "token-env": true,
	})
	if err != nil || flags["public-listen"] == "" || flags["control-listen"] == "" || flags["tls-cert"] == "" || flags["tls-key"] == "" {
		fmt.Fprintf(stderr, "rc: usage: rc relay serve --public-listen ADDR --control-listen ADDR --tls-cert FILE --tls-key FILE [--token-env NAME]\n")
		return 2
	}
	token, err := relayTokenFromEnv(flags["token-env"])
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(stdout, "rc relay: serving public=%s control=%s (Ctrl-C to stop)\n", flags["public-listen"], flags["control-listen"])
	if err := runRelayServe(ctx, relayOptions{
		publicListen: flags["public-listen"], controlListen: flags["control-listen"],
		certFile: flags["tls-cert"], keyFile: flags["tls-key"], token: token,
	}); err != nil {
		fmt.Fprintf(stderr, "rc: relay serve: %v\n", err)
		return 1
	}
	return 0
}

func cmdRelayConnect(args []string, stdout, stderr io.Writer) int {
	flags, err := parseRelayFlags(args, map[string]bool{
		"relay": true, "target": true, "token-env": true, "fingerprint": true,
	})
	if err != nil || flags["relay"] == "" || flags["fingerprint"] == "" {
		fmt.Fprintf(stderr, "rc: usage: rc relay connect --relay HOST:PORT --fingerprint HEX [--target 127.0.0.1:8788] [--token-env NAME]\n")
		return 2
	}
	if fb, err := hex.DecodeString(flags["fingerprint"]); err != nil || len(fb) != 32 {
		fmt.Fprintf(stderr, "rc: --fingerprint must be the 64-character hex SHA-256 fingerprint of the relay certificate\n")
		return 2
	}
	token, err := relayTokenFromEnv(flags["token-env"])
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	target := flags["target"]
	if target == "" {
		target = "127.0.0.1:8788"
	}
	if err := validateRelayTarget(target); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(stdout, "rc relay: connecting to %s, target %s (Ctrl-C to stop)\n", flags["relay"], target)
	if err := runRelayConnect(ctx, relayConnectOptions{
		relayAddr: flags["relay"], token: token,
		fingerprint: strings.ToLower(flags["fingerprint"]), target: target,
		logf: func(format string, a ...any) { fmt.Fprintf(stdout, format+"\n", a...) },
	}); err != nil {
		fmt.Fprintf(stderr, "rc: relay connect: %v\n", err)
		return 1
	}
	return 0
}

func cmdRelay(paths Paths, args []string, stdout, stderr io.Writer) int {
	_ = paths
	if len(args) < 1 {
		fmt.Fprintf(stderr, "rc: usage: rc relay serve|connect [flags]\n")
		return 2
	}
	switch args[0] {
	case "serve":
		return cmdRelayServe(args[1:], stdout, stderr)
	case "connect":
		return cmdRelayConnect(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "rc: usage: rc relay serve|connect [flags]\n")
		return 2
	}
}
