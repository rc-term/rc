package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"encoding/hex"
	"github.com/coder/websocket"
	"github.com/flynn/noise"
	"syscall"
)

// `rc verify` — evidence-graded E2EE verification. PASS is printed
// only for evidence actually obtained in this process (Level C
// reads daemon-reported counters for the live phone connection,
// as its detail states):
//
//	Level A (always): isolated production E2EE server (temp store,
//	  stub backend, loopback httptest) driven by a Go client using
//	  the production protocol construction: handshake transcript +
//	  Mac signature verification, enrolled-device flight-3 auth,
//	  encrypted ops both directions, tamper and replay rejection,
//	  unauthorized-client rejection.
//	Level B (when configured/exposed): manifest fetched through
//	  the real public URL (edge reachability + bundle signature
//	  verified against the pinned Mac key) and rejection of an
//	  unauthenticated handshake through the edge. A tap on the
//	  live named tunnel is NOT TESTED here (it would need a tap
//	  at the production listener); Level A taps an identical
//	  isolated origin listener — the socket cloudflared dials —
//	  and proves only handshake material and AEAD ciphertext
//	  cross it.
//	Level C (physical phone): PASS only when some single live
//	  connection has carried AEAD-valid frames in both
//	  directions post-handshake: inbound frames are verified
//	  by the daemon (enrolled-key possession), outbound frames
//	  are encrypted by the daemon and written on that
//	  connection (phone-side decryption is not observable by
//	  the daemon). Rendering/input feel remain the owner's
//	  manual acceptance, not this check.

type verifyCheck struct {
	Name   string
	Status string // PASS | FAIL | NOT TESTED | OBSERVED
	Detail string
}

const (
	verifyPass      = "PASS"
	verifyFail      = "FAIL"
	verifyNotTested = "NOT TESTED"
	verifyObserved  = "OBSERVED"
)

// runVerify executes all levels and prints the report. Returns a
// one-line summary for dashboard reuse.
func runVerify(paths Paths, stdout io.Writer) (string, bool) {
	checks, aPassed := verifyLevelA(paths)
	checks = append(checks, verifyLevelB(paths)...)
	checks = append(checks, verifyLevelC(paths)...)

	fmt.Fprintln(stdout, "RC Security Verification")
	fmt.Fprintln(stdout, "────────────────────────────────────────")
	for _, c := range checks {
		mark := c.Status
		fmt.Fprintf(stdout, "%-42s %s", c.Name, mark)
		if c.Detail != "" {
			fmt.Fprintf(stdout, "  (%s)", c.Detail)
		}
		fmt.Fprintln(stdout)
	}
	fmt.Fprintln(stdout, "────────────────────────────────────────")
	anyFail := false
	for _, c := range checks {
		if c.Status == verifyFail {
			anyFail = true
		}
	}
	summary := "E2EE NOT VERIFIED (see failures)"
	if aPassed && !anyFail {
		summary = "E2EE VERIFIED — local protocol (Level A); tunnel/device items as listed"
	}
	fmt.Fprintf(stdout, "Result: %s\n", summary)
	fmt.Fprintln(stdout, "Scope: synthetic canaries only; no terminal content is used or logged.")
	fmt.Fprintln(stdout, "Trust: the verifier origin (GitHub Pages) must deliver an honest bootstrap;")
	fmt.Fprintln(stdout, "a compromised endpoint or bootstrap is outside what transport E2EE proves.")
	return summary, aPassed && !anyFail
}

// verifyStubBackend is a minimal in-memory Backend for the isolated
// Level-A server: one fake session, records pasted plaintext (the
// decrypt-side canary assertion runs against this record).
type verifyStubBackend struct {
	mu     sync.Mutex
	sess   backendSession
	pasted []string
}

func (b *verifyStubBackend) Timeout() time.Duration { return 2 * time.Second }
func (b *verifyStubBackend) List(ctx context.Context) ([]backendSession, error) {
	return []backendSession{b.sess}, nil
}
func (b *verifyStubBackend) Meta(ctx context.Context, id string) (backendSession, error) {
	if id != b.sess.ID {
		return backendSession{}, errNotFound
	}
	return b.sess, nil
}
func (b *verifyStubBackend) ResolveSelector(ctx context.Context, sel string) (backendSession, error) {
	if sel == b.sess.Name || sel == b.sess.ID {
		return b.sess, nil
	}
	return backendSession{}, errNotFound
}
func (b *verifyStubBackend) ResolvePID(ctx context.Context, pid int) (backendSession, error) {
	return b.sess, nil
}
func (b *verifyStubBackend) Snapshot(ctx context.Context, id string, maxLines, maxBytes int) (Snapshot, error) {
	return Snapshot{SessionID: b.sess.ID, SessionName: b.sess.Name, Width: 80, Height: 24, Text: "verify-echo"}, nil
}
func (b *verifyStubBackend) PasteText(ctx context.Context, id, text string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pasted = append(b.pasted, text)
	return nil
}
func (b *verifyStubBackend) SendKey(ctx context.Context, id, key string) error { return nil }
func (b *verifyStubBackend) CreateSession(ctx context.Context, opts CreateSessionOpts) (backendSession, error) {
	return backendSession{}, errBackendUnavailable
}
func (b *verifyStubBackend) StopSession(ctx context.Context, id string) error { return nil }
func (b *verifyStubBackend) Close()                                           {}
func (b *verifyStubBackend) pastedText() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.pasted) == 0 {
		return ""
	}
	return b.pasted[len(b.pasted)-1]
}

// verifyLiveConfig loads the user config if present without
// creating or migrating one; nil when unconfigured or unreadable.
func verifyLiveConfig(paths Paths) *Config {
	cfg, exists, err := loadConfigReadOnly(paths.Config)
	if err != nil || !exists {
		return nil
	}
	return &cfg
}

// verifyMacIdentity loads the persistent Mac identity without
// creating it. Returns nil when not yet initialized.
func verifyMacIdentity(paths Paths) ed25519.PrivateKey {
	if _, err := os.Stat(paths.MacIdentity); err != nil {
		return nil
	}
	info, err := os.Lstat(paths.MacIdentity)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil // fail closed on loose/corrupt identity, like the loader
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil
	}
	data, err := os.ReadFile(paths.MacIdentity)
	if err != nil || len(data) != ed25519.PrivateKeySize {
		return nil
	}
	if err := validateMacIdentityBytes(data); err != nil {
		return nil
	}
	return ed25519.PrivateKey(append([]byte{}, data...))
}

func verifyLevelA(paths Paths) ([]verifyCheck, bool) {
	var checks []verifyCheck
	pass := true
	add := func(name, status, detail string) {
		if status == verifyFail {
			pass = false
		}
		checks = append(checks, verifyCheck{Name: name, Status: status, Detail: detail})
	}

	cfg := verifyLiveConfig(paths)
	switch {
	case cfg == nil:
		add("Configuration present", verifyFail, "no config — run: rc setup")
	case cfg.VerifierURL == "":
		add("Verifier origin configured", verifyFail, "verifier_url empty — run: rc setup")
	default:
		vu, err := parseVerifierURL(cfg.VerifierURL)
		switch {
		case err != nil:
			add("Verifier origin configured", verifyFail, err.Error())
		case verifierSharesRelayOrigin(*cfg):
			add("Verifier origin configured", verifyFail, "verifier_url shares an origin with public_url (the untrusted relay) — the bootstrap must be served from an independent origin")
		case isOfficialVerifierHost(vu):
			add("Official verifier origin configured", verifyPass, cfg.VerifierURL)
		default:
			add("Verifier origin configured", verifyPass, "custom operator-trusted verifier: "+cfg.VerifierURL)
		}
	}

	macPriv := verifyMacIdentity(paths)
	if macPriv == nil {
		add("Mac identity initialized", verifyFail, "no Mac identity yet — start the daemon or pair once")
	} else {
		add("Mac identity initialized", verifyPass, "fingerprint "+macFingerprint(base64.RawURLEncoding.EncodeToString(macPriv.Public().(ed25519.PublicKey))))
	}

	iso, isoErr := setupVerifyIsolated(paths, macPriv)
	if isoErr != nil {
		add("Isolated protocol server", verifyFail, isoErr.Error())
		return checks, false
	}
	defer iso.close()

	// Bundle signature self-consistency with the (real or temp) key.
	if iso.checkBundleSignature() {
		add("Signed application bundle", verifyPass, "manifest signature + SHA-256 verified")
	} else {
		add("Signed application bundle", verifyFail, "manifest signature/SHA mismatch")
	}
	if iso.deviceName != "" {
		add("Authorized device credential", verifyPass, iso.deviceName+" (isolated enrollment)")
	}

	// Handshake + Mac transcript signature + flight-3 auth.
	client, herr := iso.dialAuthed()
	if herr != nil {
		add("Handshake + Mac signature + device auth", verifyFail, herr.Error())
		return checks, pass
	}
	add("Handshake + Mac signature + device auth", verifyPass, "transcript-bound, pinned Mac key")

	// Encrypted op both directions with a synthetic canary:
	// paste goes client->server (stub backend must record the
	// exact canary after server-side decryption); snapshot
	// returns server->client encrypted.
	canary := fmt.Sprintf("rc-verify-canary-%x", sha256.Sum256([]byte(fmt.Sprintf("%d", time.Now().UnixNano()))))
	if err := client.sendOp(map[string]any{"op": "paste", "rid": "v1", "sessionId": iso.stub.sess.ID, "text": canary, "requestId": "verify-canary-1"}); err != nil {
		add("Encrypted canary (client -> Mac)", verifyFail, err.Error())
	} else if resp, rerr := client.readOp(); rerr != nil {
		add("Encrypted canary (client -> Mac)", verifyFail, rerr.Error())
	} else if resp["ok"] != true {
		add("Encrypted canary (client -> Mac)", verifyFail, fmt.Sprintf("paste refused: %v", resp["error"]))
	} else if got := iso.stub.pastedText(); got != canary {
		add("Encrypted canary (client -> Mac)", verifyFail, "server decrypted payload mismatch")
	} else {
		add("Encrypted canary (client -> Mac)", verifyPass, "decrypted exactly at the endpoint")
	}
	if err := client.sendOp(map[string]any{"op": "snapshot", "rid": "v2", "sessionId": iso.stub.sess.ID}); err != nil {
		add("Encrypted canary (Mac -> client)", verifyFail, err.Error())
	} else if resp, rerr := client.readOp(); rerr != nil {
		add("Encrypted canary (Mac -> client)", verifyFail, rerr.Error())
	} else if snap, ok := resp["snapshot"].(map[string]any); !ok || snap["text"] != "verify-echo" {
		add("Encrypted canary (Mac -> client)", verifyFail, "snapshot payload mismatch")
	} else {
		add("Encrypted canary (Mac -> client)", verifyPass, "decrypted with the session key only")
	}

	// Boundary tap: every byte that crossed the isolated origin
	// listener (the socket cloudflared dials in production) must
	// be handshake material or AEAD ciphertext — no plaintext
	// canary, echo text, or op JSON keys. Client->server rx is
	// additionally RFC6455-unmasked before scanning: masking
	// would otherwise hide plaintext from a raw byte scan while
	// remaining trivially reversible by any relay.
	leakSet := map[string]bool{}
	wireBytes := 0
	captureOverflow := false
	for _, capr := range iso.tap.all() {
		if capr.overflowed() {
			captureOverflow = true
		}
		rx, tx := capr.rxBytes(), capr.txBytes()
		wireBytes += len(rx) + len(tx)
		for _, l := range wireLeakLabels(rx, canary) {
			leakSet[l] = true
		}
		for _, l := range wireLeakLabels(unmaskClientFrames(rx), canary) {
			leakSet[l] = true
		}
		for _, l := range wireLeakLabels(tx, canary) {
			leakSet[l] = true
		}
	}
	leaks := make([]string, 0, len(leakSet))
	for l := range leakSet {
		leaks = append(leaks, l)
	}
	sort.Strings(leaks)
	switch {
	case captureOverflow:
		add("Ingress-boundary canary (tap)", verifyFail, "capture overflowed; boundary observation incomplete")
	case len(leaks) > 0:
		add("Ingress-boundary canary (tap)", verifyFail, "plaintext at origin listener: "+strings.Join(leaks, ", "))
	case wireBytes == 0:
		add("Ingress-boundary canary (tap)", verifyFail, "no bytes captured at origin listener")
	default:
		add("Ingress-boundary canary (tap)", verifyPass, fmt.Sprintf("%d wire bytes on isolated origin listener, plaintext markers absent", wireBytes))
	}

	// Tamper: flip a byte in a valid next frame; server must drop.
	if err := client.sendTampered(); err != nil {
		add("Tamper rejection", verifyPass, "connection dropped, frame unauthenticated")
	} else {
		add("Tamper rejection", verifyFail, "tampered frame was accepted")
	}
	client.close()

	// Replay: resend a captured valid frame byte-for-byte on a
	// fresh connection; new handshake keys must reject it, and on
	// the original connection a resent frame fails (nonce moved).
	if err := iso.checkReplay(); err != nil {
		add("Replay rejection", verifyFail, err.Error())
	} else {
		add("Replay rejection", verifyPass, "resent frames do not authenticate")
	}

	// Unauthorized: unknown device key must not reach ready.
	if err := iso.checkUnauthorized(); err != nil {
		add("Unauthorized device rejection", verifyFail, err.Error())
	} else {
		add("Unauthorized device rejection", verifyPass, "no authenticated channel without the enrolled key")
	}
	return checks, pass
}

// ---- isolated Level-A stack ----

type verifyIsolated struct {
	dir        string
	srv        *httptest.Server
	web        *WebServer
	pub        *bundlePublisher
	stub       *verifyStubBackend
	e2ee       *E2EEServer
	tap        *tapSet
	macPriv    ed25519.PrivateKey
	macPub     ed25519.PublicKey
	devPriv    *ecdsa.PrivateKey
	deviceID   string
	deviceName string
	bundleVer  uint32
	wsURL      string
}

// byteCapture is a bounded per-connection record of bytes
// crossing the isolated origin listener, split by direction so
// concurrent traffic cannot interleave and split a plaintext
// marker in the combined stream.
type byteCapture struct {
	mu       sync.Mutex
	rx, tx   []byte
	capacity int // per direction
	overflow bool
}

func newByteCapture(capacity int) *byteCapture {
	return &byteCapture{capacity: capacity}
}

func (b *byteCapture) add(dst *[]byte, p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(*dst)+len(p) > b.capacity {
		b.overflow = true
		if take := b.capacity - len(*dst); take > 0 {
			*dst = append(*dst, p[:take]...)
		}
		return
	}
	*dst = append(*dst, p...)
}

func (b *byteCapture) addRx(p []byte) { b.add(&b.rx, p) }
func (b *byteCapture) addTx(p []byte) { b.add(&b.tx, p) }

func (b *byteCapture) rxBytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte{}, b.rx...)
}

func (b *byteCapture) txBytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte{}, b.tx...)
}

func (b *byteCapture) overflowed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.overflow
}

// tapSet collects the per-connection captures of one isolated
// origin listener.
type tapSet struct {
	mu   sync.Mutex
	caps []*byteCapture
}

func (s *tapSet) add(c *byteCapture) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.caps = append(s.caps, c)
}

func (s *tapSet) all() []*byteCapture {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*byteCapture{}, s.caps...)
}

// unmaskClientFrames extracts and RFC6455-unmasks client->server
// WebSocket frame payloads from captured rx bytes (after the HTTP
// upgrade header block). Client frames are XOR-masked with a
// random per-frame key, so plaintext is invisible in raw rx bytes
// even though the key travels in the frame header and any relay
// can unmask it. Payloads are concatenated across frames, so a
// marker split across fragments is rejoined (a marker spanning a
// frame boundary would be a false positive in the fail-safe
// direction). Parsing stops at the first incomplete frame; the
// caller also scans raw rx separately.
func unmaskClientFrames(rx []byte) []byte {
	hdrEnd := bytes.Index(rx, []byte("\r\n\r\n"))
	if hdrEnd < 0 {
		return nil
	}
	b := rx[hdrEnd+4:]
	var out []byte
	for len(b) >= 2 {
		masked := b[1]&0x80 != 0
		ln := uint64(b[1] & 0x7f)
		b = b[2:]
		switch ln {
		case 126:
			if len(b) < 2 {
				return out
			}
			ln = uint64(b[0])<<8 | uint64(b[1])
			b = b[2:]
		case 127:
			if len(b) < 8 {
				return out
			}
			ln = 0
			for _, c := range b[:8] {
				ln = ln<<8 | uint64(c)
			}
			b = b[8:]
		}
		var mask [4]byte
		if masked {
			if len(b) < 4 {
				return out
			}
			copy(mask[:], b[:4])
			b = b[4:]
		}
		if ln > uint64(len(b)) {
			return out
		}
		payload := b[:ln]
		if masked {
			decoded := make([]byte, len(payload))
			for i, c := range payload {
				decoded[i] = c ^ mask[i%4]
			}
			out = append(out, decoded...)
		} else {
			out = append(out, payload...)
		}
		b = b[ln:]
	}
	return out
}

// wireLeakLabels names plaintext markers found in captured wire
// bytes. Any hit means application plaintext crossed the origin
// listener that cloudflared connects to.
func wireLeakLabels(wire []byte, canary string) []string {
	var out []string
	if bytes.Contains(wire, []byte(canary)) {
		out = append(out, "canary plaintext")
	}
	if bytes.Contains(wire, []byte("verify-echo")) {
		out = append(out, "session echo plaintext")
	}
	if bytes.Contains(wire, []byte(`"sessionId"`)) {
		out = append(out, "op JSON keys")
	}
	return out
}

type tapListener struct {
	net.Listener
	set *tapSet
}

func (l tapListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	rec := newByteCapture(1 << 20)
	l.set.add(rec)
	return tapConn{Conn: c, rec: rec}, nil
}

type tapConn struct {
	net.Conn
	rec *byteCapture
}

func (c tapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rec.addRx(p[:n])
	}
	return n, err
}

func (c tapConn) Write(p []byte) (int, error) {
	// Record before writing: once the kernel hands bytes to the
	// client, the client may react and the caller may snapshot
	// the capture before a post-write record executed.
	c.rec.addTx(p)
	return c.Conn.Write(p)
}

func (v *verifyIsolated) close() {
	if v.srv != nil {
		v.srv.Close()
	}
	if v.web != nil {
		v.web.Close()
	}
	_ = os.RemoveAll(v.dir)
}

func setupVerifyIsolated(paths Paths, realMacPriv ed25519.PrivateKey) (*verifyIsolated, error) {
	dir, err := os.MkdirTemp("", "rc-verify-")
	if err != nil {
		return nil, err
	}
	iso := &verifyIsolated{dir: dir}
	fail := func(e error) (*verifyIsolated, error) {
		_ = os.RemoveAll(dir)
		return nil, e
	}
	macPriv := realMacPriv
	if macPriv == nil {
		var terr error
		if _, macPriv, terr = ed25519.GenerateKey(rand.Reader); terr != nil {
			return fail(terr)
		}
	}
	iso.macPriv = macPriv
	iso.macPub = macPriv.Public().(ed25519.PublicKey)

	store, err := NewStore(dir+"/state.json", defaultDeviceTTL)
	if err != nil {
		return fail(err)
	}
	iso.stub = &verifyStubBackend{sess: backendSession{
		ID: "0123456789abcdef01234567", Name: "verify", Command: "verify",
		Width: 80, Height: 24, KeeperPID: os.Getpid(), KeeperStarted: 1, Created: 1,
	}}
	if _, _, err := store.AddShare(iso.stub.sess); err != nil {
		return fail(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fail(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return fail(err)
	}
	capability, secret, _, err := store.CreateEnrollment()
	if err != nil {
		return fail(err)
	}
	device, _, err := store.ConsumeEnrollmentWithPubkey(capability, secret, "rc-verify", base64.RawURLEncoding.EncodeToString(spki))
	if err != nil {
		return fail(err)
	}
	iso.devPriv = priv
	iso.deviceID = device.ID
	iso.deviceName = device.Name

	cfg := DefaultConfig()
	cfg.PublicURL = "https://rc.test"
	cfg.VerifierURL = "https://verify.example"
	cfg.E2EEListen = "127.0.0.1:8787"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	web, err := NewWebServer(WebOptions{Config: cfg, Backend: iso.stub, Store: store, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		return fail(err)
	}
	iso.web = web
	pub := newBundlePublisher(macPriv, store)
	ver, err := pub.ensurePublished()
	if err != nil {
		web.Close()
		return fail(err)
	}
	iso.pub = pub
	iso.bundleVer = ver
	e2eeSrv, err := NewE2EEServer(web, pub, macPriv, cfg)
	if err != nil {
		web.Close()
		return fail(err)
	}
	iso.e2ee = e2eeSrv
	// Tap the origin listener: in production cloudflared dials
	// exactly this socket, so captured bytes are what the tunnel
	// receives before its TLS leg to the edge.
	iso.tap = &tapSet{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		web.Close()
		return fail(err)
	}
	srv := httptest.NewUnstartedServer(e2eeSrv.Handler())
	srv.Listener = tapListener{Listener: ln, set: iso.tap}
	srv.Start()
	iso.srv = srv
	iso.wsURL = "ws" + strings.TrimPrefix(iso.srv.URL, "http") + "/ws"
	return iso, nil
}

func (v *verifyIsolated) checkBundleSignature() bool {
	raw, err := v.pub.manifestJSON()
	if err != nil {
		return false
	}
	var man bundleManifest
	if err := json.Unmarshal(raw, &man); err != nil {
		return false
	}
	if man.SHA256 != v.pub.appSHA256Hex() {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(man.Sig)
	if err != nil {
		return false
	}
	canonical := bundleManifestCanonical(man.Version, man.ExpiresUnix, man.SHA256)
	return ed25519.Verify(v.macPub, []byte(canonical), sig)
}

// ---- Go E2EE client (production protocol construction) ----

type verifyClient struct {
	ws     *websocket.Conn
	sendCS *noise.CipherState
	recvCS *noise.CipherState
	lastCT []byte
}

func (c *verifyClient) close() {
	if c != nil && c.ws != nil {
		_ = c.ws.Close(websocket.StatusNormalClosure, "")
	}
}

func (c *verifyClient) sendOp(op map[string]any) error {
	b, _ := json.Marshal(op)
	ct, err := c.sendCS.Encrypt(nil, nil, b)
	if err != nil {
		return err
	}
	c.lastCT = ct
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageBinary, ct)
}

func (c *verifyClient) readOp() (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, ct, err := c.ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	pt, err := c.recvCS.Decrypt(nil, nil, ct)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(pt, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// sendTampered sends a valid ping frame with a flipped ciphertext
// byte, then reports whether the server dropped the connection
// (error non-nil = tamper rejected, the PASS path).
func (c *verifyClient) sendTampered() error {
	b, _ := json.Marshal(map[string]any{"op": "ping", "rid": "vt"})
	ct, err := c.sendCS.Encrypt(nil, nil, b)
	if err != nil {
		return err
	}
	ct[len(ct)-1] ^= 0xff
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageBinary, ct); err != nil {
		return err
	}
	_, rerr := c.readOp()
	return rerr
}

// dialVerifyClient performs the NN handshake against wsURL,
// verifying the Mac transcript signature, then flight-3 auth for
// devPriv/deviceID. Any deviation returns an error.
func dialVerifyClient(wsURL string, macPub ed25519.PublicKey, devPriv *ecdsa.PrivateKey, deviceID string, bundleVersion uint32) (*verifyClient, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{Host: "rc.test"})
	if err != nil {
		return nil, err
	}
	fail := func(e error) (*verifyClient, error) {
		_ = ws.CloseNow()
		return nil, e
	}
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cs, Pattern: noise.HandshakeNN, Initiator: true,
		Prologue: e2eePrologue(macPub),
	})
	if err != nil {
		return fail(err)
	}
	flight1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return fail(err)
	}
	hB := append([]byte{}, hs.ChannelBinding()...)
	if err := ws.Write(ctx, websocket.MessageBinary, flight1); err != nil {
		return fail(err)
	}
	_, flight2, err := ws.Read(ctx)
	if err != nil {
		return fail(err)
	}
	if len(flight2) < 32 {
		return fail(fmt.Errorf("flight2 too short"))
	}
	payload, iSend, iRecv, err := hs.ReadMessage(nil, flight2)
	if err != nil {
		return fail(err)
	}
	// Verify the Mac signature over h_pre2 = SHA256(hB || er_pub).
	hPre2 := sha256.Sum256(append(append([]byte{}, hB...), flight2[:32]...))
	if !ed25519.Verify(macPub, e2eeMacSigDigest(hPre2[:]), payload) {
		return fail(fmt.Errorf("Mac signature verification failed"))
	}
	hFinal := hs.ChannelBinding()
	frame := flight3Auth{DeviceID: deviceID, BundleVersion: bundleVersion}
	digest := e2eeDevSigDigest(hFinal, bundleVersion)
	r, s, err := ecdsa.Sign(rand.Reader, devPriv, digest)
	if err != nil {
		return fail(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	frame.Sig = base64.RawURLEncoding.EncodeToString(sig)
	plain3, _ := json.Marshal(frame)
	ct3, err := iSend.Encrypt(nil, nil, plain3)
	if err != nil {
		return fail(err)
	}
	if err := ws.Write(ctx, websocket.MessageBinary, ct3); err != nil {
		return fail(err)
	}
	c := &verifyClient{ws: ws, sendCS: iSend, recvCS: iRecv}
	ready, err := c.readOp()
	if err != nil {
		return fail(err)
	}
	if ready["type"] != "ready" || ready["deviceId"] != deviceID {
		return fail(fmt.Errorf("no ready frame (type=%v)", ready["type"]))
	}
	return c, nil
}

func (v *verifyIsolated) dialAuthed() (*verifyClient, error) {
	return dialVerifyClient(v.wsURL, v.macPub, v.devPriv, v.deviceID, v.bundleVer)
}

// checkReplay: a captured valid frame resent on the same
// connection must be rejected (AEAD nonce advanced), and a
// cross-connection resend must fail (fresh handshake keys).
func (v *verifyIsolated) checkReplay() error {
	c, err := v.dialAuthed()
	if err != nil {
		return err
	}
	defer c.close()
	if err := c.sendOp(map[string]any{"op": "ping", "rid": "vr1"}); err != nil {
		return err
	}
	captured := append([]byte{}, c.lastCT...)
	if _, err := c.readOp(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageBinary, captured); err != nil {
		return nil // write-side drop also counts as rejected
	}
	if _, err := c.readOp(); err == nil {
		return fmt.Errorf("replayed frame accepted on same connection")
	}
	// Cross-connection: fresh handshake, send captured ciphertext.
	c2, err := v.dialAuthed()
	if err != nil {
		return err
	}
	defer c2.close()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if err := c2.ws.Write(ctx2, websocket.MessageBinary, captured); err != nil {
		return nil
	}
	if _, err := c2.readOp(); err == nil {
		return fmt.Errorf("replayed frame accepted across connections")
	}
	return nil
}

// ---- Level B: real tunnel endpoint (when live) ----

func verifyLevelB(paths Paths) []verifyCheck {
	cfg := verifyLiveConfig(paths)
	if cfg == nil || cfg.E2EEListen == "" {
		return []verifyCheck{
			{Name: "Tunnel endpoint (public URL)", Status: verifyNotTested, Detail: "remote not configured — run: rc setup"},
			{Name: "RC <-> cloudflared boundary canary", Status: verifyNotTested, Detail: "no tunnel configured"},
		}
	}
	st, daemonOK := fetchDashStatus(paths)
	if !daemonOK || !st.Exposed {
		return []verifyCheck{
			{Name: "Tunnel endpoint (public URL)", Status: verifyNotTested, Detail: "exposure off — run: rc on, then rc verify"},
			{Name: "RC <-> cloudflared boundary canary", Status: verifyNotTested, Detail: "exposure off"},
		}
	}
	var checks []verifyCheck
	macPriv := verifyMacIdentity(paths)
	if macPriv == nil {
		checks = append(checks, verifyCheck{Name: "Tunnel endpoint (public URL)", Status: verifyNotTested, Detail: "no Mac identity to verify the served bundle against"})
	} else if cfg.PublicURL == "" || !strings.HasPrefix(cfg.PublicURL, "https://") {
		checks = append(checks, verifyCheck{Name: "Tunnel endpoint (public URL)", Status: verifyNotTested, Detail: "public_url is not an https URL"})
	} else if ok, detail := verifyEdgeManifest(cfg.PublicURL, macPriv); ok {
		checks = append(checks, verifyCheck{Name: "Tunnel endpoint (public URL)", Status: verifyPass, Detail: detail})
	} else {
		checks = append(checks, verifyCheck{Name: "Tunnel endpoint (public URL)", Status: verifyFail, Detail: detail})
	}
	if macPriv != nil && cfg.PublicURL != "" && strings.HasPrefix(cfg.PublicURL, "https://") {
		wsURL := "wss://" + strings.TrimPrefix(strings.TrimRight(cfg.PublicURL, "/"), "https://") + "/ws"
		switch state, detail := verifyEdgeRejectsUnknown(wsURL, macPriv.Public().(ed25519.PublicKey)); state {
		case "rejected":
			checks = append(checks, verifyCheck{Name: "Edge rejects unknown clients", Status: verifyPass, Detail: detail})
		case "accepted":
			checks = append(checks, verifyCheck{Name: "Edge rejects unknown clients", Status: verifyFail, Detail: detail})
		default:
			checks = append(checks, verifyCheck{Name: "Edge rejects unknown clients", Status: verifyNotTested, Detail: detail})
		}
	} else {
		checks = append(checks, verifyCheck{Name: "Edge rejects unknown clients", Status: verifyNotTested, Detail: "public https URL unavailable"})
	}
	checks = append(checks, verifyCheck{
		Name:   "RC <-> cloudflared boundary canary",
		Status: verifyNotTested,
		Detail: "live named-tunnel tap not performed (would need a tap at the production listener); Level A tap proves the origin listener emits ciphertext-only frames to whatever dials it",
	})
	return checks
}

// verifyEdgeManifest fetches the manifest AND app.js through the
// public edge (no redirects) and verifies expiry, SHA-256 against
// the embedded bundle, and the Ed25519 signature with the pinned
// Mac public key.
func verifyEdgeManifest(publicURL string, macPriv ed25519.PrivateKey) (bool, string) {
	base := strings.TrimRight(publicURL, "/")
	client := &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	fetch := func(p string) ([]byte, error) {
		resp, err := client.Get(base + p)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: HTTP %d", p, resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	}
	manBytes, err := fetch("/bundle/manifest.json")
	if err != nil {
		return false, "manifest fetch through edge failed: " + err.Error()
	}
	var man bundleManifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		return false, "manifest malformed: " + err.Error()
	}
	if man.App != bundleAppName || man.Version < 1 {
		return false, "manifest app/version unexpected"
	}
	if man.ExpiresUnix <= time.Now().Unix() {
		return false, "served manifest expired"
	}
	embedded := newBundlePublisher(macPriv, nil)
	if man.SHA256 != embedded.appSHA256Hex() {
		return false, "served bundle SHA-256 != embedded bundle"
	}
	sig, err := base64.StdEncoding.DecodeString(man.Sig)
	if err != nil {
		return false, "manifest signature undecodable"
	}
	pub := macPriv.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, []byte(bundleManifestCanonical(man.Version, man.ExpiresUnix, man.SHA256)), sig) {
		return false, "served manifest signature invalid"
	}
	appBytes, err := fetch("/bundle/" + bundleAppName)
	if err != nil {
		return false, "app.js fetch through edge failed: " + err.Error()
	}
	sum := sha256.Sum256(appBytes)
	if hex.EncodeToString(sum[:]) != man.SHA256 {
		return false, "served app.js SHA-256 mismatch"
	}
	return true, "signed bundle verified through the edge (manifest + app.js)"
}

// verifyEdgeRejectsUnknown performs a real Noise NN handshake
// through the edge with an unknown (freshly generated) device key
// and requires the server to close without a ready frame.
// Returns "rejected" | "accepted" | "inconclusive" (timeouts and
// transport anomalies are inconclusive, never a pass).
func verifyEdgeRejectsUnknown(wsURL string, macPub ed25519.PublicKey) (string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	})
	if err != nil {
		if ctx.Err() != nil {
			return "inconclusive", "edge dial timed out"
		}
		return "inconclusive", "edge dial failed: " + err.Error()
	}
	defer ws.CloseNow()
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cs, Pattern: noise.HandshakeNN, Initiator: true,
		Prologue: e2eePrologue(macPub),
	})
	if err != nil {
		return "inconclusive", err.Error()
	}
	flight1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return "inconclusive", err.Error()
	}
	hB := append([]byte{}, hs.ChannelBinding()...)
	if err := ws.Write(ctx, websocket.MessageBinary, flight1); err != nil {
		return "inconclusive", "flight1 write: " + err.Error()
	}
	_, flight2, err := ws.Read(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return "inconclusive", "flight2 read timed out"
		}
		return "inconclusive", "flight2 read failed (transport anomaly, not a proven rejection): " + err.Error()
	}
	if len(flight2) < 32 {
		return "inconclusive", "flight2 malformed"
	}
	payload, iSend, _, err := hs.ReadMessage(nil, flight2)
	if err != nil {
		return "inconclusive", "flight2 rejected locally: " + err.Error()
	}
	hPre2 := sha256.Sum256(append(append([]byte{}, hB...), flight2[:32]...))
	if !ed25519.Verify(macPub, e2eeMacSigDigest(hPre2[:]), payload) {
		return "accepted", "FAILURE: edge endpoint is not the pinned Mac (signature mismatch)"
	}
	hFinal := hs.ChannelBinding()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "inconclusive", err.Error()
	}
	frame := flight3Auth{DeviceID: "verify-unknown-device", BundleVersion: 1}
	r, s, serr := ecdsa.Sign(rand.Reader, priv, e2eeDevSigDigest(hFinal, 1))
	if serr != nil {
		return "inconclusive", serr.Error()
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	frame.Sig = base64.RawURLEncoding.EncodeToString(sig)
	plain3, _ := json.Marshal(frame)
	ct3, err := iSend.Encrypt(nil, nil, plain3)
	if err != nil {
		return "inconclusive", err.Error()
	}
	if err := ws.Write(ctx, websocket.MessageBinary, ct3); err != nil {
		return "inconclusive", "flight3 write failed (inconclusive): " + err.Error()
	}
	if _, _, err := ws.Read(ctx); err != nil {
		if ctx.Err() != nil {
			return "inconclusive", "no response within timeout (cannot confirm rejection)"
		}
		return "rejected", "unknown device rejected after flight3"
	}
	return "accepted", "unknown device reached an authenticated channel"
}

// ---- Level C: physical device observation ----

// levelCVerdict grades daemon-reported live E2EE state. PASS
// requires one single connection with post-handshake frames in
// both directions: inbound AEAD-verified by the daemon
// (enrolled-key possession), outbound encrypted by the daemon
// and written on that connection. Phone-side decryption is not
// observable by the daemon; the detail says so. This is
// observed live traffic, not a synthetic challenge (the bundle
// has no server-ping verb, and none was added).
func levelCVerdict(st AdminStatus) verifyCheck {
	name := "Physical iPhone E2EE channel"
	if st.E2EEClients <= 0 {
		return verifyCheck{Name: name, Status: verifyNotTested, Detail: "no phone connected — open " + firstNonEmpty(st.VerifierURL, "https://rc-term.github.io/rc/") + " on your iPhone and connect, then re-run rc verify"}
	}
	detail := fmt.Sprintf("%d authenticated client(s) connected", st.E2EEClients)
	if st.LastE2EEHandshake != "" {
		detail += " (last handshake " + formatAgo(parseStatusTime(st.LastE2EEHandshake), time.Now()) + ")"
	}
	switch {
	case st.E2EEBidirectional && st.E2EEFramesIn > 0 && st.E2EEFramesOut > 0:
		return verifyCheck{Name: name, Status: verifyPass, Detail: detail + "; inbound frames AEAD-verified, outbound encrypted by daemon on at least one live connection (confirm display on phone)"}
	case st.E2EEFramesIn > 0:
		return verifyCheck{Name: name, Status: verifyObserved, Detail: detail + "; inbound encrypted frames only, no outbound encrypted response counted yet — re-run rc verify"}
	case st.E2EEFramesOut > 0:
		return verifyCheck{Name: name, Status: verifyObserved, Detail: detail + "; outbound encrypted frames only — interact in the app, then re-run rc verify"}
	default:
		return verifyCheck{Name: name, Status: verifyObserved, Detail: detail + "; connected, no post-ready encrypted traffic yet — interact in the app, then re-run rc verify"}
	}
}

func verifyLevelC(paths Paths) []verifyCheck {
	st, daemonOK := fetchDashStatus(paths)
	if !daemonOK {
		return []verifyCheck{{Name: "Physical iPhone E2EE channel", Status: verifyNotTested, Detail: "daemon not running — open the verifier on your phone, connect, then re-run rc verify"}}
	}
	return []verifyCheck{levelCVerdict(st)}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (v *verifyIsolated) checkUnauthorized() error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	c, err := dialVerifyClient(v.wsURL, v.macPub, priv, "verify-unknown-device", v.bundleVer)
	if err == nil {
		c.close()
		return fmt.Errorf("unknown device reached authenticated ready")
	}
	// Enrolled device ID but signed by a different key: ECDSA
	// verification against the enrolled SPKI must reject.
	priv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	c2, err := dialVerifyClient(v.wsURL, v.macPub, priv2, v.deviceID, v.bundleVer)
	if err == nil {
		c2.close()
		return fmt.Errorf("enrolled device ID with wrong key reached authenticated ready")
	}
	return nil
}
