package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	minPollInterval           = 50 * time.Millisecond
	maxPollInterval           = time.Minute
	maxCaptureLines           = 10000
	minCaptureBytes           = 4 << 10
	maxCaptureBytes           = 1 << 20
	maxSSEClients             = 64
	maxRequestBody            = 64 << 10
	maxPasteText              = 48 << 10
	sseKeepalive              = 15 * time.Second
	sseWriteDeadline          = 10 * time.Second
	csrfHeader                = "X-RC-CSRF"
	requestIDHeader           = "X-RC-Request-Id"
	popNonceHeader            = "X-RC-Pop-Nonce"
	popBootHeader             = "X-RC-Pop-Boot"
	popSigHeader              = "X-RC-Pop-Sig"
	popRateLimit              = 120
	popRateWindow             = time.Minute
	popChallengeTTL           = 60 * time.Second
	popMaxChallenges          = 512
	popMaxChallengesPerDevice = 8
	sessionCookieName         = "rc_session"
	enrollRateLimit           = 10
	enrollRateWindow          = time.Minute
	authFailRateLimit         = 30
	authFailRateWindow        = time.Minute
	apiRateLimit              = 600
	apiRateWindow             = time.Minute
)

type WebOptions struct {
	Config      Config
	Backend     Backend
	Store       *Store
	Logger      *log.Logger
	MacIdentity ed25519.PrivateKey
	// ReadOnly, when set, server-enforces read-only exposure windows
	// (writes refused). Nil means writable (local-only mode).
	ReadOnly func() bool
	// ExposureLive, when set, reports whether the exposure window is
	// still live (enabled and within its wall deadline). Long-lived
	// SSE streams consult it per event so a stream cannot outlive
	// its window beyond the next keepalive tick. Nil means live.
	ExposureLive func() bool
	// ExposureGen, when set, returns the current exposure
	// generation. Flight-3 enrollment binds to the generation
	// observed at WebSocket admission (closure H08 delta3);
	// setting ExposureLive without ExposureGen fails enrollment
	// closed rather than silently skipping the binding.
	ExposureGen func() uint64
}

type WebServer struct {
	cfg           Config
	backend       Backend
	store         *Store
	logger        *log.Logger
	allowed       map[string]struct{}
	publicURL     *url.URL
	hub           *hub
	sseSlots      chan struct{}
	done          chan struct{}
	closeOnce     sync.Once
	closeErr      error
	indexHTML     []byte
	appCSS        []byte
	appJS         []byte
	pairHTML      []byte
	pairJS        []byte
	manifest      []byte
	icon180       []byte
	icon512       []byte
	limiter       *rateLimiter
	deduper       *requestDeduper
	inputLocks    *keyedMutex
	authGate      sync.RWMutex
	revocations   *revocationHub
	macIdentity   ed25519.PrivateKey
	popBoot       []byte
	popMu         sync.Mutex
	popChallenges map[string]popChallengeEntry
	readOnlyHook  func() bool
	exposureHook  func() bool
	// exposureGenHook returns the current exposure generation (0
	// when no gate exists); E2EE write jobs bind to the generation
	// at admission so a queued job cannot execute under a later,
	// different exposure policy.
	exposureGenHook func() uint64
	activityMu      sync.Mutex
	activity        map[string]sessionActivity
}

type sessionActivity struct {
	seq uint64
	at  int64
}

type apiSession struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Attached       int    `json:"attached"`
	Windows        int    `json:"windows"`
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	Active         bool   `json:"active"`
	CurrentCommand string `json:"currentCommand"`
	LastActivity   int64  `json:"lastActivity"`
}

var errForbidden = errors.New("session not shared")

type authInfo struct {
	device Device
	token  string
}

type authCtxKey struct{}

func authFromContext(ctx context.Context) (authInfo, bool) {
	v, ok := ctx.Value(authCtxKey{}).(authInfo)
	return v, ok && v.token != ""
}

func NewWebServer(opt WebOptions) (*WebServer, error) {
	if opt.Backend == nil {
		return nil, errors.New("session backend is required")
	}
	if opt.Store == nil {
		return nil, errors.New("store is required")
	}
	if err := ValidateConfig(opt.Config); err != nil {
		return nil, err
	}
	poll, err := parsePollInterval(opt.Config.PollInterval)
	if err != nil {
		return nil, err
	}
	publicURL, err := parsePublicURL(opt.Config.PublicURL)
	if err != nil {
		return nil, err
	}
	logger := opt.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	assets := map[string][]byte{}
	for _, name := range []string{
		"web/index.html", "web/app.css", "web/app.js", "web/pair.html", "web/pair.js",
		"web/manifest.webmanifest", "web/icon-180.png", "web/icon-512.png",
	} {
		b, err := webAssets.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("embedded asset %s: %w", name, err)
		}
		assets[name] = b
	}
	popBoot := make([]byte, 16)
	if _, err := rand.Read(popBoot); err != nil {
		return nil, fmt.Errorf("generate proof-of-possession boot nonce: %w", err)
	}
	s := &WebServer{
		cfg:             opt.Config,
		backend:         opt.Backend,
		store:           opt.Store,
		logger:          logger,
		allowed:         PublicAllowedHosts(opt.Config),
		publicURL:       publicURL,
		sseSlots:        make(chan struct{}, opt.Config.MaxClients),
		done:            make(chan struct{}),
		indexHTML:       assets["web/index.html"],
		appCSS:          assets["web/app.css"],
		appJS:           assets["web/app.js"],
		pairHTML:        assets["web/pair.html"],
		pairJS:          assets["web/pair.js"],
		manifest:        assets["web/manifest.webmanifest"],
		icon180:         assets["web/icon-180.png"],
		icon512:         assets["web/icon-512.png"],
		limiter:         newRateLimiter(1024),
		deduper:         newRequestDeduper(),
		inputLocks:      newKeyedMutex(),
		revocations:     newRevocationHub(),
		macIdentity:     opt.MacIdentity,
		popBoot:         popBoot,
		popChallenges:   make(map[string]popChallengeEntry),
		readOnlyHook:    opt.ReadOnly,
		exposureHook:    opt.ExposureLive,
		exposureGenHook: opt.ExposureGen,
		activity:        make(map[string]sessionActivity),
	}
	s.hub = newHub(poll, opt.Backend.Timeout(), s.captureShared)
	s.hub.shareLive = func(sessionID string, gen uint64) bool {
		return s.store.ShareGenLive(sessionID, gen)
	}
	return s, nil
}

func (s *WebServer) Close() {
	_ = s.CloseContext(context.Background())
}

// CloseContext stops accepting work, cancels the hub and waits for its poller
// only until ctx is done.
func (s *WebServer) CloseContext(ctx context.Context) error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.revocations.revokeAll()
		s.closeErr = s.hub.closeContext(ctx)
		s.backend.Close()
	})
	return s.closeErr
}

func (s *WebServer) RevokeDevice(id string) (DeviceView, error) {
	s.authGate.Lock()
	defer s.authGate.Unlock()
	d, err := s.store.Revoke(id)
	if err != nil {
		return DeviceView{}, err
	}
	s.revocations.revokeDevice(d.ID)
	return d, nil
}

// Off revokes every device, clears pending enrollments and shared sessions, and
// terminates active streams. It never touches keeper processes.
func (s *WebServer) Off() (devices int, shares int, err error) {
	s.authGate.Lock()
	defer s.authGate.Unlock()
	devices, shares, err = s.store.Off()
	if err != nil {
		return 0, 0, err
	}
	s.store.ClearPendingEnrollments()
	s.revocations.revokeAll()
	return devices, shares, nil
}

func setSecurityHeaders(w http.ResponseWriter, tlsConn bool) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; manifest-src 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if tlsConn {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	// Refresh the write deadline at response time: handlers may
	// have spent most of the ServeHTTP budget queued on input
	// locks or in backend calls before writing.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeGenericNotFound is the single indistinguishable response for every
// unauthenticated or unknown route: no redirect, no identifying body, so
// the service exposes no discoverable login, pairing page, app shell or
// asset metadata to unauthorized clients.
func writeGenericNotFound(w http.ResponseWriter) {
	// Close pre-auth keep-alives: an unauthenticated probe must not
	// pin a connection slot for the full idle timeout.
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "Not Found\n")
}

func writeMethodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func hostPart(hostport string) (string, bool) {
	if hostport == "" {
		return "", false
	}
	if h, port, err := net.SplitHostPort(hostport); err == nil {
		if h == "" || port == "" {
			return "", false
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		return strings.ToLower(h), true
	}
	if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		inner := hostport[1 : len(hostport)-1]
		if net.ParseIP(inner) == nil {
			return "", false
		}
		return strings.ToLower(inner), true
	}
	if !strings.ContainsAny(hostport, ":") {
		return strings.ToLower(hostport), true
	}
	if ip := net.ParseIP(hostport); ip != nil {
		return strings.ToLower(hostport), true
	}
	return "", false
}

// validHost applies a per-listener host policy: TLS connections accept
// only the public allowlist (loopback names excluded), and the plain
// HTTP listener — bound only in local-only mode — accepts loopback host
// names only. There is no reverse-proxy mode: TLS always terminates on
// this machine, so no forwarded header is ever trusted.
func (s *WebServer) validHost(hostport string, tlsConn bool) bool {
	h, ok := hostPart(hostport)
	if !ok {
		return false
	}
	if tlsConn {
		_, allowed := s.allowed[h]
		return allowed
	}
	return isLoopbackHostname(h)
}

func (s *WebServer) validOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	wantScheme := "http"
	if r.TLS != nil {
		wantScheme = "https"
	}
	if !strings.EqualFold(u.Scheme, wantScheme) || !strings.EqualFold(u.Host, r.Host) || u.User != nil {
		return false
	}
	return u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func (s *WebServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Bound slow-reader pinning on ordinary responses. The SSE
	// handler refreshes its own per-write deadline before every
	// write, so long-lived streams are unaffected.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(30 * time.Second))
	setSecurityHeaders(w, r.TLS != nil)
	if !s.validHost(r.Host, r.TLS != nil) {
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusForbidden, "invalid host")
		return
	}
	if !s.validOrigin(r) {
		w.Header().Set("Connection", "close")
		writeError(w, http.StatusForbidden, "invalid origin")
		return
	}
	path := r.URL.Path
	// Capability-gated enrollment surface. The enrollment page and its
	// assets are served only for a live enrollment capability, and GET or
	// HEAD never consume it (prefetch/link-preview safe). Everything else
	// unauthenticated gets an identical generic 404: no public login,
	// pairing page, app shell or asset is discoverable.
	if capability, asset, ok := parsePairPath(path); ok {
		s.handlePairPath(w, r, capability, asset)
		return
	}
	if capability, ok := parseEnrollPath(path); ok {
		s.handleEnroll(w, r, capability)
		return
	}

	// Everything else requires a valid persistent device session cookie.
	token := ""
	if c, err := r.Cookie(sessionCookieName); err == nil {
		token = c.Value
	}
	device, authErr := s.store.Authenticate(token)
	if authErr != nil {
		if strings.HasPrefix(path, "/api/") {
			if !s.limiter.Allow("auth-fail", authFailRateLimit, authFailRateWindow) {
				w.Header().Set("Retry-After", "60")
				writeError(w, http.StatusTooManyRequests, "too many failed authentication attempts")
				return
			}
			w.Header().Set("Connection", "close")
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		writeGenericNotFound(w)
		return
	}
	ctx := context.WithValue(r.Context(), authCtxKey{}, authInfo{device: device, token: token})
	r = r.WithContext(ctx)

	// Proof of possession: when required (require_pop config, or the device
	// enrolled a public key), every /api/* call except challenge issuance
	// must carry a fresh signature from the device key. A stolen cookie
	// alone therefore cannot read snapshots/streams or submit input. No
	// cookie-only fallback exists once a device key is bound.
	popVerified := false
	if strings.HasPrefix(path, "/api/") && path != "/api/challenge" {
		if s.cfg.RequirePoP && device.PublicKey == "" {
			w.Header().Set("X-RC-PoP-Required", "1")
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if s.popRequired(device) {
			bodyHash, herr := popBodyHash(r)
			if errors.Is(herr, errBodyTooLarge) {
				writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			if herr != nil || !s.verifyPoP(r, device, bodyHash) {
				w.Header().Set("X-RC-PoP-Required", "1")
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			popVerified = true
		}
	}
	// Activity is recorded only after proof of possession (or, for a
	// keyless local device, after full cookie authentication on a real
	// API call) — never on the cookie-only challenge bootstrap or
	// static asset paths, so a stolen cookie cannot fabricate liveness.
	if popVerified {
		s.store.TouchDevice(device.ID)
	} else if !s.popRequired(device) && strings.HasPrefix(path, "/api/") && path != "/api/challenge" {
		s.store.TouchDevice(device.ID)
	}

	// /api/challenge is exempt from the shared global bucket: it has its
	// own per-device limiter, and counting it here would let one stolen
	// cookie exhaust the global budget and starve every other device.
	if strings.HasPrefix(path, "/api/") && path != "/api/challenge" {
		if !s.limiter.Allow("api", apiRateLimit, apiRateWindow) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "request rate limit exceeded")
			return
		}
	}

	switch path {
	case "/":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeMethodNotAllowed(w, http.MethodGet)
			return
		}
		s.serveStatic(w, r, "text/html; charset=utf-8", s.indexHTML)
		return
	case "/app.css":
		s.serveStatic(w, r, "text/css; charset=utf-8", s.appCSS)
		return
	case "/app.js":
		s.serveStatic(w, r, "text/javascript; charset=utf-8", s.appJS)
		return
	case "/manifest.webmanifest":
		s.serveStatic(w, r, "application/manifest+json; charset=utf-8", s.manifest)
		return
	case "/icon-180.png":
		s.serveStatic(w, r, "image/png", s.icon180)
		return
	case "/icon-512.png":
		s.serveStatic(w, r, "image/png", s.icon512)
		return
	case "/favicon.ico":
		s.serveStatic(w, r, "image/png", s.icon180)
		return
	case "/api/sessions":
		switch r.Method {
		case http.MethodGet:
			s.handleList(w, r)
		case http.MethodPost:
			if !s.checkMutation(w, r) {
				return
			}
			s.handleCreate(w, r)
		default:
			writeMethodNotAllowed(w, "GET, POST")
		}
		return
	case "/api/challenge":
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleChallenge(w, r)
		return
	}
	if strings.HasPrefix(path, "/api/sessions/") {
		parts := strings.Split(path, "/")
		if len(parts) != 5 || parts[3] == "" || parts[4] == "" {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		id, action := parts[3], parts[4]
		switch action {
		case "snapshot", "events":
			if r.Method != http.MethodGet {
				writeMethodNotAllowed(w, http.MethodGet)
				return
			}
			if !validBackendSessionID(id) {
				writeError(w, http.StatusBadRequest, "invalid session id")
				return
			}
			if action == "snapshot" {
				s.handleSnapshot(w, r, id)
			} else {
				s.handleEvents(w, r, id)
			}
			return
		case "paste", "keys":
			if r.Method != http.MethodPost {
				writeMethodNotAllowed(w, http.MethodPost)
				return
			}
			if !s.checkMutation(w, r) {
				return
			}
			if !validBackendSessionID(id) {
				writeError(w, http.StatusBadRequest, "invalid session id")
				return
			}
			if action == "paste" {
				s.handlePaste(w, r, id)
			} else {
				s.handleKeys(w, r, id)
			}
			return
		}
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if strings.HasPrefix(path, "/api/") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	writeGenericNotFound(w)
}

// parsePairPath matches /pair/<capability>[/<asset>].
func parsePairPath(path string) (capability, asset string, ok bool) {
	rest, found := strings.CutPrefix(path, "/pair/")
	if !found {
		return "", "", false
	}
	parts := strings.Split(rest, "/")
	if len(parts) == 1 && parts[0] != "" {
		return parts[0], "", true
	}
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		return parts[0], parts[1], true
	}
	return "", "", false
}

// parseEnrollPath matches /enroll/<capability>.
func parseEnrollPath(path string) (string, bool) {
	rest, found := strings.CutPrefix(path, "/enroll/")
	if !found || rest == "" || strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}

func (s *WebServer) handlePairPath(w http.ResponseWriter, r *http.Request, capability, asset string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeGenericNotFound(w)
		return
	}
	if !s.store.ValidEnrollment(capability) {
		writeGenericNotFound(w)
		return
	}
	switch asset {
	case "":
		// The page is served under /pair/<capability>; asset URLs are
		// rewritten to that capability-scoped prefix so relative
		// resolution against the slash-less base path cannot drift to
		// /pair/<asset> (which would 404).
		html := bytes.ReplaceAll(s.pairHTML, []byte("__PAIR_CAP__"), []byte("/pair/"+capability))
		s.serveStatic(w, r, "text/html; charset=utf-8", html)
	case "pair.js":
		s.serveStatic(w, r, "text/javascript; charset=utf-8", s.pairJS)
	case "app.css":
		s.serveStatic(w, r, "text/css; charset=utf-8", s.appCSS)
	case "icon-180.png":
		s.serveStatic(w, r, "image/png", s.icon180)
	default:
		writeGenericNotFound(w)
	}
}

func (s *WebServer) serveStatic(w http.ResponseWriter, r *http.Request, ct string, data []byte) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (s *WebServer) checkMutation(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Origin") == "" || !s.validOrigin(r) {
		writeError(w, http.StatusForbidden, "missing or invalid origin")
		return false
	}
	if r.Header.Get(csrfHeader) != "1" {
		writeError(w, http.StatusForbidden, "missing csrf header")
		return false
	}
	ct := r.Header.Get("Content-Type")
	media, _, err := mime.ParseMediaType(ct)
	if err != nil || media != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "content type must be application/json")
		return false
	}
	return true
}

type httpError struct {
	status int
	msg    string
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) *httpError {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &httpError{http.StatusRequestEntityTooLarge, "request body too large"}
		}
		return &httpError{http.StatusBadRequest, "invalid json"}
	}
	var extra struct{}
	if err := dec.Decode(&extra); err != io.EOF {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &httpError{http.StatusRequestEntityTooLarge, "request body too large"}
		}
		return &httpError{http.StatusBadRequest, "invalid json"}
	}
	return nil
}

func (s *WebServer) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time) {
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		Expires:  expires,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
}

// handleChallenge issues a single-use proof-of-possession challenge for the
// authenticated device. Cookie-authenticated only (it bootstraps signing);
// in require_pop mode a device without a registered public key gets no
// challenge and therefore cannot use the API at all (fail closed).
func (s *WebServer) handleChallenge(w http.ResponseWriter, r *http.Request) {
	ai, _ := r.Context().Value(authCtxKey{}).(authInfo)
	if ai.device.ID == "" {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if s.cfg.RequirePoP && ai.device.PublicKey == "" {
		w.Header().Set("X-RC-PoP-Required", "1")
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	// Per-device bucket: one (possibly stolen) cookie must not exhaust the
	// challenge budget and brick every other PoP-bound device. The global
	// outstanding-challenge cap in issuePoPChallenge remains the backstop.
	if !s.limiter.Allow("pop-challenge:"+ai.device.ID, popRateLimit, popRateWindow) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many challenges")
		return
	}
	nonce, exp, err := s.issuePoPChallenge(ai.device.ID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "challenge unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nonce":      nonce,
		"boot":       base64.RawURLEncoding.EncodeToString(s.popBoot),
		"expires_at": exp,
	})
}

func (s *WebServer) handleEnroll(w http.ResponseWriter, r *http.Request, capability string) {
	// Every failure before a successful atomic redemption returns the
	// same generic 404, so invalid, expired, fabricated and consumed
	// enrollments — and mismatched secrets or malformed bodies — are
	// indistinguishable. Global Host/Origin validation above still
	// applies first; the mutation checks (non-empty Origin, CSRF header,
	// JSON content type) are folded into the same generic response here.
	if r.Method != http.MethodPost {
		writeGenericNotFound(w)
		return
	}
	if !s.store.ValidEnrollment(capability) {
		writeGenericNotFound(w)
		return
	}
	if !s.limiter.Allow("enroll", enrollRateLimit, enrollRateWindow) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many enrollment attempts")
		return
	}
	if r.Header.Get("Origin") == "" || r.Header.Get(csrfHeader) != "1" {
		writeGenericNotFound(w)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		writeGenericNotFound(w)
		return
	}
	var req struct {
		Code   string `json:"code"`
		Name   string `json:"name"`
		Pubkey string `json:"pubkey"`
	}
	if herr := decodeJSONBody(w, r, &req); herr != nil {
		writeGenericNotFound(w)
		return
	}
	if req.Code == "" || len(req.Code) > 256 {
		writeGenericNotFound(w)
		return
	}
	if _, err := validateDeviceName(req.Name); err != nil {
		writeGenericNotFound(w)
		return
	}
	if s.cfg.RequirePoP && req.Pubkey == "" {
		// Confidential mode: enrollment without a device key is refused
		// (generic 404, capability not consumed).
		writeGenericNotFound(w)
		return
	}
	device, rawToken, err := s.store.ConsumeEnrollmentWithPubkey(capability, req.Code, req.Name, req.Pubkey)
	if err != nil {
		if errors.Is(err, errInvalidEnrollment) || errors.Is(err, errDeviceLimit) {
			writeGenericNotFound(w)
			return
		}
		s.logger.Printf("enrollment failed: %v", err)
		writeError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}
	s.setSessionCookie(w, r, rawToken, device.ExpiresAt)
	w.Header().Set("X-RC-Device-Id", device.ID)
	if len(s.macIdentity) == ed25519.PrivateKeySize {
		sig := ed25519.Sign(s.macIdentity, enrollSignatureMessage(device.ID, device.PublicKey, device.ExpiresAt.Unix(), capability))
		w.Header().Set("X-RC-Enroll-Sig", base64.RawURLEncoding.EncodeToString(sig))
	}
	s.logger.Printf("device paired: %s", device.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"expiresAtUnix": device.ExpiresAt.Unix(),
		"pubkey":        device.PublicKey,
		"deviceId":      device.ID,
	})
}

func (s *WebServer) authorizeMeta(ctx context.Context, id string) (backendSession, error) {
	meta, _, err := s.authorizeMetaGen(ctx, id)
	return meta, err
}

// authorizeMetaGen is authorizeMeta plus the share generation
// the authorization was granted under. Callers revalidate that
// generation at the moment of use (after capture, before write,
// per subscription event) so an unshare returned before the use
// always wins, including across unshare+re-share of the same
// session (which mints a new generation).
func (s *WebServer) authorizeMetaGen(ctx context.Context, id string) (backendSession, uint64, error) {
	if !validBackendSessionID(id) {
		return backendSession{}, 0, errInvalidID
	}
	meta, err := s.backend.Meta(ctx, id)
	if err != nil {
		return backendSession{}, 0, err
	}
	gen, ok := s.store.MatchShareGen(meta)
	if !ok {
		return backendSession{}, 0, errForbidden
	}
	return meta, gen, nil
}

func (s *WebServer) captureShared(ctx context.Context, id string) (Snapshot, error) {
	meta, gen, err := s.authorizeMetaGen(ctx, id)
	if err != nil {
		return Snapshot{}, err
	}
	snap, err := s.backend.Snapshot(ctx, id, s.cfg.MaxLines, s.cfg.MaxBytes)
	if err != nil {
		return Snapshot{}, err
	}
	// Revalidate AFTER capture: content captured after an
	// unshare returned must never be served under the earlier
	// authorization.
	if !s.store.ShareGenLive(id, gen) {
		return Snapshot{}, errForbidden
	}
	snap.SessionID = id
	snap.SessionName = meta.Name
	snap.shareGen = gen
	s.noteSeq(id, meta.OutputSeq)
	return snap, nil
}

// noteSeq records output-sequence changes (keeper drain counter)
// and returns the last-change time in unix milliseconds (0 until a
// change is observed after the baseline). Absence of recent
// activity never implies completion.
func (s *WebServer) noteSeq(id string, seq uint64) int64 {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()
	if s.activity == nil {
		s.activity = make(map[string]sessionActivity)
	}
	rec, ok := s.activity[id]
	if !ok {
		s.activity[id] = sessionActivity{seq: seq}
		return 0
	}
	// OutputSeq is monotonic per session ID; a transient metaCall
	// failure surfaces as 0 and must not fabricate activity.
	if seq > rec.seq {
		rec.seq = seq
		rec.at = time.Now().UnixMilli()
		s.activity[id] = rec
	}
	return rec.at
}

func (s *WebServer) lastActivityOf(id string) int64 {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()
	return s.activity[id].at
}

func (s *WebServer) pruneActivity(alive map[string]bool) {
	s.activityMu.Lock()
	defer s.activityMu.Unlock()
	for id := range s.activity {
		if !alive[id] {
			delete(s.activity, id)
		}
	}
}

// listExec is the shared session-list core (HTTP handler and E2EE
// channel). reauth runs under authGate and reports device liveness.
func (s *WebServer) listExec(ctx context.Context, reauth func() (Device, bool)) ([]apiSession, int, string) {
	s.authGate.RLock()
	defer s.authGate.RUnlock()
	if _, ok := reauth(); !ok {
		return nil, http.StatusUnauthorized, "authentication required"
	}
	raw, err := s.backend.List(ctx)
	if err != nil {
		s.logger.Printf("list sessions failed: %v", err)
		return nil, http.StatusBadGateway, "session backend unavailable"
	}
	out := make([]apiSession, 0)
	alive := make(map[string]bool)
	for _, rs := range raw {
		if !s.store.MatchShare(rs) {
			continue
		}
		entry := apiSession{
			ID:             rs.ID,
			Name:           rs.Name,
			Attached:       rs.Attached,
			Windows:        rs.Windows,
			Width:          rs.Width,
			Height:         rs.Height,
			Active:         true,
			CurrentCommand: rs.Command,
			LastActivity:   s.lastActivityOf(rs.ID),
		}
		if meta, merr := s.authorizeMeta(ctx, rs.ID); merr == nil {
			// Activity tracking via the keeper output sequence:
			// no VT snapshot render needed just to detect change.
			entry.LastActivity = s.noteSeq(rs.ID, meta.OutputSeq)
		}
		alive[rs.ID] = true
		out = append(out, entry)
	}
	s.pruneActivity(alive)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].ID < out[j].ID
		}
		return out[i].Name < out[j].Name
	})
	return out, http.StatusOK, ""
}

func (s *WebServer) handleList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.backend.Timeout())
	defer cancel()
	// Re-authenticate under the gate (as paste/keys/SSE do) so a device
	// revoked mid-request does not receive this list response.
	out, status, msg := s.listExec(ctx, func() (Device, bool) { ai, ok := s.reauthUnderGate(r); return ai.device, ok })
	if status != http.StatusOK {
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": out,
		// Installed-build identity for the dashboard footer:
		// which binary the daemon actually runs.
		"server": map[string]any{
			"version": buildInfo(),
			"commit":  BuildCommit,
			"date":    BuildDate,
		},
	})
}

const (
	createRateLimit      = 10
	createRateWindow     = time.Minute
	createSessionLockKey = "\x00create-session"
	maxCreateFieldLen    = 1024
	createDefaultCols    = 80
	createDefaultRows    = 24
)

// handleCreate starts a new session from the web dashboard
// (POST /api/sessions): folder + optional command/name, created
// on the Mac and shared by exact identity. Authentication, PoP
// and the global API bucket already ran in ServeHTTP; mutation
// checks (Origin/CSRF/JSON) ran in the route. Creation is a
// privileged spawn, so it is additionally rate-limited per device,
// serialized, deduped by request id, and refused in read-only
// exposure windows exactly like paste/keys.
func (s *WebServer) handleCreate(w http.ResponseWriter, r *http.Request) {
	ai0, _ := r.Context().Value(authCtxKey{}).(authInfo)
	if !s.limiter.Allow("create-session:"+ai0.device.ID, createRateLimit, createRateWindow) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many session creations; try again shortly")
		return
	}
	var req struct {
		Name    string `json:"name"`
		Cwd     string `json:"cwd"`
		Command string `json:"command"`
	}
	if herr := decodeJSONBody(w, r, &req); herr != nil {
		writeError(w, herr.status, herr.msg)
		return
	}
	reqID := r.Header.Get(requestIDHeader)
	if reqID != "" && !requestIDRe.MatchString(reqID) {
		writeError(w, http.StatusBadRequest, "invalid request id")
		return
	}
	name := strings.TrimSpace(req.Name)
	cwd := strings.TrimSpace(req.Cwd)
	command := strings.TrimSpace(req.Command)
	if msg := validateCreateFields(name, cwd, command); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	opts := CreateSessionOpts{Name: name, Cwd: cwd, Command: command, Cols: createDefaultCols, Rows: createDefaultRows}
	status, msg, meta, duplicate := s.createExec(r.Context(), ai0.device.ID, func() (Device, bool) { ai, ok := s.reauthUnderGate(r); return ai.device, ok }, opts, reqID)
	if duplicate {
		writeError(w, http.StatusConflict, "request already processed; refresh the session list")
		return
	}
	if status != http.StatusCreated {
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":      true,
		"id":      meta.ID,
		"name":    meta.Name,
		"cwd":     meta.Cwd,
		"command": meta.Command,
	})
}

// validateCreateFields is the field-level create validation
// shared by the HTTP route and the E2EE create op (folder/command
// resolution itself happens in the backend). Returns "" when valid.
func validateCreateFields(name, cwd, command string) string {
	if name != "" && !sessionNameRe.MatchString(name) {
		return "invalid name: use letters, digits, '-' and '_' (max 48 chars)"
	}
	if len(cwd) > maxCreateFieldLen || hasControl(cwd) {
		return "invalid folder"
	}
	if len(command) > maxCreateFieldLen || createCommandHasControl(command) {
		return "invalid command"
	}
	return ""
}

// createCommandHasControl rejects C0/DEL controls in a create
// command except tab (word separator). Newlines would smuggle a
// second line into a shell-mode session's argv, so they never pass.
func createCommandHasControl(s string) bool {
	for _, r := range s {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return true
		}
	}
	return false
}

func (s *WebServer) createErrorStatus(err error) (int, string) {
	switch {
	case errors.Is(err, errSessionNameTaken):
		return http.StatusConflict, err.Error()
	case errors.Is(err, errInvalidSessionName), errors.Is(err, errInvalidCwd),
		errors.Is(err, errInvalidCommand), errors.Is(err, errCommandNotFound):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "backend timeout"
	default:
		return s.sessionErrorStatus(err)
	}
}

// createExec is the create core. Lock order mirrors pasteExec:
// deduper reservation -> create lock -> authGate. The session is
// shared by exact identity right after creation; if sharing fails
// the just-started session is stopped again rather than left
// running unshared and invisible.
func (s *WebServer) createExec(ctx context.Context, deviceID string, reauth func() (Device, bool), opts CreateSessionOpts, reqID string) (int, string, backendSession, bool) {
	finish := func(bool) {}
	if reqID != "" {
		fingerprint := inputFingerprint("create", "", []byte(opts.Name+"\x00"+opts.Cwd+"\x00"+opts.Command))
		var duplicate bool
		var err error
		finish, duplicate, err = s.deduper.WaitOrReserve(ctx, deviceID+"\x00"+reqID, fingerprint)
		if err != nil {
			status, msg := s.dedupeErrorStatus(err)
			return status, msg, backendSession{}, false
		}
		if duplicate {
			return http.StatusConflict, "request already processed", backendSession{}, true
		}
		defer finish(false)
	}
	unlock := s.inputLocks.lock(createSessionLockKey)
	defer unlock()
	s.authGate.RLock()
	defer s.authGate.RUnlock()
	if _, ok := reauth(); !ok {
		return http.StatusUnauthorized, "authentication required", backendSession{}, false
	}
	if err := ctx.Err(); err != nil {
		return http.StatusRequestTimeout, "operation cancelled", backendSession{}, false
	}
	if s.readOnly() {
		return http.StatusForbidden, "read-only mode", backendSession{}, false
	}
	timeout := 2 * s.backend.Timeout()
	if timeout < 10*time.Second {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	meta, err := s.backend.CreateSession(ctx, opts)
	if err != nil {
		status, msg := s.createErrorStatus(err)
		return status, msg, backendSession{}, false
	}
	if _, _, serr := s.store.AddShare(meta); serr != nil {
		s.logger.Printf("share new session failed: %v", serr)
		if stopErr := s.backend.StopSession(ctx, meta.ID); stopErr != nil {
			s.logger.Printf("stop unshared new session failed: %v", stopErr)
		}
		return http.StatusBadGateway, "session was started but could not be shared; it was stopped", backendSession{}, false
	}
	finish(true)
	return http.StatusCreated, "", meta, false
}

// sessionErrorStatus maps backend/session errors to (status, message)
// shared by the HTTP handlers and the E2EE channel dispatch.
func (s *WebServer) sessionErrorStatus(err error) (int, string) {
	switch {
	case errors.Is(err, errInputOwned):
		return http.StatusConflict, "local terminal attached; remote input refused"
	case errors.Is(err, errKeeperIncompatible):
		return http.StatusConflict, "incompatible keeper protocol; session left running"
	case errors.Is(err, errDeliveryUncertain):
		return http.StatusConflict, "delivery uncertain: input may already have reached the terminal; check the terminal before resending"
	case errors.Is(err, errForbidden), errors.Is(err, errNotFound), errors.Is(err, errSessionNotFound):
		return http.StatusNotFound, "session not found"
	case errors.Is(err, errInvalidID):
		return http.StatusBadRequest, "invalid session id"
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "backend timeout"
	default:
		s.logger.Printf("session request failed: %v", err)
		return http.StatusBadGateway, "session backend unavailable"
	}
}

func (s *WebServer) writeSessionError(w http.ResponseWriter, err error) {
	status, msg := s.sessionErrorStatus(err)
	writeError(w, status, msg)
}

func (s *WebServer) handleSnapshot(w http.ResponseWriter, r *http.Request, id string) {
	ctx, cancel := context.WithTimeout(r.Context(), s.backend.Timeout())
	defer cancel()
	// Re-authenticate under the gate (as paste/keys/SSE do) so a device
	// revoked mid-request does not receive this snapshot.
	s.authGate.RLock()
	defer s.authGate.RUnlock()
	if _, ok := s.reauthUnderGate(r); !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	snap, err := s.captureShared(ctx, id)
	if err != nil {
		s.writeSessionError(w, err)
		return
	}
	snap.UpdatedAt = time.Now().UnixMilli()
	writeJSON(w, http.StatusOK, snap)
}

func (s *WebServer) reauthUnderGate(r *http.Request) (authInfo, bool) {
	ai, ok := authFromContext(r.Context())
	if !ok {
		return authInfo{}, false
	}
	device, err := s.store.Authenticate(ai.token)
	if err != nil {
		return authInfo{}, false
	}
	return authInfo{device: device, token: ai.token}, true
}

// validatePasteText returns (0, "") for acceptable paste text.
func validatePasteText(text string) (int, string) {
	if text == "" {
		return http.StatusBadRequest, "text required"
	}
	if len(text) > maxPasteText {
		return http.StatusRequestEntityTooLarge, "text too large"
	}
	if !utf8.ValidString(text) {
		return http.StatusBadRequest, "invalid utf-8"
	}
	if strings.ContainsRune(text, 0) {
		return http.StatusBadRequest, "NUL not allowed"
	}
	if strings.ContainsRune(text, '\r') {
		return http.StatusBadRequest, "CR not allowed; use LF"
	}
	// No other control characters: ESC/C0/DEL inside paste text
	// would be interpreted by the child as keystrokes/sequences,
	// not text. Tab and LF are the only admissible controls.
	for _, r := range text {
		if (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f {
			return http.StatusBadRequest, "control characters not allowed in paste text"
		}
	}
	// Bracketed-paste markers inside user text would break out of
	// the wrapped paste frame; refuse them outright.
	if strings.Contains(text, "\x1b[200~") || strings.Contains(text, "\x1b[201~") {
		return http.StatusBadRequest, "bracketed-paste markers not allowed in text"
	}
	return 0, ""
}

func (s *WebServer) dedupeErrorStatus(err error) (int, string) {
	switch {
	case errors.Is(err, errDedupeConflict):
		return http.StatusConflict, "request id reused with different input"
	case errors.Is(err, errDedupeBusy):
		return http.StatusServiceUnavailable, "too many pending input requests"
	default:
		return http.StatusServiceUnavailable, "input request cancelled"
	}
}

// readOnly reports whether the current exposure window forbids writes.
// Checked under authGate after re-authentication, so a write queued
// behind the per-session input lock observes the newest window state
// (revocation, expiry, or read-only transitions) before executing.
func (s *WebServer) readOnly() bool {
	return s.readOnlyHook != nil && s.readOnlyHook()
}

// pasteExec is the shared paste core (HTTP handler and E2EE channel).
// Lock order: deduper reservation -> per-session input lock ->
// authGate. Revocation (authGate.Lock) must never wait behind queued
// inputs: a queued request holds nothing the revoke path needs, and
// once revocation lands its re-auth under the gate fails before
// anything executes. Returns (status, message, duplicate).
func (s *WebServer) pasteExec(ctx context.Context, deviceID string, reauth func() (Device, bool), id, text, reqID string) (int, string, bool) {
	finish := func(bool) {}
	if reqID != "" {
		fingerprint := inputFingerprint("paste", id, []byte(text))
		var duplicate bool
		var err error
		finish, duplicate, err = s.deduper.WaitOrReserve(ctx, deviceID+"\x00"+reqID, fingerprint)
		if err != nil {
			status, msg := s.dedupeErrorStatus(err)
			return status, msg, false
		}
		if duplicate {
			return http.StatusOK, "", true
		}
		defer finish(false)
	}
	unlock := s.inputLocks.lock(id)
	defer unlock()
	s.authGate.RLock()
	defer s.authGate.RUnlock()
	if _, ok := reauth(); !ok {
		return http.StatusUnauthorized, "authentication required", false
	}
	if err := ctx.Err(); err != nil {
		return http.StatusRequestTimeout, "operation cancelled", false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*s.backend.Timeout())
	defer cancel()
	meta, shareGen, err := s.authorizeMetaGen(ctx, id)
	if err != nil {
		status, msg := s.sessionErrorStatus(err)
		return status, msg, false
	}
	if s.readOnly() {
		return http.StatusForbidden, "read-only mode", false
	}
	if strings.ContainsRune(text, '\n') && !meta.BracketedPaste {
		return http.StatusConflict, "target has not enabled bracketed paste; multiline paste refused", false
	}
	// Final linearization point: an unshare that returned before
	// this recheck refuses the write; one landing after it waits
	// for the auth gate this exec holds across the backend call.
	if !s.store.ShareGenLive(id, shareGen) {
		return http.StatusForbidden, "session not shared", false
	}
	if err := s.backend.PasteText(ctx, id, text); err != nil {
		// Uncertain delivery: keep the dedupe reservation
		// committed so a retry with the same request id is
		// reported as a duplicate instead of delivering twice.
		if errors.Is(err, errDeliveryUncertain) {
			finish(true)
		}
		status, msg := s.sessionErrorStatus(err)
		return status, msg, false
	}
	finish(true)
	return http.StatusOK, "", false
}

func (s *WebServer) handlePaste(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Text string `json:"text"`
	}
	if herr := decodeJSONBody(w, r, &req); herr != nil {
		writeError(w, herr.status, herr.msg)
		return
	}
	text := req.Text
	if status, msg := validatePasteText(text); status != 0 {
		writeError(w, status, msg)
		return
	}
	reqID := r.Header.Get(requestIDHeader)
	if reqID != "" && !requestIDRe.MatchString(reqID) {
		writeError(w, http.StatusBadRequest, "invalid request id")
		return
	}
	ai0, _ := r.Context().Value(authCtxKey{}).(authInfo)
	status, msg, duplicate := s.pasteExec(r.Context(), ai0.device.ID, func() (Device, bool) { ai, ok := s.reauthUnderGate(r); return ai.device, ok }, id, text, reqID)
	if duplicate {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "duplicate": true})
		return
	}
	if status != http.StatusOK {
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// keysExec is the shared key-submission core; lock order as pasteExec.
func (s *WebServer) keysExec(ctx context.Context, deviceID string, reauth func() (Device, bool), id, key, reqID string) (int, string, bool) {
	finish := func(bool) {}
	if reqID != "" {
		fingerprint := inputFingerprint("keys", id, []byte(key))
		var duplicate bool
		var err error
		finish, duplicate, err = s.deduper.WaitOrReserve(ctx, deviceID+"\x00"+reqID, fingerprint)
		if err != nil {
			status, msg := s.dedupeErrorStatus(err)
			return status, msg, false
		}
		if duplicate {
			return http.StatusOK, "", true
		}
		defer finish(false)
	}
	unlock := s.inputLocks.lock(id)
	defer unlock()
	s.authGate.RLock()
	defer s.authGate.RUnlock()
	if _, ok := reauth(); !ok {
		return http.StatusUnauthorized, "authentication required", false
	}
	if err := ctx.Err(); err != nil {
		return http.StatusRequestTimeout, "operation cancelled", false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*s.backend.Timeout())
	defer cancel()
	if _, shareGen, err := s.authorizeMetaGen(ctx, id); err != nil {
		status, msg := s.sessionErrorStatus(err)
		return status, msg, false
	} else if !s.store.ShareGenLive(id, shareGen) {
		return http.StatusForbidden, "session not shared", false
	}
	if s.readOnly() {
		return http.StatusForbidden, "read-only mode", false
	}
	if err := s.backend.SendKey(ctx, id, key); err != nil {
		if errors.Is(err, errDeliveryUncertain) {
			finish(true)
		}
		status, msg := s.sessionErrorStatus(err)
		return status, msg, false
	}
	finish(true)
	return http.StatusOK, "", false
}

func (s *WebServer) handleKeys(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Key string `json:"key"`
	}
	if herr := decodeJSONBody(w, r, &req); herr != nil {
		writeError(w, herr.status, herr.msg)
		return
	}
	if !ValidKey(req.Key) {
		writeError(w, http.StatusBadRequest, "invalid key")
		return
	}
	reqID := r.Header.Get(requestIDHeader)
	if reqID != "" && !requestIDRe.MatchString(reqID) {
		writeError(w, http.StatusBadRequest, "invalid request id")
		return
	}
	ai0, _ := r.Context().Value(authCtxKey{}).(authInfo)
	status, msg, duplicate := s.keysExec(r.Context(), ai0.device.ID, func() (Device, bool) { ai, ok := s.reauthUnderGate(r); return ai.device, ok }, id, req.Key, reqID)
	if duplicate {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "duplicate": true})
		return
	}
	if status != http.StatusOK {
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *WebServer) handleEvents(w http.ResponseWriter, r *http.Request, id string) {
	ctx, cancel := context.WithTimeout(r.Context(), s.backend.Timeout())
	_, shareGen, err := s.authorizeMetaGen(ctx, id)
	cancel()
	if err != nil {
		s.writeSessionError(w, err)
		return
	}
	s.authGate.RLock()
	ai, ok := s.reauthUnderGate(r)
	var regID uint64
	var revoked <-chan struct{}
	if ok {
		regID, revoked = s.revocations.register(ai.device.ID)
	}
	s.authGate.RUnlock()
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	defer s.revocations.unregister(regID)
	if !time.Now().Before(ai.device.ExpiresAt) {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	select {
	case s.sseSlots <- struct{}{}:
	default:
		writeError(w, http.StatusServiceUnavailable, "too many subscribers")
		return
	}
	defer func() { <-s.sseSlots }()

	ch, unsubscribe := s.hub.subscribe(id)
	defer unsubscribe()

	w.Header().Set("Content-Type", "text/event-stream")
	// Never let an intermediary store live terminal output: keep the global
	// no-store posture instead of downgrading to revalidatable no-cache.
	w.Header().Set("Cache-Control", "no-store, no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return
	}

	keep := time.NewTicker(sseKeepalive)
	defer keep.Stop()
	expiry := time.NewTimer(time.Until(ai.device.ExpiresAt))
	defer expiry.Stop()
	stopped := func() bool {
		select {
		case <-revoked:
			return true
		case <-s.done:
			return true
		case <-r.Context().Done():
			return true
		default:
		}
		if !time.Now().Before(ai.device.ExpiresAt) {
			return true
		}
		if s.exposureHook != nil && !s.exposureHook() {
			return true
		}
		_, err := s.store.Authenticate(ai.token)
		return err != nil
	}
	for {
		if stopped() {
			return
		}
		select {
		case <-revoked:
			return
		case <-expiry.C:
			return
		case <-r.Context().Done():
			return
		case <-s.done:
			return
		case ev := <-ch:
			// Re-check authorization/revocation immediately before consuming a
			// queued event so a revoked or expired stream cannot emit a final
			// snapshot. An unshare since subscribe ends the stream
			// the same way.
			if stopped() || !s.store.ShareGenLive(id, shareGen) {
				return
			}
			if ev.Unavailable {
				_ = s.writeSSEEvent(w, rc, "unavailable", map[string]string{"message": "session unavailable"})
				return
			}
			if err := s.writeSSEEvent(w, rc, "snapshot", ev.Snapshot); err != nil {
				return
			}
		case <-keep.C:
			if stopped() {
				return
			}
			if err := s.writeSSEComment(w, rc, "keepalive"); err != nil {
				return
			}
		}
	}
}

func (s *WebServer) setSSEDeadline(rc *http.ResponseController) {
	if err := rc.SetWriteDeadline(time.Now().Add(sseWriteDeadline)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return
	}
}

func (s *WebServer) writeSSEEvent(w http.ResponseWriter, rc *http.ResponseController, event string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	s.setSSEDeadline(rc)
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	// Clear the per-write deadline so a clean handler return
	// between events cannot fail writing the final chunk.
	_ = rc.SetWriteDeadline(time.Time{})
	return nil
}

func (s *WebServer) writeSSEComment(w http.ResponseWriter, rc *http.ResponseController, comment string) error {
	s.setSSEDeadline(rc)
	if _, err := fmt.Fprintf(w, ": %s\n\n", comment); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	_ = rc.SetWriteDeadline(time.Time{})
	return nil
}
