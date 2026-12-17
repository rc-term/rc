package main

import (
	"context"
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
	defaultPollInterval = 350 * time.Millisecond
	defaultMaxLines     = 2000
	defaultMaxBytes     = 256 << 10
	defaultMaxClients   = 8
	maxRequestBody      = 64 << 10
	maxPasteText        = 48 << 10
	minPollInterval     = 50 * time.Millisecond
	maxPollInterval     = time.Minute
	maxCaptureLines     = 10000
	minCaptureBytes     = 4 << 10
	maxCaptureBytes     = 1 << 20
	maxSSEClients       = 64
	sseKeepalive        = 15 * time.Second
	sseWriteDeadline    = 10 * time.Second
	csrfHeader          = "X-RC-CSRF"
)

type Config struct {
	Addr       string
	Share      []string
	Poll       time.Duration
	MaxLines   int
	MaxBytes   int
	MaxClients int
	Tmux       *Tmux
	Logger     *log.Logger
}

type Server struct {
	cfg       Config
	tmux      *Tmux
	allowed   map[string]struct{}
	hub       *hub
	sseSlots  chan struct{}
	logger    *log.Logger
	done      chan struct{}
	closeOnce sync.Once
	indexHTML []byte
	appCSS    []byte
	appJS     []byte
}

type apiSession struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Attached int    `json:"attached"`
	Windows  int    `json:"windows"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
}

var errForbidden = errors.New("session not shared")

func validateLoopbackAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %w", addr, err)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 0 || portNum > 65535 {
		return fmt.Errorf("invalid port in %q", addr)
	}
	if host == "127.0.0.1" || host == "::1" {
		return nil
	}
	return fmt.Errorf("bind address must be loopback 127.0.0.1 or ::1, got %q", host)
}

func NewServer(cfg Config) (*Server, error) {
	if err := validateLoopbackAddr(cfg.Addr); err != nil {
		return nil, err
	}
	if cfg.Tmux == nil || cfg.Tmux.Bin == "" {
		return nil, errors.New("tmux binary is required")
	}
	if cfg.Tmux.Timeout <= 0 {
		cfg.Tmux.Timeout = defaultTmuxTimeout
	}
	if cfg.Poll == 0 {
		cfg.Poll = defaultPollInterval
	}
	if cfg.Poll < minPollInterval || cfg.Poll > maxPollInterval {
		return nil, fmt.Errorf("poll interval must be between %s and %s", minPollInterval, maxPollInterval)
	}
	if cfg.MaxLines == 0 {
		cfg.MaxLines = defaultMaxLines
	}
	if cfg.MaxLines < 1 || cfg.MaxLines > maxCaptureLines {
		return nil, fmt.Errorf("max lines must be between 1 and %d", maxCaptureLines)
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = defaultMaxBytes
	}
	if cfg.MaxBytes < minCaptureBytes || cfg.MaxBytes > maxCaptureBytes {
		return nil, fmt.Errorf("max bytes must be between %d and %d", minCaptureBytes, maxCaptureBytes)
	}
	if cfg.MaxClients == 0 {
		cfg.MaxClients = defaultMaxClients
	}
	if cfg.MaxClients < 1 || cfg.MaxClients > maxSSEClients {
		return nil, fmt.Errorf("max clients must be between 1 and %d", maxSSEClients)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	allowed := make(map[string]struct{}, len(cfg.Share))
	for _, name := range cfg.Share {
		if name == "" || hasControl(name) {
			return nil, errors.New("session share name must be non-empty without control characters")
		}
		allowed[name] = struct{}{}
	}
	indexHTML, err := webAssets.ReadFile("web/index.html")
	if err != nil {
		return nil, err
	}
	appCSS, err := webAssets.ReadFile("web/app.css")
	if err != nil {
		return nil, err
	}
	appJS, err := webAssets.ReadFile("web/app.js")
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:       cfg,
		tmux:      cfg.Tmux,
		allowed:   allowed,
		sseSlots:  make(chan struct{}, cfg.MaxClients),
		logger:    logger,
		done:      make(chan struct{}),
		indexHTML: indexHTML,
		appCSS:    appCSS,
		appJS:     appJS,
	}
	s.hub = newHub(cfg.Poll, cfg.Tmux.Timeout, s.captureShared)
	return s, nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func (s *Server) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.hub.close()
	})
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func validHostHeader(hostport string) bool {
	if hostport == "" {
		return false
	}
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		host = hostport[1 : len(hostport)-1]
	} else if strings.Contains(hostport, ":") && !strings.Contains(hostport, "]") {
		// Allow bare IPv6 loopback without a port only.
		host = hostport
	}
	host = strings.ToLower(host)
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func validOrigin(origin, host string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" || !strings.EqualFold(u.Host, host) || u.User != nil {
		return false
	}
	return u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w)
	if !validHostHeader(r.Host) {
		writeError(w, http.StatusForbidden, "invalid host")
		return
	}
	if !validOrigin(r.Header.Get("Origin"), r.Host) {
		writeError(w, http.StatusForbidden, "invalid origin")
		return
	}
	path := r.URL.Path
	switch path {
	case "/":
		s.serveStatic(w, r, "text/html; charset=utf-8", s.indexHTML)
		return
	case "/app.css":
		s.serveStatic(w, r, "text/css; charset=utf-8", s.appCSS)
		return
	case "/app.js":
		s.serveStatic(w, r, "text/javascript; charset=utf-8", s.appJS)
		return
	case "/api/sessions":
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleList(w, r)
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
			if !sessionIDRe.MatchString(id) {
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
			if !sessionIDRe.MatchString(id) {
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
	http.NotFound(w, r)
}

func writeMethodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request, ct string, data []byte) {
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

func (s *Server) checkMutation(w http.ResponseWriter, r *http.Request) bool {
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

func (s *Server) authorizeMeta(ctx context.Context, id string) (SessionMeta, error) {
	if !sessionIDRe.MatchString(id) {
		return SessionMeta{}, errInvalidID
	}
	meta, err := s.tmux.SessionMeta(ctx, id)
	if err != nil {
		return SessionMeta{}, err
	}
	if _, ok := s.allowed[meta.Name]; !ok {
		return SessionMeta{}, errForbidden
	}
	return meta, nil
}

func (s *Server) captureShared(ctx context.Context, id string) (Snapshot, error) {
	meta, err := s.authorizeMeta(ctx, id)
	if err != nil {
		return Snapshot{}, err
	}
	text, truncated, err := s.tmux.Capture(ctx, meta.PaneID, s.cfg.MaxLines, s.cfg.MaxBytes)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{
		SessionID:      id,
		SessionName:    meta.Name,
		PaneID:         meta.PaneID,
		Width:          meta.Width,
		Height:         meta.Height,
		BracketedPaste: meta.BracketedPaste,
		Text:           text,
		Truncated:      truncated,
	}, nil
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.tmux.Timeout)
	defer cancel()
	raw, err := s.tmux.ListSessions(ctx)
	if err != nil {
		s.logger.Printf("list sessions failed: %v", err)
		writeError(w, http.StatusBadGateway, "tmux unavailable")
		return
	}
	out := make([]apiSession, 0, len(raw))
	for _, rs := range raw {
		if _, ok := s.allowed[rs.Name]; !ok {
			continue
		}
		out = append(out, apiSession{
			ID:       rs.ID,
			Name:     rs.Name,
			Attached: rs.Attached,
			Windows:  rs.Windows,
			Width:    rs.Width,
			Height:   rs.Height,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].ID < out[j].ID
		}
		return out[i].Name < out[j].Name
	})
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) writeSessionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errForbidden), errors.Is(err, errNotFound):
		writeError(w, http.StatusNotFound, "session not found")
	case errors.Is(err, errInvalidID):
		writeError(w, http.StatusBadRequest, "invalid session id")
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "tmux timeout")
	default:
		s.logger.Printf("session request failed: %v", err)
		writeError(w, http.StatusBadGateway, "tmux unavailable")
	}
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request, id string) {
	ctx, cancel := context.WithTimeout(r.Context(), s.tmux.Timeout)
	defer cancel()
	snap, err := s.captureShared(ctx, id)
	if err != nil {
		s.writeSessionError(w, err)
		return
	}
	snap.UpdatedAt = time.Now().UnixMilli()
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handlePaste(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Text string `json:"text"`
	}
	if herr := decodeJSONBody(w, r, &req); herr != nil {
		writeError(w, herr.status, herr.msg)
		return
	}
	text := req.Text
	if text == "" {
		writeError(w, http.StatusBadRequest, "text required")
		return
	}
	if len(text) > maxPasteText {
		writeError(w, http.StatusRequestEntityTooLarge, "text too large")
		return
	}
	if !utf8.ValidString(text) {
		writeError(w, http.StatusBadRequest, "invalid utf-8")
		return
	}
	if strings.ContainsRune(text, 0) {
		writeError(w, http.StatusBadRequest, "NUL not allowed")
		return
	}
	if strings.ContainsRune(text, '\r') {
		writeError(w, http.StatusBadRequest, "CR not allowed; use LF")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*s.tmux.Timeout)
	defer cancel()
	meta, err := s.authorizeMeta(ctx, id)
	if err != nil {
		s.writeSessionError(w, err)
		return
	}
	if strings.ContainsRune(text, '\n') && !meta.BracketedPaste {
		writeError(w, http.StatusConflict, "target has not enabled bracketed paste; multiline paste refused")
		return
	}
	if err := s.tmux.Paste(ctx, meta.PaneID, text); err != nil {
		s.writeSessionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleKeys(w http.ResponseWriter, r *http.Request, id string) {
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
	ctx, cancel := context.WithTimeout(r.Context(), 2*s.tmux.Timeout)
	defer cancel()
	meta, err := s.authorizeMeta(ctx, id)
	if err != nil {
		s.writeSessionError(w, err)
		return
	}
	if err := s.tmux.SendKey(ctx, meta.PaneID, req.Key); err != nil {
		s.writeSessionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, id string) {
	ctx, cancel := context.WithTimeout(r.Context(), s.tmux.Timeout)
	_, err := s.authorizeMeta(ctx, id)
	cancel()
	if err != nil {
		s.writeSessionError(w, err)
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
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return
	}

	keep := time.NewTicker(sseKeepalive)
	defer keep.Stop()
	for {
		select {
		case ev := <-ch:
			if ev.Unavailable {
				_ = s.writeSSEEvent(w, rc, "unavailable", map[string]string{"message": "session unavailable"})
				return
			}
			if err := s.writeSSEEvent(w, rc, "snapshot", ev.Snapshot); err != nil {
				return
			}
		case <-keep.C:
			if err := s.writeSSEComment(w, rc, "keepalive"); err != nil {
				return
			}
		case <-r.Context().Done():
			return
		case <-s.done:
			return
		}
	}
}

func (s *Server) setSSEDeadline(rc *http.ResponseController) {
	if err := rc.SetWriteDeadline(time.Now().Add(sseWriteDeadline)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return
	}
}

func (s *Server) writeSSEEvent(w http.ResponseWriter, rc *http.ResponseController, event string, payload any) error {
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
	return nil
}

func (s *Server) writeSSEComment(w http.ResponseWriter, rc *http.ResponseController, comment string) error {
	s.setSSEDeadline(rc)
	if _, err := fmt.Fprintf(w, ": %s\n\n", comment); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}
