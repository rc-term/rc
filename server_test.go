package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func cookieHeader(token string) string {
	return sessionCookieName + "=" + token
}

func TestStaticAssetsAndHeaders(t *testing.T) {
	e := newTmuxTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	client := &http.Client{Timeout: 3 * time.Second}

	// Unauthenticated requests expose nothing: root, pairing routes and
	// frontend assets all return the identical generic 404.
	const generic404 = "Not Found\n"
	for _, path := range []string{"/", "/pair", "/pair.js", "/app.css", "/app.js", "/manifest.webmanifest", "/icon-180.png", "/icon-512.png", "/favicon.ico", "/pair/bogus-capability", "/pair/bogus-capability/pair.js", "/enroll/bogus-capability"} {
		status, hdr, body404 := f.request(http.MethodGet, path, "", nil, map[string]string{"NoCookie": "1"})
		if status != http.StatusNotFound || string(body404) != generic404 || hdr.Get("Location") != "" {
			t.Errorf("unauth %s status=%d loc=%q body=%q, want generic 404", path, status, hdr.Get("Location"), body404)
		}
		if hdr.Get("X-Robots-Tag") != "noindex, nofollow, noarchive" || hdr.Get("Cache-Control") != "no-store" || hdr.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("unauth %s missing privacy headers: %+v", path, hdr)
		}
	}
	// The enrollment page is served only with a live capability, and GETs
	// never consume it.
	capability, _, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	status, hdr, pairHTML := f.request(http.MethodGet, "/pair/"+capability, "", nil, map[string]string{"NoCookie": "1"})
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("pair page status=%d ct=%q", status, hdr.Get("Content-Type"))
	}
	if !strings.Contains(string(pairHTML), `<script src="/pair/`+capability+`/pair.js"></script>`) || !strings.Contains(string(pairHTML), "Pair this device") {
		t.Fatalf("unexpected pair html: %s", pairHTML)
	}
	if strings.Contains(string(pairHTML), "__PAIR_CAP__") {
		t.Fatal("pair html capability token not rewritten")
	}
	for _, asset := range []string{"pair.js", "app.css", "icon-180.png"} {
		if st, _, _ := f.request(http.MethodGet, "/pair/"+capability+"/"+asset, "", nil, map[string]string{"NoCookie": "1"}); st != 200 {
			t.Errorf("capability asset %s status=%d", asset, st)
		}
	}
	if st, _, b := f.request(http.MethodGet, "/pair/"+capability+"/bogus-asset", "", nil, map[string]string{"NoCookie": "1"}); st != 404 || string(b) != generic404 {
		t.Errorf("bogus capability asset status=%d body=%q", st, b)
	}
	if !f.store.ValidEnrollment(capability) {
		t.Fatal("GET requests consumed the enrollment capability")
	}
	status, hdr, body := f.get("/", nil)
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("index status=%d ct=%q", status, hdr.Get("Content-Type"))
	}
	csp := hdr.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "manifest-src 'self'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %q", want, csp)
		}
	}
	if hdr.Get("X-Content-Type-Options") != "nosniff" || hdr.Get("Referrer-Policy") != "no-referrer" || hdr.Get("Cache-Control") != "no-store" || hdr.Get("X-Robots-Tag") != "noindex, nofollow, noarchive" {
		t.Errorf("missing security headers: %+v", hdr)
	}
	if hdr.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS should not be sent over plain HTTP")
	}
	html := string(body)
	if !strings.Contains(html, `<script src="/app.js"></script>`) || !strings.Contains(html, `<link rel="manifest" href="/manifest.webmanifest">`) {
		t.Fatalf("unexpected index html: %s", html)
	}
	if strings.Contains(html, "innerHTML") || strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Fatalf("unexpected inline/external reference in html")
	}

	// Assets are served to authenticated devices only.
	for _, asset := range []struct {
		path string
		ct   string
	}{
		{"/app.css", "text/css"},
		{"/app.js", "text/javascript"},
		{"/manifest.webmanifest", "application/manifest+json"},
		{"/icon-180.png", "image/png"},
		{"/icon-512.png", "image/png"},
	} {
		status, hdr, data := f.get(asset.path, nil)
		if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), asset.ct) || len(data) == 0 {
			t.Errorf("%s status=%d ct=%q len=%d", asset.path, status, hdr.Get("Content-Type"), len(data))
		}
	}

	_, _, js := f.get("/app.js", nil)
	jsStr := string(js)
	for _, want := range []string{"textContent", "getReader", "signPop", "Delivery uncertain", "selectionchange", "pendingSnapshot", "Follow: on", "auto-retried", "requestId", "parseANSIRuns", "renderTerminal", "createElement", "replaceChildren"} {
		if !strings.Contains(jsStr, want) {
			t.Errorf("app.js missing UX/security behavior %q", want)
		}
	}
	for _, forbidden := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write", "localStorage", "sessionStorage", "http://", "https://", "serviceWorker"} {
		if strings.Contains(jsStr, forbidden) {
			t.Errorf("app.js contains forbidden pattern %q", forbidden)
		}
	}
	_, _, pairJS := f.request(http.MethodGet, "/pair/"+capability+"/pair.js", "", nil, map[string]string{"NoCookie": "1"})
	for _, forbidden := range []string{"innerHTML", "outerHTML", "eval(", "document.write", "localStorage", "sessionStorage", "http://", "https://"} {
		if strings.Contains(string(pairJS), forbidden) {
			t.Errorf("pair.js contains forbidden pattern %q", forbidden)
		}
	}
	if !strings.Contains(string(pairJS), "history.replaceState") || !strings.Contains(string(pairJS), "location.hash") || !strings.Contains(string(pairJS), "/enroll/") {
		t.Error("pair.js should read the fragment secret, scrub capability+fragment from history, and post to the capability enroll route")
	}
	_, _, css := f.get("/app.css", nil)
	if strings.Contains(string(css), "http://") || strings.Contains(string(css), "https://") {
		t.Error("app.css contains external URL")
	}
	if !strings.Contains(string(css), "prefers-color-scheme") {
		t.Error("app.css missing light/dark preference support")
	}
	_, _, manifest := f.get("/manifest.webmanifest", nil)
	if !strings.Contains(string(manifest), `"display": "standalone"`) || !strings.Contains(string(manifest), "/icon-180.png") {
		t.Errorf("unexpected manifest: %s", manifest)
	}

	status, _, headBody := f.request(http.MethodHead, "/", "", nil, nil)
	if status != 200 || len(headBody) != 0 {
		t.Fatalf("HEAD / status=%d bodylen=%d", status, len(headBody))
	}
	status, _, nf := f.request(http.MethodGet, "/unknown", "", nil, map[string]string{"NoCookie": "1"})
	if status != 404 || string(nf) != generic404 {
		t.Fatalf("unknown static status=%d body=%q", status, nf)
	}
	status, hdr, nfAPI := f.get("/api/nope", nil)
	if status != 404 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") || !strings.Contains(string(nfAPI), `"error"`) {
		t.Fatalf("unknown api status=%d ct=%q body=%s", status, hdr.Get("Content-Type"), nfAPI)
	}
	// Administrative routes are never exposed on the network listener.
	status, _, admin := f.get("/admin/status", nil)
	if status != 404 || strings.Contains(string(admin), `"version"`) {
		t.Fatalf("admin route exposed on web listener: %d %s", status, admin)
	}
	status, hdr, _ = f.request(http.MethodPost, "/api/sessions", "{}", nil, nil)
	if status != 405 || hdr.Get("Allow") != http.MethodGet {
		t.Fatalf("method not allowed status=%d allow=%q", status, hdr.Get("Allow"))
	}
	status, _, _ = f.request(http.MethodOptions, "/api/sessions/"+url.PathEscape("$0")+"/paste", "", nil, map[string]string{"Origin": f.baseURL})
	if status != 405 {
		t.Fatalf("OPTIONS status=%d want 405", status)
	}
	// Keep unused imports honest.
	_ = client
	_ = io.Discard
	_ = errors.New
}

func TestAuthEnrollmentAndSessions(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "shared", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"shared"}, nil)
	client := &http.Client{Timeout: 3 * time.Second}
	_ = client

	// Unauthenticated access to all API endpoints fails closed.
	for _, path := range []string{"/api/sessions", f.sessionURLPath(sid, "snapshot"), f.sessionURLPath(sid, "events")} {
		status, _, body := f.request(http.MethodGet, path, "", nil, map[string]string{"NoCookie": "1"})
		if status != 401 || !strings.Contains(string(body), "authentication required") {
			t.Errorf("unauth GET %s status=%d body=%s", path, status, body)
		}
	}
	for _, action := range []string{"paste", "keys"} {
		body := `{"text":"x"}`
		if action == "keys" {
			body = `{"key":"enter"}`
		}
		status, _, data := f.post(f.sessionURLPath(sid, action), body, map[string]string{"NoCookie": "1"})
		if status != 401 {
			t.Errorf("unauth %s status=%d body=%s", action, status, data)
		}
	}
	status, _, _ := f.request(http.MethodGet, "/api/sessions", "", nil, map[string]string{"Cookie": "rc_session=not-a-valid-token"})
	if status != 401 {
		t.Fatalf("bad cookie status=%d", status)
	}

	// Enrollment: single-use, sets persistent HttpOnly SameSite=Strict cookie,
	// stores only hashes, and rejects replay with the generic 404.
	capability, code, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	enrollPath := "/enroll/" + capability
	status, hdr, data := f.post(enrollPath, mustJSON(t, map[string]string{"code": code, "name": "My iPhone"}), map[string]string{"NoCookie": "1"})
	if status != 200 || !strings.Contains(string(data), `"ok":true`) {
		t.Fatalf("enroll status=%d body=%s", status, data)
	}
	resp := &http.Response{Header: hdr}
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if c.Name != sessionCookieName || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Secure || c.Path != "/" || c.MaxAge <= 0 {
		t.Fatalf("unexpected cookie attributes: %+v", c)
	}
	// Raw cookie token must not be stored in state; only its hash.
	stateBytes, err := os.ReadFile(f.paths.State)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stateBytes), c.Value) {
		t.Fatal("raw session token persisted in state file")
	}
	status, _, _ = f.request(http.MethodGet, "/api/sessions", "", nil, map[string]string{"Cookie": cookieHeader(c.Value)})
	if status != 200 {
		t.Fatalf("new device cookie rejected: %d", status)
	}
	// Replay of the consumed enrollment fails with the generic 404.
	status, _, replayBody := f.post(enrollPath, mustJSON(t, map[string]string{"code": code, "name": "Replay"}), map[string]string{"NoCookie": "1"})
	if status != 404 || string(replayBody) != "Not Found\n" {
		t.Fatalf("enrollment replay status=%d body=%q", status, replayBody)
	}
	// Fabricated capability is indistinguishable from replay.
	status, _, bogusBody := f.post("/enroll/bogus-capability", mustJSON(t, map[string]string{"code": code, "name": "Bogus"}), map[string]string{"NoCookie": "1"})
	if status != 404 || string(bogusBody) != string(replayBody) {
		t.Fatalf("bogus enroll status=%d body=%q, want identical generic 404", status, bogusBody)
	}
	// Enrollment expiry.
	cap2, code2, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	oldNow := f.store.now
	f.store.now = func() time.Time { return oldNow().Add(enrollmentTTL + time.Second) }
	status, _, expiredBody := f.post("/enroll/"+cap2, mustJSON(t, map[string]string{"code": code2, "name": "Late"}), map[string]string{"NoCookie": "1"})
	f.store.now = oldNow
	if status != 404 || string(expiredBody) != string(replayBody) {
		t.Fatalf("expired enrollment status=%d body=%q, want identical generic 404", status, expiredBody)
	}
	// Enrollment mutation protections: every rejection is the same
	// generic 404 and none of them consume the enrollment.
	cap3, code3, _, _ := f.store.CreateEnrollment()
	for _, tc := range []struct {
		name    string
		headers map[string]string
		body    string
	}{
		{"missing csrf", map[string]string{"NoCookie": "1", "X-RC-CSRF": ""}, mustJSON(t, map[string]string{"code": code3, "name": "x"})},
		{"missing origin", map[string]string{"NoCookie": "1", "Origin": ""}, mustJSON(t, map[string]string{"code": code3, "name": "x"})},
		{"bad content type", map[string]string{"NoCookie": "1", "Content-Type": "text/plain"}, mustJSON(t, map[string]string{"code": code3, "name": "x"})},
		{"bad json", map[string]string{"NoCookie": "1"}, "{"},
		{"unknown field", map[string]string{"NoCookie": "1"}, `{"code":"x","extra":1}`},
		{"bad name", map[string]string{"NoCookie": "1"}, mustJSON(t, map[string]string{"code": code3, "name": "bad\nname"})},
		{"wrong secret", map[string]string{"NoCookie": "1"}, mustJSON(t, map[string]string{"code": "wrong-secret", "name": "x"})},
	} {
		status, _, data := f.post("/enroll/"+cap3, tc.body, tc.headers)
		if status != 404 || string(data) != "Not Found\n" {
			t.Errorf("%s: status=%d body=%q, want generic 404", tc.name, status, data)
		}
	}
	// GET/HEAD on the enroll route must not consume the enrollment.
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if st, _, _ := f.request(method, "/enroll/"+cap3, "", nil, map[string]string{"NoCookie": "1"}); st != 404 {
			t.Errorf("%s enroll status=%d, want generic 404", method, st)
		}
	}
	// The valid code was not consumed by rejected mutation attempts.
	status, _, _ = f.post("/enroll/"+cap3, mustJSON(t, map[string]string{"code": code3, "name": "Valid"}), map[string]string{"NoCookie": "1"})
	if status != 200 {
		t.Fatalf("valid enroll after rejected attempts status=%d", status)
	}

	// Device expiration fails authentication.
	cap4, code4, _, _ := f.store.CreateEnrollment()
	_, raw4, err := f.store.ConsumeEnrollmentWithPubkey(cap4, code4, "Expiring", "")
	if err != nil {
		t.Fatal(err)
	}
	later := f.store.now
	f.store.now = func() time.Time { return later().Add(91 * 24 * time.Hour) }
	status, _, _ = f.request(http.MethodGet, "/api/sessions", "", nil, map[string]string{"Cookie": cookieHeader(raw4)})
	f.store.now = later
	if status != 401 {
		t.Fatalf("expired device status=%d", status)
	}

	// Revocation removes the device and blocks further requests.
	views := f.store.ListDevices()
	var target DeviceView
	for _, v := range views {
		if v.ID == f.device.ID {
			target = v
		}
	}
	if target.ID == "" {
		t.Fatal("fixture device missing")
	}
	if _, err := f.web.RevokeDevice(target.ID); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	status, _, _ = f.request(http.MethodGet, "/api/sessions", "", nil, map[string]string{"Cookie": cookieHeader(f.token)})
	if status != 401 {
		t.Fatalf("revoked device cookie still accepted: %d", status)
	}
	// The revoked device could not paste either.
	status, _, _ = f.post(f.sessionURLPath(sid, "paste"), `{"text":"x"}`, map[string]string{"Cookie": cookieHeader(f.token)})
	if status != 401 {
		t.Fatalf("revoked device paste status=%d", status)
	}
}

func TestAuthFailureRateLimit(t *testing.T) {
	e := newTmuxTestEnv(t)
	_ = e.startSession(t, "shared", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"shared"}, nil)
	last := 0
	for i := 0; i < authFailRateLimit+2; i++ {
		status, _, _ := f.request(http.MethodGet, "/api/sessions", "", nil, map[string]string{"Cookie": "rc_session=wrong"})
		last = status
		if i < authFailRateLimit && status != 401 {
			t.Fatalf("attempt %d status=%d want 401", i, status)
		}
	}
	if last != 429 {
		t.Fatalf("expected 429 after auth failure limit, got %d", last)
	}
	// A valid cookie still works (failures only throttle failures).
	status, _, _ := f.get("/api/sessions", nil)
	if status != 200 {
		t.Fatalf("valid cookie blocked after failed attempts: %d", status)
	}
}

func TestEnrollmentRateLimit(t *testing.T) {
	e := newTmuxTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	capability, _, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	status := 0
	for i := 0; i < enrollRateLimit+1; i++ {
		status, _, _ = f.post("/enroll/"+capability, `{"code":"bogus-code","name":"x"}`, map[string]string{"NoCookie": "1"})
		if i < enrollRateLimit && status != 404 {
			t.Fatalf("attempt %d status=%d want generic 404", i, status)
		}
	}
	if status != 429 {
		t.Fatalf("expected 429 after enrollment rate limit, got %d", status)
	}
}

// Fabricated capabilities go through ValidEnrollment before the enroll rate
// limiter, so unauthenticated probing must not exhaust the bucket that a
// legitimate pairing depends on.
func TestBogusEnrollmentsDoNotConsumeRateBucket(t *testing.T) {
	e := newTmuxTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	for i := 0; i < enrollRateLimit+5; i++ {
		status, _, body := f.post("/enroll/bogus-capability-"+strings.Repeat("x", 20), `{"code":"bogus","name":"x"}`,
			map[string]string{"NoCookie": "1", "Origin": f.baseURL, "X-RC-CSRF": "1"})
		if status != 404 || string(body) != "Not Found\n" {
			t.Fatalf("bogus enroll %d status=%d body=%q; want generic 404", i, status, body)
		}
	}
	capability, code, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	body := mustJSON(t, map[string]string{"code": code, "name": "Phone"})
	status, _, _ := f.post("/enroll/"+capability, body,
		map[string]string{"NoCookie": "1", "Origin": f.baseURL, "X-RC-CSRF": "1"})
	if status != http.StatusOK {
		t.Fatalf("valid enroll after bogus flood = %d; want 200 (bogus probes must not consume the bucket)", status)
	}
}

func TestHostOriginCSRFAndValidation(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "shared", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"shared"}, nil)

	// Host allowlist: only loopback names (and configured public hosts).
	for _, host := range []string{"evil.example", "127.0.0.1.evil.example", "localhost.evil.example"} {
		status, _, _ := f.get("/api/sessions", map[string]string{"Host": host})
		if status != 403 {
			t.Errorf("evil host %q status=%d", host, status)
		}
	}
	for _, host := range []string{"127.0.0.1", "localhost"} {
		status, _, _ := f.get("/api/sessions", map[string]string{"Host": host})
		if status != 200 {
			t.Errorf("loopback host %q status=%d", host, status)
		}
	}

	// Origin validation (including scheme matching and required on mutations).
	for _, origin := range []string{"http://evil.example", "null", "https://" + strings.TrimPrefix(f.baseURL, "http://"), "http://evil.example/path"} {
		status, _, _ := f.get("/api/sessions", map[string]string{"Origin": origin})
		if status != 403 {
			t.Errorf("evil origin %q status=%d", origin, status)
		}
	}
	status, _, _ := f.get("/api/sessions", map[string]string{"Origin": f.baseURL})
	if status != 200 {
		t.Fatalf("same origin GET status=%d", status)
	}

	pastePath := f.sessionURLPath(sid, "paste")
	keysPath := f.sessionURLPath(sid, "keys")
	validPaste := `{"text":"ok"}`
	cases := []struct {
		name    string
		path    string
		body    string
		headers map[string]string
		want    int
	}{
		{"missing origin", pastePath, validPaste, map[string]string{"Origin": ""}, 403},
		{"missing csrf", pastePath, validPaste, map[string]string{"X-RC-CSRF": ""}, 403},
		{"wrong csrf", pastePath, validPaste, map[string]string{"X-RC-CSRF": "0"}, 403},
		{"missing ct", pastePath, validPaste, map[string]string{"Content-Type": ""}, 415},
		{"wrong ct", pastePath, validPaste, map[string]string{"Content-Type": "text/plain"}, 415},
		{"bad json", pastePath, "{", nil, 400},
		{"empty body", pastePath, "", nil, 400},
		{"trailing json", pastePath, `{"text":"a"}{"text":"b"}`, nil, 400},
		{"unknown field", pastePath, `{"text":"a","extra":1}`, nil, 400},
		{"empty text", pastePath, `{"text":""}`, nil, 400},
		{"nul", pastePath, `{"text":"a\u0000b"}`, nil, 400},
		{"cr", pastePath, `{"text":"a\rb"}`, nil, 400},
		{"bad request id", pastePath, `{"text":"ok"}`, map[string]string{requestIDHeader: "bad id!"}, 400},
		{"unknown key", keysPath, `{"key":"enter;rm"}`, nil, 400},
		{"bad key type", keysPath, `{"key":123}`, nil, 400},
	}
	for _, c := range cases {
		status, _, data := f.post(c.path, c.body, c.headers)
		if status != c.want {
			t.Errorf("%s: status=%d want=%d body=%s", c.name, status, c.want, data)
		}
		if !strings.Contains(string(data), `"error"`) {
			t.Errorf("%s: expected JSON error, got %s", c.name, data)
		}
	}

	bigText := `{"text":"` + strings.Repeat("a", maxPasteText+1) + `"}`
	status, _, data := f.post(pastePath, bigText, nil)
	if status != 413 {
		t.Fatalf("oversize text status=%d body=%s", status, data)
	}
	huge := `{"text":"` + strings.Repeat("a", maxRequestBody+100) + `"}`
	status, _, data = f.post(pastePath, huge, nil)
	if status != 413 {
		t.Fatalf("oversize body status=%d body=%s", status, data)
	}

	status, _, data = f.post(f.sessionURLPath("$bad", "paste"), validPaste, nil)
	if status != 400 {
		t.Fatalf("invalid id paste status=%d body=%s", status, data)
	}
	status, _, _ = f.get(pastePath, nil)
	if status != 405 {
		t.Fatalf("GET paste status=%d", status)
	}
	status, _, _ = f.post(f.sessionURLPath(sid, "snapshot"), validPaste, nil)
	if status != 405 {
		t.Fatalf("POST snapshot status=%d", status)
	}
	status, hdr, _ := f.post(pastePath, validPaste, nil)
	if status != 200 {
		t.Fatalf("valid paste status=%d", status)
	}
	if hdr.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS header must not be present")
	}
}

func (f *webFixture) sessionURLPath(id, action string) string {
	return "/api/sessions/" + url.PathEscape(id) + "/" + action
}

func TestSessionsIsolationRenameAndReuse(t *testing.T) {
	e := newTmuxTestEnv(t)
	sharedID := e.startSession(t, "shared", 80, 12, "/bin/cat")
	privateID := e.startSession(t, "private", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"shared"}, nil)

	status, _, body := f.get("/api/sessions", nil)
	if status != 200 {
		t.Fatalf("list status=%d", status)
	}
	if strings.Contains(string(body), "private") || strings.Contains(string(body), privateID) {
		t.Fatalf("private session leaked in list: %s", body)
	}
	var list struct {
		Sessions []apiSession `json:"sessions"`
	}
	if err := json.Unmarshal(body, &list); err != nil || len(list.Sessions) != 1 || list.Sessions[0].ID != sharedID || list.Sessions[0].Name != "shared" || !list.Sessions[0].Active {
		t.Fatalf("bad list: %s err=%v", body, err)
	}

	for _, action := range []string{"snapshot", "events"} {
		status, _, body := f.get(f.sessionURLPath(privateID, action), nil)
		if status != 404 || !strings.Contains(string(body), `"error"`) {
			t.Errorf("private %s status=%d body=%s", action, status, body)
		}
	}
	status, _, body = f.post(f.sessionURLPath(privateID, "paste"), `{"text":"x"}`, nil)
	if status != 404 {
		t.Errorf("private paste status=%d body=%s", status, body)
	}
	status, _, body = f.post(f.sessionURLPath(privateID, "keys"), `{"key":"enter"}`, nil)
	if status != 404 {
		t.Errorf("private keys status=%d body=%s", status, body)
	}
	if strings.Contains(e.capture(t, privateID), "x") {
		t.Fatal("private pane was modified")
	}

	// Renaming the shared session revokes access (identity is pinned).
	e.mustRaw(t, "rename-session", "-t", sharedID, "secret")
	if status, _, _ := f.get(f.sessionURLPath(sharedID, "snapshot"), nil); status != 404 {
		t.Fatalf("renamed session still accessible: %d", status)
	}
	status, _, body = f.get("/api/sessions", nil)
	if status != 200 || strings.Contains(string(body), "secret") {
		t.Fatalf("renamed session listed: %d %s", status, body)
	}

	// A new session with the old shared name has a new ID/creation time and is
	// NOT silently shared by name reuse.
	newID := e.startSession(t, "shared", 70, 11, "/bin/cat")
	if newID == sharedID {
		t.Fatal("test setup expected new session id")
	}
	status, _, body = f.get("/api/sessions", nil)
	if status != 200 || strings.Contains(string(body), newID) {
		t.Fatalf("identity-reused session auto-shared: %d %s", status, body)
	}
	if status, _, _ := f.get(f.sessionURLPath(newID, "snapshot"), nil); status != 404 {
		t.Fatalf("identity-reused session accessible: %d", status)
	}
	// Explicit re-share grants access to the new identity.
	meta, err := e.tm.ResolveSessionName(context.Background(), "shared")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.AddShare(tmuxMetaToBackend(meta)); err != nil {
		t.Fatal(err)
	}
	status, _, body = f.get("/api/sessions", nil)
	if status != 200 || !strings.Contains(string(body), newID) {
		t.Fatalf("new explicit shared session missing: %d %s", status, body)
	}
	status, _, _ = f.get(f.sessionURLPath(newID, "snapshot"), nil)
	if status != 200 {
		t.Fatalf("new shared snapshot status=%d", status)
	}
}

func TestMaliciousSessionNameIsData(t *testing.T) {
	e := newTmuxTestEnv(t)
	pwn := filepath.Join(e.dir, "pwn-session")
	name := "$(touch " + pwn + "); echo hi"
	sid := e.startSession(t, name, 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{name}, nil)

	status, _, body := f.get("/api/sessions", nil)
	if status != 200 {
		t.Fatalf("list malicious name failed: %d %s", status, body)
	}
	var list struct {
		Sessions []apiSession `json:"sessions"`
	}
	if err := json.Unmarshal(body, &list); err != nil || len(list.Sessions) != 1 || list.Sessions[0].Name != name {
		t.Fatalf("malicious name mismatch: %s err=%v", body, err)
	}
	status, _, snap := f.get(f.sessionURLPath(sid, "snapshot"), nil)
	if status != 200 || !strings.Contains(string(snap), "$(touch") {
		t.Fatalf("snapshot malicious name failed: %d %s", status, snap)
	}
	if _, err := os.Stat(pwn); err == nil {
		t.Fatal("session name was interpolated into a shell command")
	}
}

func TestUntrustedTerminalOutput(t *testing.T) {
	e := newTmuxTestEnv(t)
	cmd := `printf '<script>alert(1)</script>\n<img src=x onerror=alert(1)>\nquote" &\n\033[31mRED\033[0m\n'; exec sleep 30`
	sid := e.startSession(t, "out", 100, 14, "/bin/sh", "-c", cmd)
	waitCapture(t, e, sid, "alert(1)")
	f := newWebFixture(t, e, []string{"out"}, nil)

	status, hdr, raw := f.get(f.sessionURLPath(sid, "snapshot"), map[string]string{"Accept": "text/html"})
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("snapshot status=%d ct=%q", status, hdr.Get("Content-Type"))
	}
	if strings.Contains(string(raw), "<script>") {
		t.Fatalf("raw JSON contains unescaped html: %s", raw)
	}
	if !strings.Contains(string(raw), `\u003cscript\u003e`) {
		t.Fatalf("expected JSON-escaped markup: %s", raw)
	}
	snap := decodeSnapshot(t, raw)
	for _, want := range []string{"<script>alert(1)</script>", "<img src=x onerror=alert(1)>", `quote" &`, "RED"} {
		if !strings.Contains(snap.Text, want) {
			t.Errorf("snapshot text missing %q: %q", want, snap.Text)
		}
	}
	// Captures now carry SGR styling only (capture-pane -e): every escape
	// in the snapshot must be a CSI SGR sequence, never OSC or other
	// control introducers. Safe rendering is enforced client-side.
	if !strings.Contains(snap.Text, "\x1b[31mRED") {
		t.Fatalf("capture missing expected SGR styling: %q", snap.Text)
	}
	for i := 0; i < len(snap.Text); i++ {
		if snap.Text[i] != 0x1b {
			continue
		}
		rest := snap.Text[i:]
		if !strings.HasPrefix(rest, "\x1b[") {
			t.Fatalf("non-CSI escape in snapshot: %q", snap.Text)
		}
		j := 2
		for j < len(rest) && !(rest[j] >= 0x40 && rest[j] <= 0x7e) {
			j++
		}
		if j >= len(rest) || rest[j] != 'm' {
			t.Fatalf("non-SGR escape in snapshot: %q", snap.Text)
		}
		i += j
	}
}

func TestPasteAndKeysAPI(t *testing.T) {
	e := newTmuxTestEnv(t)
	fileBP := filepath.Join(e.dir, "api-bp.txt")
	bpID := e.startSession(t, "bp", 80, 12, "/bin/sh", "-c", `printf '\033[?2004h'; cat > "$1"`, "sh", fileBP)
	fileRead := filepath.Join(e.dir, "api-read.txt")
	readID := e.startSession(t, "read", 80, 12, "/bin/sh", "-c", `IFS= read -r x; printf "%s" "$x" > "$1"`, "sh", fileRead)
	catID := e.startSession(t, "catonly", 80, 12, "/bin/cat")
	keysID := e.startSession(t, "keys", 80, 12, "/bin/sh", "-c", `trap "" INT; exec sleep 30`)
	pwn := filepath.Join(e.dir, "pwn-api")
	f := newWebFixture(t, e, []string{"bp", "read", "catonly", "keys"}, nil)
	waitFor(t, 3*time.Second, func() bool {
		status, _, data := f.get(f.sessionURLPath(bpID, "snapshot"), nil)
		return status == 200 && decodeSnapshot(t, data).BracketedPaste
	}, "bracketed paste snapshot")

	beforeMeta, err := e.tm.SessionMeta(t.Context(), bpID)
	if err != nil {
		t.Fatal(err)
	}
	payload := "line1\nline2\n$(touch " + pwn + ")\n"
	status, _, body := f.post(f.sessionURLPath(bpID, "paste"), mustJSON(t, map[string]string{"text": payload}), nil)
	if status != 200 || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("multiline paste status=%d body=%s", status, body)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := os.Stat(pwn); err == nil {
		t.Fatal("shell metacharacters executed")
	}
	e.sendKey(t, beforeMeta.PaneID, "C-d")
	var got string
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(fileBP)
		got = string(b)
		return err == nil && strings.Contains(got, "line2")
	}, "bracketed paste output")
	if !strings.Contains(got, "\x1b[200~line1\nline2\n") || !strings.Contains(got, "\x1b[201~") || !strings.Contains(got, "$(touch "+pwn+")") {
		t.Fatalf("unexpected bracketed paste bytes: %q", got)
	}
	if out, _ := e.raw("list-buffers", "-F", "#{buffer_name}"); strings.Contains(out, "rc-") {
		t.Fatalf("rc buffer leaked: %q", out)
	}

	// Separate paste and Enter.
	status, _, body = f.post(f.sessionURLPath(readID, "paste"), mustJSON(t, map[string]string{"text": "hello world"}), nil)
	if status != 200 {
		t.Fatalf("paste read status=%d body=%s", status, body)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := os.Stat(fileRead); err == nil {
		t.Fatal("paste alone should not submit")
	}
	status, _, body = f.post(f.sessionURLPath(readID, "keys"), `{"key":"enter"}`, nil)
	if status != 200 {
		t.Fatalf("enter status=%d body=%s", status, body)
	}
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(fileRead)
		return err == nil && string(b) == "hello world"
	}, "enter submission")

	// Multiline refused without bracketed paste; single-line allowed and not submitted.
	status, _, body = f.post(f.sessionURLPath(catID, "paste"), mustJSON(t, map[string]string{"text": "a\nb"}), nil)
	if status != 409 || !strings.Contains(string(body), "bracketed paste") {
		t.Fatalf("multiline raw paste status=%d body=%s", status, body)
	}
	status, _, body = f.post(f.sessionURLPath(catID, "paste"), mustJSON(t, map[string]string{"text": "single-line"}), nil)
	if status != 200 {
		t.Fatalf("single line paste status=%d body=%s", status, body)
	}
	waitCapture(t, e, catID, "single-line")
	if snapShot := e.capture(t, catID); strings.Contains(snapShot, "a\nb") {
		t.Fatal("refused paste appeared in pane")
	}

	// All whitelisted keys accepted on a live session that ignores SIGINT.
	for _, key := range []string{"escape", "ctrl-c", "tab", "up", "down", "left", "right", "enter"} {
		status, _, body = f.post(f.sessionURLPath(keysID, "keys"), mustJSON(t, map[string]string{"key": key}), nil)
		if status != 200 {
			t.Fatalf("key %s status=%d body=%s", key, status, body)
		}
	}
	waitFor(t, 2*time.Second, func() bool {
		_, err := e.tm.SessionMeta(t.Context(), keysID)
		return err == nil
	}, "session survives keys")
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInputDedupeAndSerialization(t *testing.T) {
	e := newTmuxTestEnv(t)
	file := filepath.Join(e.dir, "dedupe.txt")
	sid := e.startSession(t, "dedupe", 90, 14, "/bin/sh", "-c", `cat > "$1"`, "sh", file)
	f := newWebFixture(t, e, []string{"dedupe"}, nil)
	meta, err := e.tm.SessionMeta(t.Context(), sid)
	if err != nil {
		t.Fatal(err)
	}
	reqID := "dedupe-request-0001"
	var wg sync.WaitGroup
	statuses := make([]int, 2)
	duplicates := make([]bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			status, _, data := f.post(f.sessionURLPath(sid, "paste"), `{"text":"dedupe-once"}`, map[string]string{requestIDHeader: reqID})
			statuses[i] = status
			var resp struct {
				Duplicate bool `json:"duplicate"`
			}
			_ = json.Unmarshal(data, &resp)
			duplicates[i] = resp.Duplicate
		}(i)
	}
	wg.Wait()
	for i := range statuses {
		if statuses[i] != 200 {
			t.Fatalf("request %d status=%d", i, statuses[i])
		}
	}
	if !(duplicates[0] || duplicates[1]) {
		t.Fatalf("expected one duplicate response, got %v", duplicates)
	}
	if duplicates[0] && duplicates[1] {
		t.Fatalf("both requests reported duplicate")
	}
	// Same request id with a different payload is rejected, not silently dropped.
	status, _, data := f.post(f.sessionURLPath(sid, "paste"), `{"text":"different"}`, map[string]string{requestIDHeader: reqID})
	if status != 409 || !strings.Contains(string(data), "different input") {
		t.Fatalf("reused request id with different payload status=%d body=%s", status, data)
	}
	// Same request id across actions/sessions is also a conflict.
	status, _, data = f.post(f.sessionURLPath(sid, "keys"), `{"key":"enter"}`, map[string]string{requestIDHeader: reqID})
	if status != 409 {
		t.Fatalf("reused request id across actions status=%d body=%s", status, data)
	}
	e.sendKey(t, meta.PaneID, "C-d")
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(file)
		return err == nil && len(b) > 0
	}, "dedupe file")
	content, _ := os.ReadFile(file)
	if string(content) != "dedupe-once" {
		t.Fatalf("expected exactly one paste, got %q", content)
	}
}

func TestSSEUpdatesDedupeAndUnavailable(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "sse", 80, 12, "/bin/sh", "-c", `printf "INITIAL\n"; exec cat`)
	waitCapture(t, e, sid, "INITIAL")
	f := newWebFixture(t, e, []string{"sse"}, nil)

	st := openSSEHeaders(t, f.baseURL+f.sessionURLPath(sid, "events"), map[string]string{"Cookie": cookieHeader(f.token)})
	defer st.close()
	// Live terminal output on SSE must never be stored by an intermediary.
	if cc := st.header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("SSE Cache-Control = %q; want no-store", cc)
	}
	ev := waitSSE(t, st, "snapshot", 2*time.Second)
	snap := decodeSnapshot(t, []byte(ev.Data))
	if !strings.Contains(snap.Text, "INITIAL") || snap.BracketedPaste {
		t.Fatalf("bad initial snapshot: %+v", snap)
	}

	e.sendLiteral(t, sid, "NEW-MARKER")
	deadline := time.After(2 * time.Second)
	var final Snapshot
	for {
		select {
		case ev, ok := <-st.events:
			if !ok {
				t.Fatal("SSE closed")
			}
			if ev.Event == "snapshot" {
				final = decodeSnapshot(t, []byte(ev.Data))
				if strings.Contains(final.Text, "NEW-MARKER") {
					goto gotMarker
				}
			}
		case <-deadline:
			t.Fatal("no SSE update with NEW-MARKER")
		}
	}
gotMarker:
	select {
	case ev := <-st.events:
		t.Fatalf("unexpected duplicate SSE event: %+v", ev)
	case <-time.After(300 * time.Millisecond):
	}

	e.mustRaw(t, "kill-session", "-t", sid)
	ev = waitSSE(t, st, "unavailable", 2*time.Second)
	if !strings.Contains(ev.Data, "unavailable") {
		t.Fatalf("bad unavailable data: %q", ev.Data)
	}
	status, _, _ := f.get(f.sessionURLPath(sid, "snapshot"), nil)
	if status != 404 {
		t.Fatalf("removed session snapshot status=%d", status)
	}
}

func TestSSERevocationTerminatesStreamAndInput(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "revoke", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"revoke"}, nil)
	st := openSSEHeaders(t, f.baseURL+f.sessionURLPath(sid, "events"), map[string]string{"Cookie": cookieHeader(f.token)})
	defer st.close()
	waitSSE(t, st, "snapshot", 2*time.Second)

	// Revoke device while stream is active.
	if _, err := f.web.RevokeDevice(f.device.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	select {
	case _, ok := <-st.events:
		if ok {
			// Drain any queued event; then expect closure.
			select {
			case <-st.events:
			case <-time.After(2 * time.Second):
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SSE stream did not close after device revocation")
	}
	// Wait for stream goroutine to observe close.
	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-st.events:
			if !ok {
				goto closed
			}
		case <-deadline:
			t.Fatal("SSE stream remained open after revocation")
		}
	}
closed:
	status, _, _ := f.post(f.sessionURLPath(sid, "paste"), `{"text":"after-revoke"}`, map[string]string{"Cookie": cookieHeader(f.token)})
	if status != 401 {
		t.Fatalf("paste after revocation status=%d", status)
	}
	if strings.Contains(e.capture(t, sid), "after-revoke") {
		t.Fatal("revoked device input reached pane")
	}
}

func TestSSEClientLimit(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "limit", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"limit"}, func(c *Config) {
		c.MaxClients = 1
		c.MaxConnections = 4
		c.PollInterval = "60ms"
	})

	st := openSSEHeaders(t, f.baseURL+f.sessionURLPath(sid, "events"), map[string]string{"Cookie": cookieHeader(f.token)})
	waitSSE(t, st, "snapshot", 2*time.Second)

	status, _, body := f.get(f.sessionURLPath(sid, "events"), nil)
	if status != 503 || !strings.Contains(string(body), "too many subscribers") {
		t.Fatalf("second client status=%d body=%s", status, body)
	}
	st.close()

	waitFor(t, 2*time.Second, func() bool {
		req, _ := http.NewRequest(http.MethodGet, f.baseURL+f.sessionURLPath(sid, "events"), nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: f.token})
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		req = req.WithContext(ctx)
		resp, err := f.client.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	}, "SSE slot release")
}

func TestConcurrentRequestsAndBuffers(t *testing.T) {
	e := newTmuxTestEnv(t)
	file := filepath.Join(e.dir, "concurrent.txt")
	sid := e.startSession(t, "conc", 90, 14, "/bin/sh", "-c", `cat > "$1"`, "sh", file)
	f := newWebFixture(t, e, []string{"conc"}, nil)
	meta, err := e.tm.SessionMeta(t.Context(), sid)
	if err != nil {
		t.Fatal(err)
	}

	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, 2*n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			text := "chunk-" + string(rune('a'+i))
			status, _, body := f.post(f.sessionURLPath(sid, "paste"), mustJSON(t, map[string]string{"text": text}), map[string]string{requestIDHeader: "conc-req-" + string(rune('a'+i)) + "-0000"})
			if status != 200 {
				errs <- errors.New("paste status " + string(rune('0'+status/100)) + ": " + string(body))
			}
		}(i)
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, data := f.get(f.sessionURLPath(sid, "snapshot"), nil)
			if status != 200 || !json.Valid(data) {
				errs <- errors.New("snapshot failed")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	e.sendKey(t, meta.PaneID, "C-d")
	var content string
	waitFor(t, 4*time.Second, func() bool {
		b, err := os.ReadFile(file)
		content = string(b)
		if err != nil || len(content) < n*7 {
			return false
		}
		for i := 0; i < n; i++ {
			if !strings.Contains(content, "chunk-"+string(rune('a'+i))) {
				return false
			}
		}
		return true
	}, "all concurrent pastes")
	if out, _ := e.raw("list-buffers", "-F", "#{buffer_name}"); strings.Contains(out, "rc-") {
		t.Fatalf("tmux buffers leaked after concurrent pastes: %q", out)
	}
}

func TestResourceLimitsAndTruncation(t *testing.T) {
	e := newTmuxTestEnv(t)
	cmd := `i=1; while [ $i -le 80 ]; do echo "row-$i-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"; i=$((i+1)); done; echo ENDMARKER; exec sleep 30`
	sid := e.startSession(t, "big", 80, 12, "/bin/sh", "-c", cmd)
	waitCapture(t, e, sid, "ENDMARKER")
	f := newWebFixture(t, e, []string{"big"}, func(c *Config) {
		c.MaxLines = 6
		c.MaxBytes = 4096
	})
	status, _, raw := f.get(f.sessionURLPath(sid, "snapshot"), nil)
	if status != 200 {
		t.Fatalf("snapshot status=%d body=%s", status, raw)
	}
	snap := decodeSnapshot(t, raw)
	if !snap.Truncated {
		t.Fatal("expected truncation")
	}
	if len(snap.Text) > 4096 || !utf8.ValidString(snap.Text) {
		t.Fatalf("size/utf8 bound violated: len=%d", len(snap.Text))
	}
	if n := strings.Count(snap.Text, "\n"); n > 6 {
		t.Fatalf("line bound violated: %d\n%s", n, snap.Text)
	}
	if !strings.Contains(snap.Text, "ENDMARKER") {
		t.Fatalf("tail did not preserve latest output: %q", snap.Text)
	}
}

func TestShutdownPreservesSessions(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "keep", 100, 30, "/bin/sh", "-c", `printf "KEEP\n"; exec sleep 30`)
	waitCapture(t, e, sid, "KEEP")
	f := newWebFixture(t, e, []string{"keep"}, nil)
	before, err := e.tm.SessionMeta(t.Context(), sid)
	if err != nil {
		t.Fatal(err)
	}
	status, _, _ := f.get(f.sessionURLPath(sid, "snapshot"), nil)
	if status != 200 {
		t.Fatalf("snapshot status=%d", status)
	}
	f.web.Close()
	f.ts.Close()

	after, err := e.tm.SessionMeta(t.Context(), sid)
	if err != nil {
		t.Fatalf("session lost after daemon shutdown: %v", err)
	}
	if after.Width != before.Width || after.Height != before.Height || after.PaneID != before.PaneID || after.Name != "keep" || after.Created != before.Created {
		t.Fatalf("session changed after shutdown: before=%+v after=%+v", before, after)
	}
	if !strings.Contains(e.capture(t, sid), "KEEP") {
		t.Fatal("session output lost after shutdown")
	}
	if out, _ := e.raw("list-buffers", "-F", "#{buffer_name}"); strings.Contains(out, "rc-") {
		t.Fatalf("buffers left behind: %q", out)
	}
}

var _ = httptest.NewServer

func TestSSEDeviceExpiryClosesStream(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "expiring", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"expiring"}, nil)
	// Shorten the fixture device expiry; the SSE handler sets an expiry timer.
	f.store.mu.Lock()
	for i := range f.store.state.Devices {
		if f.store.state.Devices[i].ID == f.device.ID {
			f.store.state.Devices[i].ExpiresAt = time.Now().Add(350 * time.Millisecond)
		}
	}
	f.store.mu.Unlock()
	st := openSSEHeaders(t, f.baseURL+f.sessionURLPath(sid, "events"), map[string]string{"Cookie": cookieHeader(f.token)})
	defer st.close()
	waitSSE(t, st, "snapshot", 2*time.Second)
	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-st.events:
			if !ok {
				goto expired
			}
		case <-deadline:
			t.Fatal("SSE stream did not close when device expired")
		}
	}
expired:
	status, _, _ := f.get(f.sessionURLPath(sid, "snapshot"), nil)
	if status != 401 {
		t.Fatalf("expired device snapshot status=%d", status)
	}
}

func TestLogsContainNoSecrets(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "logtest", 80, 12, "/bin/cat")
	dir := shortTempDir(t)
	cfg := DefaultConfig()
	cfg.PollInterval = "60ms"
	cfg.MaxLines = 100
	cfg.MaxBytes = 32 << 10
	cfg.MaxClients = 4
	cfg.MaxConnections = 16
	if err := ValidateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(filepath.Join(dir, "state.json"), defaultDeviceTTL)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := e.tm.ResolveSessionName(context.Background(), "logtest")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.AddShare(tmuxMetaToBackend(meta)); err != nil {
		t.Fatal(err)
	}
	capability, code, _, err := st.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	var debugBuf bytes.Buffer
	// Exercise the RC_DEBUG tmux debug path too: redacted argv must carry no
	// paste text, env values or secrets (paste travels via stdin).
	e.tm.DebugLog = func(s string) { debugBuf.WriteString(s + "\n") }
	web, err := NewWebServer(WebOptions{Config: cfg, Backend: &TmuxBackend{Tm: e.tm}, Store: st, Logger: log.New(&logBuf, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(web)
	defer func() { web.Close(); ts.Close() }()
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	body := mustJSON(t, map[string]string{"code": code, "name": "Log Phone"})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/enroll/"+capability, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RC-CSRF", "1")
	req.Header.Set("Origin", ts.URL)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var token string
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			token = c.Value
		}
	}
	pasteBody := mustJSON(t, map[string]string{"text": "SUPER-SECRET-PROMPT"})
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/sessions/"+url.PathEscape(sid)+"/paste", strings.NewReader(pasteBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RC-CSRF", "1")
	req.Header.Set("Origin", ts.URL)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("paste status=%d", resp.StatusCode)
	}
	// Snapshot the pane (cat echoes the pasted canary into it) so terminal
	// output handling/logging is exercised with secret-bearing content.
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/sessions/"+url.PathEscape(sid)+"/snapshot", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("snapshot status=%d", resp.StatusCode)
	}
	logs := logBuf.String() + debugBuf.String()
	for _, secret := range []string{code, capability, token, "SUPER-SECRET-PROMPT"} {
		if secret != "" && strings.Contains(logs, secret) {
			t.Fatalf("log leaked secret data: %q", logs)
		}
	}
}

func TestPublicHostNotAcceptedOnPlainHTTP(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "shared", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"shared"}, func(c *Config) {
		c.PublicURL = "https://rc.example.com"
		c.PublicHosts = []string{"rc.example.com"}
		c.TLSListen = "127.0.0.1:8788"
		c.TLSCert = "/tmp/review-cert.pem"
		c.TLSKey = "/tmp/review-key.pem"
		c.RequirePoP = true
	})
	// Loopback Host passes the host policy; the PoP gate then answers 401
	// because the fixture device has no key under require_pop.
	if status, _, _ := f.get("/api/sessions", map[string]string{"Host": "127.0.0.1"}); status != 401 {
		t.Fatalf("loopback host on HTTP status=%d, want 401 (host accepted, PoP required)", status)
	}
	if status, _, body := f.get("/api/sessions", map[string]string{"Host": "rc.example.com"}); status != 403 {
		t.Fatalf("public host accepted on plain HTTP: %d %s", status, body)
	}
	status, _, body := f.get(f.sessionURLPath(sid, "snapshot"), map[string]string{"Host": "rc.example.com"})
	if status != 403 {
		t.Fatalf("public host snapshot on HTTP status=%d body=%s", status, body)
	}
}

func TestRevokePersistenceFailureIsTransactional(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "shared", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"shared"}, nil)
	if err := os.Chmod(f.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(f.dir, 0o700)
	if _, err := f.web.RevokeDevice(f.device.ID); err == nil {
		t.Fatal("RevokeDevice succeeded with unwritable state dir")
	}
	if status, _, _ := f.get(f.sessionURLPath(sid, "snapshot"), nil); status != 200 {
		t.Fatalf("failed revoke changed authentication: %d", status)
	}
	if err := os.Chmod(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := f.web.RevokeDevice(f.device.ID); err != nil {
		t.Fatalf("successful revoke: %v", err)
	}
	if status, _, _ := f.get(f.sessionURLPath(sid, "snapshot"), nil); status != 401 {
		t.Fatalf("revoked device still authenticates: %d", status)
	}
}

func TestSSENoSensitiveSnapshotAfterRevoke(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "sse-revoke", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"sse-revoke"}, nil)
	st := openSSEHeaders(t, f.baseURL+f.sessionURLPath(sid, "events"), map[string]string{"Cookie": cookieHeader(f.token)})
	defer st.close()
	waitSSE(t, st, "snapshot", 2*time.Second)
	if _, err := f.web.RevokeDevice(f.device.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	e.sendLiteral(t, sid, "AFTER-REVOKE-MARKER")
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev, ok := <-st.events:
			if !ok {
				return
			}
			if strings.Contains(ev.Data, "AFTER-REVOKE-MARKER") {
				t.Fatalf("received snapshot with post-revoke output: %+v", ev)
			}
		case <-deadline:
			t.Fatal("SSE stream remained open after revocation")
		}
	}
}

func TestOffPersistenceFailureKeepsConsistentState(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "offsafe", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"offsafe"}, nil)
	st := openSSEHeaders(t, f.baseURL+f.sessionURLPath(sid, "events"), map[string]string{"Cookie": cookieHeader(f.token)})
	defer st.close()
	waitSSE(t, st, "snapshot", 2*time.Second)
	if err := os.Chmod(f.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.web.Off(); err == nil {
		t.Fatal("Off succeeded with unwritable state")
	}
	if _, err := f.store.Authenticate(f.token); err != nil {
		t.Fatalf("failed Off invalidated device in memory: %v", err)
	}
	if len(f.store.ListShares()) != 1 {
		t.Fatal("failed Off changed in-memory shares")
	}
	if err := os.Chmod(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	devices, shares, err := f.web.Off()
	if err != nil || devices != 1 || shares != 1 {
		t.Fatalf("Off success devices=%d shares=%d err=%v", devices, shares, err)
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-st.events:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("SSE stream not closed after successful Off")
		}
	}
}

func TestDedupeErrorStatuses(t *testing.T) {
	ws := &WebServer{}
	for _, tc := range []struct {
		err  error
		want int
	}{
		{errDedupeConflict, http.StatusConflict},
		{errDedupeBusy, http.StatusServiceUnavailable},
		{context.Canceled, http.StatusServiceUnavailable},
	} {
		rec := httptest.NewRecorder()
		ws.writeDedupeError(rec, tc.err)
		if rec.Code != tc.want {
			t.Errorf("writeDedupeError(%v) status=%d want=%d", tc.err, rec.Code, tc.want)
		}
		if !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("writeDedupeError(%v) missing JSON error", tc.err)
		}
	}
}

func TestPlainListenerHostPolicy(t *testing.T) {
	// There is no reverse-proxy mode: the plain HTTP listener (local-only
	// mode) accepts loopback Host values only, and forwarded headers are
	// never trusted to legitimize a public Host or Origin.
	e := newTmuxTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	loopbackHost := strings.TrimPrefix(f.baseURL, "http://")

	pairCap, _, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if status, _, body := f.get("/pair/"+pairCap, map[string]string{"Host": loopbackHost}); status != http.StatusOK {
		t.Fatalf("pair via loopback host = %d %s", status, body)
	}
	for _, headers := range []map[string]string{
		{"Host": "rc.example.com"},
		{"Host": "rc.example.com", "X-Forwarded-Proto": "https", "X-Forwarded-Host": "rc.example.com"},
		{"Host": "evil.example.com"},
	} {
		if status, _, _ := f.get("/pair/"+pairCap, headers); status != http.StatusForbidden {
			t.Fatalf("pair via non-loopback host %v = %d, want 403", headers, status)
		}
	}

	enroll := func(headers map[string]string) (int, http.Header) {
		t.Helper()
		capability, code, _, err := f.store.CreateEnrollment()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]string{"code": code, "name": "Phone"})
		if err != nil {
			t.Fatal(err)
		}
		status, hdr, _ := f.post("/enroll/"+capability, string(raw), headers)
		return status, hdr
	}
	// Spoofed forwarded headers must not legitimize a public Host/Origin.
	if status, _ := enroll(map[string]string{
		"Host": "rc.example.com", "Origin": "https://rc.example.com",
		"X-Forwarded-Proto": "https", "NoCookie": "1",
	}); status != http.StatusForbidden {
		t.Fatalf("public-host enroll = %d, want 403", status)
	}
	status, hdr := enroll(map[string]string{"Host": loopbackHost, "Origin": f.baseURL, "NoCookie": "1"})
	if status != http.StatusOK || !strings.Contains(hdr.Get("Set-Cookie"), "; HttpOnly") || strings.Contains(hdr.Get("Set-Cookie"), "; Secure") {
		t.Fatalf("loopback enroll = %d cookie %q, want 200 with HttpOnly and without Secure on plain HTTP", status, hdr.Get("Set-Cookie"))
	}
	if hdr.Get("Strict-Transport-Security") != "" {
		t.Fatal("plain HTTP response must not carry Strict-Transport-Security")
	}
}

func TestReadOnlyModeRefusesWrites(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "cat", 80, 12, "/bin/sh", "-c", "exec cat")
	f := newWebFixture(t, e, []string{"cat"}, nil)
	var ro atomic.Bool
	var enabled atomic.Bool
	enabled.Store(true)
	// Mirror the daemon wiring: deny when read-only OR disabled.
	f.web.readOnlyHook = func() bool { return !enabled.Load() || ro.Load() }

	pastePath := "/api/sessions/" + url.PathEscape(sid) + "/paste"
	keysPath := "/api/sessions/" + url.PathEscape(sid) + "/keys"

	ro.Store(true)
	if status, _, body := f.post(pastePath, `{"text":"nope"}`, nil); status != http.StatusForbidden || !strings.Contains(string(body), "read-only") {
		t.Fatalf("paste in read-only = %d %s, want 403 read-only", status, body)
	}
	keysBody, _ := json.Marshal(map[string]string{"key": "enter"})
	if status, _, _ := f.post(keysPath, string(keysBody), nil); status != http.StatusForbidden {
		t.Fatalf("keys in read-only = %d, want 403", status)
	}
	// Reads still work in read-only mode.
	snapPath := "/api/sessions/" + url.PathEscape(sid) + "/snapshot"
	if status, _, _ := f.get(snapPath, nil); status != http.StatusOK {
		t.Fatalf("snapshot in read-only = %d, want 200", status)
	}

	// A write queued behind the per-session input lock must observe
	// the read-only transition before executing.
	ro.Store(false)
	unlock := f.web.inputLocks.lock(sid)
	done := make(chan int, 1)
	go func() {
		status, _, _ := f.post(pastePath, `{"text":"QUEUED-WRITE-MARKER"}`, nil)
		done <- status
	}()
	time.Sleep(150 * time.Millisecond) // let the goroutine queue on the lock
	ro.Store(true)
	unlock()
	if status := <-done; status != http.StatusForbidden {
		t.Fatalf("queued write after read-only flip = %d, want 403", status)
	}
	time.Sleep(200 * time.Millisecond)
	if out := e.capture(t, sid); strings.Contains(out, "QUEUED-WRITE-MARKER") {
		t.Fatal("queued write executed despite read-only transition")
	}

	// Same queue across exposure-off: the cleared read-only flag must
	// not let the write through.
	ro.Store(false)
	unlock = f.web.inputLocks.lock(sid)
	go func() {
		status, _, _ := f.post(pastePath, `{"text":"QUEUED-AFTER-OFF"}`, nil)
		done <- status
	}()
	time.Sleep(150 * time.Millisecond)
	enabled.Store(false)
	unlock()
	if status := <-done; status != http.StatusForbidden {
		t.Fatalf("queued write after exposure off = %d, want 403", status)
	}
	time.Sleep(200 * time.Millisecond)
	if out := e.capture(t, sid); strings.Contains(out, "QUEUED-AFTER-OFF") {
		t.Fatal("queued write executed after exposure off")
	}
}

func TestPasteRefusedInCopyModeWithSelection(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "copymode", 80, 12, "/bin/sh", "-c", `printf "alpha beta\n"; exec cat`)
	f := newWebFixture(t, e, []string{"copymode"}, nil)
	meta, err := f.tm.SessionMeta(context.Background(), sid)
	if err != nil {
		t.Fatal(err)
	}
	e.mustRaw(t, "copy-mode", "-t", meta.PaneID)
	e.mustRaw(t, "send-keys", "-t", meta.PaneID, "-X", "begin-selection")
	e.mustRaw(t, "send-keys", "-t", meta.PaneID, "-X", "next-word-end")

	pastePath := "/api/sessions/" + url.PathEscape(sid) + "/paste"
	status, _, body := f.post(pastePath, `{"text":"nope"}`, nil)
	if status != http.StatusConflict || !strings.Contains(string(body), "copy mode") {
		t.Fatalf("paste with selection = %d %s, want 409 copy mode", status, body)
	}
	out := e.mustRaw(t, "display-message", "-p", "-t", meta.PaneID, "#{pane_in_mode}\t#{selection_active}")
	if !strings.HasPrefix(out, "1\t1") {
		t.Fatalf("selection not preserved: %q", out)
	}

	e.mustRaw(t, "send-keys", "-t", meta.PaneID, "-X", "clear-selection")
	status, _, body = f.post(pastePath, `{"text":"yes"}`, nil)
	if status != http.StatusOK {
		t.Fatalf("paste after clearing selection = %d %s, want 200", status, body)
	}
}

func TestMobileUXAssets(t *testing.T) {
	e := newTmuxTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	if !strings.Contains(string(f.web.indexHTML), `id="wrap"`) {
		t.Fatal("index missing wrap toggle")
	}
	for _, id := range []string{`id="jumpBtn"`, `id="menuBtn"`, `id="menuRefresh"`, `id="readingToggle"`, `id="headerTitle"`, `id="overflowMenu"`} {
		if !strings.Contains(string(f.web.indexHTML), id) {
			t.Fatalf("index missing %s", id)
		}
	}
	css := string(f.web.appCSS)
	if !strings.Contains(css, "pre-wrap") || !strings.Contains(css, ".terminal.nowrap") {
		t.Fatal("css missing wrap rules")
	}
	if !strings.Contains(css, "100dvh") {
		t.Fatal("css missing dynamic viewport sizing")
	}
	js := string(f.web.appJS)
	for _, needle := range []string{"flushPending", "isAtBottom", "Copied entire available buffer", "enterSelectMode", "clearSelectState", "pointerdown", "reading history", "updateJumpBtn", "lastContentScrollTop", "reconnectScrollTop"} {
		if !strings.Contains(js, needle) {
			t.Fatalf("app.js missing %q", needle)
		}
	}
}

func TestListCommandAndActivity(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "act", 80, 12, "/bin/cat")
	e.startSession(t, "hidden", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"act"}, nil)

	status, _, body := f.get("/api/sessions", nil)
	if status != http.StatusOK {
		t.Fatalf("list = %d %s", status, body)
	}
	s := string(body)
	if !strings.Contains(s, `"currentCommand":"cat"`) {
		t.Fatalf("list missing currentCommand: %s", s)
	}
	if strings.Contains(s, "hidden") {
		t.Fatalf("unshared session leaked: %s", s)
	}
	if !strings.Contains(s, `"lastActivity":0`) {
		t.Fatalf("first list lastActivity should be 0: %s", s)
	}
	e.sendLiteral(t, sid, "hello-activity")
	waitCapture(t, e, sid, "hello-activity")
	status, _, body = f.get("/api/sessions", nil)
	if status != http.StatusOK || strings.Contains(string(body), `"lastActivity":0`) {
		t.Fatalf("second list should report activity: %d %s", status, body)
	}
}

func TestDashboardAssets(t *testing.T) {
	e := newTmuxTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	html := string(f.web.indexHTML)
	for _, needle := range []string{`id="dashboardView"`, `id="sessionList"`, `id="backBtn"`, `id="send"`, `id="advKeys"`, `id="keysToggle"`, `id="fontDown"`} {
		if !strings.Contains(html, needle) {
			t.Fatalf("index missing %s", needle)
		}
	}
	if strings.Contains(html, `id="session"`) {
		t.Fatal("index still has session select")
	}
	js := string(f.web.appJS)
	for _, needle := range []string{"renderDashboard", "openSession", "closeSession", "Enter was not sent", "displayText", "autoGrow"} {
		if !strings.Contains(js, needle) {
			t.Fatalf("app.js missing %s", needle)
		}
	}
	css := string(f.web.appCSS)
	for _, needle := range []string{".session-row", ".act-dot", ".send-btn"} {
		if !strings.Contains(css, needle) {
			t.Fatalf("app.css missing %s", needle)
		}
	}
}

func TestEnrollmentConcurrentConsumption(t *testing.T) {
	e := newTmuxTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	capability, secret, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	body := mustJSON(t, map[string]string{"code": secret, "name": "Racer"})
	const racers = 8
	statuses := make([]int, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			st, _, _ := f.post("/enroll/"+capability, body, map[string]string{"NoCookie": "1"})
			statuses[slot] = st
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, st := range statuses {
		switch st {
		case http.StatusOK:
			ok++
		case http.StatusNotFound:
		default:
			t.Fatalf("unexpected concurrent enroll status %d", st)
		}
	}
	if ok != 1 {
		t.Fatalf("concurrent consumption produced %d successes, want exactly 1 (statuses=%v)", ok, statuses)
	}
	// Exactly one new device (plus the fixture device) exists.
	if views := f.store.ListDevices(); len(views) != 2 {
		t.Fatalf("expected 2 devices after race, got %+v", views)
	}
}

func TestUnauthenticatedDisclosureMatrix(t *testing.T) {
	e := newTmuxTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	const generic404 = "Not Found\n"
	paths := []string{
		"/", "/pair", "/pair/", "/pair/x", "/pair/x/pair.js", "/pair/x/app.css",
		"/pair/x/extra/deep", "/enroll", "/enroll/", "/enroll/x", "/app.js",
		"/app.css", "/manifest.webmanifest", "/icon-180.png", "/icon-512.png",
		"/favicon.ico", "/version", "/unknown", "/admin/status",
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, path := range paths {
			status, hdr, body := f.request(method, path, "", nil, map[string]string{"NoCookie": "1"})
			if status != 404 {
				t.Errorf("%s %s unauth status=%d, want 404", method, path, status)
				continue
			}
			if method == http.MethodGet && string(body) != generic404 {
				t.Errorf("%s unauth body=%q, want generic 404", path, body)
			}
			if hdr.Get("Location") != "" || hdr.Get("Set-Cookie") != "" {
				t.Errorf("%s unauth leaked headers: Location=%q Set-Cookie=%q", path, hdr.Get("Location"), hdr.Get("Set-Cookie"))
			}
		}
	}
	// Malformed capabilities through the pair route are the same 404.
	for _, cap := range []string{"..", "%2e%2e", strings.Repeat("a", 300), "a%20b", "a%2fb"} {
		status, _, body := f.request(http.MethodGet, "/pair/"+cap, "", nil, map[string]string{"NoCookie": "1"})
		if status != 404 || string(body) != generic404 {
			t.Errorf("malformed capability %q status=%d body=%q", cap, status, body)
		}
	}
	// A revoked device cookie gets the same treatment as no cookie.
	if _, err := f.web.RevokeDevice(f.device.ID); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/app.js", "/manifest.webmanifest", "/pair"} {
		status, _, body := f.request(http.MethodGet, path, "", nil, map[string]string{"Cookie": cookieHeader(f.token)})
		if status != 404 || string(body) != generic404 {
			t.Errorf("revoked cookie %s status=%d body=%q, want generic 404", path, status, body)
		}
	}
	// API auth failures stay generic JSON (unchanged contract).
	status, _, body := f.request(http.MethodGet, "/api/sessions", "", nil, map[string]string{"NoCookie": "1"})
	if status != 401 || !strings.Contains(string(body), "authentication required") {
		t.Fatalf("unauth api status=%d body=%s", status, body)
	}
}

func TestCaptureIncludesANSIStyling(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "colored", 80, 12, "/bin/sh", "-c", `printf '\033[1;31mRED BOLD\033[0m plain \033[38;5;196m256\033[0m\n'; exec cat`)
	f := newWebFixture(t, e, []string{"colored"}, nil)
	waitCapture(t, e, sid, "RED BOLD")
	status, _, body := f.get(f.sessionURLPath(sid, "snapshot"), nil)
	if status != 200 {
		t.Fatalf("snapshot status=%d", status)
	}
	var snap struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(body, &snap); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(snap.Text, "RED BOLD") || !strings.Contains(snap.Text, "\x1b[31mRED BOLD") || !strings.Contains(snap.Text, "\x1b[38;5;196m256") {
		t.Fatalf("snapshot missing ANSI styling: %q", snap.Text)
	}
	// Plain text remains intact underneath the styling.
	if !strings.Contains(snap.Text, "plain") {
		t.Fatalf("snapshot plain text damaged: %q", snap.Text)
	}
}

// Revocation must not wait behind inputs queued on the per-session
// input lock, and queued inputs must fail re-authentication instead
// of executing after the revoke request.
func TestRevokeDoesNotWaitForQueuedInputs(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "gate", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"gate"}, nil)
	// Hold the per-session input lock so the paste below queues.
	unlock := f.web.inputLocks.lock(sid)
	done := make(chan int, 1)
	go func() {
		st, _, _ := f.post(f.sessionURLPath(sid, "paste"), `{"text":"hello"}`, nil)
		done <- st
	}()
	// Let the paste goroutine reach the input-lock queue.
	time.Sleep(500 * time.Millisecond)
	revoked := make(chan error, 1)
	go func() {
		_, err := f.web.RevokeDevice(f.device.ID)
		revoked <- err
	}()
	select {
	case err := <-revoked:
		if err != nil {
			t.Fatalf("revoke: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("revoke blocked behind queued input (authGate held across input lock queue)")
	}
	unlock()
	select {
	case st := <-done:
		if st != http.StatusUnauthorized {
			t.Fatalf("queued paste status=%d want 401 after revocation", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued paste never returned")
	}
	meta, err := e.tm.ResolveSessionName(context.Background(), "gate")
	if err != nil {
		t.Fatal(err)
	}
	text, _, err := f.tm.Capture(context.Background(), meta.PaneID, 50, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "hello") {
		t.Fatalf("queued paste executed after revocation: %q", text)
	}
}

// Pre-auth responses close the connection so probes cannot pin
// keep-alive slots for the full idle timeout.
func TestUnauthenticatedResponseClosesKeepAlive(t *testing.T) {
	e := newTmuxTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	client := &http.Client{Timeout: 3 * time.Second}
	for _, tc := range []struct {
		path string
		want int
	}{{"/", 404}, {"/api/sessions", 401}} {
		resp, err := client.Get(f.baseURL + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("GET %s status=%d want %d", tc.path, resp.StatusCode, tc.want)
		}
		if !resp.Close && resp.Header.Get("Connection") != "close" {
			t.Fatalf("GET %s missing Connection: close (Close=%v header=%q)", tc.path, resp.Close, resp.Header.Get("Connection"))
		}
	}
}
