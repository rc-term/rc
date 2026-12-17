package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func apiURL(ts *httptest.Server, id, action string) string {
	return ts.URL + "/api/sessions/" + url.PathEscape(id) + "/" + action
}

func TestStaticAssetsAndHeaders(t *testing.T) {
	e := newTmuxTestEnv(t)
	_, ts := newTestServer(t, e, nil, nil)
	client := &http.Client{Timeout: 3 * time.Second}

	status, hdr, body := httpRequest(t, client, http.MethodGet, ts.URL+"/", "", nil)
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("index status=%d ct=%q", status, hdr.Get("Content-Type"))
	}
	csp := hdr.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %q", want, csp)
		}
	}
	if hdr.Get("X-Content-Type-Options") != "nosniff" || hdr.Get("Referrer-Policy") != "no-referrer" || hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("missing security headers: %+v", hdr)
	}
	html := string(body)
	if !strings.Contains(html, `<script src="/app.js"></script>`) || !strings.Contains(html, `<link rel="stylesheet" href="/app.css">`) {
		t.Fatalf("unexpected index html: %s", html)
	}
	if strings.Contains(html, "http://") || strings.Contains(html, "https://") || strings.Contains(html, "innerHTML") {
		t.Fatalf("unexpected external/inline reference in html")
	}

	status, hdr, css := httpRequest(t, client, http.MethodGet, ts.URL+"/app.css", "", nil)
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/css") || len(css) == 0 {
		t.Fatalf("css status=%d ct=%q", status, hdr.Get("Content-Type"))
	}
	status, hdr, js := httpRequest(t, client, http.MethodGet, ts.URL+"/app.js", "", nil)
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/javascript") || len(js) == 0 {
		t.Fatalf("js status=%d ct=%q", status, hdr.Get("Content-Type"))
	}
	jsStr := string(js)
	if !strings.Contains(jsStr, "textContent") {
		t.Fatal("app.js must render untrusted text via textContent")
	}
	for _, forbidden := range []string{"innerHTML", "outerHTML", "eval(", "new Function", "document.write", "http://", "https://"} {
		if strings.Contains(jsStr, forbidden) {
			t.Errorf("app.js contains forbidden pattern %q", forbidden)
		}
	}
	if strings.Contains(string(css), "http://") || strings.Contains(string(css), "https://") {
		t.Error("app.css contains external URL")
	}

	status, _, headBody := httpRequest(t, client, http.MethodHead, ts.URL+"/", "", nil)
	if status != 200 || len(headBody) != 0 {
		t.Fatalf("HEAD / status=%d bodylen=%d", status, len(headBody))
	}
	status, _, nf := httpRequest(t, client, http.MethodGet, ts.URL+"/unknown", "", nil)
	if status != 404 || !strings.Contains(string(nf), "404") {
		t.Fatalf("unknown static status=%d body=%q", status, nf)
	}
	status, hdr, nfAPI := httpRequest(t, client, http.MethodGet, ts.URL+"/api/nope", "", nil)
	if status != 404 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") || !strings.Contains(string(nfAPI), `"error"`) {
		t.Fatalf("unknown api status=%d ct=%q body=%s", status, hdr.Get("Content-Type"), nfAPI)
	}
	status, hdr, _ = httpRequest(t, client, http.MethodPost, ts.URL+"/api/sessions", "{}", nil)
	if status != 405 || hdr.Get("Allow") != http.MethodGet {
		t.Fatalf("method not allowed status=%d allow=%q", status, hdr.Get("Allow"))
	}
	status, _, _ = httpRequest(t, client, http.MethodOptions, ts.URL+"/api/sessions/"+url.PathEscape("$0")+"/paste", "", nil)
	if status != 405 {
		t.Fatalf("OPTIONS status=%d want 405", status)
	}
}

func TestHostOriginCSRFAndValidation(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "shared", 80, 12, "/bin/cat")
	_, ts := newTestServer(t, e, []string{"shared"}, nil)
	client := &http.Client{Timeout: 3 * time.Second}
	base := apiURL(ts, sid, "")

	// Host allowlist: only loopback names.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/sessions", nil)
	req.Host = "evil.example"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("evil host status=%d", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/sessions", nil)
	req.Host = "127.0.0.1.evil.example"
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("suffix evil host status=%d", resp.StatusCode)
	}

	// Origin check.
	status, _, _ := httpRequest(t, client, http.MethodGet, ts.URL+"/api/sessions", "", map[string]string{"Origin": "http://evil.example"})
	if status != 403 {
		t.Fatalf("evil origin status=%d", status)
	}
	status, _, _ = httpRequest(t, client, http.MethodGet, ts.URL+"/api/sessions", "", map[string]string{"Origin": "null"})
	if status != 403 {
		t.Fatalf("null origin status=%d", status)
	}
	u, _ := url.Parse(ts.URL)
	status, _, _ = httpRequest(t, client, http.MethodGet, ts.URL+"/api/sessions", "", map[string]string{"Origin": "http://" + u.Host})
	if status != 200 {
		t.Fatalf("same origin status=%d", status)
	}

	// Mutation headers.
	pasteURL := base + "paste"
	keysURL := base + "keys"
	validPaste := `{"text":"ok"}`
	cases := []struct {
		name    string
		url     string
		body    string
		headers map[string]string
		want    int
	}{
		{"missing csrf", pasteURL, validPaste, map[string]string{"Content-Type": "application/json"}, 403},
		{"wrong csrf", pasteURL, validPaste, map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "0"}, 403},
		{"missing ct", pasteURL, validPaste, map[string]string{"X-RC-CSRF": "1"}, 415},
		{"wrong ct", pasteURL, validPaste, map[string]string{"Content-Type": "text/plain", "X-RC-CSRF": "1"}, 415},
		{"bad json", pasteURL, "{", map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "1"}, 400},
		{"empty body", pasteURL, "", map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "1"}, 400},
		{"trailing json", pasteURL, `{"text":"a"}{"text":"b"}`, map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "1"}, 400},
		{"unknown field", pasteURL, `{"text":"a","extra":1}`, map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "1"}, 400},
		{"empty text", pasteURL, `{"text":""}`, map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "1"}, 400},
		{"nul", pasteURL, `{"text":"a\u0000b"}`, map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "1"}, 400},
		{"cr", pasteURL, `{"text":"a\rb"}`, map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "1"}, 400},
		{"unknown key", keysURL, `{"key":"enter;rm"}`, map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "1"}, 400},
		{"bad key type", keysURL, `{"key":123}`, map[string]string{"Content-Type": "application/json", "X-RC-CSRF": "1"}, 400},
	}
	for _, c := range cases {
		status, _, data := httpRequest(t, client, http.MethodPost, c.url, c.body, c.headers)
		if status != c.want {
			t.Errorf("%s: status=%d want=%d body=%s", c.name, status, c.want, data)
		}
		if !strings.Contains(string(data), `"error"`) {
			t.Errorf("%s: expected JSON error, got %s", c.name, data)
		}
	}

	bigText := `{"text":"` + strings.Repeat("a", maxPasteText+1) + `"}`
	status, data := postJSON(t, client, pasteURL, bigText)
	if status != 413 {
		t.Fatalf("oversize text status=%d body=%s", status, data)
	}
	huge := `{"text":"` + strings.Repeat("a", maxRequestBody+100) + `"}`
	status, data = postJSON(t, client, pasteURL, huge)
	if status != 413 {
		t.Fatalf("oversize body status=%d body=%s", status, data)
	}

	status, data = postJSON(t, client, apiURL(ts, "$bad", "paste"), validPaste)
	// URL path escaping of "$bad" goes through; session id regex rejects it.
	if status != 400 {
		t.Fatalf("invalid id paste status=%d body=%s", status, data)
	}
	status, _, _ = httpRequest(t, client, http.MethodGet, pasteURL, "", nil)
	if status != 405 {
		t.Fatalf("GET paste status=%d", status)
	}
	status, _, _ = httpRequest(t, client, http.MethodPost, apiURL(ts, sid, "snapshot"), validPaste, map[string]string{
		"Content-Type": "application/json", "X-RC-CSRF": "1",
	})
	if status != 405 {
		t.Fatalf("POST snapshot status=%d", status)
	}
}

func TestSessionsIsolationAndRenaming(t *testing.T) {
	e := newTmuxTestEnv(t)
	sharedID := e.startSession(t, "shared", 80, 12, "/bin/cat")
	privateID := e.startSession(t, "private", 80, 12, "/bin/cat")
	_, ts := newTestServer(t, e, []string{"shared"}, nil)
	client := &http.Client{Timeout: 3 * time.Second}

	status, _, body := httpRequest(t, client, http.MethodGet, ts.URL+"/api/sessions", "", nil)
	if status != 200 {
		t.Fatalf("list status=%d", status)
	}
	if strings.Contains(string(body), "private") || strings.Contains(string(body), privateID) {
		t.Fatalf("private session leaked in list: %s", body)
	}
	var list struct {
		Sessions []apiSession `json:"sessions"`
	}
	if err := json.Unmarshal(body, &list); err != nil || len(list.Sessions) != 1 || list.Sessions[0].ID != sharedID || list.Sessions[0].Name != "shared" {
		t.Fatalf("bad list: %s err=%v", body, err)
	}

	for _, action := range []string{"snapshot", "events"} {
		status, _, body := httpRequest(t, client, http.MethodGet, apiURL(ts, privateID, action), "", nil)
		if status != 404 || !strings.Contains(string(body), `"error"`) {
			t.Errorf("private %s status=%d body=%s", action, status, body)
		}
	}
	status, body = postJSON(t, client, apiURL(ts, privateID, "paste"), `{"text":"x"}`)
	if status != 404 {
		t.Errorf("private paste status=%d body=%s", status, body)
	}
	status, body = postJSON(t, client, apiURL(ts, privateID, "keys"), `{"key":"enter"}`)
	if status != 404 {
		t.Errorf("private keys status=%d body=%s", status, body)
	}
	if strings.Contains(e.capture(t, privateID), "x") {
		t.Fatal("private pane was modified")
	}

	// Sharing is revalidated by current session name; renaming loses access.
	e.mustRaw(t, "rename-session", "-t", sharedID, "secret")
	if status, _, _ := httpRequest(t, client, http.MethodGet, apiURL(ts, sharedID, "snapshot"), "", nil); status != 404 {
		t.Fatalf("renamed session still accessible: %d", status)
	}
	status, _, body = httpRequest(t, client, http.MethodGet, ts.URL+"/api/sessions", "", nil)
	if status != 200 || strings.Contains(string(body), "secret") {
		t.Fatalf("renamed session listed: %d %s", status, body)
	}
	// A newly created session with the shared name is accessible under its new ID.
	newID := e.startSession(t, "shared", 70, 11, "/bin/cat")
	status, _, body = httpRequest(t, client, http.MethodGet, ts.URL+"/api/sessions", "", nil)
	if status != 200 || !strings.Contains(string(body), newID) {
		t.Fatalf("new shared session missing: %d %s", status, body)
	}
	status, _, _ = httpRequest(t, client, http.MethodGet, apiURL(ts, newID, "snapshot"), "", nil)
	if status != 200 {
		t.Fatalf("new shared snapshot status=%d", status)
	}
}

func TestMaliciousSessionNameIsData(t *testing.T) {
	e := newTmuxTestEnv(t)
	pwn := filepath.Join(e.dir, "pwn-session")
	name := "$(touch " + pwn + "); echo hi"
	sid := e.startSession(t, name, 80, 12, "/bin/cat")
	_, ts := newTestServer(t, e, []string{name}, nil)
	client := &http.Client{Timeout: 3 * time.Second}

	status, _, body := httpRequest(t, client, http.MethodGet, ts.URL+"/api/sessions", "", nil)
	if status != 200 {
		t.Fatalf("list malicious name failed: %d %s", status, body)
	}
	var list struct {
		Sessions []apiSession `json:"sessions"`
	}
	if err := json.Unmarshal(body, &list); err != nil || len(list.Sessions) != 1 || list.Sessions[0].Name != name {
		t.Fatalf("malicious name mismatch: %s err=%v", body, err)
	}
	status, _, snap := httpRequest(t, client, http.MethodGet, apiURL(ts, sid, "snapshot"), "", nil)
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
	_, ts := newTestServer(t, e, []string{"out"}, nil)
	client := &http.Client{Timeout: 3 * time.Second}

	status, hdr, raw := httpRequest(t, client, http.MethodGet, apiURL(ts, sid, "snapshot"), "", map[string]string{"Accept": "text/html"})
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
	if strings.Contains(snap.Text, "\x1b[31m") {
		t.Fatalf("capture should be plain text without ANSI: %q", snap.Text)
	}
}

func TestPasteAndKeysAPI(t *testing.T) {
	e := newTmuxTestEnv(t)

	// Bracketed-paste multiline paste: preserves lines, never submits, sanitizes controls.
	fileBP := filepath.Join(e.dir, "api-bp.txt")
	bpID := e.startSession(t, "bp", 80, 12, "/bin/sh", "-c", `printf '\033[?2004h'; cat > "$1"`, "sh", fileBP)
	fileRead := filepath.Join(e.dir, "api-read.txt")
	readID := e.startSession(t, "read", 80, 12, "/bin/sh", "-c", `IFS= read -r x; printf "%s" "$x" > "$1"`, "sh", fileRead)
	catID := e.startSession(t, "catonly", 80, 12, "/bin/cat")
	keysID := e.startSession(t, "keys", 80, 12, "/bin/sh", "-c", `trap "" INT; exec sleep 30`)
	pwn := filepath.Join(e.dir, "pwn-api")
	_, ts := newTestServer(t, e, []string{"bp", "read", "catonly", "keys"}, nil)
	client := &http.Client{Timeout: 3 * time.Second}
	waitFor(t, 3*time.Second, func() bool {
		status, _, data := httpRequest(t, client, http.MethodGet, apiURL(ts, bpID, "snapshot"), "", nil)
		return status == 200 && decodeSnapshot(t, data).BracketedPaste
	}, "bracketed paste snapshot")

	beforeMeta, err := e.tm.SessionMeta(t.Context(), bpID)
	if err != nil {
		t.Fatal(err)
	}
	payload := "line1\nline2\n$(touch " + pwn + ")\n"
	status, body := postJSON(t, client, apiURL(ts, bpID, "paste"), mustJSON(t, map[string]string{"text": payload}))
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
	status, body = postJSON(t, client, apiURL(ts, readID, "paste"), mustJSON(t, map[string]string{"text": "hello world"}))
	if status != 200 {
		t.Fatalf("paste read status=%d body=%s", status, body)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := os.Stat(fileRead); err == nil {
		t.Fatal("paste alone should not submit")
	}
	status, body = postJSON(t, client, apiURL(ts, readID, "keys"), `{"key":"enter"}`)
	if status != 200 {
		t.Fatalf("enter status=%d body=%s", status, body)
	}
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(fileRead)
		return err == nil && string(b) == "hello world"
	}, "enter submission")

	// Multiline refused without bracketed paste; single-line allowed and not submitted.
	status, body = postJSON(t, client, apiURL(ts, catID, "paste"), mustJSON(t, map[string]string{"text": "a\nb"}))
	if status != 409 || !strings.Contains(string(body), "bracketed paste") {
		t.Fatalf("multiline raw paste status=%d body=%s", status, body)
	}
	status, body = postJSON(t, client, apiURL(ts, catID, "paste"), mustJSON(t, map[string]string{"text": "single-line"}))
	if status != 200 {
		t.Fatalf("single line paste status=%d body=%s", status, body)
	}
	waitCapture(t, e, catID, "single-line")
	if snapShot := e.capture(t, catID); strings.Contains(snapShot, "a\nb") {
		t.Fatal("refused paste appeared in pane")
	}

	// All whitelisted keys accepted on a live session that ignores SIGINT.
	for _, key := range []string{"escape", "ctrl-c", "tab", "up", "down", "left", "right", "enter"} {
		status, body = postJSON(t, client, apiURL(ts, keysID, "keys"), mustJSON(t, map[string]string{"key": key}))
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

func TestSSEUpdatesDedupeAndUnavailable(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "sse", 80, 12, "/bin/sh", "-c", `printf "INITIAL\n"; exec cat`)
	waitCapture(t, e, sid, "INITIAL")
	_, ts := newTestServer(t, e, []string{"sse"}, nil)
	client := &http.Client{Timeout: 3 * time.Second}

	st := openSSE(t, apiURL(ts, sid, "events"))
	defer st.close()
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
	// Snapshot dedupe: several poll intervals without changes produce no extra events.
	select {
	case ev := <-st.events:
		t.Fatalf("unexpected duplicate SSE event: %+v", ev)
	case <-time.After(300 * time.Millisecond):
	}

	// Killing the test session yields an unavailable event.
	e.mustRaw(t, "kill-session", "-t", sid)
	ev = waitSSE(t, st, "unavailable", 2*time.Second)
	if !strings.Contains(ev.Data, "unavailable") {
		t.Fatalf("bad unavailable data: %q", ev.Data)
	}

	// GET snapshot for removed session is 404.
	status, _, _ := httpRequest(t, client, http.MethodGet, apiURL(ts, sid, "snapshot"), "", nil)
	if status != 404 {
		t.Fatalf("removed session snapshot status=%d", status)
	}
}

func TestSSEClientLimit(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "limit", 80, 12, "/bin/cat")
	_, ts := newTestServer(t, e, []string{"limit"}, func(c *Config) {
		c.MaxClients = 1
		c.Poll = 60 * time.Millisecond
	})
	client := &http.Client{Timeout: 3 * time.Second}

	st := openSSE(t, apiURL(ts, sid, "events"))
	waitSSE(t, st, "snapshot", 2*time.Second)

	status, _, body := httpRequest(t, client, http.MethodGet, apiURL(ts, sid, "events"), "", nil)
	if status != 503 || !strings.Contains(string(body), "too many subscribers") {
		t.Fatalf("second client status=%d body=%s", status, body)
	}
	st.close()

	// Slot is released after disconnect.
	waitFor(t, 2*time.Second, func() bool {
		req, _ := http.NewRequest(http.MethodGet, apiURL(ts, sid, "events"), nil)
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
		defer cancel()
		req = req.WithContext(ctx)
		resp, err := client.Do(req)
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
	_, ts := newTestServer(t, e, []string{"conc"}, nil)
	client := &http.Client{Timeout: 5 * time.Second}
	meta, err := e.tm.SessionMeta(t.Context(), sid)
	if err != nil {
		t.Fatal(err)
	}

	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			text := "chunk-" + string(rune('a'+i))
			status, body := postJSON(t, client, apiURL(ts, sid, "paste"), mustJSON(t, map[string]string{"text": text}))
			if status != 200 {
				errs <- errors.New("paste status " + string(rune('0'+status/100)) + ": " + string(body))
			}
		}(i)
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _, data := httpRequest(t, client, http.MethodGet, apiURL(ts, sid, "snapshot"), "", nil)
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
	_, ts := newTestServer(t, e, []string{"big"}, func(c *Config) {
		c.MaxLines = 6
		c.MaxBytes = 4096
	})
	client := &http.Client{Timeout: 3 * time.Second}
	status, _, raw := httpRequest(t, client, http.MethodGet, apiURL(ts, sid, "snapshot"), "", nil)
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
	app, ts := newTestServer(t, e, []string{"keep"}, nil)
	client := &http.Client{Timeout: 3 * time.Second}
	before, err := e.tm.SessionMeta(t.Context(), sid)
	if err != nil {
		t.Fatal(err)
	}
	status, _, _ := httpRequest(t, client, http.MethodGet, apiURL(ts, sid, "snapshot"), "", nil)
	if status != 200 {
		t.Fatalf("snapshot status=%d", status)
	}
	app.Close()
	ts.Close()

	after, err := e.tm.SessionMeta(t.Context(), sid)
	if err != nil {
		t.Fatalf("session lost after daemon shutdown: %v", err)
	}
	if after.Width != before.Width || after.Height != before.Height || after.PaneID != before.PaneID || after.Name != "keep" {
		t.Fatalf("session changed after shutdown: before=%+v after=%+v", before, after)
	}
	if !strings.Contains(e.capture(t, sid), "KEEP") {
		t.Fatal("session output lost after shutdown")
	}
	if out, _ := e.raw("list-buffers", "-F", "#{buffer_name}"); strings.Contains(out, "rc-") {
		t.Fatalf("buffers left behind: %q", out)
	}
}
