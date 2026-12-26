package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeTestEnv replaces the old tmux-backed fixture: sessions are
// in-memory FakeBackend entries (echo semantics, keeper-style tail
// truncation). Tests needing a real process use startKeeperInPaths.
type fakeTestEnv struct {
	dir  string
	fake *FakeBackend
}

func TestMain(m *testing.M) {
	if len(os.Args) >= 2 && os.Args[1] == "__keep" {
		os.Exit(cmdKeep(os.Args[2:], os.Stderr))
	}
	if os.Getenv("RC_AS_CLI") == "1" {
		os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
	}
	// Sweep leaked test keepers from previously interrupted runs,
	// then sweep again so a passing run leaves nothing behind
	// regardless of which cleanup path missed.
	sweepLeakedTestKeepers()
	sweepLeakedKeeperProcesses()
	code := m.Run()
	// End sweep: a keeper mid-graceful-shutdown still answers its
	// socket (and can take many seconds under -race + load), so
	// first WAIT for test keepers to exit on their own (bounded),
	// then kill only those still lingering with a dead socket.
	// Responsive keepers of a concurrent run are never killed:
	// after the wait they are simply left alone.
	waitDeadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(waitDeadline) && len(listTestKeeperProcesses()) > 0 {
		time.Sleep(500 * time.Millisecond)
	}
	sweepLeakedKeeperProcesses()
	sweepLeakedTestKeepers()
	os.Exit(code)
}

// sweepLeakedTestKeepers kills orphaned `__keep` keepers (and their
// verified children) left in our rc-t-* temp dirs by interrupted or
// imperfectly-cleaned test runs. A keeper is killed only when ALL
// hold: meta token matches the live pid start token, cmdline is
// `__keep` for that exact session dir, and its IPC socket does not
// answer (a live keeper from a concurrent test run answers and is
// left alone). PID-reuse is excluded by the start-token check.
// Never touches processes outside os.TempDir()/rc-t-*.
func sweepLeakedTestKeepers() {
	roots, _ := filepath.Glob(filepath.Join(os.TempDir(), "rc-t-*"))
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() != metaFileName() {
				return nil
			}
			data, rerr := os.ReadFile(path)
			if rerr != nil {
				return nil
			}
			var meta sessionMeta
			if json.Unmarshal(data, &meta) != nil {
				return nil
			}
			sweepMetaKeeper(meta, filepath.Dir(path))
			return nil
		})
	}
}

func sweepMetaKeeper(meta sessionMeta, dir string) {
	keeperGone := meta.KeeperPID <= 1 || !pidAlive(meta.KeeperPID)
	if !keeperGone {
		if meta.KeeperStarted == 0 || pidStartToken(meta.KeeperPID) != meta.KeeperStarted {
			return // pid reused or unverifiable: never touch
		}
		out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(meta.KeeperPID), "-o", "command=").Output()
		if err != nil || !strings.Contains(string(out), "__keep") || !strings.Contains(string(out), dir) {
			return
		}
		conn, derr := net.DialTimeout("unix", filepath.Join(dir, socketFileName()), 150*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			return // live keeper (possibly a concurrent run): leave it
		}
		killVerifiedPID(meta.KeeperPID)
		log.Printf("rc test sweep: killed leaked keeper pid=%d name=%s dir=%s", meta.KeeperPID, meta.Name, dir)
		keeperGone = true
	}
	if keeperGone && meta.ChildPID > 1 && meta.ChildStarted != 0 && pidAlive(meta.ChildPID) &&
		pidStartToken(meta.ChildPID) == meta.ChildStarted {
		killVerifiedPID(meta.ChildPID)
		log.Printf("rc test sweep: killed leaked child pid=%d name=%s", meta.ChildPID, meta.Name)
	}
}

// sweepLeakedKeeperProcesses complements the meta sweep for
// keepers whose session dir was already deleted by test cleanup
// (meta gone) while the process still lingers. A process is killed
// only when its full cmdline is a test keeper (`__keep` on an
// /tmp/rc-t-* session dir) and that session's IPC socket does not
// answer — live keepers of a concurrent test run answer and are
// left alone. The exact cmdline is the identity here: a process
// running as `__keep <dir>` is by construction that keeper.
func sweepLeakedKeeperProcesses() {
	for _, kp := range listTestKeeperProcesses() {
		conn, derr := net.DialTimeout("unix", filepath.Join(kp.dir, socketFileName()), 150*time.Millisecond)
		if derr == nil {
			_ = conn.Close()
			continue // responsive keeper (maybe a concurrent run)
		}
		killVerifiedPID(kp.pid)
		log.Printf("rc test sweep: killed lingering keeper pid=%d dir=%s", kp.pid, kp.dir)
	}
}

type testKeeperProcess struct {
	pid int
	dir string
}

// listTestKeeperProcesses returns every process whose cmdline is a
// test keeper: `__keep` on an /tmp/rc-t-* session dir.
func listTestKeeperProcesses() []testKeeperProcess {
	out, err := exec.Command("/bin/ps", "-eo", "pid,ppid,command").Output()
	if err != nil {
		return nil
	}
	var found []testKeeperProcess
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		pid, perr := strconv.Atoi(fields[0])
		if perr != nil || pid <= 1 {
			continue
		}
		cmdline := strings.Join(fields[2:], " ")
		idx := strings.Index(cmdline, "__keep ")
		if idx < 0 {
			continue
		}
		dir := strings.Fields(cmdline[idx+len("__keep "):])
		if len(dir) == 0 || !strings.HasPrefix(dir[0], "/tmp/rc-t-") {
			continue
		}
		found = append(found, testKeeperProcess{pid: pid, dir: dir[0]})
	}
	return found
}

// killVerifiedPID SIGKILLs an exact pid whose identity the caller
// has just verified (start token and, for keepers, cmdline).
func killVerifiedPID(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rc-t-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func filterEnv(env []string, drop ...string) []string {
	dropSet := make(map[string]bool, len(drop))
	for _, d := range drop {
		dropSet[d] = true
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if !dropSet[name] {
			out = append(out, kv)
		}
	}
	return out
}

func newFakeTestEnv(t *testing.T) *fakeTestEnv {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rc-tmp-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod tempdir: %v", err)
	}
	e := &fakeTestEnv{dir: dir, fake: NewFakeBackend()}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return e
}

var printfInitialRe = regexp.MustCompile(`printf "([^"]*)\\n"`)

// startSession registers a fake session. The command is not run;
// the only honored effect is a leading `printf "TEXT\n"` in a shell
// command, which becomes the initial scrollback (tests using real
// commands go through startKeeperInPaths instead).
func (e *fakeTestEnv) startSession(t *testing.T, name string, width, height int, command ...string) string {
	t.Helper()
	initial := ""
	if joined := strings.Join(command, " "); printfInitialRe.MatchString(joined) {
		initial = printfInitialRe.FindStringSubmatch(joined)[1] + "\n"
	}
	meta := e.fake.AddSession(name, width, height, initial, command...)
	return meta.ID
}

func (e *fakeTestEnv) resolveID(t *testing.T, target string) string {
	t.Helper()
	meta, err := e.fake.ResolveSelector(context.Background(), target)
	if err != nil {
		t.Fatalf("resolve %q: %v", target, err)
	}
	return meta.ID
}

func (e *fakeTestEnv) sessionID(t *testing.T, name string) string {
	t.Helper()
	return e.resolveID(t, name)
}

func (e *fakeTestEnv) sendLiteral(t *testing.T, target, text string) {
	t.Helper()
	if err := e.fake.PasteText(context.Background(), e.resolveID(t, target), text); err != nil {
		t.Fatalf("sendLiteral: %v", err)
	}
}

func (e *fakeTestEnv) sendKey(t *testing.T, target, key string) {
	t.Helper()
	if err := e.fake.SendKey(context.Background(), e.resolveID(t, target), strings.ToLower(key)); err != nil {
		t.Fatalf("sendKey: %v", err)
	}
}

func (e *fakeTestEnv) capture(t *testing.T, target string) string {
	t.Helper()
	snap, err := e.fake.Snapshot(context.Background(), e.resolveID(t, target), 5000, 1<<20)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	return snap.Text
}

// ensureKeeperStopped verifies a test keeper process is actually
// dead after a graceful stop attempt (stopKeeper frame or `rc stop`
// subprocess). Under full-suite load a stop can fail or lag while
// temp-dir cleanup deletes the session dir, silently hiding a
// leaked `rc.test __keep` keeper (dozens observed orphaned for
// days). Fallback: exact-PID SIGKILL only after pid+start-token
// verification (killExactVerified) — never by process name.
func ensureKeeperStopped(t *testing.T, sess discoveredSession) {
	t.Helper()
	m := sess.Meta
	if m.KeeperPID <= 1 {
		return
	}
	poll := func(d time.Duration, alive func() bool) bool {
		deadline := time.Now().Add(d)
		for time.Now().Before(deadline) {
			if !alive() {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return !alive()
	}
	if !poll(4*time.Second, func() bool { return pidAlive(m.KeeperPID) }) {
		log.Printf("rc test cleanup: keeper %s pid=%d survived graceful stop, exact-killing", m.Name, m.KeeperPID)
		killExactVerified(t, m.KeeperPID, m.KeeperStarted, "leaked test keeper "+m.Name)
		poll(2*time.Second, func() bool { return pidAlive(m.KeeperPID) })
	}
	if m.ChildPID > 1 && m.ChildStarted != 0 && pidAlive(m.ChildPID) {
		killExactVerified(t, m.ChildPID, m.ChildStarted, "leaked test child "+m.Name)
	}
}

// ensureNamedKeeperStopped rediscovers a session by exact name in
// runDir and ensures its keeper/child processes are dead. Used by
// acceptance cleanups that stop sessions via the `rc stop`
// subprocess (whose failure must not leak silently).
func ensureNamedKeeperStopped(t *testing.T, runDir, name string) {
	t.Helper()
	for _, s := range discoverSessions(runDir) {
		if s.Meta.Name == name {
			ensureKeeperStopped(t, s)
			return
		}
	}
}

func waitFor(t *testing.T, timeout time.Duration, fn func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", msg)
}

func waitCapture(t *testing.T, e *fakeTestEnv, target, substring string) {
	t.Helper()
	waitFor(t, 3*time.Second, func() bool {
		return strings.Contains(e.capture(t, target), substring)
	}, "capture containing "+substring)
}

type webFixture struct {
	web     *WebServer
	ts      *httptest.Server
	store   *Store
	fake    *FakeBackend
	dir     string
	paths   Paths
	device  Device
	token   string
	client  *http.Client
	baseURL string
}

func newWebFixture(t *testing.T, e *fakeTestEnv, shareNames []string, mod func(*Config)) *webFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	paths := Paths{
		DataDir: dir,
		Config:  filepath.Join(dir, "config.json"),
		State:   filepath.Join(dir, "state.json"),
		RunDir:  filepath.Join(dir, "run"),
		Socket:  filepath.Join(dir, "rc.sock"),
		Log:     filepath.Join(dir, "daemon.log"),
	}
	cfg := DefaultConfig()
	cfg.PollInterval = "60ms"
	cfg.MaxLines = 200
	cfg.MaxBytes = 64 << 10
	cfg.MaxClients = 8
	if mod != nil {
		mod(&cfg)
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("test config invalid: %v", err)
	}
	store, err := NewStore(paths.State, time.Duration(cfg.DeviceTTLDays)*24*time.Hour)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	for _, name := range shareNames {
		meta, err := e.fake.ResolveSelector(context.Background(), name)
		if err != nil {
			t.Fatalf("resolve share %q: %v", name, err)
		}
		if _, _, err := store.AddShare(meta); err != nil {
			t.Fatalf("add share %q: %v", name, err)
		}
	}
	capability, secret, _, err := store.CreateEnrollment()
	if err != nil {
		t.Fatalf("CreateEnrollment: %v", err)
	}
	device, rawToken, err := store.ConsumeEnrollmentWithPubkey(capability, secret, "Test Device", "")
	if err != nil {
		t.Fatalf("ConsumeEnrollment: %v", err)
	}
	web, err := NewWebServer(WebOptions{Config: cfg, Backend: e.fake, Store: store, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("NewWebServer: %v", err)
	}
	ts := httptest.NewServer(web)
	f := &webFixture{
		web: web, ts: ts, store: store, fake: e.fake, dir: dir, paths: paths,
		device: device, token: rawToken, client: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, baseURL: ts.URL,
	}
	t.Cleanup(func() {
		web.Close()
		ts.Close()
	})
	return f
}

func (f *webFixture) url(path string) string { return f.baseURL + path }

func (f *webFixture) addCommonHeaders(req *http.Request) {
	if f.token != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: f.token})
	}
}

func (f *webFixture) get(path string, extra map[string]string) (int, http.Header, []byte) {
	return f.request(http.MethodGet, path, "", nil, extra)
}

func (f *webFixture) post(path, body string, extra map[string]string) (int, http.Header, []byte) {
	headers := map[string]string{
		"Content-Type": "application/json",
		"X-RC-CSRF":    "1",
		"Origin":       f.baseURL,
	}
	for k, v := range extra {
		headers[k] = v
	}
	return f.request(http.MethodPost, path, body, nil, headers)
}

// request sends a request with auth cookie injection unless rawCookie is true.
// If extra contains "Cookie", it replaces the fixture cookie.
func (f *webFixture) request(method, path, body string, rawHeaders http.Header, extra map[string]string) (int, http.Header, []byte) {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, f.url(path), rdr)
	if err != nil {
		panic(err)
	}
	if extra != nil && extra["Cookie"] != "" {
		req.Header.Set("Cookie", extra["Cookie"])
	} else if extra == nil || extra["NoCookie"] != "1" {
		f.addCommonHeaders(req)
	}
	for k, v := range extra {
		if k == "NoCookie" || k == "Cookie" {
			continue
		}
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return 0, nil, []byte(err.Error())
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, data
}

func (f *webFixture) sessionURL(id, action string) string {
	return f.baseURL + "/api/sessions/" + url.PathEscape(id) + "/" + action
}

func newTestServer(t *testing.T, e *fakeTestEnv, shares []string, mod func(*Config)) (*WebServer, *httptest.Server) {
	t.Helper()
	f := newWebFixture(t, e, shares, mod)
	return f.web, f.ts
}

func httpRequest(t *testing.T, client *http.Client, method, url, body string, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, resp.Header, data
}

func postJSON(t *testing.T, client *http.Client, url, body string) (int, []byte) {
	t.Helper()
	status, _, data := httpRequest(t, client, http.MethodPost, url, body, map[string]string{
		"Content-Type": "application/json",
		"X-RC-CSRF":    "1",
	})
	return status, data
}

func decodeSnapshot(t *testing.T, data []byte) Snapshot {
	t.Helper()
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatalf("decode snapshot %q: %v", data, err)
	}
	return snap
}

type sseEvent struct {
	Event string
	Data  string
}

type sseStream struct {
	events chan sseEvent
	cancel context.CancelFunc
	done   chan struct{}
	header http.Header
}

func (s *sseStream) close() {
	s.cancel()
	select {
	case <-s.done:
	case <-time.After(2 * time.Second):
	}
}

func openSSE(t *testing.T, url string) *sseStream {
	t.Helper()
	return openSSEHeaders(t, url, nil)
}

func openSSEHeaders(t *testing.T, url string, headers map[string]string) *sseStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		t.Fatalf("new sse request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("sse connect: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		t.Fatalf("sse status %d: %s", resp.StatusCode, data)
	}
	st := &sseStream{events: make(chan sseEvent, 32), cancel: cancel, done: make(chan struct{}), header: resp.Header}
	go func() {
		defer close(st.done)
		defer close(st.events)
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		var ev sseEvent
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSuffix(line, "\n")
			line = strings.TrimSuffix(line, "\r")
			if line == "" {
				if ev.Event != "" || ev.Data != "" {
					st.events <- ev
				}
				ev = sseEvent{}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if v, ok := strings.CutPrefix(line, "event: "); ok {
				ev.Event = v
			} else if v, ok := strings.CutPrefix(line, "data: "); ok {
				ev.Data = v
			}
		}
	}()
	return st
}

func waitSSE(t *testing.T, st *sseStream, want string, timeout time.Duration) sseEvent {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case ev, ok := <-st.events:
			if !ok {
				t.Fatalf("SSE stream closed while waiting for %q", want)
			}
			if ev.Event == want {
				return ev
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for SSE %q", want)
		}
	}
}
