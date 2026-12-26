package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	// Register EVERY in-process keeper spawn (helpers, cmdRun,
	// dashboard paths) for end-of-run ownership.
	testKeeperSpawnHook = registerTestKeeper
	// Deterministic sweep ownership (delta5 D5-10): exactly one
	// test run at a time may run the metadata sweep, proven by an
	// flock on a global run-lock file held for the whole run. A
	// concurrent run's metadata sweep sees the lock held and does
	// nothing; the lock holder may exact-kill identity-verified
	// orphans from dead runs. No socket-liveness guessing.
	acquireTestRunLock()
	// Start sweep: leftovers from previously interrupted runs
	// (intact session dirs in our temp roots). Ownership is proven
	// per keeper (verified meta + start token + exact argv + uid
	// + age guard + dead socket); anything ambiguous is left
	// alone, and NO process is ever killed on a cmdline substring
	// (delta5 D5-09/D5-10/D5-11).
	sweepLeakedTestKeepers()
	code := m.Run()
	// End sweep: THIS run's registered keepers get a bounded
	// graceful-exit wait (race builds shut down slowly), then an
	// exact pid+token kill. Any kill means a cleanup path leaked:
	// fail the run instead of silently masking it (delta5 D5-12).
	// Registry-less leftovers with intact dirs get the metadata
	// sweep; its kills likewise fail the run.
	leaked := sweepOwnLeakedKeepers()
	leaked += sweepLeakedTestKeepers()
	if leaked > 0 {
		log.Printf("rc test sweep: %d leaked keeper process(es) had to be killed; failing run", leaked)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

// testKeeperIdentity is one keeper spawned by THIS test process,
// recorded at spawn time. The end-of-run sweep owns exactly these
// processes — nothing discovered by scanning other processes.
type testKeeperIdentity struct {
	keeperPID     int
	keeperStarted int64
	childPID      int
	childStarted  int64
}

var testKeeperRegistry = struct {
	sync.Mutex
	m map[int]testKeeperIdentity
}{m: map[int]testKeeperIdentity{}}

// registerTestKeeper records a keeper spawned by this test run for
// the end-of-run ownership sweep. Helpers that spawn real keepers
// call it immediately after spawn/discovery.
func registerTestKeeper(sess discoveredSession) {
	meta := sess.Meta
	if meta.KeeperPID <= 1 {
		return
	}
	testKeeperRegistry.Lock()
	defer testKeeperRegistry.Unlock()
	testKeeperRegistry.m[meta.KeeperPID] = testKeeperIdentity{
		keeperPID: meta.KeeperPID, keeperStarted: meta.KeeperStarted,
		childPID: meta.ChildPID, childStarted: meta.ChildStarted,
	}
	log.Printf("rc test keeper registered: pid=%d started=%d child=%d", meta.KeeperPID, meta.KeeperStarted, meta.ChildPID)
}

func registeredTestKeepers() []testKeeperIdentity {
	testKeeperRegistry.Lock()
	defer testKeeperRegistry.Unlock()
	out := make([]testKeeperIdentity, 0, len(testKeeperRegistry.m))
	for _, id := range testKeeperRegistry.m {
		out = append(out, id)
	}
	return out
}

// identityAlive reports whether pid is alive AND is the same
// process instance recorded by the start token. A reused pid
// (token mismatch) counts as gone and is never touched.
func identityAlive(pid int, started int64) bool {
	return pid > 1 && started != 0 && pidAlive(pid) && pidStartToken(pid) == started
}

// killVerifiedPIDToken SIGKILLs pid only if its live start token
// still equals the recorded token at kill time.
func killVerifiedPIDToken(pid int, started int64) bool {
	if pid <= 1 || started == 0 || pidStartToken(pid) != started {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Kill() == nil
}

// sweepOwnLeakedKeepers waits (bounded) for this run's registered
// keepers/children to exit gracefully, then exact-kills survivors.
// Returns the number killed (>0 means a cleanup path leaked).
func sweepOwnLeakedKeepers() int {
	idents := registeredTestKeepers()
	log.Printf("rc test sweep: %d registered keeper identity(ies) at end of run", len(idents))
	if len(idents) == 0 {
		return 0
	}
	alive := func() bool {
		for _, id := range idents {
			if identityAlive(id.keeperPID, int64(id.keeperStarted)) ||
				identityAlive(id.childPID, id.childStarted) {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && alive() {
		time.Sleep(250 * time.Millisecond)
	}
	kills := 0
	for _, id := range idents {
		if id.keeperPID > 1 && pidAlive(id.keeperPID) && !identityAlive(id.keeperPID, id.keeperStarted) {
			log.Printf("rc test sweep: registered keeper pid=%d alive but token unverifiable (recorded=%d live=%d)", id.keeperPID, id.keeperStarted, pidStartToken(id.keeperPID))
		}
		if killVerifiedPIDToken(id.keeperPID, int64(id.keeperStarted)) {
			kills++
			log.Printf("rc test sweep: killed leaked keeper pid=%d (registered by this run)", id.keeperPID)
		}
		if killVerifiedPIDToken(id.childPID, id.childStarted) {
			kills++
			log.Printf("rc test sweep: killed leaked child pid=%d (registered by this run)", id.childPID)
		}
	}
	return kills
}

// testRunLockFd holds the global test-run lock while this test
// process runs the metadata sweep (-1: not held / another run owns
// it). Deterministic ownership replaces socket-liveness guessing:
// the holder is the ONLY live test run, so identity-verified
// keepers in rc-t-* dirs are provably orphans of dead runs.
var testRunLockFd = -1

// testRunLockFile retains the *os.File for the process lifetime:
// dropping it would let the GC finalizer close the fd and
// silently release the flock while testRunLockFd stays >= 0
// (delta6 D5-10, reproduced by Helium).
var testRunLockFile *os.File

func acquireTestRunLock() {
	f, err := os.OpenFile("/tmp/rc-test-run.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return
	}
	testRunLockFile = f
	testRunLockFd = int(f.Fd())
	// Intentionally never closed: held until process exit.
}

// sweepLeakedTestKeepers kills orphaned keepers from interrupted
// runs whose session dirs remain under our temp roots. Runs only
// when this process holds the global test-run lock (no concurrent
// run can own live keepers — delta5 D5-10). A keeper is killed
// only when ALL hold (D5-09..D5-11): verified meta
// (readVerifiedMeta: lstat, owner, perms, SID==dir), keeper pid
// start token matches, process uid == euid, exact argv
// (__keep + this dir, rc.test executable), process started >10s
// ago (startup-window guard). Children additionally require
// parent==keeper. Returns the number killed.
func sweepLeakedTestKeepers() int {
	if testRunLockFd < 0 {
		return 0
	}
	roots := map[string]bool{}
	// shortTempDir creates under /tmp; macOS os.TempDir() is a
	// different tree — scan both, deduplicated.
	for _, base := range []string{"/tmp", os.TempDir()} {
		for _, root := range globRCCentered(base) {
			roots[root] = true
		}
	}
	kills := 0
	for root := range roots {
		info, err := os.Lstat(root)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
			continue
		}
		if info.Mode().Perm()&0o077 != 0 {
			continue
		}
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() != metaFileName() {
				return nil
			}
			dir := filepath.Dir(path)
			meta, ok := readVerifiedMeta(dir, filepath.Base(dir))
			if !ok {
				return nil
			}
			kills += sweepMetaKeeper(meta, dir)
			return nil
		})
	}
	return kills
}

func globRCCentered(base string) []string {
	matches, _ := filepath.Glob(filepath.Join(base, "rc-t-*"))
	return matches
}

func sweepMetaKeeper(meta sessionMeta, dir string) int {
	kills := 0
	keeperGone := !identityAlive(meta.KeeperPID, meta.KeeperStarted)
	if !keeperGone {
		if !verifyKeeperProcess(meta, dir) {
			return 0 // ambiguous identity: never touch
		}
		// Startup-window guard: a brand-new keeper may not have
		// finished publishing meta/socket yet — never kill.
		// Keyed on meta.Created (keeper-written epoch seconds on
		// every platform; pidStartToken units differ on Linux —
		// delta6 D5-11). Socket liveness is NOT consulted: the
		// run lock proves no concurrent run owns this keeper.
		if meta.Created > time.Now().Unix()-10 {
			return 0
		}
		if killVerifiedPIDToken(meta.KeeperPID, meta.KeeperStarted) {
			kills++
			log.Printf("rc test sweep: killed leaked keeper pid=%d name=%s dir=%s", meta.KeeperPID, meta.Name, dir)
		}
		keeperGone = true
	}
	if keeperGone && identityAlive(meta.ChildPID, meta.ChildStarted) &&
		pidParentPID(meta.ChildPID) == meta.KeeperPID {
		if killVerifiedPIDToken(meta.ChildPID, meta.ChildStarted) {
			kills++
			log.Printf("rc test sweep: killed leaked child pid=%d name=%s", meta.ChildPID, meta.Name)
		}
	}
	return kills
}

// verifyKeeperProcess checks exact process identity for a meta
// keeper: uid == euid, executable is the rc.test binary, and argv
// is exactly "__keep" followed by this session dir (token
// boundaries, no substring matching).
func verifyKeeperProcess(meta sessionMeta, dir string) bool {
	out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(meta.KeeperPID), "-o", "uid=,command=").Output()
	if err != nil {
		return false
	}
	fields := strings.Fields(string(out))
	if len(fields) < 4 {
		return false
	}
	if uid, err := strconv.Atoi(fields[0]); err != nil || uid != os.Geteuid() {
		return false
	}
	if !strings.HasSuffix(fields[1], "rc.test") {
		return false
	}
	for i := 2; i+1 < len(fields); i++ {
		if fields[i] == "__keep" {
			return fields[i+1] == dir
		}
	}
	return false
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
// days). Liveness is identity-scoped (pid + start token): a reused
// pid counts as gone and is never touched, and the fallback kill
// re-verifies the token at kill time without failing the test on
// a process that exited mid-check (delta5 D5-12). A survivor that
// HAD to be killed is reported via t.Errorf so the leak fails the
// owning test instead of passing silently.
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
	if !poll(4*time.Second, func() bool { return identityAlive(m.KeeperPID, m.KeeperStarted) }) {
		if killVerifiedPIDToken(m.KeeperPID, m.KeeperStarted) {
			t.Errorf("keeper %s pid=%d survived graceful stop and had to be exact-killed (cleanup leak)", m.Name, m.KeeperPID)
			poll(2*time.Second, func() bool { return identityAlive(m.KeeperPID, m.KeeperStarted) })
		}
	}
	if identityAlive(m.ChildPID, m.ChildStarted) {
		if killVerifiedPIDToken(m.ChildPID, m.ChildStarted) {
			t.Errorf("child %s pid=%d survived keeper cleanup and had to be exact-killed (cleanup leak)", m.Name, m.ChildPID)
		}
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
