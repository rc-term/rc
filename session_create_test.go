package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Web "new session": POST /api/sessions creates + shares a session
// (folder + optional command), opens through the normal shared
// snapshot path, and refuses malformed/duplicate/read-only attempts
// without spawning anything.
func TestCreateSessionHTTP(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)

	status, hdr, body := f.post("/api/sessions", `{"name":"web1","cwd":"/some/folder","command":"muse --continue"}`, nil)
	if status != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", status, body)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("create content-type=%q", ct)
	}
	var created struct {
		OK      bool   `json:"ok"`
		ID      string `json:"id"`
		Name    string `json:"name"`
		Cwd     string `json:"cwd"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(body, &created); err != nil || !created.OK || created.ID == "" || created.Name != "web1" || created.Cwd != "/some/folder" || created.Command != "muse" {
		t.Fatalf("create response: err=%v %+v body=%s", err, created, body)
	}
	opts := e.fake.CreatedOpts()
	if len(opts) != 1 || opts[0].Name != "web1" || opts[0].Cwd != "/some/folder" || opts[0].Command != "muse --continue" || opts[0].Cols != 80 || opts[0].Rows != 24 {
		t.Fatalf("backend opts = %+v", opts)
	}
	// Shared by exact identity: list + snapshot see it.
	status, _, body = f.get("/api/sessions", nil)
	if status != 200 || !strings.Contains(string(body), `"web1"`) || !strings.Contains(string(body), created.ID) {
		t.Fatalf("list after create status=%d body=%s", status, body)
	}
	status, _, _ = f.get(f.sessionURLPath(created.ID, "snapshot"), nil)
	if status != 200 {
		t.Fatalf("snapshot of created session status=%d", status)
	}

	// Blank everything: shell session with a derived name.
	status, _, body = f.post("/api/sessions", `{}`, nil)
	if status != 201 || !strings.Contains(string(body), `"created"`) {
		t.Fatalf("blank create status=%d body=%s", status, body)
	}

	// Duplicate live name: 409, nothing new spawned.
	before := len(e.fake.CreatedOpts())
	status, _, body = f.post("/api/sessions", `{"name":"web1"}`, nil)
	if status != 409 || !strings.Contains(string(body), `"error"`) {
		t.Fatalf("duplicate name status=%d body=%s", status, body)
	}
	_ = before

	// Validation refusals never reach the backend spawn.
	cases := []struct {
		name string
		body string
	}{
		{"bad name", `{"name":"bad name!"}`},
		{"newline command", `{"command":"muse\nrm -rf /"}`},
		{"nul command", "{\"command\":\"muse\\u0000x\"}"},
		{"unknown field", `{"shell":"/bin/sh"}`},
		{"bad json", `{`},
	}
	spawned := len(e.fake.CreatedOpts())
	for _, c := range cases {
		status, _, body = f.post("/api/sessions", c.body, nil)
		if status != 400 {
			t.Errorf("%s: status=%d want 400 body=%s", c.name, status, body)
		}
	}
	// Mutation checks: missing Origin / CSRF are 403.
	if status, _, _ := f.post("/api/sessions", `{"name":"nope1"}`, map[string]string{"Origin": ""}); status != 403 {
		t.Errorf("missing origin status=%d want 403", status)
	}
	if status, _, _ := f.post("/api/sessions", `{"name":"nope2"}`, map[string]string{"X-RC-CSRF": ""}); status != 403 {
		t.Errorf("missing csrf status=%d want 403", status)
	}
	if got := len(e.fake.CreatedOpts()); got != spawned {
		t.Fatalf("refused creates spawned sessions: createdOpts %d -> %d", spawned, got)
	}

	// Request-id dedupe: a retry with the same id spawns nothing.
	reqID := map[string]string{requestIDHeader: "create-dedupe-0001"}
	status, _, body = f.post("/api/sessions", `{"name":"dedup1"}`, reqID)
	if status != 201 {
		t.Fatalf("dedupe first status=%d body=%s", status, body)
	}
	spawned = len(e.fake.CreatedOpts())
	status, _, _ = f.post("/api/sessions", `{"name":"dedup1"}`, reqID)
	if status != 409 {
		t.Fatalf("dedupe retry status=%d want 409", status)
	}
	if got := len(e.fake.CreatedOpts()); got != spawned {
		t.Fatalf("dedupe retry spawned again: %d -> %d", spawned, got)
	}

}

// Read-only exposure windows refuse creation like paste/keys, and
// nothing is spawned.
func TestCreateSessionReadOnlyRefused(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	f.web.readOnlyHook = func() bool { return true }
	status, _, body := f.post("/api/sessions", `{"name":"readonly1"}`, nil)
	if status != 403 {
		t.Fatalf("read-only create status=%d want 403 body=%s", status, body)
	}
	if got := len(e.fake.CreatedOpts()); got != 0 {
		t.Fatalf("read-only create spawned %d sessions", got)
	}
}

// The session list carries the installed-build identity so the
// dashboard footer can show which binary the daemon runs.
func TestListIncludesServerBuildInfo(t *testing.T) {
	oldCommit, oldDate := BuildCommit, BuildDate
	t.Cleanup(func() { BuildCommit, BuildDate = oldCommit, oldDate })
	BuildCommit, BuildDate = "abc1234", "2026-12-30T21:00:00Z"

	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	status, _, body := f.get("/api/sessions", nil)
	if status != 200 {
		t.Fatalf("list status=%d body=%s", status, body)
	}
	var list struct {
		Sessions []apiSession `json:"sessions"`
		Server   struct {
			Version string `json:"version"`
			Commit  string `json:"commit"`
			Date    string `json:"date"`
		} `json:"server"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("list json: %v body=%s", err, body)
	}
	if list.Server.Commit != "abc1234" || list.Server.Date != "2026-12-30T21:00:00Z" || list.Server.Version != Version+"+abc1234 built 2026-12-30T21:00:00Z" {
		t.Fatalf("server build info = %+v", list.Server)
	}
}

func TestSplitCreateCommand(t *testing.T) {
	home := "/home/tester"
	cases := []struct {
		in   string
		want []string
	}{
		{"muse", []string{"muse"}},
		{"muse --continue", []string{"muse", "--continue"}},
		{`codex "resume last"`, []string{"codex", "resume last"}},
		{`echo 'a b' c`, []string{"echo", "a b", "c"}},
		{`echo a\ b`, []string{"echo", "a b"}},
		{`echo "a\"b"`, []string{"echo", `a"b`}},
		{"~/bin/tool --x", []string{filepath.Join(home, "bin", "tool"), "--x"}},
		{"  muse   --continue  ", []string{"muse", "--continue"}},
		{"muse; rm -rf /", []string{"muse;", "rm", "-rf", "/"}},
	}
	for _, c := range cases {
		got, err := splitCreateCommand(c.in, home)
		if err != nil {
			t.Fatalf("split %q: %v", c.in, err)
		}
		if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
			t.Fatalf("split %q = %q, want %q", c.in, got, c.want)
		}
	}
	for _, bad := range []string{`muse "open`, `muse 'open`, `muse\`} {
		if _, err := splitCreateCommand(bad, home); !errors.Is(err, errInvalidCommand) {
			t.Fatalf("split %q err=%v, want errInvalidCommand", bad, err)
		}
	}
	t.Setenv("SHELL", "/bin/zsh")
	got, err := splitCreateCommand("", home)
	if err != nil || len(got) != 1 || got[0] != "/bin/zsh" {
		t.Fatalf("blank command = %v err=%v, want [/bin/zsh]", got, err)
	}
	t.Setenv("SHELL", "")
	got, err = splitCreateCommand("   ", home)
	if err != nil || len(got) != 1 || got[0] != "/bin/sh" {
		t.Fatalf("blank command (no SHELL) = %v err=%v, want [/bin/sh]", got, err)
	}
}

func TestResolveCreateCwd(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(home, "afile")
	if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	ok := map[string]string{
		"":                          home,
		"~":                         home,
		"~/proj":                    filepath.Join(home, "proj"),
		"proj":                      filepath.Join(home, "proj"),
		filepath.Join(home, "proj"): filepath.Join(home, "proj"),
	}
	for in, want := range ok {
		got, err := resolveCreateCwd(in, home)
		if err != nil || got != want {
			t.Fatalf("cwd %q = %q err=%v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"~/missing", "~someone/proj", filePath, "/no/such/dir/rc-test", "bad\x00dir"} {
		if _, err := resolveCreateCwd(bad, home); !errors.Is(err, errInvalidCwd) {
			t.Fatalf("cwd %q err=%v, want errInvalidCwd", bad, err)
		}
	}
}

// Real keeper path: web creation spawns, shares nothing itself,
// round-trips input, and stops cleanly; resolution errors map to
// the sentinel errors the HTTP layer turns into 400/409.
func TestKeeperBackendCreateSession(t *testing.T) {
	paths := testDaemonPaths(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b := &KeeperBackend{RunDir: paths.RunDir, RcBin: exe}
	t.Cleanup(b.Close)
	ctx := context.Background()
	cwd := t.TempDir()

	meta, err := b.CreateSession(ctx, CreateSessionOpts{Name: "webcat", Cwd: cwd, Command: "/bin/cat", Cols: 80, Rows: 12})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if meta.Name != "webcat" || meta.Cwd != cwd || meta.ID == "" {
		t.Fatalf("created meta = %+v", meta)
	}
	t.Cleanup(func() { _ = b.StopSession(ctx, meta.ID) })

	list, err := b.List(ctx)
	found := false
	for _, s := range list {
		if s.ID == meta.ID {
			found = true
		}
	}
	if err != nil || !found {
		t.Fatalf("List after create err=%v found=%v list=%+v", err, found, list)
	}
	if err := b.PasteText(ctx, meta.ID, "hello-created"); err != nil {
		t.Fatalf("PasteText: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		snap, err := b.Snapshot(ctx, meta.ID, 100, 16<<10)
		return err == nil && strings.Contains(snap.Text, "hello-created")
	}, "created session echoes input")

	// Error mapping cases (no spawns).
	if _, err := b.CreateSession(ctx, CreateSessionOpts{Name: "webcat", Cwd: cwd, Command: "/bin/cat"}); !errors.Is(err, errSessionNameTaken) {
		t.Fatalf("duplicate name err=%v, want errSessionNameTaken", err)
	}
	if _, err := b.CreateSession(ctx, CreateSessionOpts{Name: "bad name", Cwd: cwd, Command: "/bin/cat"}); !errors.Is(err, errInvalidSessionName) {
		t.Fatalf("invalid name err=%v, want errInvalidSessionName", err)
	}
	if _, err := b.CreateSession(ctx, CreateSessionOpts{Name: "x1", Cwd: filepath.Join(cwd, "missing"), Command: "/bin/cat"}); !errors.Is(err, errInvalidCwd) {
		t.Fatalf("missing cwd err=%v, want errInvalidCwd", err)
	}
	if _, err := b.CreateSession(ctx, CreateSessionOpts{Name: "x2", Cwd: cwd, Command: "definitely-missing-cmd-rc-create"}); !errors.Is(err, errCommandNotFound) {
		t.Fatalf("missing command err=%v, want errCommandNotFound", err)
	}
	if _, err := b.CreateSession(ctx, CreateSessionOpts{Name: "x3", Cwd: cwd, Command: `muse "open`}); !errors.Is(err, errInvalidCommand) {
		t.Fatalf("unterminated quote err=%v, want errInvalidCommand", err)
	}

	// Stop removes it from discovery.
	if err := b.StopSession(ctx, meta.ID); err != nil {
		t.Fatalf("StopSession: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		list, err := b.List(ctx)
		if err != nil {
			return false
		}
		for _, s := range list {
			if s.ID == meta.ID {
				return false
			}
		}
		return true
	}, "stopped session leaves List")
}
