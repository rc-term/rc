package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

type tmuxTestEnv struct {
	bin string
	dir string
	env []string
	tm  *Tmux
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

func newTmuxTestEnv(t *testing.T) *tmuxTestEnv {
	t.Helper()
	bin, err := exec.LookPath("tmux")
	if err != nil {
		t.Skip("tmux not installed")
	}
	dir, err := os.MkdirTemp("/tmp", "rc-tmp-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod tempdir: %v", err)
	}
	env := filterEnv(os.Environ(), "TMUX", "TMUX_PANE", "TMUX_TMPDIR")
	env = append(env, "TMUX_TMPDIR="+dir, "SHELL=/bin/sh", "TERM=xterm-256color")
	e := &tmuxTestEnv{bin: bin, dir: dir, env: env}
	e.tm = &Tmux{Bin: bin, Env: env, Timeout: 3 * time.Second}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, e.bin, "-f", "/dev/null", "kill-server")
		cmd.Env = e.env
		_ = cmd.Run()
		_ = os.RemoveAll(dir)
	})
	return e
}

func (e *tmuxTestEnv) raw(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	full := append([]string{"-f", "/dev/null"}, args...)
	cmd := exec.CommandContext(ctx, e.bin, full...)
	cmd.Env = e.env
	cmd.Dir = e.dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *tmuxTestEnv) mustRaw(t *testing.T, args ...string) string {
	t.Helper()
	out, err := e.raw(args...)
	if err != nil {
		t.Fatalf("tmux %v: %v: %s", args, err, out)
	}
	return out
}

func (e *tmuxTestEnv) startSession(t *testing.T, name string, width, height int, command ...string) string {
	t.Helper()
	args := []string{"new-session", "-d", "-s", name, "-x", strconv.Itoa(width), "-y", strconv.Itoa(height)}
	args = append(args, command...)
	e.mustRaw(t, args...)
	out := e.mustRaw(t, "list-sessions", "-F", "#{session_id}\t#{session_name}")
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		id, n, ok := strings.Cut(line, "\t")
		if ok && n == name {
			return id
		}
	}
	t.Fatalf("session %q not found after create: %s", name, out)
	return ""
}

func (e *tmuxTestEnv) sessionID(t *testing.T, name string) string {
	t.Helper()
	out := e.mustRaw(t, "list-sessions", "-F", "#{session_id}\t#{session_name}")
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		id, n, ok := strings.Cut(line, "\t")
		if ok && n == name {
			return id
		}
	}
	t.Fatalf("session %q not found", name)
	return ""
}

func (e *tmuxTestEnv) sendLiteral(t *testing.T, target, text string) {
	t.Helper()
	e.mustRaw(t, "send-keys", "-t", target, "-l", text)
}

func (e *tmuxTestEnv) sendKey(t *testing.T, target, key string) {
	t.Helper()
	e.mustRaw(t, "send-keys", "-t", target, key)
}

func (e *tmuxTestEnv) capture(t *testing.T, target string) string {
	t.Helper()
	return e.mustRaw(t, "capture-pane", "-p", "-t", target, "-S", "-500")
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

func waitCapture(t *testing.T, e *tmuxTestEnv, target, substring string) {
	t.Helper()
	waitFor(t, 3*time.Second, func() bool {
		return strings.Contains(e.capture(t, target), substring)
	}, "capture containing "+substring)
}

func newTestServer(t *testing.T, e *tmuxTestEnv, shares []string, mod func(*Config)) (*Server, *httptest.Server) {
	t.Helper()
	cfg := Config{
		Addr:       "127.0.0.1:0",
		Share:      shares,
		Poll:       80 * time.Millisecond,
		MaxLines:   200,
		MaxBytes:   64 << 10,
		MaxClients: 8,
		Tmux:       e.tm,
		Logger:     log.New(io.Discard, "", 0),
	}
	if mod != nil {
		mod(&cfg)
	}
	app, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(app)
	t.Cleanup(func() {
		app.Close()
		ts.Close()
	})
	return app, ts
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
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		t.Fatalf("new sse request: %v", err)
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
	st := &sseStream{events: make(chan sseEvent, 32), cancel: cancel, done: make(chan struct{})}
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
