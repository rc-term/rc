package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestTailBuffer(t *testing.T) {
	tb := &tailBuffer{limit: 5}
	_, _ = tb.Write([]byte("abc"))
	if tb.truncated || tb.String() != "abc" {
		t.Fatalf("unexpected initial state: %q truncated=%v", tb.String(), tb.truncated)
	}
	_, _ = tb.Write([]byte("def"))
	if !tb.truncated || tb.String() != "bcdef" {
		t.Fatalf("tail mismatch: %q truncated=%v", tb.String(), tb.truncated)
	}
	tb2 := &tailBuffer{limit: 4}
	_, _ = tb2.Write([]byte("abcdefgh"))
	if !tb2.truncated || tb2.String() != "efgh" {
		t.Fatalf("large write tail mismatch: %q truncated=%v", tb2.String(), tb2.truncated)
	}
	tb3 := &tailBuffer{limit: 4}
	_, _ = tb3.Write([]byte("abc"))
	_, _ = tb3.Write([]byte("defg"))
	if !tb3.truncated || tb3.String() != "defg" {
		t.Fatalf("replacement write mismatch: %q truncated=%v", tb3.String(), tb3.truncated)
	}
	tb4 := &tailBuffer{limit: 1}
	_, _ = tb4.Write([]byte("é"))
	if !utf8.ValidString(tb4.String()) {
		t.Fatalf("tail not valid utf-8: %q", tb4.String())
	}
}

func TestTrimTailLines(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"a\nb\nc\n", 2, "b\nc\n"},
		{"a\nb\nc\n", 1, "c\n"},
		{"a\nb\nc\n", 10, "a\nb\nc\n"},
		{"a\nb\nc", 2, "b\nc"},
		{"\n\n\n", 2, "\n\n"},
	}
	for _, c := range cases {
		if got := trimTailLines(c.in, c.max); got != c.want {
			t.Errorf("trimTailLines(%q,%d)=%q want %q", c.in, c.max, got, c.want)
		}
	}
	got := trimTailLines("a\nb\nc\nd\n", 2)
	if n := strings.Count(got, "\n"); n != 2 {
		t.Errorf("expected 2 lines, got %d (%q)", n, got)
	}
}

func TestConfigValidation(t *testing.T) {
	base := DefaultConfig()
	bad := []func(*Config){
		func(c *Config) { c.Listen = "0.0.0.0:8787" },
		func(c *Config) { c.Listen = ":8787" },
		func(c *Config) { c.Listen = "localhost:8787" },
		func(c *Config) { c.Listen = "127.0.0.1:99999" },
		func(c *Config) { c.PollInterval = "10ms" },
		func(c *Config) { c.PollInterval = "2m" },
		func(c *Config) { c.MaxLines = -1 },
		func(c *Config) { c.MaxLines = maxCaptureLines + 1 },
		func(c *Config) { c.MaxBytes = 100 },
		func(c *Config) { c.MaxBytes = maxCaptureBytes + 1 },
		func(c *Config) { c.MaxClients = 0 + 1; c.MaxConnections = 0 },
		func(c *Config) { c.MaxClients = 100 },
		func(c *Config) { c.PublicURL = "https://example.com" },
		func(c *Config) { c.PublicURL = "http://example.com" },
		func(c *Config) { c.PublicURL = "https://user@example.com" },
		func(c *Config) { c.PublicURL = "ftp://127.0.0.1:8787" },
		func(c *Config) { c.TLSListen = "127.0.0.1:8788" },
		func(c *Config) { c.TLSCert = "/tmp/x"; c.TLSKey = "/tmp/y" },
		func(c *Config) { c.PublicHosts = []string{"rc.example.com"} },
	}
	for i, mutate := range bad {
		cfg := base
		mutate(&cfg)
		if err := ValidateConfig(cfg); err == nil {
			t.Errorf("case %d: expected config error for %+v", i, cfg)
		}
	}
	good := []string{"127.0.0.1:0", "127.0.0.1:8787", "[::1]:8787"}
	for _, addr := range good {
		if err := validateLoopbackListen(addr, "listen"); err != nil {
			t.Errorf("validateLoopbackAddr(%q): %v", addr, err)
		}
	}
	cfg := base
	cfg.PublicURL = "https://rc.example.com"
	cfg.PublicHosts = []string{"rc.example.com"}
	cfg.TLSListen = "127.0.0.1:8788"
	cfg.TLSCert = "/tmp/cert.pem"
	cfg.TLSKey = "/tmp/key.pem"
	cfg.RequirePoP = true
	if err := ValidateConfig(cfg); err != nil {
		t.Errorf("valid TLS config rejected: %v", err)
	}
	hosts := AllowedHosts(cfg)
	for _, h := range []string{"localhost", "127.0.0.1", "::1", "rc.example.com"} {
		if _, ok := hosts[h]; !ok {
			t.Errorf("allowed hosts missing %q", h)
		}
	}
}

func TestTmuxListMetaCapture(t *testing.T) {
	e := newTmuxTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	empty, err := e.tm.ListSessions(ctx)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty list = %v, %v", empty, err)
	}
	sid := e.startSession(t, "shared", 80, 12, "/bin/sh", "-c", `printf "hello\nworld\n"; exec sleep 30`)
	bpSID := e.startSession(t, "bp", 70, 10, "/bin/sh", "-c", `printf '\033[?2004h'; exec cat`)
	waitCapture(t, e, sid, "world")

	sessions, err := e.tm.ListSessions(ctx)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	found := false
	for _, s := range sessions {
		if s.ID == sid {
			found = true
			if s.Name != "shared" || s.Width != 80 || s.Height != 12 || s.Windows != 1 || s.Attached != 0 || s.Created <= 0 {
				t.Fatalf("unexpected session metadata: %+v", s)
			}
		}
	}
	if !found {
		t.Fatalf("shared session missing: %+v", sessions)
	}

	meta, err := e.tm.SessionMeta(ctx, sid)
	if err != nil {
		t.Fatalf("SessionMeta: %v", err)
	}
	if meta.Name != "shared" || meta.Width != 80 || meta.Height != 12 || !paneIDRe.MatchString(meta.PaneID) || meta.BracketedPaste || meta.Created <= 0 {
		t.Fatalf("unexpected meta: %+v", meta)
	}
	text, truncated, err := e.tm.Capture(ctx, meta.PaneID, 100, 4096)
	if err != nil || truncated || !strings.Contains(text, "hello") || !strings.Contains(text, "world") {
		t.Fatalf("capture=%q truncated=%v err=%v", text, truncated, err)
	}

	waitFor(t, 3*time.Second, func() bool {
		m, err := e.tm.SessionMeta(ctx, bpSID)
		return err == nil && m.BracketedPaste
	}, "bracketed paste flag")
	if _, err := e.tm.SessionMeta(ctx, "$99999"); !errors.Is(err, errNotFound) {
		t.Fatalf("missing session error = %v, want errNotFound", err)
	}
	if _, err := e.tm.SessionMeta(ctx, "$0;rm"); !errors.Is(err, errInvalidID) {
		t.Fatalf("invalid id error = %v", err)
	}
}

func TestTmuxCaptureBounds(t *testing.T) {
	e := newTmuxTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sid := e.startSession(t, "lines", 60, 12, "/bin/sh", "-c",
		`i=1; while [ $i -le 60 ]; do echo "line-$i"; i=$((i+1)); done; exec sleep 30`)
	waitCapture(t, e, sid, "line-60")
	meta, err := e.tm.SessionMeta(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	text, truncated, err := e.tm.Capture(ctx, meta.PaneID, 10, 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated {
		t.Fatal("expected line truncation flag")
	}
	if got := strings.Count(text, "\n"); got > 10 {
		t.Fatalf("capture exceeded maxLines: %d lines\n%s", got, text)
	}
	if !strings.Contains(text, "line-60") {
		t.Fatalf("latest line missing: %q", text)
	}
	if strings.Contains(text, "\nline-1\n") || strings.Contains(text, "\nline-2\n") {
		t.Fatalf("old lines should be trimmed: %q", text)
	}

	text2, truncated2, err := e.tm.Capture(ctx, meta.PaneID, 200, 80)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated2 || len(text2) > 80 {
		t.Fatalf("byte bound failed: len=%d truncated=%v", len(text2), truncated2)
	}
	if !strings.Contains(text2, "line-60") {
		t.Fatalf("tail-preserving capture lost latest output: %q", text2)
	}
}

func TestTmuxPasteKeysAndInjection(t *testing.T) {
	e := newTmuxTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Session with no bracketed paste: single-line literal paste into cat, no submit.
	fileA := filepath.Join(e.dir, "paste-a.txt")
	sidA := e.startSession(t, "paste-a", 80, 12, "/bin/sh", "-c", `cat > "$1"`, "sh", fileA)
	metaA, err := e.tm.SessionMeta(ctx, sidA)
	if err != nil {
		t.Fatal(err)
	}
	if metaA.BracketedPaste {
		t.Fatal("cat session unexpectedly reports bracketed paste")
	}
	pwned := filepath.Join(e.dir, "pwned")
	payload := "hello $(touch " + pwned + ") `id` ;\x03\x1b[31m"
	expectedA := strings.ReplaceAll(strings.ReplaceAll(payload, "\x03", "^C"), "\x1b", "^[")
	if err := e.tm.Paste(ctx, metaA.PaneID, payload); err != nil {
		t.Fatalf("Paste: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if b, err := os.ReadFile(fileA); err == nil && len(b) != 0 {
		t.Fatalf("cat wrote data before EOF/Enter; paste must not submit: %q", b)
	}
	e.sendKey(t, metaA.PaneID, "C-d")
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(fileA)
		return err == nil && string(b) == expectedA
	}, "literal paste file")
	if _, err := os.Stat(pwned); err == nil {
		t.Fatal("shell metacharacters in paste executed")
	}
	if out, _ := e.raw("list-buffers", "-F", "#{buffer_name}"); strings.Contains(out, "rc-") {
		t.Fatalf("tmux paste buffer not cleaned up: %q", out)
	}

	// Bracketed-paste session: LF preserved, bracket markers added, ESC sanitized.
	fileB := filepath.Join(e.dir, "paste-b.txt")
	sidB := e.startSession(t, "paste-b", 80, 12, "/bin/sh", "-c", `printf '\033[?2004h'; cat > "$1"`, "sh", fileB)
	waitFor(t, 3*time.Second, func() bool {
		m, err := e.tm.SessionMeta(ctx, sidB)
		return err == nil && m.BracketedPaste
	}, "bracketed paste enabled")
	metaB, err := e.tm.SessionMeta(ctx, sidB)
	if err != nil {
		t.Fatal(err)
	}
	payloadB := "line1\nline2\n$(touch " + pwned + ")\n\033[31mred\n"
	if err := e.tm.Paste(ctx, metaB.PaneID, payloadB); err != nil {
		t.Fatalf("bracketed Paste: %v", err)
	}
	e.sendKey(t, metaB.PaneID, "C-d")
	var gotB string
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(fileB)
		gotB = string(b)
		return err == nil && strings.Contains(gotB, "line2")
	}, "bracketed paste file")
	if !strings.Contains(gotB, "\x1b[200~line1\nline2\n") {
		t.Fatalf("missing bracketed paste start / LF preservation: %q", gotB)
	}
	if !strings.Contains(gotB, "\x1b[201~") {
		t.Fatalf("missing bracketed paste end: %q", gotB)
	}
	if !strings.Contains(gotB, "$(touch "+pwned+")") {
		t.Fatalf("literal shell text changed: %q", gotB)
	}
	if strings.Contains(gotB, "\x1b[31m") {
		t.Fatalf("ESC from paste was not sanitized: %q", gotB)
	}
	if _, err := os.Stat(pwned); err == nil {
		t.Fatal("shell metacharacters in multiline paste executed")
	}

	// Paste and Enter are separate operations.
	fileC := filepath.Join(e.dir, "paste-c.txt")
	sidC := e.startSession(t, "paste-c", 80, 12, "/bin/sh", "-c", `IFS= read -r x; printf "%s" "$x" > "$1"`, "sh", fileC)
	metaC, err := e.tm.SessionMeta(ctx, sidC)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.tm.Paste(ctx, metaC.PaneID, "hello world"); err != nil {
		t.Fatalf("Paste C: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := os.Stat(fileC); err == nil {
		t.Fatal("read completed before separate Enter")
	}
	if err := e.tm.SendKey(ctx, metaC.PaneID, "enter"); err != nil {
		t.Fatalf("SendKey enter: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(fileC)
		return err == nil && string(b) == "hello world"
	}, "Enter submission")

	// Ctrl+C is delivered as an interrupt key (sleep dies, opening session closes).
	sidD := e.startSession(t, "ctrlc", 80, 12, "/bin/sleep", "30")
	metaD, err := e.tm.SessionMeta(ctx, sidD)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.tm.SendKey(ctx, metaD.PaneID, "ctrl-c"); err != nil {
		t.Fatalf("SendKey ctrl-c: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		_, err := e.tm.SessionMeta(ctx, sidD)
		return errors.Is(err, errNotFound)
	}, "Ctrl+C interrupt")

	if err := e.tm.SendKey(ctx, metaC.PaneID, "bogus"); !errors.Is(err, errInvalidKey) {
		t.Fatalf("invalid key error = %v", err)
	}
	if err := e.tm.SendKey(ctx, "bad", "enter"); !errors.Is(err, errInvalidID) {
		t.Fatalf("invalid pane error = %v", err)
	}
	if err := e.tm.Paste(ctx, "bad", "x"); !errors.Is(err, errInvalidID) {
		t.Fatalf("invalid paste pane error = %v", err)
	}

	// Failed paste cleans up its uniquely named tmux buffer.
	e.startSession(t, "keeper", 80, 12, "/bin/cat")
	staleID := e.startSession(t, "stale", 80, 12, "/bin/cat")
	staleMeta, err := e.tm.SessionMeta(ctx, staleID)
	if err != nil {
		t.Fatal(err)
	}
	e.mustRaw(t, "kill-session", "-t", staleID)
	if err := e.tm.Paste(ctx, staleMeta.PaneID, "unused"); err == nil {
		t.Fatal("expected paste to dead pane to fail")
	}
	if out, _ := e.raw("list-buffers", "-F", "#{buffer_name}"); strings.Contains(out, "rc-") {
		t.Fatalf("failed paste left buffer behind: %q", out)
	}
}

func TestRedactDebugArgs(t *testing.T) {
	got := redactDebugArgs([]string{"new-session", "-d", "-e", "API_KEY=secret", "-s", "s", "/bin/rc", "__exec", "/tmp/env-file", "/bin/tool", "--token", "supersecret"})
	if strings.Contains(got, "secret") || strings.Contains(got, "supersecret") {
		t.Fatalf("debug args leaked values: %s", got)
	}
	if !strings.Contains(got, "API_KEY=***") || !strings.Contains(got, "<env-file>") || !strings.Contains(got, "***") {
		t.Fatalf("debug redaction missing markers: %s", got)
	}
	e := newTmuxTestEnv(t)
	var logged []string
	e.tm.DebugLog = func(s string) { logged = append(logged, s) }
	_ = e.startSession(t, "dbg", 80, 12, "/bin/cat")
	sid := e.sessionID(t, "dbg")
	if _, err := e.tm.SessionMeta(context.Background(), sid); err != nil {
		t.Fatal(err)
	}
	if len(logged) == 0 || !strings.Contains(strings.Join(logged, "\n"), "display-message") {
		t.Fatalf("debug log empty: %v", logged)
	}
}

func TestTmuxCopyModeGuard(t *testing.T) {
	e := newTmuxTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	paneModes := func(paneID string) (string, string) {
		out := e.mustRaw(t, "display-message", "-p", "-t", paneID, "#{pane_in_mode}\t#{selection_active}")
		inMode, sel, ok := strings.Cut(strings.TrimSuffix(out, "\n"), "\t")
		if !ok {
			t.Fatalf("pane mode = %q", out)
		}
		return inMode, sel
	}

	// Copy mode without a selection: paste exits the mode and is delivered.
	fileA := filepath.Join(e.dir, "guard-a.txt")
	sidA := e.startSession(t, "guard-a", 80, 12, "/bin/sh", "-c", `cat > "$1"`, "sh", fileA)
	metaA, err := e.tm.SessionMeta(ctx, sidA)
	if err != nil {
		t.Fatal(err)
	}
	e.mustRaw(t, "copy-mode", "-t", metaA.PaneID)
	if inMode, _ := paneModes(metaA.PaneID); inMode != "1" {
		t.Fatal("setup: not in copy mode")
	}
	if err := e.tm.Paste(ctx, metaA.PaneID, "guard-ok"); err != nil {
		t.Fatalf("Paste in copy mode: %v", err)
	}
	if inMode, _ := paneModes(metaA.PaneID); inMode != "0" {
		t.Fatal("paste did not exit copy mode")
	}
	e.sendKey(t, metaA.PaneID, "C-d")
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(fileA)
		return err == nil && string(b) == "guard-ok"
	}, "guard paste delivered")

	// Copy mode with an active selection: paste and keys are refused and
	// the selection (and mode) survive untouched.
	fileB := filepath.Join(e.dir, "guard-b.txt")
	sidB := e.startSession(t, "guard-b", 80, 12, "/bin/sh", "-c", `printf "alpha beta\n"; cat > "$1"`, "sh", fileB)
	metaB, err := e.tm.SessionMeta(ctx, sidB)
	if err != nil {
		t.Fatal(err)
	}
	e.mustRaw(t, "copy-mode", "-t", metaB.PaneID)
	e.mustRaw(t, "send-keys", "-t", metaB.PaneID, "-X", "begin-selection")
	e.mustRaw(t, "send-keys", "-t", metaB.PaneID, "-X", "next-word-end")
	if inMode, sel := paneModes(metaB.PaneID); inMode != "1" || sel != "1" {
		t.Fatalf("setup: mode=%s sel=%s", inMode, sel)
	}
	if err := e.tm.Paste(ctx, metaB.PaneID, "must-not-arrive"); !errors.Is(err, errCopyModeSelection) {
		t.Fatalf("Paste with selection err = %v", err)
	}
	if err := e.tm.SendKey(ctx, metaB.PaneID, "enter"); !errors.Is(err, errCopyModeSelection) {
		t.Fatalf("SendKey with selection err = %v", err)
	}
	if inMode, sel := paneModes(metaB.PaneID); inMode != "1" || sel != "1" {
		t.Fatalf("selection destroyed: mode=%s sel=%s", inMode, sel)
	}
	e.mustRaw(t, "copy-mode", "-t", metaB.PaneID, "-q")
	e.sendKey(t, metaB.PaneID, "C-d")
	time.Sleep(150 * time.Millisecond)
	if b, err := os.ReadFile(fileB); err == nil && len(b) != 0 {
		t.Fatalf("refused paste reached program: %q", b)
	}

	// SendKey in copy mode without a selection exits the mode and delivers.
	fileC := filepath.Join(e.dir, "guard-c.txt")
	sidC := e.startSession(t, "guard-c", 80, 12, "/bin/sh", "-c", `IFS= read -r x; printf "%s" "$x" > "$1"`, "sh", fileC)
	metaC, err := e.tm.SessionMeta(ctx, sidC)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.tm.Paste(ctx, metaC.PaneID, "key-ok"); err != nil {
		t.Fatal(err)
	}
	e.mustRaw(t, "copy-mode", "-t", metaC.PaneID)
	if err := e.tm.SendKey(ctx, metaC.PaneID, "enter"); err != nil {
		t.Fatalf("SendKey in copy mode: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(fileC)
		return err == nil && string(b) == "key-ok"
	}, "guard enter delivered")
}

func TestTmuxFormatsMinimalEnv(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "minimal", 80, 12, "/bin/cat")
	// Minimal environment like a launchd agent: no LANG/LC_*, no TERM, no
	// TMUX. Under the C locale tmux replaces tab characters in format
	// output with underscores, which must not corrupt parsing.
	tm := &Tmux{Bin: e.tm.Bin, Env: []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMUX_TMPDIR=" + e.dir,
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := tm.ListSessions(ctx)
	if err != nil {
		t.Fatalf("ListSessions minimal env: %v", err)
	}
	found := false
	for _, r := range raw {
		if r.ID == sid {
			found = true
			if r.CurrentCommand != "cat" {
				t.Fatalf("command = %q, want cat", r.CurrentCommand)
			}
		}
	}
	if !found {
		t.Fatal("session not listed")
	}
	meta, err := tm.SessionMeta(ctx, sid)
	if err != nil || meta.Name != "minimal" {
		t.Fatalf("SessionMeta: %+v err=%v", meta, err)
	}
	byName, err := tm.ResolveSessionName(ctx, "minimal")
	if err != nil || byName.SessionID != sid {
		t.Fatalf("ResolveSessionName: %+v err=%v", byName, err)
	}
}
