package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestResolveSessionNameAndPID(t *testing.T) {
	if _, err := exec.Command("ps", "-o", "ppid=", "-p", strconv.Itoa(os.Getpid())).Output(); err != nil {
		t.Skip("ps process lookup unavailable in this environment")
	}
	e := newTmuxTestEnv(t)
	ctx := context.Background()
	sid := e.startSession(t, "weird name; x", 80, 12, "/bin/sleep", "30")
	meta, err := e.tm.ResolveSessionName(ctx, "weird name; x")
	if err != nil || meta.SessionID != sid || meta.Name != "weird name; x" {
		t.Fatalf("ResolveSessionName = %+v err=%v", meta, err)
	}
	if _, err := e.tm.ResolveSessionName(ctx, "missing"); !errors.Is(err, errNotFound) {
		t.Fatalf("missing name error = %v", err)
	}
	if _, err := e.tm.ResolveSessionName(ctx, "bad\nname"); !errors.Is(err, errNotFound) {
		t.Fatalf("control name error = %v", err)
	}

	// Resolve the pane process itself.
	out, err := e.raw("list-panes", "-a", "-F", "#{session_id}\t#{pane_pid}")
	if err != nil {
		t.Fatal(err)
	}
	var panePID int
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) == 2 && parts[0] == sid {
			panePID, _ = strconv.Atoi(parts[1])
		}
	}
	if panePID <= 0 {
		t.Fatalf("pane pid not found: %q", out)
	}
	byPID, err := e.tm.ResolveSessionPID(ctx, panePID)
	if err != nil || byPID.SessionID != sid {
		t.Fatalf("ResolveSessionPID(pane) = %+v err=%v", byPID, err)
	}
	if _, err := e.tm.ResolveSessionPID(ctx, 1); err == nil {
		t.Fatal("pid 1 should be rejected")
	}
	// A process not in the isolated tmux server is unresolved.
	if _, err := e.tm.ResolveSessionPID(ctx, os.Getpid()); !errors.Is(err, errNotFound) {
		t.Fatalf("own pid resolved unexpectedly: %v", err)
	}

	// Resolve a child process through process ancestry.
	childPIDFile := filepath.Join(e.dir, "child.pid")
	childSID := e.startSession(t, "child", 80, 12, "/bin/sh", "-c", `sleep 30 & echo $! > "$1"; wait`, "sh", childPIDFile)
	var childPID int
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(childPIDFile)
		if err != nil {
			return false
		}
		childPID, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		return childPID > 0
	}, "sleep child pid")
	resolved, err := e.tm.ResolveSessionPID(ctx, childPID)
	if err != nil || resolved.SessionID != childSID {
		t.Fatalf("ResolveSessionPID(child=%d) = %+v err=%v", childPID, resolved, err)
	}
}

func TestStartOrReuseSessionPreservesEnvCwdArgs(t *testing.T) {
	e := newTmuxTestEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cwd := filepath.Join(e.dir, "work dir")
	if err := os.Mkdir(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(e.dir, "run-out.txt")
	paths := Paths{DataDir: e.dir, RunDir: filepath.Join(e.dir, "run")}
	rcBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rcBin, _ = filepath.Abs(rcBin)
	env := []string{
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=" + e.dir,
		"TEST_RC_VAR=hello world",
		"OUT_FILE=" + outFile,
	}
	script := `printf '%s\n' "$PWD" "$TEST_RC_VAR" "$1" "$2" > "$OUT_FILE"; exec sleep 30`
	meta, created, err := startOrReuseSession(ctx, e.tm, paths, rcBin, "", cwd, "/bin/sh",
		[]string{"-c", script, "sh", "arg with space", "--flag"}, env)
	if err != nil || !created {
		t.Fatalf("startOrReuseSession created=%v err=%v", created, err)
	}
	if meta.Name != "rc-sh" || !sessionNameRe.MatchString(meta.Name) {
		t.Fatalf("unexpected session name %q", meta.Name)
	}
	managed, err := e.tm.SessionManaged(ctx, meta.SessionID)
	if err != nil || !managed {
		t.Fatalf("session not marked managed: %v %v", managed, err)
	}
	waitFor(t, 3*time.Second, func() bool {
		b, err := os.ReadFile(outFile)
		return err == nil && len(strings.Split(strings.TrimSpace(string(b)), "\n")) >= 4
	}, "run output file")
	b, _ := os.ReadFile(outFile)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	wantCwd, _ := filepath.EvalSymlinks(cwd)
	gotCwd, _ := filepath.EvalSymlinks(lines[0])
	if gotCwd != wantCwd {
		t.Fatalf("cwd not preserved: got %q want %q", lines[0], cwd)
	}
	if len(lines) != 4 || lines[1] != "hello world" || lines[2] != "arg with space" || lines[3] != "--flag" {
		t.Fatalf("env/args not preserved: %q", lines)
	}
	// Environment file must have been removed by __exec.
	entries, _ := os.ReadDir(paths.RunDir)
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "env-") {
			t.Fatalf("env snapshot leaked: %s", ent.Name())
		}
	}
	// Second invocation reuses the managed session.
	meta2, created2, err := startOrReuseSession(ctx, e.tm, paths, rcBin, "", cwd, "/bin/sh",
		[]string{"-c", `echo second >> "$OUT_FILE"; exec sleep 30`}, env)
	if err != nil || created2 || meta2.SessionID != meta.SessionID {
		t.Fatalf("reuse = %+v created=%v err=%v", meta2, created2, err)
	}
	time.Sleep(100 * time.Millisecond)
	b2, _ := os.ReadFile(outFile)
	if strings.Contains(string(b2), "second") {
		t.Fatal("reused session re-ran command unexpectedly")
	}

	// An unmanaged existing session is not silently reused.
	unmanaged := e.startSession(t, "taken", 80, 12, "/bin/cat")
	if _, _, err := startOrReuseSession(ctx, e.tm, paths, rcBin, "taken", cwd, "/bin/sh", []string{"-c", "true"}, env); err == nil || !strings.Contains(err.Error(), "not managed") {
		t.Fatalf("unmanaged conflict error = %v", err)
	}
	if _, err := e.tm.SessionMeta(ctx, unmanaged); err != nil {
		t.Fatal("unmanaged session was modified")
	}
}

func TestExecHelper(t *testing.T) {
	dir := shortTempDir(t)
	// Valid env file executes command, removes file and preserves env.
	envFile := filepath.Join(dir, "env-valid")
	if err := os.WriteFile(envFile, []byte("FOO=bar\x00BAZ=hello world\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "__exec", envFile, "/bin/sh", "-c", `printf '%s|%s' "$FOO" "$BAZ"`)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("__exec valid failed: %v: %s", err, out)
	}
	if string(out) != "bar|hello world" {
		t.Fatalf("__exec output = %q", out)
	}
	if _, err := os.Stat(envFile); !os.IsNotExist(err) {
		t.Fatal("env file not removed after exec")
	}
	// Unsafe permissions rejected.
	bad := filepath.Join(dir, "env-bad")
	if err := os.WriteFile(bad, []byte("A=b\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(os.Args[0], "__exec", bad, "/bin/sh", "-c", "true")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "unsafe environment file") {
		t.Fatalf("unsafe env file: err=%v out=%q", err, out)
	}
	// Environment file in a shared directory (0777 /tmp) is rejected.
	sharedFile, err := os.CreateTemp("/tmp", "env-shared-*")
	if err != nil {
		t.Fatal(err)
	}
	sharedPath := sharedFile.Name()
	sharedFile.Close()
	_ = os.Chmod(sharedPath, 0o600)
	defer os.Remove(sharedPath)
	cmd = exec.Command(os.Args[0], "__exec", sharedPath, "/bin/true")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "unsafe environment directory") {
		t.Fatalf("shared-dir env file: err=%v out=%q", err, out)
	}
	// Invalid path/name rejected.
	cmd = exec.Command(os.Args[0], "__exec", "/etc/passwd", "/bin/true")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "invalid environment file") {
		t.Fatalf("invalid path: err=%v out=%q", err, out)
	}
	// Bad env content rejected and file removed.
	corrupt := filepath.Join(dir, "env-corrupt")
	if err := os.WriteFile(corrupt, []byte("NOEQUALS\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(os.Args[0], "__exec", corrupt, "/bin/true")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "invalid environment entry") {
		t.Fatalf("corrupt env: err=%v out=%q", err, out)
	}
	// Missing command returns 127 after env file cleanup.
	missing := filepath.Join(dir, "env-missing")
	_ = os.WriteFile(missing, []byte("A=b\x00"), 0o600)
	cmd = exec.Command(os.Args[0], "__exec", missing, "/definitely/not/a/binary")
	if err := cmd.Run(); err == nil {
		t.Fatal("missing command unexpectedly succeeded")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("env file not removed on exec failure")
	}
}

func TestEncodeDecodeEnv(t *testing.T) {
	env := []string{"A=1", "B=two words", "BAD KEY=x", "NO_EQUALS", "C=line\nbreak"}
	data, err := encodeEnv(env)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeEnv(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 3 || decoded[0] != "A=1" || decoded[1] != "B=two words" || decoded[2] != "C=line\nbreak" {
		t.Fatalf("env roundtrip = %q", decoded)
	}
	merged := mergePaneEnv(decoded, func(k string) (string, bool) {
		if k == "TERM" {
			return "tmux-256color", true
		}
		return "", false
	})
	foundTerm := false
	for _, kv := range merged {
		if kv == "TERM=tmux-256color" {
			foundTerm = true
		}
	}
	if !foundTerm {
		t.Fatalf("pane TERM not merged: %q", merged)
	}
	if _, err := decodeEnv([]byte("NOEQUALS\x00")); err == nil {
		t.Fatal("bad env accepted")
	}
	if _, err := encodeEnv(nil); err != nil {
		t.Fatal(err)
	}
}

func TestAttachArgsNestedTmux(t *testing.T) {
	got := attachArgs("$3", false)
	if len(got) != 3 || got[0] != "attach-session" || got[2] != "$3" {
		t.Fatalf("attach args = %v", got)
	}
	got = attachArgs("$3", true)
	if len(got) != 3 || got[0] != "switch-client" || got[2] != "$3" {
		t.Fatalf("switch args = %v", got)
	}
	tm := &Tmux{Env: []string{"PATH=/bin", "TMUX=/tmp/sock,1,0"}}
	if !tm.envHas("TMUX") || tm.envHas("TMUX_PANE") {
		t.Fatalf("envHas mismatch")
	}
}

func TestCreateSessionWithEnvCleansCreatedSessionOnMetadataFailure(t *testing.T) {
	dir := shortTempDir(t)
	logFile := filepath.Join(dir, "tmux-calls.log")
	for _, tc := range []struct {
		name     string
		display  string
		failMark bool
		wantErr  string
	}{
		{"mark failure", "", true, ""},
		{"malformed metadata", "bad\n", false, "session metadata empty"},
		{"mismatched name", "%%0|80|24|0|123|456|other\n", false, "session metadata mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(logFile)
			script := filepath.Join(dir, "fake-tmux")
			markStatus := "0"
			if tc.failMark {
				markStatus = "1"
			}
			body := "#!/bin/sh\n" +
				"echo \"CALL:$*\" >> '" + logFile + "'\n" +
				"case \"$1\" in\n" +
				"new-session) printf '$42\\n' ;;\n" +
				"set-option) exit " + markStatus + " ;;\n" +
				"display-message) printf '" + tc.display + "' ;;\n" +
				"kill-session) exit 0 ;;\n" +
				"esac\n"
			if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
				t.Fatal(err)
			}
			tm := &Tmux{Bin: script, Timeout: time.Second}
			_, err := tm.CreateSessionWithEnv(context.Background(), "okname", dir, "/bin/true", filepath.Join(dir, "env-x"), "/bin/sh", nil)
			if err == nil {
				t.Fatal("expected metadata failure")
			}
			if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q; want substring %q", err.Error(), tc.wantErr)
			}
			calls, _ := os.ReadFile(logFile)
			if !strings.Contains(string(calls), "kill-session -t $42") {
				t.Fatalf("created session was not cleaned up: %q", calls)
			}
		})
	}
}

func TestAttachSessionExecutesSwitchClientInTmux(t *testing.T) {
	dir := shortTempDir(t)
	logFile := filepath.Join(dir, "attach.log")
	script := filepath.Join(dir, "fake-attach")
	body := "#!/bin/sh\necho \"$*|TMUX=${TMUX-unset}\" >> '" + logFile + "'\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	baseEnv := []string{"PATH=/usr/bin:/bin"}
	tm := &Tmux{Bin: script, Env: baseEnv}
	if err := tm.AttachSession("$2"); err != nil {
		t.Fatalf("AttachSession outside tmux: %v", err)
	}
	tm.Env = append(append([]string{}, baseEnv...), "TMUX=/tmp/sock,1,0")
	if err := tm.AttachSession("$2"); err != nil {
		t.Fatalf("AttachSession inside tmux: %v", err)
	}
	logged, _ := os.ReadFile(logFile)
	lines := strings.Split(strings.TrimSpace(string(logged)), "\n")
	if len(lines) != 2 || lines[0] != "attach-session -t $2|TMUX=unset" || lines[1] != "switch-client -t $2|TMUX=/tmp/sock,1,0" {
		t.Fatalf("unexpected attach invocations: %v", lines)
	}
}
