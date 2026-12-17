package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var sessionNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$`)

func sanitizeSessionBase(base string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(base) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-_")
	if s == "" {
		s = "session"
	}
	if len(s) > 36 {
		s = s[:36]
	}
	return s
}

func (t *Tmux) SessionManaged(ctx context.Context, sessionID string) (bool, error) {
	if !sessionIDRe.MatchString(sessionID) {
		return false, errInvalidID
	}
	out, err := t.run(ctx, nil, "display-message", "-p", "-t", sessionID, "#{@rc_managed}")
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) == "1", nil
}

func (t *Tmux) MarkManaged(ctx context.Context, sessionID string) error {
	if !sessionIDRe.MatchString(sessionID) {
		return errInvalidID
	}
	_, err := t.run(ctx, nil, "set-option", "-t", sessionID, "@rc_managed", "1")
	return err
}

// CreateSessionWithEnv starts a detached tmux session running the rc __exec
// helper with an environment snapshot file. The command and its arguments are
// passed as explicit argv entries; no shell interpolation occurs.
func (t *Tmux) CreateSessionWithEnv(ctx context.Context, name, cwd, rcBin, envFile, command string, args []string) (SessionMeta, error) {
	if !sessionNameRe.MatchString(name) {
		return SessionMeta{}, errors.New("invalid session name")
	}
	if cwd == "" || !filepath.IsAbs(cwd) || hasControl(cwd) {
		return SessionMeta{}, errors.New("invalid working directory")
	}
	if !filepath.IsAbs(rcBin) || hasControl(rcBin) || !filepath.IsAbs(envFile) || hasControl(envFile) {
		return SessionMeta{}, errors.New("invalid exec path")
	}
	if !filepath.IsAbs(command) || hasControl(command) {
		return SessionMeta{}, errors.New("invalid command path")
	}
	for _, a := range args {
		if hasControl(a) {
			return SessionMeta{}, errors.New("invalid argument")
		}
	}
	tmuxArgs := []string{
		"new-session", "-d", "-s", name, "-c", cwd,
		"-P", "-F", "#{session_id}",
		rcBin, "__exec", envFile, command,
	}
	tmuxArgs = append(tmuxArgs, args...)
	out, err := t.run(ctx, nil, tmuxArgs...)
	if err != nil {
		return SessionMeta{}, err
	}
	id := strings.TrimSpace(string(out))
	if !sessionIDRe.MatchString(id) {
		return SessionMeta{}, errors.New("tmux: unexpected new session id")
	}
	cleanupCreated := func() {
		// Only remove the exact session id returned by our new-session call.
		cctx, cancel := context.WithTimeout(context.Background(), t.timeout())
		_, _ = t.run(cctx, nil, "kill-session", "-t", id)
		cancel()
	}
	if err := t.MarkManaged(ctx, id); err != nil {
		cleanupCreated()
		return SessionMeta{}, err
	}
	meta, err := t.SessionMeta(ctx, id)
	if err != nil {
		cleanupCreated()
		return SessionMeta{}, err
	}
	if meta.Name != name {
		cleanupCreated()
		return SessionMeta{}, errors.New("tmux: session metadata mismatch")
	}
	return meta, nil
}

func attachArgs(sessionID string, inTmux bool) []string {
	if inTmux {
		return []string{"switch-client", "-t", sessionID}
	}
	return []string{"attach-session", "-t", sessionID}
}

func (t *Tmux) envHas(name string) bool {
	env := t.Env
	if env == nil {
		env = os.Environ()
	}
	prefix := name + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return true
		}
	}
	return false
}

func (t *Tmux) AttachSession(sessionID string) error {
	if !sessionIDRe.MatchString(sessionID) {
		return errInvalidID
	}
	args := attachArgs(sessionID, t.envHas("TMUX"))
	if t.DebugLog != nil {
		t.DebugLog(redactDebugArgs(args))
	}
	cmd := exec.Command(t.Bin, args...)
	cmd.Env = t.Env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func encodeEnv(env []string) ([]byte, error) {
	var b strings.Builder
	for _, kv := range env {
		key, _, ok := strings.Cut(kv, "=")
		if !ok || key == "" || strings.ContainsRune(kv, 0) || hasControl(key) || strings.ContainsAny(key, "= \t\r\n") {
			continue
		}
		b.WriteString(kv)
		b.WriteByte(0)
	}
	return []byte(b.String()), nil
}

func decodeEnv(data []byte) ([]string, error) {
	if len(data) > 4<<20 {
		return nil, errors.New("environment snapshot too large")
	}
	parts := strings.Split(string(data), "\x00")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		key, _, ok := strings.Cut(p, "=")
		if !ok || key == "" || strings.ContainsAny(key, "= \t\r\n") || hasControl(key) {
			return nil, errors.New("invalid environment entry")
		}
		out = append(out, p)
	}
	return out, nil
}

func mergePaneEnv(fileEnv []string, lookup func(string) (string, bool)) []string {
	overrideKeys := []string{"TERM", "TMUX", "TMUX_PANE", "TMUX_TMPDIR"}
	overrides := make(map[string]string)
	for _, k := range overrideKeys {
		if v, ok := lookup(k); ok && v != "" {
			overrides[k] = v
		}
	}
	out := make([]string, 0, len(fileEnv)+len(overrides))
	for _, kv := range fileEnv {
		k, _, _ := strings.Cut(kv, "=")
		if _, ok := overrides[k]; ok {
			continue
		}
		out = append(out, kv)
	}
	for _, k := range overrideKeys {
		if v, ok := overrides[k]; ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func cleanupStaleEnvFiles(runDir string, maxAge time.Duration) {
	entries, err := os.ReadDir(runDir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "env-") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(runDir, e.Name()))
		}
	}
}

func startOrReuseSession(ctx context.Context, tm *Tmux, paths Paths, rcBin, nameOpt, cwd, command string, cmdArgs, env []string) (SessionMeta, bool, error) {
	if nameOpt != "" {
		if !sessionNameRe.MatchString(nameOpt) {
			return SessionMeta{}, false, errors.New("invalid --name: use letters, digits, '-' and '_' (max 48 chars)")
		}
	} else {
		nameOpt = "rc-" + sanitizeSessionBase(filepath.Base(command))
		if !sessionNameRe.MatchString(nameOpt) {
			return SessionMeta{}, false, errors.New("could not generate a valid session name; pass --name")
		}
	}
	if cwd == "" || !filepath.IsAbs(cwd) {
		return SessionMeta{}, false, errors.New("working directory must be absolute")
	}
	if !filepath.IsAbs(command) {
		return SessionMeta{}, false, errors.New("command must resolve to an absolute path")
	}
	if !filepath.IsAbs(rcBin) {
		return SessionMeta{}, false, errors.New("rc executable path must be absolute")
	}
	if existing, err := tm.ResolveSessionName(ctx, nameOpt); err == nil {
		managed, merr := tm.SessionManaged(ctx, existing.SessionID)
		if merr != nil {
			return SessionMeta{}, false, merr
		}
		if !managed {
			return SessionMeta{}, false, fmt.Errorf("tmux session %q already exists and is not managed by rc; use 'rc attach %s' or choose --name", nameOpt, nameOpt)
		}
		return existing, false, nil
	} else if !errors.Is(err, errNotFound) {
		return SessionMeta{}, false, err
	}
	if err := ensurePrivateDir(paths.RunDir); err != nil {
		return SessionMeta{}, false, err
	}
	cleanupStaleEnvFiles(paths.RunDir, time.Hour)
	envData, err := encodeEnv(env)
	if err != nil {
		return SessionMeta{}, false, err
	}
	tmp, err := os.CreateTemp(paths.RunDir, "env-*")
	if err != nil {
		return SessionMeta{}, false, err
	}
	envFile := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		_ = os.Remove(envFile)
		return SessionMeta{}, false, err
	}
	if _, err := tmp.Write(envData); err != nil {
		tmp.Close()
		_ = os.Remove(envFile)
		return SessionMeta{}, false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(envFile)
		return SessionMeta{}, false, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(envFile)
		return SessionMeta{}, false, err
	}
	meta, err := tm.CreateSessionWithEnv(ctx, nameOpt, cwd, rcBin, envFile, command, cmdArgs)
	if err != nil {
		_ = os.Remove(envFile)
		return SessionMeta{}, false, err
	}
	return meta, true, nil
}
