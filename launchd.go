package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func plistPathEnv(tmuxBin string) string {
	parts := []string{}
	if tmuxBin != "" {
		parts = append(parts, filepath.Dir(tmuxBin))
	}
	parts = append(parts, "/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin")
	seen := map[string]bool{}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || !filepath.IsAbs(p) || hasControl(p) || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return strings.Join(out, ":")
}

func renderPlist(paths Paths, binPath, logPath, home, pathEnv string) ([]byte, error) {
	for name, v := range map[string]string{"bin": binPath, "log": logPath, "home": home, "path": pathEnv, "label": paths.Label} {
		if v == "" || hasControl(v) {
			return nil, fmt.Errorf("invalid plist value for %s", name)
		}
	}
	tmpl := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + xmlEscape(paths.Label) + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + xmlEscape(binPath) + `</string>
		<string>daemon</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>Umask</key>
	<integer>63</integer>
	<key>WorkingDirectory</key>
	<string>` + xmlEscape(home) + `</string>
	<key>StandardOutPath</key>
	<string>` + xmlEscape(logPath) + `</string>
	<key>StandardErrorPath</key>
	<string>` + xmlEscape(logPath) + `</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>` + xmlEscape(pathEnv) + `</string>
	</dict>
</dict>
</plist>
`
	return []byte(tmpl), nil
}

func copyBinaryAtomic(src, dst string) error {
	srcAbs, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if si, err := os.Stat(srcAbs); err != nil {
		return fmt.Errorf("locate current executable: %w", err)
	} else if si.IsDir() {
		return errors.New("current executable is a directory")
	}
	if di, err := os.Stat(dst); err == nil {
		if si, err := os.Stat(srcAbs); err == nil && os.SameFile(si, di) {
			return nil
		}
	}
	in, err := os.Open(srcAbs)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".rc-install-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, dst)
}

type commandRunner func(name string, args ...string) (string, error)

type launchd struct {
	paths    Paths
	uid      int
	goos     string
	run      commandRunner
	lookPath func(string) (string, error)
	execPath func() (string, error)
	homeDir  func() (string, error)
}

func defaultLaunchd(paths Paths) *launchd {
	return &launchd{
		paths: paths,
		uid:   os.Getuid(),
		goos:  runtime.GOOS,
		run: func(name string, args ...string) (string, error) {
			cmd := exec.Command(name, args...)
			out, err := cmd.CombinedOutput()
			return string(out), err
		},
		lookPath: exec.LookPath,
		execPath: os.Executable,
		homeDir:  os.UserHomeDir,
	}
}

func (l *launchd) requireDarwin() error {
	if l.goos != "darwin" {
		return errors.New("launchd installation is supported on macOS only (Linux systemd support is planned)")
	}
	return nil
}

func (l *launchd) target() string {
	return fmt.Sprintf("gui/%d/%s", l.uid, l.paths.Label)
}

func (l *launchd) domain() string {
	return fmt.Sprintf("gui/%d", l.uid)
}

// loadState probes launchd without conflating operational errors with absence.
func (l *launchd) loadState() (bool, error) {
	out, err := l.run("launchctl", "print", l.target())
	if err == nil {
		return true, nil
	}
	low := strings.ToLower(out)
	for _, marker := range []string{
		"could not find service",
		"could not find specified service",
		"service not found",
		"no such process",
	} {
		if strings.Contains(low, marker) {
			return false, nil
		}
	}
	return false, fmt.Errorf("launchctl print failed: %w: %s", err, sanitizeLogLine(out))
}

func (l *launchd) bootstrap() error {
	out, err := l.run("launchctl", "bootstrap", l.domain(), l.paths.Plist)
	if err != nil {
		return fmt.Errorf("launchctl bootstrap failed: %w: %s", err, sanitizeLogLine(out))
	}
	return nil
}

func (l *launchd) bootout() error {
	out, err := l.run("launchctl", "bootout", l.target())
	if err != nil {
		return fmt.Errorf("launchctl bootout failed: %w: %s", err, sanitizeLogLine(out))
	}
	for i := 0; i < 10; i++ {
		loaded, err := l.loadState()
		if err != nil {
			return err
		}
		if !loaded {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("launchd job is still loaded after bootout")
}

func (l *launchd) kickstart() error {
	out, err := l.run("launchctl", "kickstart", "-k", l.target())
	if err != nil {
		return fmt.Errorf("launchctl kickstart failed: %w: %s", err, sanitizeLogLine(out))
	}
	return nil
}

func (l *launchd) Install() error {
	if err := l.requireDarwin(); err != nil {
		return err
	}
	tmuxBin, err := l.lookPath("tmux")
	if err != nil {
		return errors.New("tmux not found in PATH; install tmux first (e.g. brew install tmux) and retry")
	}
	if err := ensurePrivateDir(l.paths.DataDir); err != nil {
		return err
	}
	if _, err := loadOrCreateConfig(l.paths.Config); err != nil {
		return err
	}
	if err := os.MkdirAll(l.paths.BinDir, 0o755); err != nil {
		return fmt.Errorf("create bin directory: %w", err)
	}
	src, err := l.execPath()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	if err := copyBinaryAtomic(src, l.paths.Bin); err != nil {
		return fmt.Errorf("install binary: %w", err)
	}
	if err := os.MkdirAll(l.paths.LaunchAgentDir, 0o755); err != nil {
		return fmt.Errorf("create LaunchAgents directory: %w", err)
	}
	home, err := l.homeDir()
	if err != nil || home == "" {
		home = "/"
	}
	plist, err := renderPlist(l.paths, l.paths.Bin, l.paths.Log, home, plistPathEnv(tmuxBin))
	if err != nil {
		return err
	}
	if err := writeFileAtomic(l.paths.Plist, plist, 0o644); err != nil {
		return fmt.Errorf("write LaunchAgent: %w", err)
	}
	// Idempotent restart: stop old job if present, then bootstrap the updated plist.
	loaded, err := l.loadState()
	if err != nil {
		return err
	}
	if loaded {
		if err := l.bootout(); err != nil {
			return err
		}
	}
	return l.bootstrap()
}

func (l *launchd) Start() error {
	if err := l.requireDarwin(); err != nil {
		return err
	}
	if _, err := os.Stat(l.paths.Plist); err != nil {
		return errors.New("rc is not installed; run: rc install")
	}
	loaded, err := l.loadState()
	if err != nil {
		return err
	}
	if loaded {
		return l.kickstart()
	}
	return l.bootstrap()
}

func (l *launchd) Stop() error {
	if err := l.requireDarwin(); err != nil {
		return err
	}
	loaded, err := l.loadState()
	if err != nil {
		return err
	}
	if !loaded {
		return nil
	}
	return l.bootout()
}

func (l *launchd) Restart() error {
	if err := l.requireDarwin(); err != nil {
		return err
	}
	if _, err := os.Stat(l.paths.Plist); err != nil {
		return errors.New("rc is not installed; run: rc install")
	}
	loaded, err := l.loadState()
	if err != nil {
		return err
	}
	if loaded {
		return l.kickstart()
	}
	return l.bootstrap()
}

func canonicalExistingPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	p := filepath.Clean(abs)
	var suffix []string
	for {
		resolved, err := filepath.EvalSymlinks(p)
		if err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, suffix[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", err
		}
		suffix = append(suffix, filepath.Base(p))
		p = parent
	}
}

func isPathAncestor(parent, child string) bool {
	if parent == child {
		return true
	}
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func validatePurgePath(path string) (string, error) {
	cleanPath := filepath.Clean(path)
	// Refuse a symlinked data directory itself; parent symlinks such as
	// /tmp -> /private/tmp are resolved before checking. Clean first so a
	// trailing slash or "/." cannot bypass the Lstat symlink check.
	if info, err := os.Lstat(cleanPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("refusing to purge a symlinked data directory")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	resolved, err := canonicalExistingPath(cleanPath)
	if err != nil {
		return "", fmt.Errorf("canonicalize data directory: %w", err)
	}
	if resolved == string(os.PathSeparator) {
		return "", fmt.Errorf("refusing to remove unsafe data directory %s", resolved)
	}
	systemRoots := []string{
		"/", "/tmp", "/var", "/etc", "/private", "/private/tmp", "/private/var",
		"/private/etc", "/Users", "/System", "/Library", "/Applications",
		"/bin", "/sbin", "/usr", "/opt", "/dev", "/home",
	}
	for _, root := range systemRoots {
		if resolved == root {
			return "", fmt.Errorf("refusing to remove unsafe data directory %s", resolved)
		}
	}
	base := filepath.Base(resolved)
	if base != ".rc" && !strings.HasPrefix(base, "rc-") && !strings.HasPrefix(base, ".rc-") {
		return "", fmt.Errorf("refusing to purge unapproved data directory name %q", base)
	}
	canonicalHome := ""
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if ch, err := canonicalExistingPath(home); err == nil {
			canonicalHome = ch
			if resolved == canonicalHome || isPathAncestor(resolved, canonicalHome) {
				return "", fmt.Errorf("refusing to remove home or an ancestor of home: %s", resolved)
			}
		}
	}
	if cwd, err := os.Getwd(); err == nil {
		if canonicalCwd, err := canonicalExistingPath(cwd); err == nil {
			if resolved == canonicalCwd || isPathAncestor(resolved, canonicalCwd) {
				return "", fmt.Errorf("refusing to remove current working directory or an ancestor: %s", resolved)
			}
		}
	}
	// Purge is limited to the default per-user rc directory (or a direct
	// dedicated rc-* child of home) and disposable rc-* leaves under temp roots.
	approved := false
	if canonicalHome != "" {
		if resolved == filepath.Join(canonicalHome, ".rc") {
			approved = true
		} else if filepath.Dir(resolved) == canonicalHome &&
			(base == ".rc" || strings.HasPrefix(base, "rc-") || strings.HasPrefix(base, ".rc-")) {
			approved = true
		}
	}
	tempCandidates := []string{os.TempDir(), "/private/tmp", "/private/var/tmp", "/tmp", "/var/tmp"}
	for _, root := range tempCandidates {
		if root == "" {
			continue
		}
		canonicalRoot, err := canonicalExistingPath(root)
		if err != nil {
			continue
		}
		if isPathAncestor(canonicalRoot, resolved) {
			approved = true
			break
		}
	}
	if !approved {
		return "", fmt.Errorf("refusing to purge unapproved data directory %s", resolved)
	}
	if info, err := os.Lstat(resolved); err == nil {
		if !info.IsDir() {
			return "", fmt.Errorf("refusing to purge non-directory %s", resolved)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return resolved, nil
}

func safeRemoveDataDir(path string) error {
	resolved, err := validatePurgePath(path)
	if err != nil {
		return err
	}
	return os.RemoveAll(resolved)
}

func (l *launchd) Uninstall(purge bool) error {
	if err := l.requireDarwin(); err != nil {
		return err
	}
	if purge {
		if _, err := validatePurgePath(l.paths.DataDir); err != nil {
			return fmt.Errorf("refusing uninstall --purge: %w", err)
		}
	}
	loaded, err := l.loadState()
	if err != nil {
		return err
	}
	if loaded {
		if err := l.bootout(); err != nil {
			return err
		}
	}
	if err := waitForDaemonGone(l.paths, 6*time.Second); err != nil {
		return fmt.Errorf("daemon is still running; refusing to uninstall: %w", err)
	}
	if err := os.Remove(l.paths.Plist); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove LaunchAgent: %w", err)
	}
	if err := os.Remove(l.paths.Bin); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove installed binary: %w", err)
	}
	if purge {
		if err := safeRemoveDataDir(l.paths.DataDir); err != nil {
			return fmt.Errorf("remove data directory: %w", err)
		}
	}
	return nil
}

func waitForDaemon(paths Paths, timeout time.Duration) (*AdminStatus, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		client, err := newAdminClient(paths)
		if err == nil {
			var st AdminStatus
			ctx, cancel := context.WithTimeout(context.Background(), remaining)
			err = client.doContext(ctx, "GET", "/admin/status", nil, &st)
			cancel()
			if err == nil {
				return &st, nil
			}
			lastErr = err
		} else {
			lastErr = err
		}
		sleep := time.Until(deadline)
		if sleep > 100*time.Millisecond {
			sleep = 100 * time.Millisecond
		}
		if sleep > 0 {
			time.Sleep(sleep)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("timed out")
	}
	return nil, fmt.Errorf("daemon did not become ready: %w", lastErr)
}

func waitForDaemonGone(paths Paths, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return errors.New("daemon is still running or its socket still exists")
		}
		held, err := daemonLockHeld(paths.DataDir)
		if err != nil {
			return fmt.Errorf("cannot determine daemon state: %w", err)
		}
		if !held {
			// No live daemon owns the flock; a leftover socket is stale. Validate
			// socket type/permissions fail-closed before declaring it gone.
			if info, err := os.Lstat(paths.Socket); err == nil {
				if info.Mode()&os.ModeSocket == 0 {
					return errors.New("unsafe socket path while waiting for daemon exit")
				}
				if info.Mode().Perm()&0o077 != 0 {
					return fmt.Errorf("unsafe socket permissions %o while waiting for daemon exit", info.Mode().Perm())
				}
				if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
					return errors.New("unsafe socket owner while waiting for daemon exit")
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		sleep := remaining
		if sleep > 100*time.Millisecond {
			sleep = 100 * time.Millisecond
		}
		time.Sleep(sleep)
	}
}
