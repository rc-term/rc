package main

import (
	"bytes"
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

func (l *launchd) isLoaded() bool {
	_, err := l.run("launchctl", "print", l.target())
	return err == nil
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
		if !l.isLoaded() {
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
	if l.isLoaded() {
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
	if l.isLoaded() {
		return l.kickstart()
	}
	return l.bootstrap()
}

func (l *launchd) Stop() error {
	if err := l.requireDarwin(); err != nil {
		return err
	}
	if !l.isLoaded() {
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
	if l.isLoaded() {
		return l.kickstart()
	}
	return l.bootstrap()
}

func safeRemoveDataDir(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if abs == "/" || abs == "/tmp" || abs == "/var" || abs == "/Users" {
		return fmt.Errorf("refusing to remove unsafe data directory %s", abs)
	}
	home, _ := os.UserHomeDir()
	if home != "" && abs == home {
		return errors.New("refusing to remove home directory")
	}
	return os.RemoveAll(abs)
}

func (l *launchd) Uninstall(purge bool) error {
	if err := l.requireDarwin(); err != nil {
		return err
	}
	if l.isLoaded() {
		if err := l.bootout(); err != nil {
			return err
		}
	}
	if err := waitForDaemonGone(l.paths, 3*time.Second); err != nil {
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
		client, err := newAdminClient(paths)
		if err == nil {
			var st AdminStatus
			if err := client.do("GET", "/admin/status", nil, &st); err == nil {
				return &st, nil
			} else {
				lastErr = err
			}
		} else {
			lastErr = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = errors.New("timed out")
	}
	return nil, fmt.Errorf("daemon did not become ready: %w", lastErr)
}

func waitForDaemonGone(paths Paths, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(paths.Socket); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		client, err := newAdminClient(paths)
		if err != nil {
			// A socket path exists but is unsafe/not a socket: fail closed rather
			// than assuming the daemon is gone.
			return fmt.Errorf("unsafe socket while waiting for daemon exit: %w", err)
		}
		var st AdminStatus
		if err := client.do("GET", "/admin/status", nil, &st); err == nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		// Socket still exists but no daemon responds (stopping/crashed). Keep
		// waiting for the socket to disappear until the deadline.
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("daemon is still running or its socket still exists")
}
