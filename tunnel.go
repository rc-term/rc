package main

// Managed Cloudflare Tunnel lifecycle: when tunnel_mode=managed,
// the daemon owns exactly one cloudflared child process. It is
// started by expose-on (config validated, readiness probed on
// the loopback E2EE listener, rollback on failure), serialized
// through tunnelOpMu so off/on transitions can never overlap two
// children, and stopped by expose-off/TTL expiry/unexpected exit/
// daemon stop. Only the exact pid + start token recorded at
// spawn is ever signalled (via the os.Process handle); a
// verified orphan from a SIGKILLed daemon is reaped at the next
// daemon start (after the daemon lock is held).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	tunnelReadyTimeout = 8 * time.Second
	tunnelStopGrace    = 5 * time.Second
	tunnelProbeEvery   = 250 * time.Millisecond
)

type tunnelState struct {
	PID       int    `json:"pid"`
	Token     int64  `json:"token"`
	Bin       string `json:"bin"`
	Config    string `json:"config"`
	StartedAt int64  `json:"started_at"`
}

type managedTunnel struct {
	cmd   *exec.Cmd
	pid   int
	token int64
	done  chan struct{} // closed after Wait reaps the process
	gen   uint64        // last exposure generation that (re)started it
}

func (mt *managedTunnel) alive() bool {
	select {
	case <-mt.done:
		return false
	default:
		return true
	}
}

func (d *Daemon) tunnelStatePath() string {
	return filepath.Join(d.paths.DataDir, "tunnel.json")
}

// checkExecutableFile verifies path is a regular executable file.
func checkExecutableFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("not an executable file")
	}
	return nil
}

// validateTunnelConfigFile gates managed tunnel startup (and
// doctor): the cloudflared.yml must be a private regular file
// owned by this user whose ingress forwards only to rc's
// loopback E2EE listener (plus the 404 catch-all), with an entry
// for the configured public hostname. This is what makes
// "rc on reports ENABLED" authoritative: a misdirected or
// world-writable config is refused before cloudflared starts.
func validateTunnelConfigFile(path string, cfg Config) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("tunnel_config %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("tunnel_config %q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("tunnel_config %q must be a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("tunnel_config %q has permissions %o; require 0600", path, info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("tunnel_config %q is not owned by the current user", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("tunnel_config %q: %w", path, err)
	}
	wantService := "http://" + cfg.E2EEListen
	wantHost := ""
	if u, perr := parsePublicURL(cfg.PublicURL); perr == nil {
		wantHost = hostFromURL(u)
	}
	hostOK, catchAll, sawService := false, false, false
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		t = strings.TrimPrefix(t, "- ")
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		key, val, found := strings.Cut(t, ":")
		if !found {
			continue
		}
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		switch strings.TrimSpace(key) {
		case "service":
			sawService = true
			switch val {
			case wantService:
			case "http_status:404":
				catchAll = true
			default:
				return fmt.Errorf("tunnel_config %q forwards to unexpected service %q; managed mode allows only %s (plus the 404 catch-all)", path, val, wantService)
			}
		case "hostname":
			if val == wantHost || (strings.HasPrefix(val, "*.") && wantHost != "" && strings.HasSuffix(wantHost, val[1:])) {
				hostOK = true
			}
		}
	}
	if wantHost != "" && !hostOK {
		return fmt.Errorf("tunnel_config %q has no ingress hostname for %s", path, wantHost)
	}
	if !sawService {
		return fmt.Errorf("tunnel_config %q has no ingress service rules", path)
	}
	if !catchAll {
		return fmt.Errorf("tunnel_config %q is missing the http_status:404 catch-all ingress rule", path)
	}
	return nil
}

// startTunnelLocked spawns the managed cloudflared child. Caller
// holds d.mu (and tunnelOpMu). The config is validated first;
// the state file is written before returning so a daemon SIGKILL
// leaves a verifiable orphan record.
func (d *Daemon) startTunnelLocked(gen uint64) (*managedTunnel, error) {
	bin, err := resolveCloudflaredBin(d.cfg.CloudflaredPath)
	if err != nil {
		return nil, err
	}
	if err := validateTunnelConfigFile(d.cfg.TunnelConfig, d.cfg); err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, "tunnel", "--config", d.cfg.TunnelConfig, "run")
	newWriter := func() *logLineWriter {
		return &logLineWriter{logf: func(line string) {
			d.logger.Printf("cloudflared: %s", line)
		}}
	}
	stdoutW, stderrW := newWriter(), newWriter()
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	cmd.Stdin = nil
	// Bound Wait() if a grandchild inherits the output pipes and
	// keeps them open after cloudflared itself exits.
	cmd.WaitDelay = time.Second
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start cloudflared: %w", err)
	}
	mt := &managedTunnel{
		cmd:   cmd,
		pid:   cmd.Process.Pid,
		token: pidStartToken(cmd.Process.Pid),
		done:  make(chan struct{}),
		gen:   gen,
	}
	go func() {
		_ = cmd.Wait()
		stdoutW.Flush()
		stderrW.Flush()
		close(mt.done)
	}()
	d.tunnel = mt
	if err := d.writeTunnelState(mt, bin); err != nil {
		d.logger.Printf("tunnel: cannot persist tunnel state: %v", err)
	}
	go d.watchTunnel(mt)
	d.logger.Printf("managed tunnel started (cloudflared pid %d)", mt.pid)
	return mt, nil
}

func (d *Daemon) writeTunnelState(mt *managedTunnel, bin string) error {
	st := tunnelState{
		PID:       mt.pid,
		Token:     mt.token,
		Bin:       bin,
		Config:    d.cfg.TunnelConfig,
		StartedAt: time.Now().UnixMilli(),
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := ensurePrivateDir(d.paths.DataDir); err != nil {
		return err
	}
	return writeFileAtomic(d.tunnelStatePath(), append(b, '\n'), 0o600)
}

// clearTunnelState removes the state file only when it still
// records pid+token (a newer tunnel's record is never deleted).
// Callers serialize transitions through tunnelOpMu; the watcher
// path is covered by the pid+token match.
func (d *Daemon) clearTunnelState(pid int, token int64) {
	b, err := os.ReadFile(d.tunnelStatePath())
	if err != nil {
		return
	}
	var st tunnelState
	if err := json.Unmarshal(b, &st); err == nil && st.PID == pid && st.Token == token {
		_ = os.Remove(d.tunnelStatePath())
	}
}

// takeTunnelLocked detaches the current tunnel record; caller
// holds d.mu and must stop the process after unlocking.
func (d *Daemon) takeTunnelLocked() *managedTunnel {
	mt := d.tunnel
	d.tunnel = nil
	return mt
}

// watchTunnel disables exposure when the managed tunnel dies on
// its own (network collapse, crash): the gate flip closes the
// listener socket and every tracked connection fail-closed.
// Intentional stops clear d.tunnel first (identity check), and
// devices/shares are deliberately preserved — matching
// setExposure(false)/TTL semantics — so a transient tunnel crash
// never destroys the owner's pairing.
func (d *Daemon) watchTunnel(mt *managedTunnel) {
	<-mt.done
	d.mu.Lock()
	if d.tunnel != mt {
		d.mu.Unlock()
		return
	}
	d.tunnel = nil
	d.setExposureLocked(false, 0, false)
	d.mu.Unlock()
	d.clearTunnelState(mt.pid, mt.token)
	d.logger.Printf("managed tunnel exited unexpectedly; remote exposure disabled (devices and shares preserved)")
}

// waitTunnelReady polls until the tunnel is usable: the process
// stays alive through a short grace and the loopback E2EE
// listener answers a manifest probe carrying the public Host
// header. The public-URL probe is diagnostic only (hairpin NAT)
// and runs in the background. Readiness is re-verified under
// d.mu against the caller's generation before reporting success.
func (d *Daemon) waitTunnelReady(mt *managedTunnel, gen uint64) error {
	deadline := time.Now().Add(tunnelReadyTimeout)
	started := time.Now()
	for {
		if d.ctx != nil {
			select {
			case <-d.ctx.Done():
				return fmt.Errorf("daemon shutting down during tunnel startup")
			default:
			}
		}
		if !mt.alive() {
			return fmt.Errorf("cloudflared exited during startup (see daemon log)")
		}
		if time.Since(started) >= time.Second && d.probeLocalE2EE() {
			go d.probePublicURLAsync()
			d.mu.Lock()
			ok := d.exposeGen == gen && d.tunnel == mt && mt.alive() && !(d.ctx != nil && d.ctx.Err() != nil)
			d.mu.Unlock()
			if !ok {
				return fmt.Errorf("exposure superseded during tunnel startup")
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("tunnel did not become ready within %s (local E2EE listener at %s not answering)", tunnelReadyTimeout, d.cfg.E2EEListen)
		}
		time.Sleep(tunnelProbeEvery)
	}
}

// probeLocalE2EE GETs the signed manifest from the loopback E2EE
// listener with the configured public Host.
func (d *Daemon) probeLocalE2EE() bool {
	if d.cfg.E2EEListen == "" {
		return false
	}
	u, err := parsePublicURL(d.cfg.PublicURL)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+d.cfg.E2EEListen+"/bundle/manifest.json", nil)
	if err != nil {
		return false
	}
	req.Host = hostFromURL(u)
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}()
	return resp.StatusCode == http.StatusOK
}

// probePublicURLAsync is diagnostics-only: it logs whether the
// public URL (through the Cloudflare edge) serves the current
// signed manifest. Its failure never changes exposure state.
func (d *Daemon) probePublicURLAsync() {
	if d.cfg.PublicURL == "" {
		return
	}
	url := strings.TrimRight(d.cfg.PublicURL, "/") + "/bundle/manifest.json"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return
	}
	client := &http.Client{
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		d.logger.Printf("tunnel: public URL probe inconclusive (%v); local listener is ready", err)
		return
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		d.logger.Printf("tunnel: public URL probe status %d; local listener is ready", resp.StatusCode)
		return
	}
	if d.publisher != nil {
		var man struct {
			SHA256 string `json:"sha256"`
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err := json.Unmarshal(body, &man); err == nil && man.SHA256 != "" && man.SHA256 != d.publisher.appSHA256Hex() {
			d.logger.Printf("tunnel: WARNING public URL serves a different bundle hash than this Mac publishes")
			return
		}
	}
	d.logger.Printf("tunnel: public URL probe OK")
}

// stopTunnel terminates exactly the recorded process after
// verifying its start token, signalling through the os.Process
// handle (synchronized with cmd.Wait). grace bounds the
// SIGTERM→SIGKILL escalation. Safe without d.mu held; callers
// serialize transitions through tunnelOpMu.
func (d *Daemon) stopTunnel(mt *managedTunnel, grace time.Duration) {
	if mt == nil {
		return
	}
	if !mt.alive() {
		d.clearTunnelState(mt.pid, mt.token)
		return
	}
	if mt.token == 0 || pidStartToken(mt.pid) != mt.token {
		d.logger.Printf("tunnel: pid %d identity changed; not signalling", mt.pid)
		d.clearTunnelState(mt.pid, mt.token)
		return
	}
	if mt.cmd != nil && mt.cmd.Process != nil {
		_ = mt.cmd.Process.Signal(syscall.SIGTERM)
	} else {
		_ = syscall.Kill(mt.pid, syscall.SIGTERM)
	}
	select {
	case <-mt.done:
	case <-time.After(grace):
		if pidStartToken(mt.pid) == mt.token {
			if mt.cmd != nil && mt.cmd.Process != nil {
				_ = mt.cmd.Process.Signal(syscall.SIGKILL)
			} else {
				_ = syscall.Kill(mt.pid, syscall.SIGKILL)
			}
			select {
			case <-mt.done:
			case <-time.After(2 * time.Second):
			}
		}
	}
	d.clearTunnelState(mt.pid, mt.token)
	d.logger.Printf("managed tunnel stopped (pid %d)", mt.pid)
}

// tunnelRunning reports whether a managed tunnel child is alive.
func (d *Daemon) tunnelRunning() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tunnel != nil && d.tunnel.alive()
}

// pidExecutablePath returns the executable path of pid (best
// effort, per-OS), used only for orphan identity confirmation.
func pidExecutablePath(pid int) (string, error) {
	switch runtime.GOOS {
	case "linux":
		return os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	case "darwin":
		// comm is truncated/interpreter-based for scripts; the
		// command column carries the real argv. For a script the
		// identity is argv[1] (the script path).
		out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "command=").Output()
		if err != nil {
			return "", err
		}
		fields := strings.Fields(strings.TrimSpace(string(out)))
		if len(fields) == 0 {
			return "", fmt.Errorf("no command for pid %d", pid)
		}
		switch filepath.Base(fields[0]) {
		case "sh", "bash", "dash", "zsh", "ksh":
			if len(fields) > 1 {
				return fields[1], nil
			}
		}
		return fields[0], nil
	default:
		return "", fmt.Errorf("unsupported platform")
	}
}

func sameExecutablePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	if errA == nil && errB == nil {
		return ra == rb
	}
	return a == b
}

// cleanupOrphanTunnel runs at daemon start AFTER the daemon lock
// is held: a state file whose pid+token identity still verifies
// (and whose executable matches the recorded binary) is an
// orphan from a killed daemon — stop exactly that pid. Records
// that cannot be verified are KEPT on disk with a warning when
// the process might still be alive (manual cleanup guidance);
// records for dead/recycled pids are discarded.
func (d *Daemon) cleanupOrphanTunnel() {
	path := d.tunnelStatePath()
	info, err := os.Lstat(path)
	if err != nil {
		return
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		d.logger.Printf("tunnel: %s fails private-file checks; leaving it in place for manual inspection", path)
		return
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		d.logger.Printf("tunnel: %s is not owned by the current user; leaving it in place", path)
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var st tunnelState
	if err := json.Unmarshal(b, &st); err != nil || st.PID <= 1 || st.Token == 0 {
		_ = os.Remove(path) // corrupt record: nothing to verify
		return
	}
	tok := pidStartToken(st.PID)
	if tok == 0 || tok != st.Token {
		// Process gone or pid recycled: stale record.
		_ = os.Remove(path)
		return
	}
	exe, err := pidExecutablePath(st.PID)
	if err != nil || !sameExecutablePath(exe, st.Bin) {
		d.logger.Printf("tunnel: orphan pid %d identity unconfirmed (exe %q vs recorded %q); NOT signalling. If it is a leftover rc-managed cloudflared, stop it manually and delete %s", st.PID, exe, st.Bin, path)
		return
	}
	d.logger.Printf("tunnel: stopping orphaned cloudflared pid %d from a previous daemon", st.PID)
	if pidStartToken(st.PID) != st.Token {
		_ = os.Remove(path)
		return
	}
	_ = syscall.Kill(st.PID, syscall.SIGTERM)
	deadline := time.Now().Add(tunnelStopGrace)
	for time.Now().Before(deadline) {
		if pidStartToken(st.PID) != st.Token {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if pidStartToken(st.PID) == st.Token {
		_ = syscall.Kill(st.PID, syscall.SIGKILL)
	}
	_ = os.Remove(path)
}

// logLineWriter forwards child output line-by-line to the daemon
// log. One instance per stream (no cross-stream interleave);
// the buffer uses a head offset with periodic compaction and
// UTF-8-safe truncation.
type logLineWriter struct {
	mu   sync.Mutex
	buf  []byte
	head int
	logf func(string)
}

func (w *logLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	w.buf = append(w.buf, p...)
	for {
		rel := indexByte(w.buf[w.head:], '\n')
		if rel < 0 {
			break
		}
		end := w.head + rel
		line := strings.TrimRight(string(w.buf[w.head:end]), "\r")
		w.head = end + 1
		w.emit(line)
	}
	if w.head > 4096 {
		w.buf = append([]byte(nil), w.buf[w.head:]...)
		w.head = 0
	}
	if len(w.buf)-w.head > 8192 {
		// Unterminated flood: drop the buffered partial line.
		w.buf = w.buf[:0]
		w.head = 0
	}
	return n, nil
}

// Flush emits any buffered partial line (called after Wait).
func (w *logLineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.head < len(w.buf) {
		w.emit(string(w.buf[w.head:]))
	}
	w.buf, w.head = nil, 0
}

func (w *logLineWriter) emit(line string) {
	if len(line) > 512 {
		line = line[:512]
		for len(line) > 0 && !utf8.ValidString(line) {
			line = line[:len(line)-1]
		}
	}
	if line != "" {
		w.logf(line)
	}
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}
