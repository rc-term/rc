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
	// Home is the canonical data dir of the supervising daemon
	// instance. Orphan cleanup requires it to match the current
	// instance: a copied record (home/config mismatch) never
	// authorizes signalling the recorded PID.
	Home string `json:"home"`
	// DaemonPID is the supervising daemon's pid; LockDev/LockIno
	// identify the daemon.lock file (closure H04). Identity
	// strings in a record can be edited by a same-user writer,
	// so orphan cleanup additionally requires the recorded lock
	// identity to match the live lock file and the tunnel's
	// parent to be launchd (ppid 1, orphaned) or the recorded
	// daemon — a user-started cloudflared is never signalled.
	DaemonPID int    `json:"daemon_pid"`
	LockDev   uint64 `json:"lock_dev"`
	LockIno   uint64 `json:"lock_ino"`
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
	return validateTunnelIngress(string(b), cfg, path)
}

// validateTunnelIngress enforces the strict block-YAML grammar
// managed mode accepts: only top-level tunnel/credentials-file/
// ingress keys; ingress is exactly two block rules — rule 1
// forwards the public hostname (exact or single-label wildcard)
// to the loopback E2EE listener, rule 2 is the hostname-less
// http_status:404 catch-all. Flow mappings, quoted/escaped keys,
// anchors/aliases, explicit keys, bare CRs, duplicate keys, and
// any extra rule or key are rejected fail-closed. Shared or
// hand-tuned tunnels belong in external mode.
func validateTunnelIngress(content string, cfg Config, path string) error {
	reject := func(format string, args ...any) error {
		return fmt.Errorf("tunnel_config %q: %s", path, fmt.Sprintf(format, args...))
	}
	content = strings.ReplaceAll(content, "\r\n", "\n")
	if strings.ContainsRune(content, '\r') {
		return reject("contains a bare carriage return")
	}
	// Strip comments outside double quotes; reject control chars
	// and flow/anchor/tag characters outside quotes.
	var lines []string
	for _, raw := range strings.Split(content, "\n") {
		if strings.ContainsRune(raw, '\t') {
			return reject("contains a tab character")
		}
		var sb strings.Builder
		inQuote := false
		escaped := false
		for _, r := range raw {
			if escaped {
				sb.WriteRune(r)
				escaped = false
				continue
			}
			if r == '\\' && inQuote {
				escaped = true
				sb.WriteRune(r)
				continue
			}
			if r == '"' {
				inQuote = !inQuote
				sb.WriteRune(r)
				continue
			}
			if !inQuote {
				if r == '#' {
					break
				}
				if r < 0x20 {
					return reject("contains a control character")
				}
				switch r {
				case '{', '}', '[', ']', '&', '!', '|', '>':
					return reject("contains YAML flow/anchor/tag syntax (%q); managed mode requires plain block YAML", r)
				}
			}
			sb.WriteRune(r)
		}
		if inQuote {
			return reject("unterminated quoted string")
		}
		line := strings.TrimRight(sb.String(), " ")
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	parseKV := func(s string) (key, val string, ok bool) {
		k, v, found := strings.Cut(s, ":")
		if !found {
			return "", "", false
		}
		key = strings.TrimSpace(k)
		val = strings.TrimSpace(v)
		if strings.HasPrefix(val, `"`) {
			uq, err := strconv.Unquote(val)
			if err != nil {
				return "", "", false
			}
			val = uq
		}
		return key, val, true
	}
	type rule struct {
		hostname, service string
		hasHost, hasSvc   bool
	}
	var rules []rule
	inIngress := false
	seenTop := map[string]bool{}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "---" || trimmed == "..." {
			return reject("multi-document YAML is not allowed")
		}
		if strings.HasPrefix(trimmed, "? ") || trimmed == "?" || strings.HasPrefix(trimmed, "*") {
			return reject("explicit keys and aliases are not allowed")
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			key, _, ok := parseKV(trimmed)
			if !ok || strings.HasPrefix(key, `"`) || strings.HasPrefix(key, "'") {
				return reject("malformed top-level line %q", trimmed)
			}
			switch key {
			case "tunnel", "credentials-file":
				if seenTop[key] {
					return reject("duplicate top-level key %q", key)
				}
				seenTop[key] = true
				inIngress = false
			case "ingress":
				if seenTop[key] {
					return reject("duplicate top-level key %q", key)
				}
				seenTop[key] = true
				inIngress = true
			default:
				return reject("unsupported top-level key %q (managed mode allows only tunnel, credentials-file, ingress)", key)
			}
			continue
		}
		if !inIngress {
			return reject("indented content outside ingress: %q", trimmed)
		}
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			rules = append(rules, rule{})
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			if rest == "" {
				continue
			}
			trimmed = rest
		}
		if len(rules) == 0 {
			return reject("ingress content before first rule")
		}
		key, val, ok := parseKV(trimmed)
		if !ok || strings.HasPrefix(key, `"`) || strings.HasPrefix(key, "'") {
			return reject("malformed ingress line %q", trimmed)
		}
		cur := &rules[len(rules)-1]
		switch key {
		case "hostname":
			if cur.hasHost {
				return reject("duplicate hostname in ingress rule")
			}
			cur.hasHost, cur.hostname = true, val
		case "service":
			if cur.hasSvc {
				return reject("duplicate service in ingress rule")
			}
			cur.hasSvc, cur.service = true, val
		default:
			return reject("unsupported ingress key %q", key)
		}
	}
	if len(rules) != 2 {
		return reject("ingress must have exactly 2 rules (public hostname -> E2EE listener, then 404 catch-all); got %d", len(rules))
	}
	wantService := "http://" + cfg.E2EEListen
	wantHost := ""
	if u, perr := parsePublicURL(cfg.PublicURL); perr == nil {
		wantHost = hostFromURL(u)
	}
	r0, r1 := rules[0], rules[1]
	if !r0.hasSvc || r0.service != wantService {
		return reject("first ingress rule must forward to %s", wantService)
	}
	if !r0.hasHost {
		return reject("first ingress rule must carry the public hostname")
	}
	if wantHost != "" && !hostnameMatchesPublic(r0.hostname, wantHost) {
		return reject("first ingress hostname %q does not match public host %s", r0.hostname, wantHost)
	}
	if r1.hasHost || !r1.hasSvc || r1.service != "http_status:404" {
		return reject("last ingress rule must be the hostname-less http_status:404 catch-all")
	}
	return nil
}

// hostnameMatchesPublic: exact (case-insensitive) or a
// single-label wildcard *.parent matching exactly one label.
func hostnameMatchesPublic(pattern, host string) bool {
	pattern = strings.ToLower(pattern)
	host = strings.ToLower(host)
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		parent := pattern[1:] // ".parent"
		if !strings.HasSuffix(host, parent) {
			return false
		}
		label := strings.TrimSuffix(host, parent)
		return label != "" && !strings.Contains(label, ".")
	}
	return false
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
	d.tunnelReady.Store(false)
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
	d.tunnelStateMu.Lock()
	defer d.tunnelStateMu.Unlock()
	return d.writeTunnelStateLocked(mt, bin)
}

func (d *Daemon) writeTunnelStateLocked(mt *managedTunnel, bin string) error {
	st := tunnelState{
		PID:       mt.pid,
		Token:     mt.token,
		Bin:       bin,
		Config:    d.cfg.TunnelConfig,
		StartedAt: time.Now().UnixMilli(),
		Home:      canonicalDataDir(d.paths),
		DaemonPID: os.Getpid(),
	}
	// Record the daemon.lock identity if it exists (it must:
	// this daemon holds the flock). Failure leaves zeros, which
	// orphan cleanup treats as unverifiable (fail closed).
	if li, err := os.Stat(filepath.Join(d.paths.DataDir, "daemon.lock")); err == nil {
		if stt, ok := li.Sys().(*syscall.Stat_t); ok {
			st.LockDev = uint64(stt.Dev)
			st.LockIno = stt.Ino
		}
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
	d.tunnelStateMu.Lock()
	defer d.tunnelStateMu.Unlock()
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
	d.tunnelReady.Store(false)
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
	// Capture this generation's startup-cancel channel: off,
	// expiry or shutdown closes it (without tunnelOpMu) so a
	// startup holding tunnelOpMu aborts promptly instead of
	// delaying its own cancellation until the readiness timeout.
	d.mu.Lock()
	cancelCh := d.exposeCancel
	d.mu.Unlock()
	deadline := time.Now().Add(tunnelReadyTimeout)
	started := time.Now()
	for {
		// Closure M23: re-verify generation every iteration and
		// refresh a nil capture. OFF between startTunnelLocked
		// and the initial capture nils the channel; selecting
		// on nil would block until probe/timeout. The gen check
		// (bumped by every OFF/new-enable) aborts promptly.
		d.mu.Lock()
		genOK := d.exposeGen == gen
		if genOK && cancelCh == nil {
			cancelCh = d.exposeCancel
		}
		d.mu.Unlock()
		if !genOK {
			if !mt.alive() {
				return fmt.Errorf("cloudflared exited during startup (see daemon log)")
			}
			return fmt.Errorf("exposure superseded during tunnel startup")
		}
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
			if ok {
				d.tunnelReady.Store(true)
			}
			d.mu.Unlock()
			if !ok {
				return fmt.Errorf("exposure superseded during tunnel startup")
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("tunnel did not become ready within %s (local E2EE listener at %s not answering)", tunnelReadyTimeout, d.cfg.E2EEListen)
		}
		if d.ctx != nil {
			select {
			case <-d.ctx.Done():
				return fmt.Errorf("daemon shutting down during tunnel startup")
			case <-cancelCh:
				// The death watchdog also cancels (via
				// disableIfGen): name the real cause when
				// the connector is gone, superseded only
				// when a newer exposure/Off legitimately
				// replaced this startup.
				if !mt.alive() {
					return fmt.Errorf("cloudflared exited during startup (see daemon log)")
				}
				return fmt.Errorf("exposure superseded during tunnel startup")
			case <-time.After(tunnelProbeEvery):
			}
		} else {
			select {
			case <-cancelCh:
				if !mt.alive() {
					return fmt.Errorf("cloudflared exited during startup (see daemon log)")
				}
				return fmt.Errorf("exposure superseded during tunnel startup")
			case <-time.After(tunnelProbeEvery):
			}
		}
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
	parent := d.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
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
	if d.publisher == nil {
		d.logger.Printf("tunnel: public URL probe inconclusive (no bundle publisher)")
		return
	}
	var man struct {
		SHA256 string `json:"sha256"`
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err := json.Unmarshal(body, &man); err != nil || man.SHA256 == "" || man.SHA256 != d.publisher.appSHA256Hex() {
		d.logger.Printf("tunnel: WARNING public URL did not serve this Mac's expected bundle manifest (status %d)", resp.StatusCode)
		return
	}
	d.logger.Printf("tunnel: public URL probe OK (manifest hash matches)")
}

// peekTunnelLocked returns the current tunnel handle without
// clearing it; stopTunnel clears the handle only after the
// process is verified dead.
func (d *Daemon) peekTunnelLocked() *managedTunnel {
	return d.tunnel
}

func (d *Daemon) clearTunnelHandle(mt *managedTunnel) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tunnel == mt {
		d.tunnel = nil
	}
}

// stopTunnel terminates exactly the recorded process after
// verifying its start token, signalling through the os.Process
// handle (synchronized with cmd.Wait). grace bounds the
// SIGTERM→SIGKILL escalation. Safe without d.mu held; callers
// serialize transitions through tunnelOpMu. Returns an error
// (and retains the handle + state file) whenever the process
// could not be verified stopped — callers must not report
// success in that case.
func (d *Daemon) stopTunnel(mt *managedTunnel, grace time.Duration) error {
	d.tunnelReady.Store(false)
	if mt == nil {
		return nil
	}
	if !mt.alive() {
		d.clearTunnelState(mt.pid, mt.token)
		d.clearTunnelHandle(mt)
		return nil
	}
	supervised := mt.cmd != nil && mt.cmd.Process != nil
	if !supervised && (mt.token == 0 || pidStartToken(mt.pid) != mt.token) {
		d.logger.Printf("tunnel: pid %d identity unconfirmed (token mismatch); NOT signalling — process may still be running; stop it manually if it is rc-managed cloudflared", mt.pid)
		return fmt.Errorf("managed tunnel pid %d identity unconfirmed; not signalled", mt.pid)
	}
	if supervised {
		_ = mt.cmd.Process.Signal(syscall.SIGTERM)
	} else {
		_ = syscall.Kill(mt.pid, syscall.SIGTERM)
	}
	select {
	case <-mt.done:
	case <-time.After(grace):
		if supervised || pidStartToken(mt.pid) == mt.token {
			if supervised {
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
	if !mt.alive() {
		d.clearTunnelState(mt.pid, mt.token)
		d.clearTunnelHandle(mt)
		d.logger.Printf("managed tunnel stopped (pid %d)", mt.pid)
		return nil
	}
	d.logger.Printf("tunnel: pid %d still alive after stop escalation; state file retained for orphan cleanup", mt.pid)
	return fmt.Errorf("managed tunnel pid %d still alive after stop escalation", mt.pid)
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
		exe, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
		if err != nil {
			return "", err
		}
		// For a script the kernel execs the interpreter, so exe
		// names the interpreter, not the script; the script path
		// is argv[1] in cmdline (NUL-separated, space-safe).
		switch filepath.Base(exe) {
		case "sh", "bash", "dash", "zsh", "ksh":
			if raw, rerr := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline")); rerr == nil {
				args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
				if len(args) > 1 && args[1] != "" {
					return args[1], nil
				}
			}
		}
		return exe, nil
	case "darwin":
		// comm is truncated/interpreter-based for scripts; the
		// command column carries the real argv. For a script the
		// identity is argv[1] (the script path).
		out, err := exec.Command("/bin/ps", "-p", strconv.Itoa(pid), "-o", "command=").Output()
		if err != nil {
			return "", err
		}
		command := strings.TrimSpace(string(out))
		fields := strings.Fields(command)
		if len(fields) == 0 {
			return "", fmt.Errorf("no command for pid %d", pid)
		}
		switch filepath.Base(fields[0]) {
		case "sh", "bash", "dash", "zsh", "ksh":
			if idx := strings.IndexByte(command, ' '); idx > 0 {
				rest := command[idx+1:]
				if len(fields) > 1 {
					// Script path may contain spaces; our
					// spawn argv is "<script> tunnel --config
					// <cfg> run", so cut at the argv tail.
					if idx := strings.Index(rest, " tunnel "); idx > 0 {
						return rest[:idx], nil
					}
					return fields[1], nil
				}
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
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		d.logger.Printf("tunnel: %s cannot be opened safely (%v); leaving in place", path, err)
		return
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	f.Close()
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
	// Instance ownership: PID+token+exe only prove the recorded
	// process is the same one that started earlier — not that it
	// is orphaned or belongs to THIS instance. A record copied
	// from another home (backup/restore, second instance) must
	// never authorize signalling: require the recorded home and
	// tunnel config to match this daemon's, fail closed otherwise
	// (legacy records without Home included).
	if st.Home == "" || canonicalDir(st.Home) != canonicalDataDir(d.paths) ||
		canonicalDir(st.Config) != canonicalDir(d.cfg.TunnelConfig) {
		d.logger.Printf("tunnel: orphan record in %s does not belong to this instance (home/config mismatch); NOT signalling pid %d — if it is a leftover rc-managed cloudflared, stop it manually and delete the record", path, st.PID)
		return
	}
	// Closure H04: Home/Config are editable strings. Require
	// the recorded daemon.lock identity to match the live lock
	// file, and the orphan's parent to be launchd (reparented
	// after its daemon died) or the recorded daemon pid. A
	// record forged to point at a user-started cloudflared
	// (parented by a shell/terminal) fails closed.
	if st.LockIno == 0 || st.DaemonPID <= 0 {
		d.logger.Printf("tunnel: orphan record in %s lacks lock/daemon identity; NOT signalling pid %d", path, st.PID)
		return
	}
	lockPath := filepath.Join(d.paths.DataDir, "daemon.lock")
	if li, err := os.Stat(lockPath); err != nil {
		d.logger.Printf("tunnel: cannot stat daemon lock for orphan verification (%v); NOT signalling pid %d", err, st.PID)
		return
	} else if stt, ok := li.Sys().(*syscall.Stat_t); !ok || uint64(stt.Dev) != st.LockDev || stt.Ino != st.LockIno {
		d.logger.Printf("tunnel: orphan record lock identity mismatch in %s; NOT signalling pid %d", path, st.PID)
		return
	}
	ppid := pidParentPID(st.PID)
	if ppid != 1 && ppid != st.DaemonPID && ppid != os.Getpid() {
		d.logger.Printf("tunnel: orphan pid %d parent is %d (not launchd/recorded daemon %d); NOT signalling — it was not orphaned by this instance's daemon", st.PID, ppid, st.DaemonPID)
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
		killDeadline := time.Now().Add(time.Second)
		for time.Now().Before(killDeadline) {
			if pidStartToken(st.PID) != st.Token {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if pidStartToken(st.PID) == st.Token {
		d.logger.Printf("tunnel: orphan pid %d still alive after SIGKILL; state file retained", st.PID)
		return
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
		// Helper diagnostics reach daemon.log verbatim otherwise:
		// strip controls and bound length (M05).
		line := truncateDisplay(strings.TrimRight(string(w.buf[w.head:end]), "\r"), 512)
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
// The final partial line gets the same sanitization as
// newline-terminated lines (closure M05): controls stripped
// and length bounded before emit.
func (w *logLineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.head < len(w.buf) {
		raw := strings.TrimRight(string(w.buf[w.head:]), "\r")
		w.emit(truncateDisplay(raw, 512))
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
