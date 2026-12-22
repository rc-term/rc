package main

// Managed Cloudflare Tunnel lifecycle: when tunnel_mode=managed,
// the daemon owns exactly one cloudflared child process. It is
// started by expose-on (with a bounded readiness probe and
// rollback), stopped by expose-off/TTL expiry/unexpected exit,
// and never implicitly restarted: exposure always starts OFF
// after a daemon restart, and a verified orphan from a killed
// daemon is cleaned up on the next start. Only the exact pid +
// start-token recorded at spawn is ever signalled.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	tunnelReadyTimeout = 15 * time.Second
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
	gen   uint64        // exposure generation that started it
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

// resolveCloudflared returns the configured executable or looks
// cloudflared up in PATH.
func (d *Daemon) resolveCloudflared() (string, error) {
	if d.cfg.CloudflaredPath != "" {
		if st, err := os.Stat(d.cfg.CloudflaredPath); err != nil || st.IsDir() {
			return "", fmt.Errorf("cloudflared_path %q is not an executable file", d.cfg.CloudflaredPath)
		}
		return d.cfg.CloudflaredPath, nil
	}
	p, err := exec.LookPath("cloudflared")
	if err != nil {
		return "", fmt.Errorf("cloudflared not found in PATH (install it or set cloudflared_path): %w", err)
	}
	return p, nil
}

// startTunnelLocked spawns the managed cloudflared child. Caller
// holds d.mu. The state file is written before returning so a
// daemon SIGKILL leaves a verifiable orphan record.
func (d *Daemon) startTunnelLocked(gen uint64) (*managedTunnel, error) {
	bin, err := d.resolveCloudflared()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(d.cfg.TunnelConfig); err != nil {
		return nil, fmt.Errorf("tunnel_config %q: %w", d.cfg.TunnelConfig, err)
	}
	cmd := exec.Command(bin, "tunnel", "--config", d.cfg.TunnelConfig, "run")
	lw := &logLineWriter{logf: func(line string) {
		d.logger.Printf("cloudflared: %s", line)
	}}
	cmd.Stdout = lw
	cmd.Stderr = lw
	cmd.Stdin = nil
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
		close(mt.done)
	}()
	d.tunnel = mt
	if err := d.writeTunnelState(mt, bin); err != nil {
		// The child is running; a missing state file only loses
		// orphan cleanup after a daemon SIGKILL. Log and keep
		// the in-memory record authoritative for this daemon.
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

func (d *Daemon) clearTunnelState(pid int) {
	b, err := os.ReadFile(d.tunnelStatePath())
	if err != nil {
		return
	}
	var st tunnelState
	if err := json.Unmarshal(b, &st); err == nil && st.PID == pid {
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
// its own (network collapse, crash). An intentional stop clears
// d.tunnel first, so the watcher stays silent in that case.
func (d *Daemon) watchTunnel(mt *managedTunnel) {
	<-mt.done
	d.mu.Lock()
	if d.tunnel != mt || d.exposeGen != mt.gen {
		d.mu.Unlock()
		return
	}
	d.tunnel = nil
	d.setExposureLocked(false, 0, false)
	_, _, _ = d.web.Off()
	d.mu.Unlock()
	d.clearTunnelState(mt.pid)
	d.logger.Printf("managed tunnel exited unexpectedly; remote exposure disabled")
}

// waitTunnelReady polls until the tunnel is usable: the process
// stays alive and the local E2EE listener answers a manifest
// probe carrying the public Host header (proving gate + handler
// + Host gate end to end on loopback). A best-effort public-URL
// probe follows for diagnostics only: hairpin NAT makes its
// failure non-authoritative, so it never rolls back exposure.
func (d *Daemon) waitTunnelReady(mt *managedTunnel) error {
	deadline := time.Now().Add(tunnelReadyTimeout)
	started := time.Now()
	for {
		if !mt.alive() {
			return fmt.Errorf("cloudflared exited during startup (see daemon log)")
		}
		// Require a short alive grace so a binary that dies
		// immediately (bad config, missing credentials) is
		// caught here rather than by the exit watcher.
		if time.Since(started) >= time.Second && d.probeLocalE2EE() {
			if d.cfg.PublicURL != "" && !d.probePublicURL() {
				d.logger.Printf("tunnel: local listener ready; public URL probe inconclusive (hairpin NAT?) \u2014 continuing")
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
	host := hostFromURL(u)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+d.cfg.E2EEListen+"/bundle/manifest.json", nil)
	if err != nil {
		return false
	}
	req.Host = host
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (d *Daemon) probePublicURL() bool {
	url := strings.TrimRight(d.cfg.PublicURL, "/") + "/bundle/manifest.json"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// stopTunnel terminates exactly the recorded pid after verifying
// its start token, so a recycled pid is never signalled. Safe to
// call without d.mu held; idempotent for a dead tunnel.
func (d *Daemon) stopTunnel(mt *managedTunnel) {
	if mt == nil {
		return
	}
	if !mt.alive() {
		d.clearTunnelState(mt.pid)
		return
	}
	if mt.token == 0 || pidStartToken(mt.pid) != mt.token {
		d.logger.Printf("tunnel: pid %d identity changed; not signalling", mt.pid)
		d.clearTunnelState(mt.pid)
		return
	}
	_ = syscall.Kill(mt.pid, syscall.SIGTERM)
	select {
	case <-mt.done:
	case <-time.After(tunnelStopGrace):
		if pidStartToken(mt.pid) == mt.token {
			_ = syscall.Kill(mt.pid, syscall.SIGKILL)
			<-mt.done
		}
	}
	d.clearTunnelState(mt.pid)
	d.logger.Printf("managed tunnel stopped (pid %d)", mt.pid)
}

// cleanupOrphanTunnel runs at daemon start: a state file whose
// pid+token+bin still verify is an orphan from a killed daemon
// (exposure died with it; the transport child did not). Stop
// exactly that pid. Anything unverifiable is simply discarded.
func (d *Daemon) cleanupOrphanTunnel() {
	path := d.tunnelStatePath()
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	defer os.Remove(path)
	var st tunnelState
	if err := json.Unmarshal(b, &st); err != nil || st.PID <= 1 || st.Token == 0 {
		return
	}
	if pidStartToken(st.PID) != st.Token {
		return // pid recycled or process gone: never signal
	}
	// Confirm it still looks like our cloudflared invocation:
	// same resolved binary path as configured now.
	bin, err := d.resolveCloudflared()
	if err != nil || bin != st.Bin {
		d.logger.Printf("tunnel: orphan pid %d identity unconfirmed; leaving it alone", st.PID)
		return
	}
	d.logger.Printf("tunnel: stopping orphaned cloudflared pid %d from a previous daemon", st.PID)
	_ = syscall.Kill(st.PID, syscall.SIGTERM)
	deadline := time.Now().Add(tunnelStopGrace)
	for time.Now().Before(deadline) {
		if pidStartToken(st.PID) != st.Token {
			// Process exited (token read fails) or pid recycled.
			if _, err := os.FindProcess(st.PID); err != nil {
				return
			}
			// FindProcess rarely errors on Unix; token mismatch
			// after SIGTERM means the original is gone.
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	if pidStartToken(st.PID) == st.Token {
		_ = syscall.Kill(st.PID, syscall.SIGKILL)
	}
}

// logLineWriter forwards child output line-by-line to the daemon
// log, truncating long lines. Writes are serialized because
// stdout and stderr may arrive concurrently.
type logLineWriter struct {
	mu   sync.Mutex
	buf  []byte
	logf func(string)
}

func (w *logLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := len(p)
	w.buf = append(w.buf, p...)
	for {
		i := indexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimRight(string(w.buf[:i]), "\r")
		w.buf = w.buf[i+1:]
		if len(line) > 512 {
			line = line[:512]
		}
		if line != "" {
			w.logf(line)
		}
	}
	if len(w.buf) > 4096 {
		// Unterminated flood: drop the buffered partial line.
		w.buf = w.buf[:0]
	}
	return n, nil
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// tunnelRunning reports whether a managed tunnel child is alive.
func (d *Daemon) tunnelRunning() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tunnel != nil && d.tunnel.alive()
}
