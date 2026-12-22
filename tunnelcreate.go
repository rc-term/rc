package main

// Guided creation of a named Cloudflare Tunnel for managed mode.
// RC shells out to the official cloudflared binary for the
// account-bound steps (browser login, tunnel creation, DNS
// route); those cannot be bypassed and are never faked. RC only
// orchestrates them and writes the resulting cloudflared.yml
// (ingress: public hostname -> loopback E2EE listener) with a
// transactional atomic write.

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type tunnelCreateOpts struct {
	Bin       string // resolved cloudflared executable
	Name      string // tunnel name
	Hostname  string // public hostname (from --public-url)
	Listen    string // loopback e2ee_listen target
	ConfigOut string // cloudflared.yml destination
	CertDir   string // ~/.cloudflared (cert.pem + <id>.json live here)
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
}

var tunnelUUIDRe = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// resolveCloudflaredBin mirrors the daemon resolution for the CLI.
func resolveCloudflaredBin(path string) (string, error) {
	if path != "" {
		st, err := os.Stat(path)
		if err != nil || st.IsDir() {
			return "", fmt.Errorf("cloudflared %q is not an executable file", path)
		}
		return path, nil
	}
	p, err := exec.LookPath("cloudflared")
	if err != nil {
		return "", fmt.Errorf("cloudflared not found in PATH: install it from https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/downloads/ (or pass --cloudflared PATH): %w", err)
	}
	return p, nil
}

func runCloudflaredCapture(bin string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := buf.String()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w\n%s", filepath.Base(bin), strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return out, nil
}

// ensureCloudflaredLogin runs the interactive browser login only
// when no origin cert exists yet.
func ensureCloudflaredLogin(opts tunnelCreateOpts) error {
	cert := filepath.Join(opts.CertDir, "cert.pem")
	if _, err := os.Stat(cert); err == nil {
		return nil
	}
	fmt.Fprintln(opts.Stdout, "cloudflared: no login found; opening Cloudflare authorization in your browser (approve this tunnel creation in the browser window)...")
	cmd := exec.Command(opts.Bin, "tunnel", "login")
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cloudflared tunnel login: %w", err)
	}
	if _, err := os.Stat(cert); err != nil {
		return fmt.Errorf("cloudflared login did not produce %s; run `cloudflared tunnel login` manually and retry `rc setup`", cert)
	}
	return nil
}

// findTunnelID returns the id of an existing tunnel by name.
func findTunnelID(bin, name string) (string, bool) {
	out, err := runCloudflaredCapture(bin, "tunnel", "list")
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == name && tunnelUUIDRe.MatchString(fields[0]) {
			return fields[0], true
		}
	}
	return "", false
}

// createTunnelRemote creates the named tunnel and locates its
// credentials file (<id>.json next to cert.pem, by cloudflared
// convention; verified to exist before use).
func createTunnelRemote(bin, name, certDir string) (id, creds string, err error) {
	out, err := runCloudflaredCapture(bin, "tunnel", "create", name)
	if err != nil {
		return "", "", err
	}
	id = tunnelUUIDRe.FindString(out)
	if id == "" {
		return "", "", fmt.Errorf("could not parse tunnel id from cloudflared output:\n%s", strings.TrimSpace(out))
	}
	creds = filepath.Join(certDir, id+".json")
	if _, err := os.Stat(creds); err != nil {
		return "", "", fmt.Errorf("tunnel created (%s) but credentials file %s not found; check `cloudflared tunnel list` and your ~/.cloudflared contents", id, creds)
	}
	return id, creds, nil
}

func routeTunnelDNS(bin, name, hostname string) error {
	_, err := runCloudflaredCapture(bin, "tunnel", "route", "dns", name, hostname)
	return err
}

// writeCloudflaredConfig renders the managed-mode config and
// writes it atomically (0600). An existing differing file is
// backed up next to it first.
func writeCloudflaredConfig(path, tunnelID, credsFile, hostname, listen string) error {
	body := fmt.Sprintf("tunnel: %s\ncredentials-file: %s\ningress:\n  - hostname: %s\n    service: http://%s\n  - service: http_status:404\n", tunnelID, credsFile, hostname, listen)
	if cur, err := os.ReadFile(path); err == nil && string(cur) == body {
		return nil
	} else if err == nil {
		bak := fmt.Sprintf("%s.bak-%d", path, time.Now().Unix())
		if err := writeFileAtomic(bak, cur, 0o600); err != nil {
			return fmt.Errorf("backup existing tunnel config: %w", err)
		}
	}
	return writeFileAtomic(path, []byte(body), 0o600)
}

// createManagedTunnel runs the full guided flow and writes the
// cloudflared.yml. Idempotent: an existing tunnel with the same
// name is reused; DNS routing is re-asserted.
func createManagedTunnel(opts tunnelCreateOpts) error {
	out := opts.Stdout
	if err := ensureCloudflaredLogin(opts); err != nil {
		return err
	}
	id, found := findTunnelID(opts.Bin, opts.Name)
	creds := ""
	if found {
		creds = filepath.Join(opts.CertDir, id+".json")
		if _, err := os.Stat(creds); err != nil {
			return fmt.Errorf("tunnel %q exists (%s) but its credentials file %s is missing; cannot reuse it safely", opts.Name, id, creds)
		}
		fmt.Fprintf(out, "reusing existing tunnel %q (%s)\n", opts.Name, id)
	} else {
		var err error
		id, creds, err = createTunnelRemote(opts.Bin, opts.Name, opts.CertDir)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "created tunnel %q (%s)\n", opts.Name, id)
	}
	if err := routeTunnelDNS(opts.Bin, opts.Name, opts.Hostname); err != nil {
		return fmt.Errorf("route DNS for %s: %w (if the record already points elsewhere, fix it in Cloudflare DNS or pass an existing tunnel config instead)", opts.Hostname, err)
	}
	fmt.Fprintf(out, "DNS route %s -> tunnel %s\n", opts.Hostname, opts.Name)
	if err := writeCloudflaredConfig(opts.ConfigOut, id, creds, opts.Hostname, opts.Listen); err != nil {
		return fmt.Errorf("write tunnel config: %w", err)
	}
	fmt.Fprintf(out, "wrote %s (ingress %s -> http://%s)\n", opts.ConfigOut, opts.Hostname, opts.Listen)
	return nil
}
