package main

// Guided creation of a named Cloudflare Tunnel for managed mode.
// RC shells out to the official cloudflared binary for the
// account-bound steps (browser login, tunnel creation, DNS
// route); those cannot be bypassed and are never faked. RC only
// orchestrates them and writes the resulting cloudflared.yml
// (ingress: public hostname -> loopback E2EE listener) with a
// transactional atomic write. All inputs are validated before
// any subprocess runs or any file is written.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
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
var tunnelUUIDExactRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var tunnelNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// resolveCloudflaredBin mirrors the daemon resolution for the CLI.
func resolveCloudflaredBin(path string) (string, error) {
	if path != "" {
		if err := checkExecutableFile(path); err != nil {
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

// cloudflaredCertDir honors TUNNEL_ORIGIN_CERT (path to the
// cert.pem cloudflared itself uses) when set.
func cloudflaredCertDir() string {
	if v := strings.TrimSpace(os.Getenv("TUNNEL_ORIGIN_CERT")); v != "" {
		return filepath.Dir(v)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".cloudflared")
}

// sanitizeHelperDiag bounds untrusted helper output for error
// messages: per-line terminal sanitization, last lines only,
// hard length cap (M05 — helper text can carry controls or
// unbounded volume into setup errors and, via the dashboard
// footer capture, back into the dashboard).
func sanitizeHelperDiag(s string) string {
	lines := strings.Split(s, "\n")
	kept := lines[:0]
	for _, l := range lines {
		l = sanitizeTermText(strings.TrimSpace(l))
		if l != "" {
			kept = append(kept, l)
		}
	}
	if len(kept) > 5 {
		kept = kept[len(kept)-5:]
	}
	out := strings.Join(kept, "\n")
	if len(out) > 600 {
		out = out[len(out)-600:]
	}
	return out
}

// runCloudflaredCapture runs cloudflared with stdout/stderr kept
// separate (parsers must never see merged log noise).
func runCloudflaredCapture(bin string, args ...string) (stdout string, err error) {
	cmd := exec.Command(bin, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w\n%s", filepath.Base(bin), strings.Join(args, " "), err, sanitizeHelperDiag(errBuf.String()+outBuf.String()))
	}
	return outBuf.String(), nil
}

func validateTunnelCreateOpts(opts tunnelCreateOpts) error {
	if !tunnelNameRe.MatchString(opts.Name) {
		return fmt.Errorf("invalid tunnel name %q (use letters, digits, '.', '_' or '-', starting alphanumeric)", opts.Name)
	}
	if opts.Hostname == "" || strings.HasPrefix(opts.Hostname, "-") ||
		strings.ContainsAny(opts.Hostname, " \t\r\n\"'`:/#\\") {
		return fmt.Errorf("invalid tunnel hostname %q", opts.Hostname)
	}
	if _, err := normalizeHostname(opts.Hostname); err != nil {
		return fmt.Errorf("invalid tunnel hostname %q: %w", opts.Hostname, err)
	}
	if err := validateLoopbackListen(opts.Listen, "listen"); err != nil {
		return err
	}
	if strings.ContainsAny(opts.CertDir, "\r\n\x00") || strings.ContainsAny(opts.ConfigOut, "\r\n\x00") {
		return errors.New("tunnel paths must not contain control characters")
	}
	if info, err := os.Lstat(opts.ConfigOut); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to use symlinked tunnel config path %s", opts.ConfigOut)
	}
	return nil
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
func findTunnelID(bin, name string) (string, bool, error) {
	out, err := runCloudflaredCapture(bin, "tunnel", "list")
	if err != nil {
		return "", false, err
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == name && tunnelUUIDExactRe.MatchString(fields[0]) {
			return fields[0], true, nil
		}
	}
	return "", false, nil
}

// createTunnelRemote creates the named tunnel and locates its
// credentials file (<id>.json next to cert.pem, by cloudflared
// convention; verified to exist before use). The tunnel id is
// parsed from stdout only (stderr log noise may carry UUIDs).
func createTunnelRemote(bin, name, certDir string) (id, creds string, err error) {
	out, err := runCloudflaredCapture(bin, "tunnel", "create", name)
	if err != nil {
		return "", "", err
	}
	// Whole-token matches only: a UUID embedded in a longer
	// token (log noise, hashes) must not be accepted as the id.
	var matched []string
	for _, m := range tunnelUUIDRe.FindAllStringIndex(out, -1) {
		s, e := m[0], m[1]
		beforeOK := s == 0 || out[s-1] == ' ' || out[s-1] == ':' || out[s-1] == '\t' || out[s-1] == '\n'
		afterOK := e == len(out) || out[e] == ' ' || out[e] == '\t' || out[e] == '\n' || out[e] == ',' || out[e] == ')'
		if beforeOK && afterOK {
			matched = append(matched, out[s:e])
		}
	}
	if len(matched) == 0 {
		return "", "", fmt.Errorf("could not parse tunnel id from cloudflared output:\n%s", strings.TrimSpace(out))
	}
	id = matched[len(matched)-1]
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
// writes it atomically (0600). Values are YAML-quoted; a leaf
// symlink is refused; an existing differing file is backed up
// first (unique O_EXCL name).
func writeCloudflaredConfig(path, tunnelID, credsFile, hostname, listen string) error {
	if !tunnelUUIDExactRe.MatchString(tunnelID) {
		return fmt.Errorf("invalid tunnel id %q", tunnelID)
	}
	for _, v := range []string{credsFile, hostname, listen} {
		if strings.ContainsAny(v, "\r\n\x00") {
			return errors.New("tunnel config values must not contain control characters")
		}
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write tunnel config through symlink %s", path)
	}
	body := fmt.Sprintf("tunnel: %s\ncredentials-file: %s\ningress:\n  - hostname: %s\n    service: %s\n  - service: http_status:404\n",
		tunnelID, strconv.Quote(credsFile), strconv.Quote(hostname), strconv.Quote("http://"+listen))
	if cur, err := os.ReadFile(path); err == nil && string(cur) == body {
		return nil
	} else if err == nil {
		if werr := backupUnique(path, cur); werr != nil {
			return fmt.Errorf("backup existing tunnel config: %w", werr)
		}
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fmt.Errorf("create tunnel config directory: %w", err)
			}
		}
	}
	// errSyncUncertain means the rename already landed; the file
	// is in place (durability caveat only), so creation succeeded.
	if err := writeFileAtomic(path, []byte(body), 0o600); err != nil && !errors.Is(err, errSyncUncertain) {
		return err
	}
	return nil
}

func backupUnique(path string, cur []byte) error {
	base := fmt.Sprintf("%s.bak-%d", path, time.Now().Unix())
	for i := 0; ; i++ {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		_, werr := f.Write(cur)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
}

// createManagedTunnel runs the full guided flow and writes the
// cloudflared.yml. Idempotent: an existing tunnel with the same
// name is reused; DNS routing is re-asserted.
func createManagedTunnel(opts tunnelCreateOpts) error {
	if err := validateTunnelCreateOpts(opts); err != nil {
		return err
	}
	out := opts.Stdout
	if err := ensureCloudflaredLogin(opts); err != nil {
		return err
	}
	id, found, err := findTunnelID(opts.Bin, opts.Name)
	if err != nil {
		return fmt.Errorf("list tunnels: %w", err)
	}
	creds := ""
	if found {
		creds = filepath.Join(opts.CertDir, id+".json")
		if _, err := os.Stat(creds); err != nil {
			return fmt.Errorf("tunnel %q exists (%s) but its credentials file %s is missing; cannot reuse it safely", opts.Name, id, creds)
		}
		fmt.Fprintf(out, "reusing existing tunnel %q (%s)\n", opts.Name, id)
	} else {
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
