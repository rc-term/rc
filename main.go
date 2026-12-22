package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

const usageText = `rc — self-hosted remote control for terminal applications

USAGE
  rc <command> [flags]

DAILY USE
  rc run [--name NAME] [--detach] -- <command> [args...]
  rc discover
  rc attach [<session>] | rc attach --pid <pid>
  rc unshare <session>
  rc list
  rc pair [--qr] [--replace]
  rc setup [lan|e2ee --verifier URL --public-url URL]
  rc bundle info|publish|require-min <version>
  rc expose on|off
  rc net [--egress]
  rc ddns
  rc relay serve|connect [flags]
  rc devices
  rc revoke <device-id-or-prefix>
  rc off

SERVICE / LIFECYCLE (macOS launchd)
  rc install
  rc uninstall [--purge]
  rc start | stop | restart
  rc status
  rc doctor
  rc daemon
  rc version

Setup:  go build -trimpath -o rc . && ./rc install
Then:   rc run <agent>   &&   rc pair
`

// cliStdin, stdinIsTTY and newLocalTmux are overridable in tests.
var cliStdin io.Reader = os.Stdin

var stdinIsTTY = func() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

var newLocalTmux = func() (*Tmux, error) {
	bin, err := exec.LookPath("tmux")
	if err != nil {
		return nil, errors.New("tmux not found in PATH; install tmux (e.g. brew install tmux)")
	}
	return &Tmux{Bin: bin, Timeout: defaultTmuxTimeout}, nil
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	paths, err := ResolvePaths()
	if err != nil && (args[0] == "version" || args[0] == "__exec") == false {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	switch args[0] {
	case "version":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "rc: version takes no arguments\n")
			return 2
		}
		fmt.Fprintf(stdout, "rc %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "daemon":
		return cmdDaemon(paths, args[1:], stdout, stderr)
	case "install":
		return cmdInstall(paths, args[1:], stdout, stderr)
	case "uninstall":
		return cmdUninstall(paths, args[1:], stdout, stderr)
	case "start", "stop", "restart", "status", "doctor":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "rc: %s takes no arguments\n", args[0])
			return 2
		}
		switch args[0] {
		case "start":
			return cmdStart(paths, stdout, stderr)
		case "stop":
			return cmdStop(paths, stdout, stderr)
		case "restart":
			return cmdRestart(paths, stdout, stderr)
		case "status":
			return cmdStatus(paths, stdout, stderr)
		default:
			return runDoctor(paths, stdout, stderr)
		}
	case "ddns":
		return cmdDDNS(paths, args[1:], stdout, stderr)
	case "relay":
		return cmdRelay(paths, args[1:], stdout, stderr)
	case "net":
		return cmdNet(paths, args[1:], stdout, stderr)
	case "ca":
		return cmdCA(paths, args[1:], stdout, stderr)
	case "setup":
		return cmdSetup(paths, args[1:], stdout, stderr)
	case "expose":
		return cmdExpose(paths, args[1:], stdout, stderr)
	case "pair":
		return cmdPair(paths, args[1:], stdout, stderr)
	case "bundle":
		return cmdBundle(paths, args[1:], stdout, stderr)
	case "devices":
		return cmdDevices(paths, args[1:], stdout, stderr)
	case "revoke":
		return cmdRevoke(paths, args[1:], stdout, stderr)
	case "off":
		return cmdOff(paths, args[1:], stdout, stderr)
	case "discover":
		return cmdDiscover(paths, args[1:], stdout, stderr)
	case "list":
		return cmdList(paths, args[1:], stdout, stderr)
	case "attach":
		return cmdAttach(paths, args[1:], stdout, stderr)
	case "unshare":
		return cmdUnshare(paths, args[1:], stdout, stderr)
	case "run":
		return cmdRun(paths, args[1:], stdout, stderr)
	case "__exec":
		return cmdExecHelper(args[1:], stderr)
	case "__keep":
		return cmdKeep(args[1:], stderr)
	default:
		fmt.Fprintf(stderr, "rc: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func cmdDaemon(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: daemon takes no arguments\n")
		return 2
	}
	cfg, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	d, err := NewDaemon(paths, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	if err := d.Start(); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "rc: daemon %s pid=%d http=%s", Version, os.Getpid(), d.HTTPAddr())
	if d.TLSAddr() != "" {
		fmt.Fprintf(stderr, " https=%s", d.TLSAddr())
	}
	fmt.Fprintf(stderr, " socket=%s\n", d.Socket())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := 0
	select {
	case <-ctx.Done():
	case err := <-d.Fatal():
		if err != nil {
			fmt.Fprintf(stderr, "rc: daemon error: %v\n", err)
			code = 1
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := d.Stop(shutdownCtx); err != nil {
		fmt.Fprintf(stderr, "rc: shutdown: %v\n", err)
		code = 1
	}
	return code
}

func cmdInstall(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: install takes no arguments\n")
		return 2
	}
	if err := defaultLaunchd(paths).Install(); err != nil {
		fmt.Fprintf(stderr, "rc: install failed: %v\n", err)
		return 1
	}
	if _, err := waitForDaemon(paths, 5*time.Second); err != nil {
		fmt.Fprintf(stderr, "rc: installed but %v\n", err)
		fmt.Fprintf(stderr, "rc: run 'rc doctor' or inspect %s\n", paths.Log)
		return 1
	}
	fmt.Fprintf(stdout, "installed %s\n", paths.Bin)
	fmt.Fprintf(stdout, "launch agent: %s\n", paths.Plist)
	fmt.Fprintf(stdout, "data dir: %s\n", paths.DataDir)
	if !pathListContains(os.Getenv("PATH"), paths.BinDir) {
		fmt.Fprintf(stdout, "note: %s is not in PATH; add this to your shell profile:\n  export PATH=\"%s:$PATH\"\n", paths.BinDir, paths.BinDir)
	}
	fmt.Fprintf(stdout, "rc daemon started. Next: rc run <agent> && rc pair\n")
	return 0
}

func pathListContains(pathEnv, dir string) bool {
	for _, p := range filepath.SplitList(pathEnv) {
		if p == dir {
			return true
		}
	}
	return false
}

func cmdUninstall(paths Paths, args []string, stdout, stderr io.Writer) int {
	purge := false
	for _, a := range args {
		switch a {
		case "--purge":
			purge = true
		default:
			fmt.Fprintf(stderr, "rc: unknown uninstall option %q\n", a)
			return 2
		}
	}
	if err := defaultLaunchd(paths).Uninstall(purge); err != nil {
		fmt.Fprintf(stderr, "rc: uninstall failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "uninstalled LaunchAgent and binary\n")
	if purge {
		fmt.Fprintf(stdout, "removed data directory %s\n", paths.DataDir)
	} else {
		fmt.Fprintf(stdout, "preserved state at %s (use 'rc uninstall --purge' to remove devices and config)\n", paths.DataDir)
	}
	fmt.Fprintf(stdout, "tmux sessions were not modified\n")
	return 0
}

func cmdStart(paths Paths, stdout, stderr io.Writer) int {
	if err := defaultLaunchd(paths).Start(); err != nil {
		fmt.Fprintf(stderr, "rc: start failed: %v\n", err)
		return 1
	}
	if _, err := waitForDaemon(paths, 5*time.Second); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "rc daemon started")
	return 0
}

func cmdStop(paths Paths, stdout, stderr io.Writer) int {
	if err := defaultLaunchd(paths).Stop(); err != nil {
		fmt.Fprintf(stderr, "rc: stop failed: %v\n", err)
		return 1
	}
	if err := waitForDaemonGone(paths, 6*time.Second); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "rc daemon stopped; tmux sessions are unchanged")
	return 0
}

func cmdRestart(paths Paths, stdout, stderr io.Writer) int {
	if err := defaultLaunchd(paths).Restart(); err != nil {
		fmt.Fprintf(stderr, "rc: restart failed: %v\n", err)
		return 1
	}
	if _, err := waitForDaemon(paths, 5*time.Second); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "rc daemon restarted; tmux sessions are unchanged")
	return 0
}

func cmdStatus(paths Paths, stdout, stderr io.Writer) int {
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var st AdminStatus
	if err := client.do(http.MethodGet, "/admin/status", nil, &st); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	uptime := time.Since(st.StartedAt).Round(time.Second)
	fmt.Fprintf(stdout, "version:  %s\n", st.Version)
	fmt.Fprintf(stdout, "pid:      %d (up %s)\n", st.PID, uptime)
	fmt.Fprintf(stdout, "http:     http://%s\n", st.Listen)
	if st.TLSListen != "" {
		fmt.Fprintf(stdout, "https:    https://%s (origin target)\n", st.TLSListen)
	}
	fmt.Fprintf(stdout, "pop:      require_pop=%v (device proof of possession)\n", st.RequirePoP)
	if st.DirectListen != "" {
		fmt.Fprintf(stdout, "direct:   %s exposed=%v (toggle: rc expose on|off)\n", st.DirectListen, st.Exposed)
	}
	if st.DirectListenV4 != "" {
		fmt.Fprintf(stdout, "direct4:  %s exposed=%v (same gate as direct)\n", st.DirectListenV4, st.Exposed)
	}
	if st.ExposedUntil != "" {
		fmt.Fprintf(stdout, "exposed until: %s (auto-off)\n", st.ExposedUntil)
	}
	if st.PCPStatus != "" {
		fmt.Fprintf(stdout, "pcp:      %s\n", st.PCPStatus)
	}
	fmt.Fprintf(stdout, "public:   %s\n", st.PublicURL)
	fmt.Fprintf(stdout, "socket:   %s\n", paths.Socket)
	fmt.Fprintf(stdout, "shared:   %d session(s)\n", st.SharedSessions)
	fmt.Fprintf(stdout, "devices:  %d\n", st.Devices)
	return 0
}

func cmdSetup(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "e2ee" {
		return cmdSetupE2EE(paths, args[1:], stdout, stderr)
	}
	lan := false
	if len(args) == 1 && args[0] == "lan" {
		lan = true
	} else if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: usage: rc setup [lan|e2ee --verifier URL --public-url URL [--listen ADDR]]\n")
		return 2
	}
	cfg, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	out, _, caCreated, changed, err := configureSetup(paths, cfg, lan)
	if err != nil {
		fmt.Fprintf(stderr, "rc: setup: %v\n", err)
		return 1
	}
	if changed {
		if err := saveConfig(paths.Config, out); err != nil {
			fmt.Fprintf(stderr, "rc: setup: save config: %v\n", err)
			return 1
		}
	}
	if lan {
		fmt.Fprintf(stdout, "rc LAN-only setup ready \u2014 remote exposure is OFF\n")
		fmt.Fprintf(stdout, "  https:   %s (mDNS name, no public DNS involved)\n", out.PublicURL)
		fmt.Fprintf(stdout, "  bind:    %s (this Mac's private LAN address only \u2014 unreachable from the Internet)\n", out.DirectListenV4)
	} else {
		fmt.Fprintf(stdout, "rc LAN setup ready \u2014 remote exposure is OFF\n")
		fmt.Fprintf(stdout, "  https:   %s\n", out.PublicURL)
	}
	if caCreated {
		fmt.Fprintf(stdout, "  CA:      new rc CA created; install its profile on your iPhone once so it trusts rc:\n           %s\n", filepath.Join(paths.DataDir, "rc-ca.mobileconfig"))
	}
	fmt.Fprintf(stdout, "Next:\n  rc expose on --ttl 8h\n  rc pair --qr\n(Exposure stays off until you run rc expose on; no tunnel, DNS or router changes are made.)\n")
	return 0
}

func cmdSetupE2EE(paths Paths, args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintf(stderr, "rc: usage: rc setup e2ee --verifier URL --public-url URL [--listen ADDR]\n")
		fmt.Fprintf(stderr, "  --verifier   independent static verifier origin (https), e.g. https://you.github.io/rc-verifier\n")
		fmt.Fprintf(stderr, "  --public-url public tunnel URL of this Mac, e.g. https://rc.example.com\n")
		return 2
	}
	var verifierURL, publicURL, listen string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--verifier":
			if i+1 >= len(args) {
				return usage()
			}
			i++
			verifierURL = args[i]
		case "--public-url":
			if i+1 >= len(args) {
				return usage()
			}
			i++
			publicURL = args[i]
		case "--listen":
			if i+1 >= len(args) {
				return usage()
			}
			i++
			listen = args[i]
		default:
			return usage()
		}
	}
	if verifierURL == "" || publicURL == "" {
		return usage()
	}
	cfg, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	out, _, err := configureSetupE2EE(cfg, verifierURL, publicURL, listen)
	if err != nil {
		fmt.Fprintf(stderr, "rc: setup e2ee: %v\n", err)
		return 1
	}
	if err := saveConfig(paths.Config, out); err != nil {
		fmt.Fprintf(stderr, "rc: setup e2ee: save config: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "rc E2EE setup ready \u2014 remote exposure is OFF\n")
	fmt.Fprintf(stdout, "  tunnel target: %s (ciphertext only; point your tunnel ingress here)\n", out.E2EEListen)
	fmt.Fprintf(stdout, "  verifier:      %s (universal static bootstrap, independent of the tunnel)\n", out.VerifierURL)
	fmt.Fprintf(stdout, "  public URL:    %s\n", out.PublicURL)
	fmt.Fprintf(stdout, "Next:\n  1. publish the verifier/ files from this repo to your static host (see README)\n  2. point your tunnel at %s\n  3. rc restart && rc expose on --ttl 8h && rc pair --qr\n", out.E2EEListen)
	return 0
}

func cmdBundle(paths Paths, args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintf(stderr, "rc: usage: rc bundle info | rc bundle publish | rc bundle require-min <version>\n")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	switch args[0] {
	case "info":
		if len(args) != 1 {
			return usage()
		}
		var resp struct {
			Version uint32 `json:"version"`
			Minimum uint32 `json:"minimum"`
			SHA256  string `json:"sha256"`
		}
		if err := client.do(http.MethodGet, "/admin/bundle", nil, &resp); err != nil {
			fmt.Fprintf(stderr, "rc: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "bundle version=%d minimum=%d sha256=%s\n", resp.Version, resp.Minimum, resp.SHA256)
		return 0
	case "publish":
		if len(args) != 1 {
			return usage()
		}
		var resp struct {
			Version uint32 `json:"version"`
		}
		if err := client.do(http.MethodPost, "/admin/bundle", map[string]any{"action": "publish"}, &resp); err != nil {
			fmt.Fprintf(stderr, "rc: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "published bundle version %d (clients adopt it on next load after verification)\n", resp.Version)
		return 0
	case "require-min":
		if len(args) != 2 {
			return usage()
		}
		v, err := strconv.ParseUint(args[1], 10, 32)
		if err != nil {
			return usage()
		}
		var resp struct {
			Minimum uint32 `json:"minimum"`
		}
		if err := client.do(http.MethodPost, "/admin/bundle", map[string]any{"action": "require-min", "version": uint32(v)}, &resp); err != nil {
			fmt.Fprintf(stderr, "rc: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "minimum bundle version set to %d (older bundles are refused at handshake)\n", resp.Minimum)
		return 0
	default:
		return usage()
	}
}

func cmdExpose(paths Paths, args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintf(stderr, "rc: usage: rc expose on [--ttl DURATION] [--read-only] | rc expose off\n")
		return 2
	}
	if len(args) == 0 || (args[0] != "on" && args[0] != "off") {
		return usage()
	}
	enabled := args[0] == "on"
	var ttlSeconds int64
	readOnly := false
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		if rest[i] == "--read-only" || rest[i] == "--read-only=true" {
			if !enabled {
				return usage()
			}
			readOnly = true
			continue
		}
		if rest[i] == "--read-only=false" {
			if !enabled {
				return usage()
			}
			readOnly = false
			continue
		}
		var val string
		switch {
		case rest[i] == "--ttl":
			if i+1 >= len(rest) {
				return usage()
			}
			val = rest[i+1]
			i++
		case strings.HasPrefix(rest[i], "--ttl="):
			val = strings.TrimPrefix(rest[i], "--ttl=")
		default:
			return usage()
		}
		if !enabled {
			return usage()
		}
		d, err := time.ParseDuration(val)
		if err != nil || d < time.Second || d > maxExposeTTL {
			fmt.Fprintf(stderr, "rc: invalid --ttl %q (duration like 8h, between 1s and %s)\n", val, maxExposeTTL)
			return 2
		}
		ttlSeconds = int64(d / time.Second)
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var resp struct {
		Exposed      bool   `json:"exposed"`
		ExposedUntil string `json:"exposed_until,omitempty"`
		ReadOnly     bool   `json:"read_only,omitempty"`
	}
	if err := client.do(http.MethodPost, "/admin/expose", struct {
		Enabled    bool  `json:"enabled"`
		TTLSeconds int64 `json:"ttl_seconds,omitempty"`
		ReadOnly   bool  `json:"read_only,omitempty"`
	}{Enabled: enabled, TTLSeconds: ttlSeconds, ReadOnly: readOnly}, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	if resp.Exposed {
		mode := "read-write"
		if resp.ReadOnly {
			mode = "read-only"
		}
		if resp.ExposedUntil != "" {
			fmt.Fprintf(stdout, "remote exposure ENABLED (%s) until %s (auto-off)\n", mode, resp.ExposedUntil)
		} else {
			fmt.Fprintf(stdout, "remote exposure ENABLED (%s)\n", mode)
		}
	} else {
		fmt.Fprintf(stdout, "remote exposure disabled\n")
	}
	return 0
}

func cmdPair(paths Paths, args []string, stdout, stderr io.Writer) int {
	qr := false
	replace := false
	for _, a := range args {
		if a == "--qr" && !qr {
			qr = true
			continue
		}
		if a == "--replace" && !replace {
			replace = true
			continue
		}
		fmt.Fprintf(stderr, "rc: usage: rc pair [--qr] [--replace]\n")
		return 2
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var resp AdminPairResponse
	if err := client.do(http.MethodPost, "/admin/pair", struct {
		Replace bool `json:"replace,omitempty"`
	}{Replace: replace}, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	if resp.ReplacedDevice != "" {
		fmt.Fprintf(stdout, "Replaced device %s (revoked; its streams were closed).\n\n", resp.ReplacedDevice)
	}
	fmt.Fprintf(stdout, "Open this single-use enrollment link on your iPhone (expires %s):\n\n%s\n\n", resp.ExpiresAt.Local().Format(time.RFC3339), resp.URL)
	if resp.Fingerprint != "" {
		fmt.Fprintf(stdout, "Mac identity fingerprint (your phone shows the same value \u2014 they must match): %s\n\n", resp.Fingerprint)
	}
	fmt.Fprintln(stdout, "The enrollment secret is in the URL fragment, so it never appears in a URL path, query or log; the pair page sends it exactly once, in the enrollment POST body, over the configured TLS transport. The fragment also carries this Mac's public identity key so the phone can verify enrollment responses. The path capability is single-use and stops working once this link is enrolled or expires.")
	if qr {
		if bin, err := exec.LookPath("qrencode"); err == nil {
			// Feed the enrollment URL via stdin, never argv: process
			// arguments are visible to other local processes and audit
			// logs while the child runs.
			qrCmd := exec.Command(bin, "-t", "UTF8")
			qrCmd.Stdin = strings.NewReader(resp.URL)
			if out, err := qrCmd.Output(); err == nil {
				fmt.Fprintln(stdout, "\nScan with your phone camera:")
				fmt.Fprint(stdout, string(out))
			} else {
				fmt.Fprintln(stderr, "rc: qrencode failed; use the link above")
			}
		} else {
			fmt.Fprintln(stderr, "rc: qrencode not found (optional: brew install qrencode); use the link above")
		}
	}
	return 0
}

func cmdDevices(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: devices takes no arguments\n")
		return 2
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var resp struct {
		Devices []DeviceView `json:"devices"`
	}
	if err := client.do(http.MethodGet, "/admin/devices", nil, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	if len(resp.Devices) == 0 {
		fmt.Fprintln(stdout, "No paired devices.")
		return 0
	}
	fmt.Fprintf(stdout, "%-25s  %-20s  %-20s  %-20s  %s\n", "ID", "NAME", "PAIRED", "LAST SEEN", "EXPIRES")
	for _, d := range resp.Devices {
		status := "active (key-bound)"
		if d.Expired {
			status = "expired"
		} else if !d.HasKey {
			status = "cookie-only (no device key)"
		}
		fmt.Fprintf(stdout, "%-25s  %-20s  %-20s  %-20s  %s (%s)\n",
			d.ID, truncateDisplay(d.Name, 20),
			d.CreatedAt.Local().Format("2006-01-02 15:04"),
			d.LastSeenAt.Local().Format("2006-01-02 15:04"),
			d.ExpiresAt.Local().Format("2006-01-02 15:04"), status)
	}
	return 0
}

func truncateDisplay(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}

func cmdRevoke(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintf(stderr, "rc: usage: rc revoke <device-id-or-prefix>\n")
		return 2
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var resp AdminRevokeResponse
	if err := client.do(http.MethodPost, "/admin/revoke", struct {
		Device string `json:"device"`
	}{args[0]}, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "revoked device %s (%s); active streams closed\n", resp.Device.ID, resp.Device.Name)
	return 0
}

func cmdOff(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: off takes no arguments\n")
		return 2
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var resp AdminOffResponse
	if err := client.do(http.MethodPost, "/admin/off", struct{}{}, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "remote access off: revoked %d device(s), cleared %d shared session(s); tmux sessions left running\n", resp.Devices, resp.Shares)
	return 0
}

func cmdList(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: list takes no arguments\n")
		return 2
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var resp struct {
		Sessions []AdminSession `json:"sessions"`
	}
	if err := client.do(http.MethodGet, "/admin/sessions", nil, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "Shared sessions:")
	if len(resp.Sessions) == 0 {
		fmt.Fprintln(stdout, "No shared sessions. Use 'rc run <command>' or 'rc attach <session>'.")
	} else {
		fmt.Fprintf(stdout, "%-28s  %-6s  %-10s  %-10s  %s\n", "NAME", "ID", "STATUS", "SIZE", "WINDOWS")
		for _, s := range resp.Sessions {
			status := "inactive"
			size := "-"
			if s.Active {
				status = "active"
				size = fmt.Sprintf("%dx%d", s.Width, s.Height)
			}
			fmt.Fprintf(stdout, "%-28s  %-6s  %-10s  %-10s  %d\n", truncateDisplay(s.Name, 28), s.ID, status, size, s.Windows)
		}
	}
	rows, _, derr := discoverRows(paths)
	fmt.Fprintln(stdout, "\nDiscoverable tmux sessions (not shared):")
	if derr != nil {
		fmt.Fprintf(stdout, "local discovery unavailable: %v\n", derr)
		return 0
	}
	var extra []discoverRow
	for _, r := range rows {
		if r.mark != "shared" {
			extra = append(extra, r)
		}
	}
	if len(extra) == 0 {
		fmt.Fprintln(stdout, "None.")
	} else {
		printDiscoverRows(stdout, extra)
		fmt.Fprintln(stdout, "Share one with: rc attach <session-name>")
	}
	return 0
}

type discoverRow struct {
	raw  RawSession
	mark string
}

func sortRawSessions(sessions []RawSession) {
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].Name == sessions[j].Name {
			return sessions[i].ID < sessions[j].ID
		}
		return sessions[i].Name < sessions[j].Name
	})
}

func shareMark(raw RawSession, shares []AdminSession) string {
	for _, sh := range shares {
		if sh.ID == raw.ID && sh.Created == raw.Created && sh.ServerPID == raw.ServerPID {
			return "shared"
		}
	}
	for _, sh := range shares {
		if sh.ID == raw.ID {
			return "stale share"
		}
	}
	return "not shared"
}

func fetchShares(paths Paths) ([]AdminSession, error) {
	client, err := newAdminClient(paths)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Sessions []AdminSession `json:"sessions"`
	}
	if err := client.do(http.MethodGet, "/admin/sessions", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Sessions, nil
}

// discoverRows lists local tmux sessions and marks each against the
// daemon's shared set when the daemon is reachable. The boolean reports
// whether shared status is authoritative (daemon reachable).
func discoverRows(paths Paths) ([]discoverRow, bool, error) {
	tm, err := newLocalTmux()
	if err != nil {
		return nil, false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sessions, err := tm.ListSessions(ctx)
	if err != nil {
		return nil, false, err
	}
	sortRawSessions(sessions)
	shares, serr := fetchShares(paths)
	rows := make([]discoverRow, 0, len(sessions))
	for _, s := range sessions {
		mark := "unknown"
		if serr == nil {
			mark = shareMark(s, shares)
		}
		rows = append(rows, discoverRow{raw: s, mark: mark})
	}
	return rows, serr == nil, nil
}

func printDiscoverRows(w io.Writer, rows []discoverRow) {
	fmt.Fprintf(w, "%-28s  %-6s  %-24s  %-12s  %-10s  %s\n", "NAME", "ID", "COMMAND", "SHARED", "SIZE", "WINDOWS")
	for _, r := range rows {
		size := "-"
		if r.raw.Width > 0 {
			size = fmt.Sprintf("%dx%d", r.raw.Width, r.raw.Height)
		}
		fmt.Fprintf(w, "%-28s  %-6s  %-24s  %-12s  %-10s  %d\n",
			truncateDisplay(r.raw.Name, 28), r.raw.ID, truncateDisplay(r.raw.CurrentCommand, 24), r.mark, size, r.raw.Windows)
	}
}

func cmdDiscover(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: discover takes no arguments\n")
		return 2
	}
	rows, daemonOK, err := discoverRows(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	if len(rows) == 0 {
		fmt.Fprintln(stdout, "No tmux sessions found.")
		return 0
	}
	printDiscoverRows(stdout, rows)
	if !daemonOK {
		fmt.Fprintln(stdout, "note: daemon not running, shared status unknown (run: rc start)")
	}
	return 0
}

func selectSessionInteractive(paths Paths, stdout, stderr io.Writer) (string, int) {
	shares, err := fetchShares(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\nrun 'rc install' or start the daemon first\n", err)
		return "", 1
	}
	tm, err := newLocalTmux()
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return "", 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sessions, err := tm.ListSessions(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return "", 1
	}
	if len(sessions) == 0 {
		fmt.Fprintln(stdout, "No tmux sessions found. Start one with 'rc run <command>'.")
		return "", 1
	}
	sortRawSessions(sessions)
	fmt.Fprintln(stdout, "Available tmux sessions:")
	for i, s := range sessions {
		size := "-"
		if s.Width > 0 {
			size = fmt.Sprintf("%dx%d", s.Width, s.Height)
		}
		fmt.Fprintf(stdout, " %2d. %s (%s, %s, %s) [%s]\n", i+1, s.Name, s.ID, truncateDisplay(s.CurrentCommand, 24), size, shareMark(s, shares))
	}
	fmt.Fprint(stdout, "Select a session by number or name (Enter to cancel): ")
	line, _ := bufio.NewReader(cliStdin).ReadString('\n')
	choice := strings.TrimSpace(line)
	if choice == "" {
		fmt.Fprintln(stderr, "rc: no session selected")
		return "", 2
	}
	if n, aerr := strconv.Atoi(choice); aerr == nil {
		if n < 1 || n > len(sessions) {
			fmt.Fprintf(stderr, "rc: invalid selection %q\n", choice)
			return "", 2
		}
		return sessions[n-1].Name, 0
	}
	for _, s := range sessions {
		if s.Name == choice {
			return choice, 0
		}
	}
	fmt.Fprintf(stderr, "rc: unknown session %q\n", choice)
	return "", 2
}

func cmdAttach(paths Paths, args []string, stdout, stderr io.Writer) int {
	pid := 0
	session := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--pid":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "rc: --pid requires a value\n")
				return 2
			}
			i++
			parsed, aerr := strconv.Atoi(args[i])
			if aerr != nil || parsed <= 1 {
				fmt.Fprintf(stderr, "rc: invalid pid %q\n", args[i])
				return 2
			}
			pid = parsed
		default:
			if strings.HasPrefix(args[i], "-") {
				fmt.Fprintf(stderr, "rc: unknown attach option %q\n", args[i])
				return 2
			}
			if session != "" {
				fmt.Fprintf(stderr, "rc: usage: rc attach <session> | rc attach --pid <pid>\n")
				return 2
			}
			session = args[i]
		}
	}
	if session != "" && pid != 0 {
		fmt.Fprintf(stderr, "rc: usage: rc attach [<session>] | rc attach --pid <pid>\n")
		return 2
	}
	if session == "" && pid == 0 {
		if !stdinIsTTY() {
			rows, _, derr := discoverRows(paths)
			switch {
			case derr != nil:
				fmt.Fprintf(stdout, "local discovery unavailable: %v\n", derr)
			case len(rows) == 0:
				fmt.Fprintln(stdout, "No tmux sessions found.")
			default:
				printDiscoverRows(stdout, rows)
			}
			fmt.Fprintln(stderr, "rc: usage: rc attach <session> | rc attach --pid <pid> (run in a terminal for interactive selection)")
			return 2
		}
		name, code := selectSessionInteractive(paths, stdout, stderr)
		if code != 0 {
			return code
		}
		session = name
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	req := struct {
		Session string `json:"session"`
		PID     int    `json:"pid"`
	}{Session: session, PID: pid}
	var resp AdminShareResponse
	if err := client.do(http.MethodPost, "/admin/share", req, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	if resp.Added {
		fmt.Fprintf(stdout, "shared %s (%s)\n", resp.Share.Name, resp.Share.SessionID)
	} else {
		fmt.Fprintf(stdout, "already shared: %s (%s)\n", resp.Share.Name, resp.Share.SessionID)
	}
	return 0
}

func cmdUnshare(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintf(stderr, "rc: usage: rc unshare <session>\n")
		return 2
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var resp struct {
		Removed int `json:"removed"`
	}
	if err := client.do(http.MethodPost, "/admin/unshare", struct {
		Session string `json:"session"`
	}{args[0]}, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "unshared %d record(s)\n", resp.Removed)
	return 0
}

func cmdRun(paths Paths, args []string, stdout, stderr io.Writer) int {
	name := ""
	detach := false
	rest := args
	// Small manual flag parser so command flags after the command are preserved.
	for len(rest) > 0 {
		a := rest[0]
		if a == "--" {
			rest = rest[1:]
			break
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
		switch a {
		case "--name":
			if len(rest) < 2 {
				fmt.Fprintf(stderr, "rc: --name requires a value\n")
				return 2
			}
			name = rest[1]
			rest = rest[2:]
		case "--detach":
			detach = true
			rest = rest[1:]
		case "-h", "--help":
			fmt.Fprintf(stdout, "usage: rc run [--name NAME] [--detach] -- <command> [args...]\n")
			return 0
		default:
			fmt.Fprintf(stderr, "rc: unknown run option %q\n", a)
			return 2
		}
	}
	if len(rest) == 0 {
		fmt.Fprintf(stderr, "rc: usage: rc run [--name NAME] [--detach] -- <command> [args...]\n")
		return 2
	}
	command, cmdArgs := rest[0], rest[1:]
	if _, err := newAdminClient(paths); err != nil {
		fmt.Fprintf(stderr, "rc: %v\nrun 'rc install' or start the daemon first\n", err)
		return 1
	}
	tm, err := newLocalTmux()
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	cmdPath, err := exec.LookPath(command)
	if err != nil {
		fmt.Fprintf(stderr, "rc: command not found: %s\n", command)
		return 1
	}
	cmdPath, err = filepath.Abs(cmdPath)
	if err != nil {
		fmt.Fprintf(stderr, "rc: resolve command: %v\n", err)
		return 1
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "rc: get working directory: %v\n", err)
		return 1
	}
	rcBin, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "rc: locate rc executable: %v\n", err)
		return 1
	}
	rcBin, err = filepath.Abs(rcBin)
	if err != nil {
		fmt.Fprintf(stderr, "rc: resolve rc executable: %v\n", err)
		return 1
	}
	if os.Getenv("RC_DEBUG") == "1" {
		tm.DebugLog = func(cmd string) { fmt.Fprintf(stderr, "rc: tmux %s\n", cmd) }
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	meta, created, err := startOrReuseSession(ctx, tm, paths, rcBin, name, cwd, cmdPath, cmdArgs, os.Environ())
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	client, err := newAdminClient(paths)
	if err == nil {
		var resp AdminShareResponse
		err = client.do(http.MethodPost, "/admin/share", struct {
			SessionID string `json:"session_id"`
			Name      string `json:"name"`
			Created   int64  `json:"created"`
			ServerPID int    `json:"server_pid"`
		}{meta.SessionID, meta.Name, meta.Created, meta.ServerPID}, &resp)
	}
	if err != nil {
		fmt.Fprintf(stderr, "rc: could not share session: %v\n", err)
		if created {
			cctx, ccancel := context.WithTimeout(context.Background(), 3*time.Second)
			// Only clean up the exact session created by this invocation; never a
			// replacement that reused the same tmux session id.
			if cur, merr := tm.SessionMeta(cctx, meta.SessionID); merr == nil &&
				cur.Name == meta.Name && cur.Created == meta.Created && cur.ServerPID == meta.ServerPID {
				_, _ = tm.run(cctx, nil, "kill-session", "-t", meta.SessionID)
			}
			ccancel()
		}
		return 1
	}
	if detach {
		fmt.Fprintf(stdout, "%s (%s)\n", meta.Name, meta.SessionID)
		return 0
	}
	fmt.Fprintf(stderr, "rc: session %s (%s) shared with rc; detach with tmux prefix + d\n", meta.Name, meta.SessionID)
	if err := tm.AttachSession(meta.SessionID); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		fmt.Fprintf(stderr, "rc: attach: %v\n", err)
		return 1
	}
	return 0
}

func cmdExecHelper(args []string, stderr io.Writer) int {
	if len(args) < 2 {
		fmt.Fprintf(stderr, "rc: __exec: usage: __exec <env-file> <command> [args...]\n")
		return 2
	}
	envFile, command, cmdArgs := args[0], args[1], args[2:]
	if !filepath.IsAbs(envFile) || !strings.HasPrefix(filepath.Base(envFile), "env-") || hasControl(envFile) {
		fmt.Fprintf(stderr, "rc: __exec: invalid environment file\n")
		return 2
	}
	if !filepath.IsAbs(command) || hasControl(command) {
		fmt.Fprintf(stderr, "rc: __exec: invalid command\n")
		return 2
	}
	info, err := os.Lstat(envFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Mode().Perm() != 0o600 {
		fmt.Fprintf(stderr, "rc: __exec: unsafe environment file\n")
		return 2
	}
	if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
		fmt.Fprintf(stderr, "rc: __exec: environment file owner mismatch\n")
		return 2
	}
	parent := filepath.Dir(envFile)
	pinfo, err := os.Lstat(parent)
	if err != nil || !pinfo.IsDir() || pinfo.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(stderr, "rc: __exec: unsafe environment directory\n")
		return 2
	}
	if uid, ok := fileOwnerUID(pinfo); !ok || int(uid) != os.Geteuid() {
		fmt.Fprintf(stderr, "rc: __exec: environment directory owner mismatch\n")
		return 2
	}
	data, err := os.ReadFile(envFile)
	_ = os.Remove(envFile)
	if err != nil {
		fmt.Fprintf(stderr, "rc: __exec: read environment: %v\n", err)
		return 1
	}
	env, err := decodeEnv(data)
	if err != nil {
		fmt.Fprintf(stderr, "rc: __exec: %v\n", err)
		return 1
	}
	env = mergePaneEnv(env, os.LookupEnv)
	argv := append([]string{command}, cmdArgs...)
	if err := execReplace(command, argv, env); err != nil {
		fmt.Fprintf(stderr, "rc: __exec: %v\n", err)
		return 127
	}
	return 0
}
