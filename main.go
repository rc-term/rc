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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

const usageText = `rc — run any CLI persistently; detach, reconnect, control it securely from anywhere

USAGE
  rc <command> [flags]

DAILY USE (native sessions, no daemon required)
  rc run [--name NAME] [--detach] -- <command> [args...]
  rc ls
  rc attach [<session>|<session-id-prefix>|<pid>]
  rc stop <session>
  rc share <session>          share a session with the remote daemon
  rc unshare <session>
  rc attach --pid <pid>       attach by managed child PID
  rc on [--ttl DUR] [--read-only]   enable remote access (alias: expose on)
  rc off [--revoke]         suspend remote access (--revoke also revokes paired devices)
  rc pair [--qr|--link-only] [--replace]
  rc setup [--public-url URL] [--create-tunnel]
  rc bundle info|publish|require-min <version>
  rc expose on|off
  rc devices
  rc revoke <device-id-or-prefix>

  Detach from an attached session with Ctrl+\ (session keeps running).

SERVICE / LIFECYCLE (macOS launchd)
  rc install
  rc uninstall [--purge]
  rc start | stop | restart
  rc status
  rc verify                   prove E2EE (local/tunnel/device levels)
  rc doctor
  rc daemon
  rc version

Setup:  go build -trimpath -o rc . && ./rc install
Then:   rc run <agent>   &&   rc pair
`

// cliStdin and stdinIsTTY are overridable in tests.
var cliStdin io.Reader = os.Stdin

// writerIsTTY reports whether w is a character terminal.
func writerIsTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	_, err := termGet(f)
	return err == nil
}

var stdinIsTTY = func() bool {
	// ModeCharDevice is true for /dev/null too; a termios ioctl is
	// the only reliable TTY test.
	_, err := termGet(os.Stdin)
	return err == nil
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		// Interactive TTY: guided dashboard. Noninteractive:
		// usage text (never hangs waiting for keys).
		if stdinIsTTY() && writerIsTTY(stdout) {
			if paths, err := ResolvePaths(); err == nil {
				return cmdDashboard(paths, stdout, stderr)
			}
		}
		fmt.Fprint(stdout, usageText)
		return 0
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	// Internal keeper entry point: dispatched before path
	// resolution because keepers run with a minimal environment
	// (no HOME/RC_HOME) by design.
	if args[0] == "__keep" {
		return cmdKeep(args[1:], stderr)
	}
	paths, err := ResolvePaths()
	if err != nil && args[0] != "version" {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	switch args[0] {
	case "version":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "rc: version takes no arguments\n")
			return 2
		}
		fmt.Fprintf(stdout, "rc %s (%s/%s)\n", buildInfo(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "daemon":
		return cmdDaemon(paths, args[1:], stdout, stderr)
	case "install":
		return cmdInstall(paths, args[1:], stdout, stderr)
	case "uninstall":
		return cmdUninstall(paths, args[1:], stdout, stderr)
	case "start", "restart", "status", "doctor", "verify":
		if len(args) > 1 {
			fmt.Fprintf(stderr, "rc: %s takes no arguments\n", args[0])
			return 2
		}
		switch args[0] {
		case "start":
			return cmdStart(paths, stdout, stderr)
		case "restart":
			return cmdRestart(paths, stdout, stderr)
		case "status":
			return cmdStatus(paths, stdout, stderr)
		case "verify":
			return cmdVerify(paths, nil, stdout, stderr)
		default:
			return runDoctor(paths, stdout, stderr)
		}
	case "stop":
		// Bare `rc stop` stops the daemon (back-compat); with a
		// selector it stops that managed session.
		if len(args) == 1 {
			return cmdDaemonStop(paths, stdout, stderr)
		}
		return cmdStop(paths, args[1:], stdout, stderr)
	case "setup":
		setupStderr := stderr
		var capture *captureWriter
		if os.Getenv("RC_SETUP_RETURN") != "" {
			capture = &captureWriter{w: stderr}
			setupStderr = capture
		}
		code := cmdSetup(paths, args[1:], stdout, setupStderr)
		if os.Getenv("RC_SETUP_RETURN") != "" {
			// Dashboard-launched setup: hand the terminal back
			// to a fresh dashboard (outcome seeded via result
			// file, first error line preserved) instead of
			// dropping the user at a shell.
			msg := ""
			if capture != nil {
				msg = firstErrorLine(capture.buf)
			}
			writeSetupResult(paths, code, msg)
			if exe, err := os.Executable(); err == nil {
				if err := syscall.Exec(exe, []string{exe}, filterEnvPrefix(os.Environ(), "RC_SETUP_RETURN=")); err != nil {
					fmt.Fprintf(stderr, "rc: return to dashboard: %v\n", err)
				}
			}
		}
		return code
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
	case "list", "ls":
		return cmdList(paths, args[1:], stdout, stderr)
	case "attach":
		return cmdAttach(paths, args[1:], stdout, stderr)
	case "share":
		return cmdShare(paths, args[1:], stdout, stderr)
	case "on":
		return cmdExpose(paths, append([]string{"on"}, args[1:]...), stdout, stderr)
	case "unshare":
		return cmdUnshare(paths, args[1:], stdout, stderr)
	case "run":
		return cmdRun(paths, args[1:], stdout, stderr)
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
	// Take the single-daemon lock BEFORE any state is loaded or
	// reconciled, so a second daemon can never mutate/publish
	// state under the running one (the lock is the authority).
	if err := ensurePrivateDir(paths.DataDir); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	daemonLock, err := acquireDaemonLock(paths.DataDir)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	defer daemonLock.Close()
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
	d.lock = daemonLock
	if err := d.Start(); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "rc: daemon %s pid=%d http=%s", Version, os.Getpid(), d.HTTPAddr())
	fmt.Fprintf(stderr, " socket=%s\n", d.Socket())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code := 0
	select {
	case <-ctx.Done():
	case <-d.Done():
		// Stop completed via the admin RPC (or another path
		// that bypasses signals/Fatal): exit instead of
		// leaking a zombie daemon. The Stop call below is
		// idempotent (stopOnce) and returns immediately.
	case err := <-d.Fatal():
		if err != nil {
			fmt.Fprintf(stderr, "rc: daemon error: %v\n", err)
			code = 1
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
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
	if !isDefaultInstance(paths) {
		fmt.Fprintf(stderr, "rc: install manages the default installation only (data dir %s is not the default ~/.rc); unset RC_HOME to install, or use 'rc on'/'rc run' for isolated instances\n", paths.DataDir)
		return 1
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
	fmt.Fprintf(stdout, "rc daemon started. Next: rc run <agent>, then open the dashboard with bare `rc` (remote stays OFF until `rc on`)\n")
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
	if !isDefaultInstance(paths) {
		fmt.Fprintf(stderr, "rc: uninstall manages the default installation only (data dir %s is not the default ~/.rc); unset RC_HOME to uninstall, or delete the isolated data dir manually\n", paths.DataDir)
		return 1
	}
	if purge {
		// Purging deletes the data dir, which for keepers means
		// their runtime sockets/metadata. Refuse while any verified
		// keeper session exists (discovery already rejects
		// stale/reused-pid metadata via the start-token check),
		// and fail closed when session state cannot be verified
		// at all instead of treating undiscovered keepers as gone.
		live, derr := discoverSessionsStrict(paths.RunDir)
		if derr != nil {
			fmt.Fprintf(stderr, "rc: refusing --purge: cannot verify keeper sessions (%v); stop keepers manually or remove the entry, then retry\n", derr)
			return 1
		}
		if len(live) > 0 {
			fmt.Fprintf(stderr, "rc: refusing --purge: %d keeper session(s) still exist; stop them first ('rc ls', then 'rc stop <name>')\n", len(live))
			return 1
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
	fmt.Fprintf(stdout, "keeper sessions were not modified\n")
	return 0
}

func cmdStart(paths Paths, stdout, stderr io.Writer) int {
	if !useLaunchdForDaemon(paths) {
		// Isolated instance (or no launchd agent installed):
		// start the daemon directly, never via the global label.
		if err := ensureDaemonStarted(paths, stdout); err != nil {
			fmt.Fprintf(stderr, "rc: start failed: %v\n", err)
			return 1
		}
	} else if err := defaultLaunchd(paths).Start(); err != nil {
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

// stopIsolatedDaemon stops the daemon of an isolated RC_HOME via
// its authenticated /admin/shutdown RPC: the daemon stops itself,
// so no PID from a socket or record is ever signalled. The
// launchd label is global (it always manages the DEFAULT ~/.rc
// daemon), so launchd stop/restart must never run under an
// RC_HOME override — that would kill the live production daemon.
func stopIsolatedDaemon(paths Paths, requireRunning bool) error {
	client, err := newAdminClient(paths)
	if err != nil {
		// errDaemonNotRunning (socket absent) is the only
		// benign absence; other construction errors fail closed.
		if !requireRunning && errors.Is(err, errDaemonNotRunning) {
			return nil
		}
		return fmt.Errorf("daemon not running for this data dir: %w", err)
	}
	var resp struct {
		Stopping bool `json:"stopping"`
	}
	if err := client.do(http.MethodPost, "/admin/shutdown", struct{}{}, &resp); err != nil {
		if !requireRunning && strings.Contains(err.Error(), "daemon unreachable") {
			return nil // died between connect and request: already gone
		}
		if strings.Contains(err.Error(), "version mismatch") || strings.Contains(err.Error(), "older rc build") {
			return fmt.Errorf("daemon for this data dir runs an older rc build without a safe shutdown RPC: stop that daemon process manually (confirm its pid and data dir first), then re-run: %w", err)
		}
		return fmt.Errorf("stop daemon for this data dir: %w", err)
	}
	return waitForDaemonGone(paths, 6*time.Second)
}

func cmdDaemonStop(paths Paths, stdout, stderr io.Writer) int {
	if !useLaunchdForDaemon(paths) {
		if err := stopIsolatedDaemon(paths, true); err != nil {
			fmt.Fprintf(stderr, "rc: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "rc daemon stopped; sessions are unchanged")
		return 0
	}
	if err := defaultLaunchd(paths).Stop(); err != nil {
		fmt.Fprintf(stderr, "rc: stop failed: %v\n", err)
		return 1
	}
	if err := waitForDaemonGone(paths, 6*time.Second); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "rc daemon stopped; sessions are unchanged")
	return 0
}

// restartDaemon restarts this instance's daemon in place
// (launchd for the default instance, instance-bound RPC +
// direct start otherwise). Keepers and their child processes
// are never touched: only the disposable daemon process cycles.
func restartDaemon(paths Paths, stdout io.Writer) error {
	if !useLaunchdForDaemon(paths) {
		if err := stopIsolatedDaemon(paths, false); err != nil {
			return err
		}
		if err := ensureDaemonStarted(paths, stdout); err != nil {
			return err
		}
		_, err := waitForDaemon(paths, 5*time.Second)
		return err
	}
	if err := defaultLaunchd(paths).Restart(); err != nil {
		return fmt.Errorf("restart failed: %w", err)
	}
	_, err := waitForDaemon(paths, 5*time.Second)
	return err
}

func cmdRestart(paths Paths, stdout, stderr io.Writer) int {
	if err := restartDaemon(paths, stdout); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "rc daemon restarted; running sessions are unchanged")
	return 0
}

func cmdVerify(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: usage: rc verify\n")
		return 2
	}
	_, aPassed := runVerify(paths, stdout)
	if !aPassed {
		return 1
	}
	return 0
}

func cmdStatus(paths Paths, stdout, stderr io.Writer) int {
	client, err := newAdminClient(paths)
	if err != nil {
		if daemonAbsent(paths) {
			fmt.Fprintf(stdout, "rc ○ daemon not running (sessions keep running locally)\n")
			fmt.Fprintf(stdout, "Start it with: rc install (launchd) or: rc daemon\n")
		} else {
			// Socket/lock present but the daemon cannot be
			// reached: remote state is unknown, never OFF (M12).
			fmt.Fprintf(stdout, "rc ○ daemon unreachable (%v) — remote state unknown; sessions keep running locally\n", err)
			fmt.Fprintf(stdout, "Diagnose with: rc doctor\n")
		}
		return 1
	}
	var st AdminStatus
	if err := client.do(http.MethodGet, "/admin/status", nil, &st); err != nil {
		fmt.Fprintf(stdout, "rc ○ daemon not responding (%v)\n", err)
		return 1
	}
	now := time.Now()
	v := humanStatus(st, now)
	fmt.Fprintln(stdout, v.summaryLine())
	fmt.Fprintln(stdout)
	fmt.Fprintf(stdout, "Remote access:       %s", v.RemoteState)
	if v.ReadOnly && st.Exposed {
		fmt.Fprint(stdout, " (read-only)")
	}
	if v.ExpiresIn != "" {
		fmt.Fprintf(stdout, " — auto-off in %s", v.ExpiresIn)
	}
	fmt.Fprintln(stdout)
	if !st.Exposed {
		fmt.Fprintln(stdout, "                     (your agents keep running locally; `rc on` enables phone access)")
	}
	fmt.Fprintf(stdout, "Daemon:              Running (pid %d, up %s)\n", st.PID, time.Since(st.StartedAt).Round(time.Second))
	fmt.Fprintf(stdout, "Cloudflare Tunnel:   %s\n", v.TunnelState)
	fmt.Fprintf(stdout, "E2EE:                %s\n", v.E2EEState)
	fmt.Fprintf(stdout, "Device:              %s\n", v.DeviceState)
	fmt.Fprintf(stdout, "Remote client:       %s\n", v.ClientState)
	if st.Devices == 0 && st.E2EEListen != "" {
		fmt.Fprintln(stdout, "                     (pairing needed: rc pair)")
	}
	fmt.Fprintf(stdout, "Sessions:            %d running · %d remote\n", v.RunningCount, v.RemoteCount)
	for _, s := range st.Sessions {
		fmt.Fprintf(stdout, "  %-16s %-10s %s\n", sanitizeTermText(s.Name), sanitizeTermText(s.Command), sessionAttachLabel(s))
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, "details:")
	uptime := time.Since(st.StartedAt).Round(time.Second)
	fmt.Fprintf(stdout, "version:  %s\n", versionWithStamp(st.Version, st.Commit, st.BuiltAt))
	fmt.Fprintf(stdout, "pid:      %d (up %s)\n", st.PID, uptime)
	if st.E2EEListen != "" {
		// In E2EE mode the loopback HTTP listener is not bound;
		// the ciphertext listener behind the tunnel is.
		fmt.Fprintf(stdout, "e2ee:     %s exposed=%v read_only=%v (verifier %s, bundle v%d)\n", st.E2EEListen, st.Exposed, st.ReadOnly, st.VerifierURL, st.BundleVersion)
	} else {
		fmt.Fprintf(stdout, "http:     http://%s\n", st.Listen)
	}
	fmt.Fprintf(stdout, "pop:      require_pop=%v (device proof of possession)\n", st.RequirePoP)
	if st.Exposed && st.E2EEListen == "" {
		fmt.Fprintf(stdout, "read_only: %v\n", st.ReadOnly)
	}
	if st.ExposedUntil != "" {
		fmt.Fprintf(stdout, "exposed until: %s (auto-off)\n", st.ExposedUntil)
	}
	if st.TunnelMode != "" {
		fmt.Fprintf(stdout, "tunnel:   mode=%s running=%v ready=%v (public URL %s)\n", st.TunnelMode, st.TunnelRunning, st.TunnelReady, st.PublicURL)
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
	if len(args) > 0 && args[0] != "--public-url" && args[0] != "--create-tunnel" && args[0] != "--tunnel-name" && args[0] != "--cloudflared" && args[0] != "--tunnel" && args[0] != "--verifier" {
		fmt.Fprintf(stderr, "rc: usage: rc setup [--public-url URL] [--create-tunnel] [--tunnel-name NAME]\n")
		return 2
	}
	return cmdSetupE2EE(paths, args, stdout, stderr)
}

func cmdSetupE2EE(paths Paths, args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintf(stderr, "rc: usage: rc setup e2ee --verifier URL --public-url URL [--listen ADDR] [--tunnel managed|external] [--create-tunnel [--tunnel-name NAME]] [--tunnel-config PATH] [--cloudflared PATH]\n")
		fmt.Fprintf(stderr, "  --verifier      independent static verifier origin (https), official: https://rc-term.github.io/rc\n")
		fmt.Fprintf(stderr, "  --public-url    public tunnel URL of this Mac, e.g. https://rc.example.com\n")
		fmt.Fprintf(stderr, "  --tunnel        managed: rc starts/stops cloudflared itself; external: your own tunnel points at e2ee_listen\n")
		fmt.Fprintf(stderr, "  --create-tunnel guided: cloudflared login (browser), create/find tunnel, route DNS, write cloudflared.yml\n")
		return 2
	}
	var verifierURL, publicURL, listen, tunnelMode, tunnelName, tunnelConfig, cloudflaredPath string
	publicFromFlag := false
	createTunnel := false
	for i := 0; i < len(args); i++ {
		next := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch args[i] {
		case "--verifier":
			v, ok := next()
			if !ok {
				return usage()
			}
			verifierURL = v
		case "--public-url":
			v, ok := next()
			if !ok {
				return usage()
			}
			publicURL = v
			publicFromFlag = true
		case "--listen":
			v, ok := next()
			if !ok {
				return usage()
			}
			listen = v
		case "--tunnel":
			v, ok := next()
			if !ok || (v != "managed" && v != "external") {
				return usage()
			}
			tunnelMode = v
		case "--create-tunnel":
			createTunnel = true
		case "--tunnel-name":
			v, ok := next()
			if !ok {
				return usage()
			}
			tunnelName = v
		case "--tunnel-config":
			v, ok := next()
			if !ok {
				return usage()
			}
			tunnelConfig = v
		case "--cloudflared":
			v, ok := next()
			if !ok {
				return usage()
			}
			cloudflaredPath = v
		default:
			return usage()
		}
	}
	// Load any existing config tolerantly BEFORE prompting:
	// unparseable or unsafe files (bad JSON, wrong permissions)
	// fail immediately with the real error instead of collecting
	// answers that would be discarded. Load without creating:
	// bad flags must not write a default config.json as a side
	// effect. Re-running setup with no flags reuses the stored
	// verifier/public URL from this config.
	cfg := DefaultConfig()
	if _, serr := os.Stat(paths.Config); serr == nil {
		loaded, _, lerr := loadConfigForSetup(paths.Config)
		if lerr != nil {
			fmt.Fprintf(stderr, "rc: %v\n", lerr)
			return 1
		}
		cfg = loaded
		if verifierURL == "" {
			verifierURL = cfg.VerifierURL
		}
		if publicURL == "" {
			publicURL = cfg.PublicURL
		}
	}
	if verifierURL == "" {
		verifierURL = "https://rc-term.github.io/rc"
	}
	// Guided resolution of the public URL: a stored loopback/http
	// value (local-only installs, pre-E2EE configs) or a missing
	// one must never reach validation unexplained — interactive
	// sessions are asked, scripted ones get the exact flag to pass.
	var br *bufio.Reader
	promptReader := func() *bufio.Reader {
		if br == nil {
			br = bufio.NewReader(cliStdin)
		}
		return br
	}
	if !publicFromFlag && !remotePublicURLUsable(publicURL) {
		if !stdinIsTTY() {
			fmt.Fprintf(stderr, "rc: setup needs a public https URL for this Mac (the address your tunnel serves).\n  rc setup --public-url https://YOUR-DOMAIN\n")
			return 2
		}
		if publicURL != "" {
			fmt.Fprintf(stdout, "Current public URL %s cannot be used for remote access (needs https with a non-loopback host).\n", publicURL)
		}
		fmt.Fprintln(stdout, "Enter the public https URL your Cloudflare Tunnel serves for this Mac, e.g. https://rc.example.com")
		got := ""
		for attempt := 0; attempt < 3 && got == ""; attempt++ {
			ans, ok := promptSetupLine(promptReader(), stdout, "Public URL: ")
			if !ok {
				break
			}
			if remotePublicURLUsable(ans) {
				got = ans
			} else {
				fmt.Fprintln(stderr, "rc: public URL must be https with a non-loopback host, e.g. https://rc.example.com")
			}
		}
		if got == "" {
			fmt.Fprintf(stderr, "rc: setup needs a public https URL.\n  rc setup --public-url https://YOUR-DOMAIN\n")
			return 2
		}
		publicURL = got
	}
	if createTunnel && tunnelMode == "external" {
		return usage()
	}
	if createTunnel {
		tunnelMode = "managed"
	}
	if tunnelName == "" {
		tunnelName = "rc"
	}
	// Idempotent re-setup: flags the user did not pass preserve the
	// stored values instead of resetting tunnel mode/listen (bare
	// `rc setup` from the dashboard must never silently downgrade
	// a managed-tunnel install to unconfigured external mode).
	if tunnelMode == "" {
		tunnelMode = cfg.TunnelMode
	}
	// Guided tunnel-mode choice only when neither flag nor stored
	// config decided it (fresh / pre-E2EE installs); idempotent
	// re-setup of a configured install never prompts.
	if tunnelMode == "" && stdinIsTTY() && !createTunnel {
		defMode := "external"
		if _, err := resolveCloudflaredBin(""); err == nil {
			defMode = "managed"
		}
		fmt.Fprintln(stdout, "How will the Cloudflare Tunnel reach this Mac?")
		fmt.Fprintln(stdout, "  managed  — rc starts and stops cloudflared itself")
		fmt.Fprintln(stdout, "  external — your own tunnel points at the E2EE listener")
		ans, ok := promptSetupLine(promptReader(), stdout, fmt.Sprintf("Tunnel mode (managed/external) [%s]: ", defMode))
		tunnelMode = defMode
		if ok && (ans == "managed" || ans == "external") {
			tunnelMode = ans
		} else if ok && ans != "" {
			fmt.Fprintf(stderr, "rc: unknown tunnel mode %q, using %s\n", ans, defMode)
		}
	}
	if cloudflaredPath == "" && tunnelMode == "managed" {
		cloudflaredPath = cfg.CloudflaredPath
	}
	if tunnelConfig == "" && tunnelMode == "managed" {
		if cfg.TunnelConfig != "" {
			tunnelConfig = cfg.TunnelConfig
		} else {
			tunnelConfig = filepath.Join(paths.DataDir, "cloudflared.yml")
		}
	}
	// Offer guided tunnel creation when managed mode was just
	// chosen interactively and no rc-managed tunnel config exists
	// yet; declining defers to `rc setup --create-tunnel`.
	if tunnelMode == "managed" && !createTunnel && stdinIsTTY() {
		if _, err := os.Stat(tunnelConfig); errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stdout, "No managed tunnel configuration found yet.")
			if ans, ok := promptSetupLine(promptReader(), stdout, "Create and configure the Cloudflare Tunnel now (opens cloudflared login in your browser)? [y/N]: "); ok && (strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes")) {
				createTunnel = true
			} else {
				fmt.Fprintln(stdout, "Skipped — run `rc setup --create-tunnel` when ready.")
			}
		}
	}
	if listen == "" {
		if cfg.E2EEListen != "" {
			listen = cfg.E2EEListen
		} else {
			listen = "127.0.0.1:8787"
		}
	}
	out, _, err := configureSetupE2EEFull(cfg, verifierURL, publicURL, listen, setupE2EEOpts{
		TunnelMode: tunnelMode, CloudflaredPath: cloudflaredPath, TunnelConfig: tunnelConfig,
	})
	if err != nil {
		fmt.Fprintf(stderr, "rc: setup e2ee: %v\n", err)
		if strings.Contains(err.Error(), "public_url") {
			fmt.Fprintln(stderr, "hint: rc setup --public-url https://YOUR-DOMAIN")
		}
		return 1
	}
	// Guided tunnel creation runs only after every local input
	// has validated (no remote side effects on bad flags), and
	// before saving rc config, so a failure leaves the previous
	// configuration untouched.
	if createTunnel {
		bin, rerr := resolveCloudflaredBin(cloudflaredPath)
		if rerr != nil {
			fmt.Fprintf(stderr, "rc: setup e2ee: %v\n", rerr)
			return 1
		}
		certDir := cloudflaredCertDir()
		if certDir == "" {
			fmt.Fprintf(stderr, "rc: setup e2ee: cannot determine ~/.cloudflared directory\n")
			return 1
		}
		u, perr := parsePublicURL(publicURL)
		if perr != nil {
			fmt.Fprintf(stderr, "rc: setup e2ee: %v\n", perr)
			return 1
		}
		opts := tunnelCreateOpts{
			Bin: bin, Name: tunnelName, Hostname: hostFromURL(u),
			Listen: listen, ConfigOut: tunnelConfig,
			CertDir: certDir,
			Stdin:   os.Stdin, Stdout: stdout, Stderr: stderr,
		}
		if cerr := createManagedTunnel(opts); cerr != nil {
			fmt.Fprintf(stderr, "rc: setup e2ee: create tunnel: %v\n", cerr)
			return 1
		}
	}
	if err := saveConfig(paths.Config, out); err != nil {
		fmt.Fprintf(stderr, "rc: setup e2ee: save config: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "rc E2EE setup ready — remote exposure is OFF\n")
	if tunnelMode == "managed" {
		fmt.Fprintf(stdout, "  tunnel:        managed (rc runs cloudflared with %s)\n", out.TunnelConfig)
	} else {
		fmt.Fprintf(stdout, "  tunnel target: %s (ciphertext only; point your tunnel ingress here)\n", out.E2EEListen)
	}
	fmt.Fprintf(stdout, "  verifier:      %s (universal static bootstrap, independent of the tunnel)\n", out.VerifierURL)
	if vu, verr := parseVerifierURL(out.VerifierURL); verr == nil && isGitHubPagesHost(vu) {
		fmt.Fprintf(stdout, "  WARNING: *.github.io project sites share one browser origin (scheme+host, not path) with every other repo on this account. Sibling Pages repos can read this origin's IndexedDB (verifier pins and the device key). Use this origin only if the account hosts no other Pages sites, or bind a dedicated custom domain.\n")
	}
	fmt.Fprintf(stdout, "  public URL:    %s\n", out.PublicURL)
	// H13 reconciliation: a RUNNING daemon keeps serving the
	// configuration it started with. If the saved config differs
	// from the live one, restart the daemon now (keepers and
	// their CLIs are untouched; exposure stays OFF because the
	// gate starts off) so the dashboard O/P keys and `rc on`
	// act on the settings setup just saved — never on a stale
	// daemon that answers "no remote listener configured".
	nextOn := "rc on && rc pair"
	if client, cerr := newAdminClient(paths); cerr == nil {
		var probe AdminStatus
		if client.do(http.MethodGet, "/admin/status", nil, &probe) == nil {
			if liveConfigDiffers(probe, out) {
				fmt.Fprintln(stdout, "  daemon:        running with previous settings — restarting it with the new ones (sessions unchanged, remote still OFF)")
				if rerr := restartDaemon(paths, stdout); rerr != nil {
					fmt.Fprintf(stderr, "rc: setup saved, but restarting the daemon failed: %v\n", rerr)
					fmt.Fprintln(stderr, "hint: run 'rc restart && rc on && rc pair' once the daemon is reachable again")
					return 1
				}
			}
		}
	}
	// Declined/deferred managed-tunnel creation: the config is
	// saved but no tunnel file exists yet — say so plainly and
	// make creation the explicit next step (never claim ready).
	tunnelPending := false
	if tunnelMode == "managed" && out.TunnelConfig != "" {
		if _, serr := os.Stat(out.TunnelConfig); errors.Is(serr, os.ErrNotExist) {
			tunnelPending = true
		}
	}
	if tunnelPending {
		fmt.Fprintf(stdout, "  tunnel:        NOT created yet — remote access cannot start until you complete this step\n")
		nextOn = "rc setup --create-tunnel && rc on && rc pair"
	}
	if tunnelMode == "managed" {
		fmt.Fprintf(stdout, "Next:\n  %s\n", nextOn)
	} else {
		fmt.Fprintf(stdout, "Next:\n  1. publish the verifier/ files from this repo to your static host (see README)\n  2. point your tunnel at %s\n  3. %s\n", out.E2EEListen, nextOn)
	}
	return 0
}

// liveConfigDiffers reports whether the running daemon's
// listener-relevant configuration differs from the just-saved
// one (the subset /admin/status carries).
func liveConfigDiffers(st AdminStatus, saved Config) bool {
	return st.E2EEListen != saved.E2EEListen ||
		st.VerifierURL != saved.VerifierURL ||
		st.PublicURL != saved.PublicURL ||
		st.TunnelMode != saved.TunnelMode ||
		st.CloudflaredPath != saved.CloudflaredPath ||
		st.TunnelConfig != saved.TunnelConfig ||
		st.Listen != saved.Listen ||
		st.RequirePoP != saved.RequirePoP
}

// remotePublicURLUsable reports whether raw can serve as the
// public URL of a remotely exposed install: https scheme with a
// non-loopback host (mirrors the ValidateConfig remote rule).
func remotePublicURLUsable(raw string) bool {
	u, err := parsePublicURL(raw)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && !isLoopbackHostname(hostFromURL(u))
}

// promptSetupLine prints prompt and reads one trimmed line.
// ok=false only on EOF/error with no input read.
func promptSetupLine(r *bufio.Reader, stdout io.Writer, prompt string) (string, bool) {
	fmt.Fprint(stdout, prompt)
	line, err := r.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		return "", false
	}
	return strings.TrimSpace(line), true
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

// useLaunchdForDaemon reports whether the launchd path should be
// used to start the daemon: only for the default data dir (no
// RC_HOME override), where the global plist actually manages
// this instance's daemon.
// canonicalDir resolves symlinks when the path exists, else
// returns the absolute cleaned path.
func canonicalDir(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func canonicalDataDir(paths Paths) string {
	return canonicalDir(paths.DataDir)
}

// isDefaultInstance reports whether paths.DataDir is the user's
// default ~/.rc instance (RC_HOME unset or explicitly set to it,
// symlink aliases resolved). Only the default instance may be
// managed through the global launchd label / installation paths.
func isDefaultInstance(paths Paths) bool {
	// Closure H02: an explicit RC_HOME — even one pointing at
	// ~/.rc, and even with a relocated HOME — is an isolated
	// instance. Identity by path equality alone lets a forged
	// HOME select the GLOBAL launchd label for a non-default
	// data dir. Only the ambient default (no RC_HOME in env)
	// may manage the global installation.
	if os.Getenv("RC_HOME") != "" {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	return canonicalDataDir(paths) == canonicalDir(filepath.Join(home, ".rc"))
}

func useLaunchdForDaemon(paths Paths) bool {
	if !isDefaultInstance(paths) {
		return false
	}
	_, err := os.Stat(paths.Plist)
	return err == nil
}

// ensureDaemonStarted starts the daemon when `rc on` is invoked
// with none running: via launchd when installed, else as a
// detached child of this command (new session, log in the data
// dir) so `rc on` is the single activation step. Sessions are
// never touched either way.
func ensureDaemonStarted(paths Paths, stdout io.Writer) error {
	if held, _ := daemonLockHeld(paths.DataDir); held {
		// A daemon is already starting/running for this data dir:
		// never kickstart or double-spawn, just wait for it.
		if _, err := waitForDaemon(paths, 8*time.Second); err != nil {
			return fmt.Errorf("daemon starting but not reachable: %w (see %s)%s", err, paths.Log, daemonLogTailHint(paths.Log))
		}
		return nil
	}
	// The launchd plist always manages the DEFAULT ~/.rc daemon
	// (paths.Plist is global even under RC_HOME): kickstarting it
	// from an isolated RC_HOME run would kill the live daemon.
	// Only use launchd for the default data dir.
	useLaunchd := useLaunchdForDaemon(paths)
	if useLaunchd {
		fmt.Fprintln(stdout, "rc: starting daemon (launchd)…")
		if err := defaultLaunchd(paths).Start(); err != nil {
			return fmt.Errorf("start daemon via launchd: %w (or run: rc daemon)", err)
		}
	} else {
		fmt.Fprintln(stdout, "rc: starting daemon…")
		if err := ensurePrivateDir(paths.DataDir); err != nil {
			return err
		}
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate rc binary: %w", err)
		}
		logf, err := os.OpenFile(paths.Log, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return fmt.Errorf("open daemon log: %w", err)
		}
		defer logf.Close()
		cmd := exec.Command(exe, "daemon")
		cmd.Env = os.Environ()
		cmd.Stdout = logf
		cmd.Stderr = logf
		cmd.Stdin = nil
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start daemon: %w (or run: rc daemon)", err)
		}
		// Reap promptly even from a long-lived caller (dashboard):
		// an exited child must not zombify until process exit.
		go func() { _ = cmd.Wait() }()
	}
	if _, err := waitForDaemon(paths, 8*time.Second); err != nil {
		return fmt.Errorf("daemon did not become reachable: %w (see %s)%s", err, paths.Log, daemonLogTailHint(paths.Log))
	}
	return nil
}

// daemonLogTailHint returns the daemon log's last error-ish line
// (sanitized, bounded) so startup failures — e.g. bind conflicts
// on the default ports — name their cause instead of only
// pointing at the log file.
func daemonLogTailHint(logPath string) string {
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return ""
	}
	off := st.Size() - 4096
	if off < 0 {
		off = 0
	}
	if _, err := f.Seek(off, 0); err != nil {
		return ""
	}
	buf := make([]byte, st.Size()-off)
	if _, err := io.ReadFull(f, buf); err != nil && len(buf) == 0 {
		return ""
	}
	lines := strings.Split(string(buf), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := sanitizeTermText(strings.TrimSpace(lines[i]))
		if line == "" {
			continue
		}
		if len(line) > 200 {
			line = line[:200]
		}
		return ": " + line
	}
	return ""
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
	if err == nil {
		// A stat-able socket can still be stale (daemon crashed):
		// probe once so rc on recovers instead of failing dead.
		var probe AdminStatus
		if perr := client.do(http.MethodGet, "/admin/status", nil, &probe); perr != nil {
			err = perr
		}
	}
	if err != nil {
		if !enabled && daemonAbsent(paths) {
			// Already off (no daemon holds the lock, nothing
			// exposed): idempotent success. A live daemon whose
			// socket was unlinked still holds the lock and must
			// NOT read as absent — that would lie while exposed.
			fmt.Fprintln(stdout, "remote exposure already disabled (daemon not running; sessions keep running locally)")
			return 0
		}
		if !enabled {
			fmt.Fprintf(stderr, "rc: %v\n", err)
			return 1
		}
		if aerr := ensureDaemonStarted(paths, stdout); aerr != nil {
			fmt.Fprintf(stderr, "rc: %v\n", aerr)
			return 1
		}
		client, err = newAdminClient(paths)
		if err != nil {
			fmt.Fprintf(stderr, "rc: daemon did not become reachable: %v\n", err)
			return 1
		}
	}
	var resp struct {
		Exposed      bool   `json:"exposed"`
		ExposedUntil string `json:"exposed_until,omitempty"`
		ReadOnly     bool   `json:"read_only,omitempty"`
		Tunnel       string `json:"tunnel,omitempty"`
		PublicURL    string `json:"public_url,omitempty"`
		VerifierURL  string `json:"verifier_url,omitempty"`
		Devices      int    `json:"devices"`
		DeviceName   string `json:"device_name,omitempty"`
	}
	// The CLI always states its read-only choice explicitly
	// (pointer, never omitted): a bare `rc on` means writable,
	// `rc on --read-only` means monitoring-only. Omitting the
	// field would retain the previous policy instead.
	readOnlyPtr := &readOnly
	if err := client.do(http.MethodPost, "/admin/expose", struct {
		Enabled    bool  `json:"enabled"`
		TTLSeconds int64 `json:"ttl_seconds,omitempty"`
		ReadOnly   *bool `json:"read_only,omitempty"`
	}{Enabled: enabled, TTLSeconds: ttlSeconds, ReadOnly: readOnlyPtr}, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	if resp.Exposed {
		mode := "read-write"
		if resp.ReadOnly {
			mode = "read-only"
		}
		if resp.ExposedUntil != "" {
			if until := parseStatusTime(resp.ExposedUntil); !until.IsZero() {
				fmt.Fprintf(stdout, "remote access ON (%s) — auto-off in %s (at %s)\n", mode, formatRemaining(until, time.Now()), until.Local().Format("15:04"))
			} else {
				fmt.Fprintf(stdout, "remote access ON (%s) until %s (auto-off)\n", mode, resp.ExposedUntil)
			}
		} else {
			fmt.Fprintf(stdout, "remote access ON (%s)\n", mode)
		}
		if resp.Tunnel == "managed" {
			fmt.Fprintf(stdout, "managed tunnel: started (%s)\n", resp.PublicURL)
		} else if resp.PublicURL != "" {
			fmt.Fprintf(stdout, "public URL: %s\n", resp.PublicURL)
		}
		if resp.VerifierURL != "" {
			fmt.Fprintf(stdout, "open on iPhone: %s/\n", strings.TrimRight(resp.VerifierURL, "/"))
		}
		switch {
		case resp.Devices == 0:
			fmt.Fprintln(stdout, "no device paired yet — pair now: rc pair")
		case resp.DeviceName != "":
			fmt.Fprintf(stdout, "device: %s paired (reconnect from the verifier page; pairing not needed again)\n", resp.DeviceName)
		default:
			fmt.Fprintln(stdout, "device paired (reconnect from the verifier page; pairing not needed again)")
		}
	} else {
		fmt.Fprintf(stdout, "remote exposure disabled\n")
	}
	return 0
}

func cmdPair(paths Paths, args []string, stdout, stderr io.Writer) int {
	// QR is the default on a TTY (scan beats copy-paste, and the
	// enrollment secret stays in the fragment); --link-only opts
	// out, --qr forces it (e.g. when stdout is redirected).
	qr := stdinIsTTY() && writerIsTTY(stdout)
	replace := false
	for _, a := range args {
		if a == "--qr" {
			qr = true
			continue
		}
		if a == "--link-only" {
			qr = false
			continue
		}
		if a == "--replace" && !replace {
			replace = true
			continue
		}
		fmt.Fprintf(stderr, "rc: usage: rc pair [--qr|--link-only] [--replace]\n")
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
	renderPairResult(resp, stdout, stderr, qr)
	return 0
}

// renderPairResult prints the enrollment link/fingerprint and,
// when qr is set and qrencode exists, the scannable QR (fed via
// stdin, never argv: process arguments are visible to other local
// processes and audit logs while the child runs).
func renderPairResult(resp AdminPairResponse, stdout, stderr io.Writer, qr bool) {
	fmt.Fprintf(stdout, "Open this single-use enrollment link on your iPhone (expires %s):\n\n%s\n\n", resp.ExpiresAt.Local().Format(time.RFC3339), resp.URL)
	if resp.Fingerprint != "" {
		fmt.Fprintf(stdout, "Mac identity fingerprint (your phone shows the same value \u2014 they must match): %s\n\n", resp.Fingerprint)
	}
	if strings.Contains(resp.URL, "#v=2&") {
		fmt.Fprintln(stdout, "The QR carries everything in the URL fragment (capability, secret, this Mac's public key, relay) — fragments never reach server or proxy logs. On the phone, the independent verifier pins this Mac only after you confirm the fingerprint above matches, verifies the signed app bundle, and only then redeems the single-use enrollment inside the encrypted channel; the secret never travels as a URL path or query.")
	} else {
		fmt.Fprintln(stdout, "The enrollment secret is in the URL fragment, so it never appears in a URL path, query or log; the pair page sends it exactly once, in the enrollment POST body, over the configured TLS transport. The fragment also carries this Mac's public identity key so the phone can verify enrollment responses. The path capability is single-use and stops working once this link is enrolled or expires.")
	}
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

// truncateDisplay sanitizes first (single choke point for every
// CLI table field), then truncates by runes.
func truncateDisplay(s string, max int) string {
	s = sanitizeTermText(s)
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

// daemonAbsent reports whether positively no daemon owns this
// data dir: the admin socket is missing AND the daemon flock is
// free. A live daemon with an unlinked socket still holds the
// flock, so it reads as present (fail closed, never "already off").
func daemonAbsent(paths Paths) bool {
	if _, err := os.Lstat(paths.Socket); !errors.Is(err, os.ErrNotExist) {
		return false // socket file exists (maybe stale), or stat error: fail closed
	}
	held, err := daemonLockHeld(paths.DataDir)
	if err != nil {
		return false
	}
	return !held
}

// cmdOffDaemonDown performs rc off's revocation contract with no
// daemon running: take the daemon lock (proves absence again),
// then Store.Off() under it so persisted devices/shares cannot
// silently regain access at the next rc on.
func cmdOffDaemonDown(paths Paths, stdout, stderr io.Writer) int {
	if err := ensurePrivateDir(paths.DataDir); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	lock, err := acquireDaemonLock(paths.DataDir)
	if err != nil {
		fmt.Fprintf(stderr, "rc: cannot confirm daemon absence for revocation: %v\n", err)
		return 1
	}
	defer lock.Close()
	store, err := NewStore(paths.State, defaultDeviceTTL)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	devices, shares, err := store.Off()
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "remote access off (daemon not running): revoked %d device(s), cleared %d shared session(s); managed sessions left running\n", devices, shares)
	return 0
}

func cmdOff(paths Paths, args []string, stdout, stderr io.Writer) int {
	// Bare `rc off` SUSPENDS (same semantics as dashboard O and
	// TTL expiry): gate + tunnel close at once and pending
	// enrollments are cancelled, but the paired device, shares
	// and read-only policy are retained — the next `rc on`
	// reconnects without re-pairing. `--revoke` is the old
	// emergency operation: revoke all devices, clear shares
	// (recording pending-restore identities), cancel enrollments.
	revoke := false
	for _, a := range args {
		if a == "--revoke" {
			revoke = true
			continue
		}
		fmt.Fprintf(stderr, "rc: usage: rc off [--revoke]\n")
		return 2
	}
	client, err := newAdminClient(paths)
	if err != nil {
		if errors.Is(err, errDaemonNotRunning) && daemonAbsent(paths) {
			if revoke {
				return cmdOffDaemonDown(paths, stdout, stderr)
			}
			fmt.Fprintln(stdout, "remote access off (daemon not running; suspended — nothing exposed, sessions keep running locally)")
			return 0
		}
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	if !revoke {
		var resp struct {
			Exposed bool `json:"exposed"`
		}
		if err := client.do(http.MethodPost, "/admin/expose", struct {
			Enabled bool `json:"enabled"`
		}{Enabled: false}, &resp); err != nil {
			if daemonAbsent(paths) {
				fmt.Fprintln(stdout, "remote access off (daemon not running; suspended — nothing exposed, sessions keep running locally)")
				return 0
			}
			fmt.Fprintf(stderr, "rc: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "remote access off (suspended): paired device and shares retained; sessions keep running locally (rc off --revoke revokes devices)")
		return 0
	}
	var resp AdminOffResponse
	if err := client.do(http.MethodPost, "/admin/off", struct{}{}, &resp); err != nil {
		if daemonAbsent(paths) {
			return cmdOffDaemonDown(paths, stdout, stderr)
		}
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "remote access off: revoked %d device(s), cleared %d shared session(s); managed sessions left running\n", resp.Devices, resp.Shares)
	return 0
}

func cmdList(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: ls takes no arguments\n")
		return 2
	}
	sessions := discoverSessions(paths.RunDir)
	if len(sessions) == 0 {
		fmt.Fprintln(stdout, "No sessions. Start one with: rc run -- <command>")
		return 0
	}
	shared := map[string]bool{}
	if shares, err := fetchShares(paths); err == nil {
		for _, sh := range shares {
			shared[sh.ID] = true
		}
	}
	printKeeperTable(stdout, sessions, shared)
	return 0
}

func keeperState(s discoveredSession) string {
	if s.Meta.Attached > 0 {
		return "attached"
	}
	return "detached"
}

func printKeeperTable(w io.Writer, sessions []discoveredSession, shared map[string]bool) {
	fmt.Fprintf(w, "%-24s  %-8s  %-7s  %-18s  %-10s  %-8s  %s\n", "NAME", "ID", "PID", "COMMAND", "STATE", "SIZE", "CWD")
	for _, s := range sessions {
		sharedMark := ""
		if shared != nil && shared[s.Meta.SID] {
			sharedMark = " [shared]"
		}
		fmt.Fprintf(w, "%-24s  %-8s  %-7d  %-18s  %-10s  %-8s  %s%s\n",
			truncateDisplay(s.Meta.Name, 24), shortSID(s.Meta.SID), s.Meta.ChildPID,
			truncateDisplay(s.Meta.Command, 18), keeperState(s),
			fmt.Sprintf("%dx%d", s.Meta.Cols, s.Meta.Rows),
			truncateDisplay(s.Meta.Cwd, 48), sharedMark)
	}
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

// selectKeeperInteractive lists live sessions and reads a choice
// (number, name, id-prefix or PID) from cliStdin. Returns the chosen
// session or an exit code (1 = none available, 2 = bad choice).
func selectKeeperInteractive(runDir string, stdout, stderr io.Writer) (discoveredSession, int) {
	sessions := discoverSessions(runDir)
	if len(sessions) == 0 {
		fmt.Fprintln(stdout, "No sessions. Start one with 'rc run -- <command>'.")
		return discoveredSession{}, 1
	}
	fmt.Fprintln(stdout, "Available sessions:")
	for i, s := range sessions {
		fmt.Fprintf(stdout, " %2d. %s (%s, pid %d, %s, %s) [%s]\n", i+1, truncateDisplay(s.Meta.Name, 24),
			shortSID(s.Meta.SID), s.Meta.ChildPID, truncateDisplay(s.Meta.Command, 24),
			truncateDisplay(s.Meta.Cwd, 40), keeperState(s))
	}
	fmt.Fprint(stdout, "Select a session by number, name or PID (Enter to cancel): ")
	line, _ := bufio.NewReader(cliStdin).ReadString('\n')
	choice := strings.TrimSpace(line)
	if choice == "" {
		fmt.Fprintln(stderr, "rc: no session selected")
		return discoveredSession{}, 2
	}
	if n, aerr := strconv.Atoi(choice); aerr == nil && n >= 1 && n <= len(sessions) && !isManagedPIDChoice(sessions, n) {
		return sessions[n-1], 0
	}
	sess, err := resolveSelector(sessions, choice)
	if err != nil {
		if errors.Is(err, errAmbiguousSession) {
			fmt.Fprintf(stderr, "rc: ambiguous selector %q; choose by number\n", choice)
		} else {
			fmt.Fprintf(stderr, "rc: unknown session %q\n", choice)
		}
		return discoveredSession{}, 2
	}
	return sess, 0
}

// isManagedPIDChoice reports whether n is some session's child/keeper
// PID, in which case a numeric choice means that PID, not an index.
func isManagedPIDChoice(sessions []discoveredSession, n int) bool {
	for _, s := range sessions {
		if s.Meta.ChildPID == n || s.Meta.KeeperPID == n {
			return true
		}
	}
	return false
}

// resolveSessionArg resolves attach/stop selectors, falling back to
// interactive selection on a TTY. code != 0 means caller returns it.
func resolveSessionArg(paths Paths, selector string, stdout, stderr io.Writer) (discoveredSession, int) {
	sessions := discoverSessions(paths.RunDir)
	if selector == "" {
		if !stdinIsTTY() {
			if len(sessions) == 0 {
				fmt.Fprintln(stdout, "No sessions. Start one with 'rc run -- <command>'.")
			} else {
				printKeeperTable(stdout, sessions, nil)
			}
			fmt.Fprintln(stderr, "rc: usage: select a session (run in a terminal for interactive selection)")
			return discoveredSession{}, 2
		}
		return selectKeeperInteractive(paths.RunDir, stdout, stderr)
	}
	sess, err := resolveSelector(sessions, selector)
	if err != nil {
		if errors.Is(err, errAmbiguousSession) {
			fmt.Fprintf(stderr, "rc: %v\nrun 'rc ls' to see exact names/PIDs\n", err)
		} else {
			fmt.Fprintf(stderr, "rc: no such session %q (see 'rc ls')\n", selector)
		}
		return discoveredSession{}, 1
	}
	return sess, 0
}

// resolveSessionArgPID resolves an explicit --pid selector strictly:
// managed child PID or keeper PID only, cross-kind ambiguity refused
// (never a session coincidentally named like the number).
func resolveSessionArgPID(paths Paths, pid int, stdout, stderr io.Writer) (discoveredSession, int) {
	sessions := discoverSessions(paths.RunDir)
	converted := make([]backendSession, 0, len(sessions))
	for _, s := range sessions {
		converted = append(converted, keeperToBackend(s))
	}
	match, err := resolvePIDSelector(converted, pid)
	if err != nil {
		if errors.Is(err, errAmbiguousSession) {
			fmt.Fprintf(stderr, "rc: %v\nrun 'rc ls' to see exact names/PIDs\n", err)
		} else {
			fmt.Fprintf(stderr, "rc: no managed session with pid %d (see 'rc ls')\n", pid)
		}
		return discoveredSession{}, 1
	}
	for _, s := range sessions {
		if s.Meta.SID == match.ID {
			return s, 0
		}
	}
	fmt.Fprintf(stderr, "rc: no managed session with pid %d (see 'rc ls')\n", pid)
	return discoveredSession{}, 1
}

func resolveSessionForArg(paths Paths, selector string, pid int, stdout, stderr io.Writer) (discoveredSession, int) {
	if pid != 0 {
		return resolveSessionArgPID(paths, pid, stdout, stderr)
	}
	return resolveSessionArg(paths, selector, stdout, stderr)
}

// findSessionByID returns the discovered session with exactly
// this SID (closure M17): no name, prefix or PID fallback, ever.
func findSessionByID(paths Paths, exactID string) (discoveredSession, bool) {
	for _, s := range discoverSessions(paths.RunDir) {
		if s.Meta.SID == exactID {
			return s, true
		}
	}
	return discoveredSession{}, false
}

// resolveSessionArgID resolves an exact session ID only
// (closure M17): no name, prefix or PID fallback, ever.
func resolveSessionArgID(paths Paths, exactID string, stdout, stderr io.Writer) (discoveredSession, int) {
	if sess, ok := findSessionByID(paths, exactID); ok {
		return sess, 0
	}
	fmt.Fprintf(stderr, "rc: no such session id %q (see 'rc ls')\n", exactID)
	return discoveredSession{}, 1
}

func cmdDiscover(paths Paths, args []string, stdout, stderr io.Writer) int {
	return cmdList(paths, args, stdout, stderr)
}

// parseSelectorArg parses [<session>] [--pid <pid>] shared by
// attach/share/stop. Returns selector ("" = interactive) and pid.
func parseSelectorArg(cmd string, args []string, stderr io.Writer) (string, int, string, bool) {
	selector := ""
	pid := 0
	exactID := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--pid":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "rc: --pid requires a value\n")
				return "", 0, "", false
			}
			i++
			parsed, aerr := strconv.Atoi(args[i])
			if aerr != nil || parsed <= 1 {
				fmt.Fprintf(stderr, "rc: invalid pid %q\n", args[i])
				return "", 0, "", false
			}
			pid = parsed
		case "--id":
			// Closure M17: exact session-ID addressing (used by
			// the dashboard). Never falls back to name/prefix
			// matching — a stale ID whose session exited must
			// not resolve to a new session that happens to
			// carry that string as its name.
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "rc: --id requires a value\n")
				return "", 0, "", false
			}
			i++
			if !keeperSIDRe.MatchString(args[i]) {
				fmt.Fprintf(stderr, "rc: invalid session id %q\n", args[i])
				return "", 0, "", false
			}
			exactID = args[i]
		default:
			if strings.HasPrefix(args[i], "-") {
				fmt.Fprintf(stderr, "rc: unknown %s option %q\n", cmd, args[i])
				return "", 0, "", false
			}
			if selector != "" {
				fmt.Fprintf(stderr, "rc: usage: rc %s [<session>] | rc %s --pid <pid> | rc %s --id <session-id>\n", cmd, cmd, cmd)
				return "", 0, "", false
			}
			selector = args[i]
		}
	}
	if (selector != "" && pid != 0) || (exactID != "" && (selector != "" || pid != 0)) {
		fmt.Fprintf(stderr, "rc: usage: rc %s [<session>] | rc %s --pid <pid> | rc %s --id <session-id>\n", cmd, cmd, cmd)
		return "", 0, "", false
	}
	return selector, pid, exactID, true
}

func localAttachFiles() (termFile, winsizeFile *os.File) {
	// cliStdin is os.Stdin in production; tests stub it, and raw-mode
	// must never be applied to a substituted stdin.
	if cliStdin != io.Reader(os.Stdin) {
		return nil, nil
	}
	if stdinIsTTY() {
		return os.Stdin, os.Stdin
	}
	if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		return nil, os.Stdout
	}
	return nil, nil
}

// cmdAttach attaches the local terminal to a managed session.
func cmdAttach(paths Paths, args []string, stdout, stderr io.Writer) int {
	selector, pid, exactID, ok := parseSelectorArg("attach", args, stderr)
	if !ok {
		return 2
	}
	var sess discoveredSession
	var code int
	if exactID != "" {
		sess, code = resolveSessionArgID(paths, exactID, stdout, stderr)
	} else {
		sess, code = resolveSessionForArg(paths, selector, pid, stdout, stderr)
	}
	if code != 0 {
		return code
	}
	termFile, winsizeFile := localAttachFiles()
	return runLocalClient(sess.SocketPath, sess.Meta.Name, cliStdin, termFile, winsizeFile, stdout, stderr)
}

// cmdShare shares a managed session with the remote daemon. The
// daemon resolves the selector authoritatively (name/sid/pid among
// live keepers); interactive selection happens locally.
func cmdShare(paths Paths, args []string, stdout, stderr io.Writer) int {
	selector, pid, exactID, ok := parseSelectorArg("share", args, stderr)
	if !ok {
		return 2
	}
	if exactID != "" {
		selector = exactID
	}
	// Strict ID mode (closure M17): never fall back to daemon
	// selector resolution, which could name-match a different
	// session carrying this SID string as its name.
	strictID := exactID != ""
	// Resolve the selector LOCALLY to an exact session identity
	// and share by that identity: posting the raw selector would
	// let the daemon resolve it and could divert the share to a
	// different session (H14; selector resolution now prefers
	// exact IDs over names on both sides). PID mode stays
	// daemon-authoritative (ResolvePID). When local discovery
	// has no such session (e.g. a session the daemon sees but
	// this RunDir snapshot missed), fall back to the daemon
	// selector — still ID-first there.
	var exactSess *discoveredSession
	fallbackSelector := ""
	if pid == 0 && strictID {
		// Closure M17 (delta2): --id resolves by exact SID ONLY.
		// resolveLocalSelector would fall through to name
		// matching and could share a decoy session NAMED with
		// the stale SID string. Retry once for the startup
		// race, then fail — never fall back.
		sess, found := findSessionByID(paths, exactID)
		if !found {
			time.Sleep(300 * time.Millisecond)
			sess, found = findSessionByID(paths, exactID)
			if !found {
				fmt.Fprintf(stderr, "rc: no such session id %q (see 'rc ls')\n", exactID)
				return 1
			}
		}
		exactSess = &sess
	} else if pid == 0 {
		if selector == "" {
			sess, code := resolveSessionArg(paths, "", stdout, stderr)
			if code != 0 {
				return code
			}
			exactSess = &sess
		} else if sess, ok := resolveLocalSelector(paths.RunDir, selector); ok {
			exactSess = &sess
		} else {
			// Closure H14: discovery can race a keeper that
			// just started (meta written, PID token not yet
			// visible). Retry once after a brief pause before
			// falling back to daemon-side selector resolution.
			time.Sleep(300 * time.Millisecond)
			if sess, ok := resolveLocalSelector(paths.RunDir, selector); ok {
				exactSess = &sess
			} else if strictID {
				fmt.Fprintf(stderr, "rc: no such session id %q (see 'rc ls')\n", selector)
				return 1
			} else {
				fallbackSelector = selector
			}
		}
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\nrun 'rc install' or start the daemon first\n", err)
		return 1
	}
	var resp AdminShareResponse
	var serr error
	switch {
	case exactSess != nil:
		serr = client.do(http.MethodPost, "/admin/share", shareExactRequest(*exactSess), &resp)
	case fallbackSelector != "":
		serr = client.do(http.MethodPost, "/admin/share", struct {
			Session string `json:"session"`
		}{Session: fallbackSelector}, &resp)
	default:
		serr = client.do(http.MethodPost, "/admin/share", struct {
			PID int `json:"pid"`
		}{PID: pid}, &resp)
	}
	if serr != nil {
		fmt.Fprintf(stderr, "rc: %v\n", serr)
		return 1
	}
	if resp.Added {
		fmt.Fprintf(stdout, "shared %s (%s)\n", resp.Share.Name, resp.Share.SessionID)
	} else {
		fmt.Fprintf(stdout, "already shared: %s (%s)\n", resp.Share.Name, resp.Share.SessionID)
	}
	return 0
}

// cmdStop gracefully stops a managed session via its keeper.
func cmdStop(paths Paths, args []string, stdout, stderr io.Writer) int {
	selector, pid, exactID, ok := parseSelectorArg("stop", args, stderr)
	if !ok {
		return 2
	}
	var sess discoveredSession
	var code int
	if exactID != "" {
		sess, code = resolveSessionArgID(paths, exactID, stdout, stderr)
	} else {
		sess, code = resolveSessionForArg(paths, selector, pid, stdout, stderr)
	}
	if code != 0 {
		return code
	}
	if err := stopKeeper(sess.SocketPath); err != nil {
		fmt.Fprintf(stderr, "rc: stop %s: %v\n", sess.Meta.Name, err)
		return 1
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sess.Dir); os.IsNotExist(err) {
			fmt.Fprintf(stdout, "stopped %s (%s)\n", sess.Meta.Name, shortSID(sess.Meta.SID))
			return 0
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Closure H14: the session dir is keeper-cleaned; if the
	// keeper process itself is verifiably gone (PID + start
	// token), the stop happened even if dir removal lagged.
	if sess.Meta.KeeperPID > 0 && pidStartToken(sess.Meta.KeeperPID) == 0 && !pidAlive(sess.Meta.KeeperPID) {
		fmt.Fprintf(stdout, "stopped %s (%s)\n", sess.Meta.Name, shortSID(sess.Meta.SID))
		return 0
	}
	fmt.Fprintf(stderr, "rc: stop %s: keeper still shutting down\n", sess.Meta.Name)
	return 1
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
	for _, a := range cmdArgs {
		// Arguments go to execve verbatim (never a shell), so
		// tabs/newlines are legitimate child input. NUL is the
		// only byte an argv string cannot represent.
		if strings.ContainsRune(a, 0) {
			fmt.Fprintf(stderr, "rc: invalid argument (NUL byte not allowed)\n")
			return 2
		}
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
	live := discoverSessions(paths.RunDir)
	// Reserve the name atomically before keeper launch so two
	// concurrent `rc run` invocations cannot both claim it
	// (duplicate names would make later selectors ambiguous).
	// Claims are released once the keeper's metadata is published
	// (startKeeper only returns after readiness).
	var releaseName func()
	if name != "" {
		if !sessionNameRe.MatchString(name) {
			fmt.Fprintf(stderr, "rc: invalid --name %q: use letters, digits, '-' and '_' (max 48 chars)\n", name)
			return 2
		}
		for _, s := range live {
			if s.Meta.Name == name {
				fmt.Fprintf(stderr, "rc: session %q already exists (%s, pid %d); attach to it or choose --name\n", name, shortSID(s.Meta.SID), s.Meta.ChildPID)
				return 1
			}
		}
		rel, claimed, cerr := claimSessionName(paths.RunDir, name)
		if cerr != nil {
			fmt.Fprintf(stderr, "rc: reserve session name: %v\n", cerr)
			return 1
		}
		if !claimed {
			if nameClaimAlive(paths.RunDir, name) {
				fmt.Fprintf(stderr, "rc: session name %q is being started by another rc run; choose --name\n", name)
				return 1
			}
			clearStaleNameClaim(paths.RunDir, name)
			rel, claimed, cerr = claimSessionName(paths.RunDir, name)
			if cerr != nil || !claimed {
				fmt.Fprintf(stderr, "rc: session name %q is being started by another rc run; choose --name\n", name)
				return 1
			}
		}
		// L01 recheck: the pre-claim snapshot can be stale — a
		// concurrent launcher may have PUBLISHED this name and
		// released its claim between our snapshot and our claim
		// (published sessions hold no claim file). Re-discover
		// under the claim; a live duplicate releases and fails.
		if sessNow := findLiveSessionByName(paths.RunDir, name); sessNow != nil {
			rel()
			fmt.Fprintf(stderr, "rc: session %q already exists (%s, pid %d); attach to it or choose --name\n", name, shortSID(sessNow.Meta.SID), sessNow.Meta.ChildPID)
			return 1
		}
		releaseName = rel
	} else {
		for attempt := 0; attempt < 16 && releaseName == nil; attempt++ {
			cand := deriveSessionName(cwd, cmdPath, live)
			rel, claimed, cerr := claimSessionName(paths.RunDir, cand)
			if cerr != nil {
				fmt.Fprintf(stderr, "rc: reserve session name: %v\n", cerr)
				return 1
			}
			if claimed {
				// Same L01 recheck as the explicit-name path.
				if findLiveSessionByName(paths.RunDir, cand) != nil {
					rel()
					live = append(live, discoveredSession{Meta: sessionMeta{Name: cand}})
					continue
				}
				name = cand
				releaseName = rel
				break
			}
			if !nameClaimAlive(paths.RunDir, cand) {
				clearStaleNameClaim(paths.RunDir, cand)
				continue
			}
			// A concurrent rc run owns this name: uniquify.
			live = append(live, discoveredSession{Meta: sessionMeta{Name: cand}})
		}
		if releaseName == nil {
			fmt.Fprintf(stderr, "rc: could not reserve a session name; try --name\n")
			return 1
		}
	}
	defer func() {
		if releaseName != nil {
			releaseName()
		}
	}()
	termFile, winsizeFile := localAttachFiles()
	cols, rows := 80, 24
	if c, r, ok := winsizeOfFile(winsizeFile); ok {
		cols, rows = c, r
	}
	sess, err := startKeeper(rcBin, paths.RunDir, name, cmdPath, cmdArgs, cwd, os.Environ(), cols, rows)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	// Keeper metadata is published now: the name reservation has
	// done its job (live discovery sees the session).
	releaseName()
	releaseName = nil
	// Best-effort share with the daemon when it is running, by
	// exact session id (never a re-resolved name). Local sessions
	// must work with no daemon at all. In attach mode the share
	// runs in the background so a fast-exiting command is already
	// being interacted with; in --detach mode it completes before
	// this process exits.
	// The background share writes diagnostics to stderr while the
	// local client also writes there (raw mode): serialize both
	// through one mutex so lines never interleave byte-wise.
	var stderrMu sync.Mutex
	syncStderr := &syncWriter{w: stderr, mu: &stderrMu}
	// Share synchronously (bounded) BEFORE attaching, by exact
	// session identity — never by a name/selector string the
	// daemon might resolve to a different session (H14). The
	// outcome is always reported: a session that silently is
	// not reachable from the phone is a trap, not a feature.
	if serr := shareExactWithDaemon(paths, sess); serr != nil {
		if errors.Is(serr, context.DeadlineExceeded) {
			fmt.Fprintf(syncStderr, "rc: note: %v\n", serr)
			fmt.Fprintf(syncStderr, "      check with: rc status (rc share %s is idempotent and safe to retry)\n", sanitizeTermText(sess.Meta.Name))
		} else {
			fmt.Fprintf(syncStderr, "rc: note: this session is local-only for now (not shared): %v\n", serr)
			fmt.Fprintf(syncStderr, "      share it later with: rc share %s\n", sanitizeTermText(sess.Meta.Name))
		}
	}
	if detach {
		fmt.Fprintf(stdout, "%s (%s)\n", sess.Meta.Name, sess.Meta.SID)
		return 0
	}
	return runLocalClient(sess.SocketPath, sess.Meta.Name, cliStdin, termFile, winsizeFile, stdout, syncStderr)
}

// resolveLocalSelector resolves a selector over on-disk keeper
// discovery using the shared backend resolution order (exact
// ID > unique name > prefix > PID). Ambiguous or missing
// selectors report ok=false; callers fall back to the daemon.
func resolveLocalSelector(runDir, selector string) (discoveredSession, bool) {
	found := discoverSessions(runDir)
	list := make([]backendSession, 0, len(found))
	for _, s := range found {
		list = append(list, backendSession{
			ID: s.Meta.SID, Name: s.Meta.Name, Command: s.Meta.Command,
			ChildPID: s.Meta.ChildPID, KeeperPID: s.Meta.KeeperPID, Created: s.Meta.Created,
		})
	}
	match, err := resolveBackendSelector(list, selector)
	if err != nil {
		return discoveredSession{}, false
	}
	for _, s := range found {
		if s.Meta.SID == match.ID {
			return s, true
		}
	}
	return discoveredSession{}, false
}

// shareExactRequest builds the exact-identity /admin/share body
// for a discovered keeper session.
func shareExactRequest(sess discoveredSession) struct {
	SessionID     string `json:"session_id"`
	Name          string `json:"name"`
	Created       int64  `json:"created"`
	KeeperPID     int    `json:"keeper_pid"`
	KeeperStarted int64  `json:"keeper_started"`
} {
	return struct {
		SessionID     string `json:"session_id"`
		Name          string `json:"name"`
		Created       int64  `json:"created"`
		KeeperPID     int    `json:"keeper_pid"`
		KeeperStarted int64  `json:"keeper_started"`
	}{
		SessionID: sess.Meta.SID, Name: sess.Meta.Name, Created: sess.Meta.Created,
		KeeperPID: sess.Meta.KeeperPID, KeeperStarted: sess.Meta.KeeperStarted,
	}
}

// shareExactWithDaemon registers sess with the daemon by exact
// identity (bounded attempt; daemon absent is the common
// local-only case and returns the dial error for the caller to
// present as guidance).
func shareExactWithDaemon(paths Paths, sess discoveredSession) error {
	client, err := newAdminClient(paths)
	if err != nil {
		return err
	}
	// Closure H14: the client budget must EXCEED the handler's
	// 5s share budget — at 1.5s the client reported local-only
	// while the daemon went on to commit the share, a visible
	// false result. 6s covers handler time plus margin; an
	// absent daemon still fails instantly at dial.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	var resp AdminShareResponse
	err = client.doContext(ctx, http.MethodPost, "/admin/share", shareExactRequest(sess), &resp)
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		// Closure H14 (delta2): a client-side deadline must
		// never be reported as a definite local-only outcome —
		// the daemon may still commit. Surface uncertainty;
		// sharing is idempotent so retrying is safe.
		return fmt.Errorf("share outcome uncertain (deadline exceeded; daemon may have committed): %w", err)
	}
	return err
}

// findLiveSessionByName returns the live discovered session
// with exactly this name, or nil. Used to recheck name freedom
// AFTER claiming (the pre-claim snapshot races publishers).
func findLiveSessionByName(runDir, name string) *discoveredSession {
	for _, s := range discoverSessions(runDir) {
		if s.Meta.Name == name {
			sess := s
			return &sess
		}
	}
	return nil
}

// claimSessionName atomically reserves name for a starting keeper.
// The claim content (claimant pid + start token) is written to a
// temp file first and published with os.Link, so the claim file
// never exists in an empty/partial state and EEXIST is the single
// contention signal. claimed=false means another claim exists
// (inspect with nameClaimAlive; clearStaleNameClaim reclaims dead
// claims under a lock, re-verifying liveness first).
func claimSessionName(runDir, name string) (release func(), claimed bool, err error) {
	dir := filepath.Join(runDir, ".names")
	if err := ensurePrivateDir(dir); err != nil {
		return nil, false, err
	}
	tok := pidStartTokenRetry(os.Getpid())
	if tok == 0 {
		return nil, false, fmt.Errorf("cannot determine own process start token")
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return nil, false, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := fmt.Fprintf(tmp, "%d %d", os.Getpid(), tok); err != nil {
		tmp.Close()
		return nil, false, err
	}
	if err := tmp.Close(); err != nil {
		return nil, false, err
	}
	p := filepath.Join(dir, name+".claim")
	// Publish under the .names lock: stale-reclaim holds the same
	// lock across its liveness check + unlink, so a fresh claim
	// can never land (and be deleted) inside that window.
	lock, err := nameClaimLock(runDir)
	if err != nil {
		return nil, false, err
	}
	linkErr := os.Link(tmpName, p)
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	lock.Close()
	if linkErr != nil {
		if os.IsExist(linkErr) {
			return nil, false, nil
		}
		return nil, false, linkErr
	}
	myTok := tok
	return func() {
		// Remove only our own claim, serialized with reclaimers.
		f, lerr := nameClaimLock(runDir)
		if lerr != nil {
			return
		}
		defer f.Close()
		defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return
		}
		var pid int
		var tok int64
		if _, serr := fmt.Sscanf(string(data), "%d %d", &pid, &tok); serr == nil &&
			pid == os.Getpid() && tok == myTok {
			_ = os.Remove(p)
		}
	}, true, nil
}

// nameClaimLock acquires the .names directory lock serializing
// stale-claim reclamation across concurrent rc run processes.
func nameClaimLock(runDir string) (*os.File, error) {
	dir := filepath.Join(runDir, ".names")
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// nameClaimAlive reports whether a live rc process holds the claim
// (pid start token still matches; 0-token claims fail closed as
// alive so an unverifiable claim is never stolen).
func nameClaimAlive(runDir, name string) bool {
	data, err := os.ReadFile(filepath.Join(runDir, ".names", name+".claim"))
	if err != nil {
		return false
	}
	var pid int
	var tok int64
	if _, err := fmt.Sscanf(string(data), "%d %d", &pid, &tok); err != nil || pid <= 0 {
		return true
	}
	if tok == 0 {
		return true
	}
	return pidStartToken(pid) == tok
}

// clearStaleNameClaim removes the claim for name only if it is
// still dead when re-verified under the .names lock, so a racing
// reclaim can never delete a live peer's fresh claim.
func clearStaleNameClaim(runDir, name string) {
	f, err := nameClaimLock(runDir)
	if err != nil {
		return
	}
	defer f.Close()
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	if nameClaimAlive(runDir, name) {
		return
	}
	_ = os.Remove(filepath.Join(runDir, ".names", name+".claim"))
}

// syncWriter serializes writes from concurrent goroutines sharing
// one stderr sink.
type syncWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// deriveSessionName picks a free session name from the cwd basename
// (falling back to the command basename), uniquified with -2, -3, ...
func deriveSessionName(cwd, cmdPath string, live []discoveredSession) string {
	base := sanitizeSessionBase(filepath.Base(cwd))
	if base == "session" {
		base = sanitizeSessionBase(filepath.Base(cmdPath))
	}
	taken := make(map[string]bool, len(live))
	for _, s := range live {
		taken[s.Meta.Name] = true
	}
	if !taken[base] {
		return base
	}
	for n := 2; ; n++ {
		cand := fmt.Sprintf("%s-%d", base, n)
		if len(cand) > 48 {
			cand = cand[:48]
		}
		if !taken[cand] {
			return cand
		}
	}
}
