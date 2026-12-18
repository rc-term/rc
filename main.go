package main

import (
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
  rc attach <session> | rc attach --pid <pid>
  rc unshare <session>
  rc list
  rc pair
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
		fmt.Fprintf(stdout, "rc %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "daemon":
		return cmdDaemon(paths, args[1:], stdout, stderr)
	case "install":
		return cmdInstall(paths, args[1:], stdout, stderr)
	case "uninstall":
		return cmdUninstall(paths, args[1:], stdout, stderr)
	case "start":
		return cmdStart(paths, stdout, stderr)
	case "stop":
		return cmdStop(paths, stdout, stderr)
	case "restart":
		return cmdRestart(paths, stdout, stderr)
	case "status":
		return cmdStatus(paths, stdout, stderr)
	case "doctor":
		return runDoctor(paths, stdout, stderr)
	case "pair":
		return cmdPair(paths, args[1:], stdout, stderr)
	case "devices":
		return cmdDevices(paths, args[1:], stdout, stderr)
	case "revoke":
		return cmdRevoke(paths, args[1:], stdout, stderr)
	case "off":
		return cmdOff(paths, args[1:], stdout, stderr)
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
	if st.ReverseProxy {
		fmt.Fprintf(stdout, "proxy:    loopback reverse-proxy mode (no local TLS)\n")
	}
	fmt.Fprintf(stdout, "public:   %s\n", st.PublicURL)
	fmt.Fprintf(stdout, "socket:   %s\n", paths.Socket)
	fmt.Fprintf(stdout, "shared:   %d session(s)\n", st.SharedSessions)
	fmt.Fprintf(stdout, "devices:  %d\n", st.Devices)
	return 0
}

func cmdPair(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "rc: pair takes no arguments\n")
		return 2
	}
	client, err := newAdminClient(paths)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var resp AdminPairResponse
	if err := client.do(http.MethodPost, "/admin/pair", struct{}{}, &resp); err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Open this single-use enrollment link on your iPhone (expires %s):\n\n%s\n\n", resp.ExpiresAt.Local().Format(time.RFC3339), resp.URL)
	fmt.Fprintln(stdout, "The code is in the URL fragment (never sent to the server or logs).")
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
		status := "active"
		if d.Expired {
			status = "expired"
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
	if len(resp.Sessions) == 0 {
		fmt.Fprintln(stdout, "No shared sessions. Use 'rc run <command>' or 'rc attach <session>'.")
		return 0
	}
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
	return 0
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
			if _, err := fmt.Sscanf(args[i], "%d", &pid); err != nil || pid <= 1 {
				fmt.Fprintf(stderr, "rc: invalid pid %q\n", args[i])
				return 2
			}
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
	if (session == "") == (pid == 0) {
		fmt.Fprintf(stderr, "rc: usage: rc attach <session> | rc attach --pid <pid>\n")
		return 2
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
	tmuxBin, err := exec.LookPath("tmux")
	if err != nil {
		fmt.Fprintf(stderr, "rc: tmux not found in PATH; install tmux (e.g. brew install tmux)\n")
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
	tm := &Tmux{Bin: tmuxBin, Timeout: defaultTmuxTimeout}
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
