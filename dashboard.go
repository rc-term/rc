package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Guided terminal dashboard: `rc` with no arguments on a TTY.
// States come from the same live /admin/status snapshot as
// `rc status` (humanStatus); opening the dashboard never changes
// exposure. Attach/run exit the dashboard and exec the canonical
// command after restoring the terminal, so behavior is identical
// to typing it. Setup is exec'd with RC_SETUP_RETURN=1 and execs
// back into a fresh dashboard when done (success or failure), so
// onboarding never dumps the user at a shell prompt mid-flow.

type readRes struct {
	data []byte
	err  error
}

type dashAction int

const (
	dashNone dashAction = iota
	dashAttach
	dashRun
	dashSetup
	dashPair
	dashVerify
)

type dashMode int

const (
	dashNormal dashMode = iota
	dashPromptNew
	dashConfirmRevoke
)

type dashboard struct {
	paths           Paths
	out             io.Writer
	useColor        bool
	termRaw         bool
	termFile        *os.File
	origTermios     *syscall.Termios
	rawMode         *syscall.Termios
	messageAt       time.Time
	pendingAt       time.Time
	mode            dashMode
	selected        int
	prompt          []rune
	message         string
	pending         []byte // partial escape sequence across reads
	pendingRevokeID string
	// pasting is true between bracketed-paste markers
	// (ESC[200~ … ESC[201~): bytes inside a paste never dispatch
	// as dashboard commands (a pasted 'o' must not toggle remote
	// access, a pasted 'y' must not confirm a revoke — M16).
	pasting bool
	// sigQuit is set when SIGINT/SIGTERM arrives while a
	// full-screen action owns the wait; the main loop honors it
	// right after the action returns.
	sigQuit bool
	// daemonUnknown distinguishes "daemon unreachable" (socket
	// or lock present but status failing) from "daemon absent":
	// unknown must never render as a confident OFF/Stopped (M12).
	daemonUnknown bool
}

func dashboardColorEnabled() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	t := os.Getenv("TERM")
	return t != "" && t != "dumb"
}

// dashLocalSessionRows builds display rows from keeper
// discovery alone (daemon down): local sessions stay visible
// and attachable from the dashboard (M12).
func dashLocalSessionRows(paths Paths) []AdminSessionStatus {
	found := discoverSessions(paths.RunDir)
	out := make([]AdminSessionStatus, 0, len(found))
	for _, s := range found {
		out = append(out, AdminSessionStatus{
			ID: s.Meta.SID, Name: s.Meta.Name, Command: s.Meta.Command,
			Local: s.Meta.Attached > 0,
		})
	}
	return out
}

// refreshStatus fetches daemon status for the dashboard loop,
// distinguishing absent from unreachable and substituting
// locally discovered sessions whenever the daemon cannot be
// asked (M12): local attach never depends on the daemon.
func (d *dashboard) refreshStatus() (AdminStatus, bool) {
	st, ok := fetchDashStatus(d.paths)
	if !ok {
		d.daemonUnknown = !daemonAbsent(d.paths)
		st.Sessions = dashLocalSessionRows(d.paths)
		return st, false
	}
	d.daemonUnknown = false
	return st, true
}

// fetchDashStatus returns the live status snapshot; ok=false when
// the daemon is unreachable (dashboard still renders, attach/run
// still work without it).
func fetchDashStatus(paths Paths) (AdminStatus, bool) {
	client, err := newAdminClient(paths)
	if err != nil {
		return AdminStatus{}, false
	}
	var st AdminStatus
	if err := client.do("GET", "/admin/status", nil, &st); err != nil {
		return AdminStatus{}, false
	}
	return st, true
}

// runDashboard runs the interactive loop until quit or an
// exec-action. termFile may be nil (no raw mode, e.g. tests);
// the caller owns final terminal restoration signalling via the
// returned action.
func runDashboard(paths Paths, stdin io.Reader, stdout io.Writer, termFile *os.File) (dashAction, string, int) {
	return runDashboardMsg(paths, stdin, stdout, termFile, "")
}

func runDashboardMsg(paths Paths, stdin io.Reader, stdout io.Writer, termFile *os.File, initialMsg string) (dashAction, string, int) {
	d := &dashboard{paths: paths, out: stdout, useColor: dashboardColorEnabled()}
	if initialMsg != "" {
		d.setMessage(initialMsg)
	}
	var tio *syscall.Termios
	raw := false
	if termFile != nil {
		if orig, err := termGet(termFile); err == nil {
			tio = orig
			rawMode := *orig
			termMakeRaw(&rawMode)
			if err := termSet(termFile, &rawMode); err == nil {
				raw = true
			}
		}
	}
	if raw {
		d.termRaw = true
		d.termFile = termFile
		d.origTermios = tio
		rm := *tio
		termMakeRaw(&rm)
		d.rawMode = &rm
		fmt.Fprint(stdout, "\x1b[?1049h\x1b[?25l")
	}
	restore := func() {
		if raw {
			fmt.Fprint(stdout, "\x1b[?25h\x1b[?1049l")
			_ = termSet(termFile, tio)
		}
	}
	defer restore()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	reads := make(chan readRes, 4)
	done := make(chan struct{})
	defer close(done)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := stdin.Read(buf)
			var cp []byte
			if n > 0 {
				cp = append([]byte{}, buf[:n]...)
			}
			select {
			case reads <- readRes{cp, rerr}:
			case <-done:
				return
			}
			if rerr != nil {
				close(reads)
				return
			}
		}
	}()

	st, daemonOK := d.refreshStatus()
	d.render(st, daemonOK)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-sigCh:
			return dashNone, "", 0
		case <-ticker.C:
			if len(d.pending) == 1 && d.pending[0] == 0x1b && !d.pasting && time.Since(d.pendingAt) > 100*time.Millisecond {
				// Closure M16: a lone ESC inside a bracketed
				// paste is payload, not a mode cancel.
				d.pending = nil
				d.cancelModes()
			}
			if d.mode != dashConfirmRevoke && d.message != "" && !d.messageAt.IsZero() && time.Since(d.messageAt) > 10*time.Second {
				d.message = ""
			}
			st, daemonOK = d.refreshStatus()
			d.clampSelection(st)
			d.render(st, daemonOK)
		case r, open := <-reads:
			if !open || r.err != nil {
				return dashNone, "", 0
			}
			act, arg, dirty := d.handleKeys(r.data, st, daemonOK)
			if arg == "\x00quit" {
				return dashNone, "", 0
			}
			if act == dashPair || act == dashVerify {
				d.setMessage(d.fullScreenAction(act, daemonOK, reads, sigCh))
				if d.sigQuit {
					return dashNone, "", 0
				}
				st, daemonOK = d.refreshStatus()
				d.clampSelection(st)
				d.render(st, daemonOK)
				continue
			}
			if act != dashNone {
				restore()
				return act, arg, 0
			}
			if dirty {
				st, daemonOK = d.refreshStatus()
			}
			d.clampSelection(st)
			d.render(st, daemonOK)
		}
	}
}

func (d *dashboard) clampSelection(st AdminStatus) {
	if d.selected >= len(st.Sessions) {
		d.selected = len(st.Sessions) - 1
	}
	if d.selected < 0 {
		d.selected = 0
	}
}

func (d *dashboard) c(code, s string) string {
	if !d.useColor {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// sanitizeTermText strips control bytes from keeper-reported
// strings before they are drawn into the terminal frame.
// sanitizeTermText makes untrusted text (session names, cwds,
// device names, error strings) inert for terminal display: C0/C1
// controls (incl. ESC), bidi overrides/isolates and line
// separators are dropped so a field can neither forge rows nor
// drive the terminal. Applied BEFORE width truncation.
func sanitizeTermText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return -1
		}
		switch r {
		case '\u202a', '\u202b', '\u202c', '\u202d', '\u202e', // bidi embeddings/overrides
			'\u2066', '\u2067', '\u2068', '\u2069', // bidi isolates
			'\u200e', '\u200f', // LRM/RLM
			'\u2028', '\u2029': // line/paragraph separators
			return -1
		}
		return r
	}, s)
}

// dashVersion renders the version shown in the dashboard frame:
// the answering daemon's stamped build when reachable, otherwise
// this binary's own stamp (with the daemon down the user still
// sees which rc they launched).
func dashVersion(st AdminStatus, daemonOK bool) string {
	if daemonOK && st.Version != "" {
		return versionWithStamp(st.Version, st.Commit, st.BuiltAt)
	}
	return buildInfo()
}

func (d *dashboard) render(st AdminStatus, daemonOK bool) {
	now := time.Now()
	v := humanStatus(st, now)
	var b strings.Builder
	b.WriteString("\x1b[H")
	// ESC[K per line: a row that shrank since the last frame
	// (footer message replaced, narrower fields) must not leave
	// the previous frame's tail visible ("deviceess" residue).
	line := func(s string) { b.WriteString(s + "\x1b[K\r\n") }
	badge := d.c("2", "REMOTE OFF")
	switch v.RemoteState {
	case "ON":
		badge = d.c("32;1", "REMOTE ON")
	case "DEGRADED":
		badge = d.c("31;1", "REMOTE DEGRADED")
	}
	if !daemonOK && d.daemonUnknown {
		// Closure M12: daemon state unknown must never render
		// an OFF badge — remote state is NOT confirmed OFF.
		badge = d.c("31;1", "REMOTE ?")
	}
	sep := strings.Repeat("─", 52)
	line(d.c("1", "RC") + "  Self-hosted remote terminal          " + badge)
	line(sep)
	line("Version             " + sanitizeTermText(dashVersion(st, daemonOK)))
	if !daemonOK {
		if d.daemonUnknown {
			line(d.c("31;1", "Daemon              ") + "Unknown — not responding (sessions still run locally)")
			line("                    Check `rc doctor`; remote state is NOT confirmed OFF")
		} else {
			line(d.c("31;1", "Daemon              ") + "Stopped — sessions keep running locally")
			line("                    Start with [O] (starts daemon) or: rc install")
		}
	} else {
		remote := v.RemoteState
		if v.ReadOnly {
			remote += " (read-only)"
		} else if !st.Exposed && v.PolicyReadOnly {
			remote += " (next ON: read-only)"
		}
		if v.ExpiresIn != "" {
			remote += " (auto-off in " + v.ExpiresIn + ")"
		}
		line("Remote access       " + remote)
		line("Daemon              Running")
		line("Cloudflare Tunnel   " + v.TunnelState)
		line("E2EE                " + v.E2EEState)
		line("Device              " + v.DeviceState)
		line("Remote client       " + v.ClientState)
	}
	line(sep)
	fmt.Fprintf(&b, "Sessions            %d running · %d remote\x1b[K\r\n", v.RunningCount, v.RemoteCount)
	if daemonOK || len(st.Sessions) > 0 {
		for i, s := range st.Sessions {
			marker := " "
			if i == d.selected {
				marker = d.c("1", ">")
			}
			fmt.Fprintf(&b, "%s %d %-14s %-10s %s\x1b[K\r\n", marker, i+1, sanitizeTermText(s.Name), sanitizeTermText(s.Command), sessionAttachLabel(s))
		}
		if len(st.Sessions) == 0 {
			line("  (none — [N] starts one, e.g. muse or claude)")
		}
	} else {
		line("  (daemon down: sessions still run under their keepers — use `rc ls` / `rc attach <name>` in a shell)")
	}
	line(sep)
	if d.mode == dashPromptNew {
		line("New session app (e.g. claude, codex, zsh) — Enter run, Esc cancel:")
		line("> " + string(d.prompt))
	} else if d.mode == dashConfirmRevoke {
		line(d.message)
	} else {
		line("[A]ttach [N]ew [P]air [V]erify [R]evoke [O]n/off [S]etup [Q]uit")
		line("↑↓/1-9 select · Enter attach · Q quit")
		if d.message != "" {
			line(d.c("33", d.message))
		}
	}
	b.WriteString("\x1b[J")
	fmt.Fprint(d.out, b.String())
}

// setMessage records a footer message with its timestamp (stale
// messages are cleared by the refresh ticker).
func (d *dashboard) setMessage(s string) {
	// Footer text may embed helper/daemon error strings: sanitize
	// so they cannot forge rows or drive the terminal (M22). The
	// renderer's own color wrap is applied after this point.
	d.message = sanitizeTermText(s)
	d.messageAt = time.Now()
}

// cancelModes leaves prompt/confirm modes via ESC: an armed
// revoke is disarmed and the footer says so (never a stale [y/N]).
func (d *dashboard) cancelModes() {
	if d.mode == dashConfirmRevoke {
		d.pendingRevokeID = ""
		d.setMessage("revoke cancelled")
	}
	d.mode = dashNormal
	d.prompt = d.prompt[:0]
	d.pasting = false
}

// handleKeys processes one raw input chunk. Returns an exec-action
// when the dashboard should exit and run a canonical command, and
// dirty=true when live status should be refetched immediately
// (state-changing actions only; navigation/prompt keys reuse the
// cached snapshot).
func (d *dashboard) handleKeys(data []byte, st AdminStatus, daemonOK bool) (dashAction, string, bool) {
	data = append(append([]byte{}, d.pending...), data...)
	d.pending = nil
	dirty := false
	for i := 0; i < len(data); i++ {
		b := data[i]
		if b == 0x1b {
			// Parse a full escape sequence: ESC [ params final /
			// ESC O final / ESC <final>. Incomplete at chunk end:
			// hold as pending (bare ESC flushes via the ticker).
			if i+1 >= len(data) {
				d.pending = append([]byte{}, data[i:]...)
				d.pendingAt = time.Now()
				return dashNone, "", dirty
			}
			if data[i+1] == '[' || data[i+1] == 'O' {
				j := i + 2
				for j < len(data) && j <= i+32 && !(data[j] >= 0x40 && data[j] <= 0x7e) {
					j++
				}
				if j >= len(data) {
					d.pending = append([]byte{}, data[i:]...)
					d.pendingAt = time.Now()
					return dashNone, "", dirty
				}
				// Plain Up/Down only (ESC[A, ESC[B, ESC OA/B with
				// no parameters); modified/extended sequences are
				// consumed and ignored, never leaked as keys.
				params := string(data[i+2 : j])
				// Bracketed-paste boundaries: ESC[200~ begins a
				// paste (payload bytes never dispatch), ESC[201~
				// ends it. Accept an optional private prefix.
				if data[j] == '~' {
					np := strings.TrimLeft(params, "?<>=")
					if np == "200" {
						d.pasting = true
						i = j
						continue
					}
					if np == "201" {
						d.pasting = false
						i = j
						continue
					}
				}
				if params == "" {
					switch data[j] {
					case 'A':
						d.selected--
						if d.selected < 0 {
							d.selected = 0
						}
					case 'B':
						d.selected++
						if d.selected >= len(st.Sessions) && len(st.Sessions) > 0 {
							d.selected = len(st.Sessions) - 1
						}
					}
				}
				i = j
				continue
			}
			if data[i+1] == ']' || data[i+1] == 'P' || data[i+1] == 'X' || data[i+1] == '^' || data[i+1] == '_' {
				// OSC/DCS/APC/PM/SOS string: consume through
				// BEL (OSC only) or ST (ESC \), holding a
				// partial sequence across chunks. Payload bytes
				// must never reach key dispatch.
				j := i + 2
				for j < len(data) {
					if data[i+1] == ']' && data[j] == 0x07 {
						j++
						break
					}
					if data[j] == 0x1b && j+1 < len(data) && data[j+1] == '\\' {
						j += 2
						break
					}
					j++
				}
				if j >= len(data) {
					if len(data)-i > 4096 {
						d.pending = nil
						i = len(data) - 1
						continue
					}
					d.pending = append([]byte{}, data[i:]...)
					d.pendingAt = time.Now()
					return dashNone, "", dirty
				}
				i = j - 1
				continue
			}
			// Bare ESC + byte in one chunk reads as Alt+<byte>:
			// in prompt/confirm modes ESC cancels; in normal mode
			// the combo is ignored whole, never leaked as a key
			// (an accidental Alt+O must not toggle exposure).
			// Inside a bracketed paste ESC is payload (closure
			// M16): consume ESC+byte without cancelling modes
			// or leaving paste mode — only ESC[201~ ends it.
			if d.pasting {
				i++
				continue
			}
			d.cancelModes()
			i++
			continue
		}
		if d.pasting {
			// Inside a bracketed paste: never dispatch commands.
			// In the New-session prompt, printable pasted text
			// is legitimate prompt input (split at Enter);
			// pasted CR/LF never submits.
			if d.mode == dashPromptNew && b >= 0x20 && b < 0x7f {
				d.prompt = append(d.prompt, rune(b))
			}
			continue
		}
		if d.mode == dashPromptNew {
			switch {
			case b == '\r' || b == '\n':
				app := strings.TrimSpace(string(d.prompt))
				if app == "" {
					d.mode = dashNormal
					d.prompt = d.prompt[:0]
					continue
				}
				if _, err := splitPromptArgs(app); err != nil {
					// Stay in the prompt: the user fixes the
					// quoting instead of losing the input (M17).
					d.setMessage(err.Error())
					continue
				}
				d.mode = dashNormal
				d.prompt = d.prompt[:0]
				return dashRun, app, false
			case b == 0x7f || b == 0x08:
				if len(d.prompt) > 0 {
					d.prompt = d.prompt[:len(d.prompt)-1]
				}
			case b == 0x03: // Ctrl+C cancels the prompt
				d.mode = dashNormal
				d.prompt = d.prompt[:0]
			case b >= 0x20 && b < 0x7f:
				d.prompt = append(d.prompt, rune(b))
			}
			continue
		}
		if d.mode == dashConfirmRevoke {
			d.mode = dashNormal
			if b == 'y' || b == 'Y' {
				d.setMessage(d.revokeSoleDevice())
			} else {
				d.setMessage("revoke cancelled")
			}
			dirty = true
			continue
		}
		switch b {
		case 0x03: // Ctrl+C quits cleanly in raw mode (ISIG off)
			return dashNone, "\x00quit", false
		case 'q', 'Q':
			return dashNone, "\x00quit", false
		case 'a', 'A', '\r', '\n':
			// Attach needs only a selected session ID — with the
			// daemon down the loop supplies locally discovered
			// rows, so local attach works daemon-less (M12).
			// By stable ID, never name/index (M17).
			if d.selected >= 0 && d.selected < len(st.Sessions) && st.Sessions[d.selected].ID != "" {
				return dashAttach, st.Sessions[d.selected].ID, false
			}
			d.setMessage("no session selected — [N] starts one")
		case 'n', 'N':
			d.mode = dashPromptNew
			d.prompt = d.prompt[:0]
			d.setMessage("")
		case 'p', 'P':
			if !daemonOK {
				d.setMessage("daemon not running — press O to start remote access")
			} else {
				return dashPair, "", false
			}
		case 'v', 'V':
			return dashVerify, "", false
		case 'r', 'R':
			d.setMessage(d.beginRevoke(daemonOK))
			dirty = true
		case 'o', 'O':
			d.setMessage(d.toggleRemote(st, daemonOK))
			dirty = true
		case 's', 'S':
			return dashSetup, "", false
		default:
			if b >= '1' && b <= '9' {
				idx := int(b - '1')
				if idx < len(st.Sessions) {
					d.selected = idx
				}
			}
		}
	}
	return dashNone, "", dirty
}

// splitPromptArgs splits the New-session prompt into argv fields
// honoring single quotes (literal), double quotes (backslash
// escapes only " and \) and backslash escapes outside quotes.
// No expansion of any kind: the result is passed as argv to
// `rc run --`, never through a shell. An unterminated quote is
// an error so the prompt can correct it in place (M17).
func splitPromptArgs(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inField := false
	flush := func() {
		if inField {
			out = append(out, cur.String())
			cur.Reset()
			inField = false
		}
	}
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			flush()
			i++
		case c == '\'':
			inField = true
			i++
			start := i
			for i < len(s) && s[i] != '\'' {
				i++
			}
			if i >= len(s) {
				return nil, fmt.Errorf("unclosed single quote in command")
			}
			cur.WriteString(s[start:i])
			i++
		case c == '"':
			inField = true
			i++
			closed := false
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
					cur.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					closed = true
					i++
					break
				}
				cur.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unclosed double quote in command")
			}
		case c == '\\':
			inField = true
			if i+1 < len(s) {
				cur.WriteByte(s[i+1])
				i += 2
			} else {
				cur.WriteByte('\\')
				i++
			}
		default:
			inField = true
			cur.WriteByte(c)
			i++
		}
	}
	flush()
	return out, nil
}

// fullScreenAction runs pair/verify on the normal screen (outside
// the alt-screen frame), waits for any key, then re-enters the
// dashboard. Returns a one-line summary for the frame footer.
func (d *dashboard) fullScreenAction(act dashAction, daemonOK bool, reads chan readRes, sigCh chan os.Signal) string {
	if d.termRaw {
		fmt.Fprint(d.out, "\x1b[?25h\x1b[?1049l")
		// Restore cooked mode while printing: raw mode disables
		// OPOST (bare \n stair-steps, mangling QR/reports) and
		// ISIG (Ctrl+C dead). Re-enter raw for the pause/key loop.
		_ = termSet(d.termFile, d.origTermios)
		defer func() {
			_ = termSet(d.termFile, d.rawMode)
			fmt.Fprint(d.out, "\x1b[?1049h\x1b[?25l")
		}()
	}
	summary := ""
	switch act {
	case dashPair:
		summary = d.pairScreen(daemonOK)
	case dashVerify:
		summary, _ = runVerify(d.paths, d.out)
	}
	if d.termRaw {
		// Re-enter raw mode BEFORE the pause: canonical mode
		// would require Enter and echo the dismiss key.
		_ = termSet(d.termFile, d.rawMode)
	}
	// Drain keys buffered while the action ran so they cannot
	// instantly dismiss the report. A CLOSED reads channel
	// (stdin EOF) is always receivable — checking `open`
	// prevents a busy spin on it (M16).
	readsClosed := false
drainReads:
	for !readsClosed {
		select {
		case _, open := <-reads:
			if !open {
				readsClosed = true
			}
		default:
			break drainReads
		}
	}
	fmt.Fprintln(d.out, "\nPress any key to return…")
	if !readsClosed {
	waitLoop:
		for {
			select {
			case <-sigCh:
				d.sigQuit = true
				break waitLoop
			case r, open := <-reads:
				if !open || r.err != nil || len(r.data) > 0 {
					break waitLoop
				}
			}
		}
	}
	return summary
}

func (d *dashboard) pairScreen(daemonOK bool) string {
	if !daemonOK {
		fmt.Fprintln(d.out, "rc: daemon not running — press O in the dashboard to start remote access first.")
		return "pairing needs the daemon"
	}
	client, err := newAdminClient(d.paths)
	if err != nil {
		fmt.Fprintf(d.out, "rc: %v\n", err)
		return "pair failed"
	}
	var resp AdminPairResponse
	if err := client.do("POST", "/admin/pair", struct {
		Replace bool `json:"replace,omitempty"`
	}{}, &resp); err != nil {
		fmt.Fprintf(d.out, "rc: pair: %v (a device may already be paired — revoke it first to replace, or reconnect from the verifier page)\n", err)
		return "pair failed"
	}
	renderPairResult(resp, d.out, d.out, true)
	return "pairing link shown (expires " + resp.ExpiresAt.Local().Format("15:04") + ")"
}

// toggleRemote is the dashboard On/Off key. It MUST mean exactly
// what the CLI means: OFF is the suspending `rc off` operation
// (/admin/expose enabled:false — gate and tunnel close at once,
// pending enrollments cancelled, paired device + shares +
// read-only policy retained, same as TTL expiry; the phone
// reconnects on the next ON via a fresh handshake without
// re-pairing). Revocation stays explicit: [R] / `rc revoke` /
// `rc off --revoke`. ON omits read_only so it restores the
// retained policy instead of silently upgrading a read-only
// window to writable. Intent is derived from a FRESH status
// fetch, never a stale render snapshot, and aborts when one
// cannot be obtained.
func (d *dashboard) toggleRemote(st AdminStatus, daemonOK bool) string {
	d.setMessage("working…")
	if d.out != nil {
		d.render(st, daemonOK)
	}
	if !daemonOK {
		if err := ensureDaemonStarted(d.paths, io.Discard); err != nil {
			return err.Error()
		}
	}
	fresh, ok := fetchDashStatus(d.paths)
	if !ok {
		return "daemon status unavailable — try [O] again"
	}
	st = fresh
	client, err := newAdminClient(d.paths)
	if err != nil {
		return err.Error()
	}
	if st.Exposed {
		var off struct {
			Exposed bool `json:"exposed"`
		}
		if err := client.do("POST", "/admin/expose", struct {
			Enabled bool `json:"enabled"`
		}{Enabled: false}, &off); err != nil {
			return err.Error()
		}
		return "remote OFF — suspended (device stays paired; [R]evoke revokes); sessions keep running"
	}
	var resp struct {
		Exposed      bool   `json:"exposed"`
		ExposedUntil string `json:"exposed_until,omitempty"`
		ReadOnly     bool   `json:"read_only,omitempty"`
	}
	if err := client.do("POST", "/admin/expose", struct {
		Enabled    bool  `json:"enabled"`
		TTLSeconds int64 `json:"ttl_seconds,omitempty"`
	}{Enabled: true}, &resp); err != nil {
		return err.Error()
	}
	if resp.Exposed {
		mode := "remote ON"
		if resp.ReadOnly {
			mode = "remote ON (read-only)"
		}
		if until := parseStatusTime(resp.ExposedUntil); !until.IsZero() {
			mode += " — auto-off in " + formatRemaining(until, time.Now())
		}
		// Enable re-shares live keeper sessions (daemon-side
		// rediscovery, same exact-identity path as `rc share`), so
		// off -> on -> pair sees the sessions that kept running
		// locally. Count from a FRESH status: the pre-enable
		// snapshot predates the rediscovery. Anything still
		// unshared (e.g. failed validation) gets the manual hint.
		freshSt, ok := fetchDashStatus(d.paths)
		if !ok {
			// Never report unshared counts from the pre-enable
			// snapshot: it predates any restore (delta5 D5-08).
			return mode + " — status unavailable after activation (see rc status)"
		}
		unshared := 0
		for _, s := range freshSt.Sessions {
			if !s.Shared {
				unshared++
			}
		}
		if unshared > 0 {
			mode += fmt.Sprintf(" — %d session(s) not shared yet (rc share NAME)", unshared)
		}
		return mode
	}
	return "remote did not turn on (see rc doctor)"
}

func (d *dashboard) beginRevoke(daemonOK bool) string {
	if !daemonOK {
		return "daemon not running"
	}
	client, err := newAdminClient(d.paths)
	if err != nil {
		return err.Error()
	}
	var resp struct {
		Devices []DeviceView `json:"devices"`
	}
	if err := client.do("GET", "/admin/devices", nil, &resp); err != nil {
		return err.Error()
	}
	if len(resp.Devices) == 0 {
		return "no paired device"
	}
	if len(resp.Devices) > 1 {
		return "multiple devices (legacy state) — revoke with: rc revoke <id>"
	}
	d.pendingRevokeID = resp.Devices[0].ID
	d.mode = dashConfirmRevoke
	return fmt.Sprintf("Revoke device %q? Its access ends immediately. [y/N]", resp.Devices[0].Name)
}

// cmdDashboard is the `rc` no-arguments TTY entry: run the loop,
// then exec the canonical command for attach/run/setup actions
// (terminal already restored, so the next command sees a clean
// terminal exactly as if typed by hand). Setup is exec'd with
// RC_SETUP_RETURN=1: when it ends (success or failure) it execs
// a fresh dashboard, with the outcome seeded from a result file.
// A child process cannot be used for setup: the dashboard's
// async stdin reader would race it for terminal input.
func cmdDashboard(paths Paths, stdout, stderr io.Writer) int {
	var termFile *os.File
	if f, ok := cliStdin.(*os.File); ok {
		if _, err := termGet(f); err == nil {
			termFile = f
		}
	}
	act, arg, code := runDashboardMsg(paths, cliStdin, stdout, termFile, readSetupResultMsg(paths))
	if termFile == nil || act == dashNone {
		return code
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	var argv []string
	env := os.Environ()
	switch act {
	case dashAttach:
		// Closure M17: attach by exact ID only — a stale SID
		// must never fall through to name matching.
		argv = []string{exe, "attach", "--id", arg}
	case dashRun:
		fields, ferr := splitPromptArgs(arg)
		if ferr != nil || len(fields) == 0 {
			fmt.Fprintf(stderr, "rc: %v\n", ferr)
			return 1
		}
		argv = append([]string{exe, "run", "--"}, fields...)
	case dashSetup:
		argv = []string{exe, "setup"}
		env = append(filterEnvPrefix(env, "RC_SETUP_RETURN="), "RC_SETUP_RETURN=1")
	default:
		return code
	}
	if err := syscall.Exec(exe, argv, env); err != nil {
		fmt.Fprintf(stderr, "rc: exec %s: %v\n", argv[1], err)
		return 1
	}
	return code // unreachable on successful exec
}

func filterEnvPrefix(env []string, prefix string) []string {
	out := env[:0]
	for _, kv := range env {
		if !strings.HasPrefix(kv, prefix) {
			out = append(out, kv)
		}
	}
	return out
}

const setupResultName = "setup-result.json"

// writeSetupResult records a dashboard-launched setup outcome so
// the dashboard it execs back into can seed its footer message.
// msg carries the first setup error line so the actionable
// failure survives the exec into the alt-screen dashboard
// instead of leaving the user to scroll up (M17).
func writeSetupResult(paths Paths, code int, msg string) {
	if err := ensurePrivateDir(paths.DataDir); err != nil {
		return
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	b, err := json.Marshal(map[string]any{"code": code, "msg": msg})
	if err != nil {
		return
	}
	_ = writeFileAtomic(filepath.Join(paths.DataDir, setupResultName), append(b, '\n'), 0o600)
}

// captureWriter tees writes to w while retaining a bounded copy
// for later reporting (setup error capture).
type captureWriter struct {
	w   io.Writer
	buf []byte
}

func (c *captureWriter) Write(p []byte) (int, error) {
	if len(c.buf) < 4096 {
		keep := p
		if len(c.buf)+len(keep) > 4096 {
			keep = keep[:4096-len(c.buf)]
		}
		c.buf = append(c.buf, keep...)
	}
	if c.w != nil {
		return c.w.Write(p)
	}
	return len(p), nil
}

// firstErrorLine extracts the first non-empty line (trimmed) from
// captured setup stderr for the dashboard footer.
func firstErrorLine(b []byte) string {
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "rc: ")
		if line != "" {
			return line
		}
	}
	return ""
}

// readSetupResultMsg consumes a pending setup result (if any) and
// returns the dashboard footer message for it.
func readSetupResultMsg(paths Paths) string {
	p := filepath.Join(paths.DataDir, setupResultName)
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	_ = os.Remove(p)
	var r struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return ""
	}
	if r.Code != 0 {
		if r.Msg != "" {
			return "setup failed: " + r.Msg + " — press S to retry"
		}
		return "setup did not complete — press S to retry"
	}
	return "setup complete — remote access is still OFF until you press O"
}

func (d *dashboard) revokeSoleDevice() string {
	id := d.pendingRevokeID
	d.pendingRevokeID = ""
	if id == "" {
		return "nothing to revoke"
	}
	client, err := newAdminClient(d.paths)
	if err != nil {
		return err.Error()
	}
	if err := client.do("POST", "/admin/revoke", map[string]string{"device": id}, nil); err != nil {
		return err.Error()
	}
	return "device revoked"
}
