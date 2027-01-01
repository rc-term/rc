package main

// Local attach client: raw passthrough between the user's terminal and
// a keeper over IPC. Owns no process and no PTY; death of this client
// never affects the managed CLI. Detach is Ctrl+\ (outside bracketed
// paste), distinct from Ctrl+C, child exit and shell exit.

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const detachKeyByte = 0x1c // Ctrl+\

// detachModeReset unwinds full-screen TUI modes (alt screen, mouse
// reporting, bracketed paste, focus reporting, hidden cursor,
// Kitty keyboard flags) in the outer terminal on detach. Written
// only when attached to a real terminal (termFile != nil), never
// to redirected output.
const detachModeReset = "\x1b[0m\x1b[?25h\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1006l\x1b[?2004l\x1b[?1049l\x1b[<u"

// attachClearSeq purges the host terminal's scrollback and screen
// before the first replayed frame: without it, whatever the pane
// showed before attach (an earlier program's output) remains in
// the host scrollback above the session's history and
// interleaves with it when the user scrolls up. Written only to
// a real TTY stdout, never to redirected output.
const attachClearSeq = "\x1b[3J\x1b[2J\x1b[H\x1b[0m"

// Input pipeline bounds. The keeper acknowledges every Input frame;
// the client keeps at most inputAckWindow frames unacknowledged and
// retries a RefusedFull chunk instead of ever dropping keystrokes.
// The window is 1: with more than one frame in flight, a RefusedFull
// on the oldest while a newer chunk is Accepted would reorder
// keystrokes — strict FIFO requires stop-and-wait.
const (
	inputAckWindow    = 1
	inputSendQueueCap = 64
	inputAckQueueCap  = 256
	inputRetryBackoff = 20 * time.Millisecond
	// detachDrainGrace bounds post-detach input draining: input
	// the keeper has not accepted within this window is
	// abandoned (and reported) instead of trapping the user in
	// raw mode behind a wedged child (M15).
	detachDrainGrace = 2 * time.Second
)

func winsizeOfFile(f *os.File) (int, int, bool) {
	if f == nil {
		return 0, 0, false
	}
	cols, rows, err := getWinsizeFd(f)
	if err != nil || cols < 1 || rows < 1 {
		return 0, 0, false
	}
	return cols, rows, true
}

// makeRawTerminal puts f into raw mode and returns the restore func.
func makeRawTerminal(f *os.File) func() {
	saved, err := termGet(f)
	if err != nil {
		return func() {}
	}
	raw := *saved
	termMakeRaw(&raw)
	if err := termSet(f, &raw); err != nil {
		return func() {}
	}
	return func() { _ = termSet(f, saved) }
}

func shortSID(sid string) string {
	if len(sid) > 8 {
		return sid[:8]
	}
	return sid
}

// runLocalClient attaches to a keeper until child exit, detach key,
// stdin EOF, fatal error, or a signal to this client. termFile, when
// non-nil, is put into raw mode and restored on every return path
// (SIGKILL excepted — nothing can run then).
func runLocalClient(socketPath, name string, stdin io.Reader, termFile, winsizeFile *os.File, stdout io.Writer, stderr io.Writer) int {
	// Writes to a closed stdout pipe must return EPIPE (clean
	// local detach) instead of killing this process via SIGPIPE
	// before terminal restoration can run.
	signal.Ignore(syscall.SIGPIPE)
	cols, rows := 80, 24
	if c, r, ok := winsizeOfFile(winsizeFile); ok {
		cols, rows = c, r
	}
	conn, err := dialKeeper(socketPath, 3*time.Second)
	if err != nil {
		fmt.Fprintf(stderr, "rc: attach %s: %v\n", name, err)
		return 1
	}
	defer conn.Close()
	ack, err := keeperHello(conn, "local", cols, rows)
	if err != nil {
		fmt.Fprintf(stderr, "rc: attach %s: %v\n", name, err)
		return 1
	}

	restore := func() {}
	if termFile != nil {
		fmt.Fprintf(stderr, "rc: attached to %s (%s); Ctrl-\\ detach, session keeps running\n", name, shortSID(ack.SID))
		restore = makeRawTerminal(termFile)
	}
	defer restore()

	var writeMu sync.Mutex
	writeLocked := func(typ byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeFrame(conn, typ, payload)
	}

	var sigReceived atomic.Int64
	var detached atomic.Bool
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sigCh {
			if sig, ok := s.(syscall.Signal); ok {
				sigReceived.Store(int64(sig))
			}
			conn.Close()
		}
	}()
	defer func() {
		signal.Stop(sigCh)
		close(sigCh)
	}()

	winCh := make(chan os.Signal, 1)
	signal.Notify(winCh, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(winCh)
		for range winCh {
			if c, r, ok := winsizeOfFile(winsizeFile); ok {
				payload, _ := marshalFrame(resizeMsg{Cols: c, Rows: r})
				_ = writeLocked(frameResize, payload)
			}
		}
	}()
	defer func() {
		signal.Stop(winCh)
		close(winCh)
	}()

	// Input pipeline: stdin goroutine -> bounded chunk queue ->
	// sender goroutine -> keeper. The sender tracks unacknowledged
	// frames in FIFO order (the keeper acks in receive order):
	// Accepted retires the oldest chunk, RefusedFull re-queues it
	// after a short backoff (bounded memory, no keystroke loss),
	// and any other refusal (role/owned/paste/mode) is fatal and
	// visible — never silent input loss.
	// done stops every helper goroutine when runLocalClient
	// returns (child exit, fatal error, signal), so in-process
	// callers (tests) do not leak the input pipeline.
	done := make(chan struct{})
	defer close(done)

	ackCh := make(chan byte, inputAckQueueCap)
	var inputRefused atomic.Int64  // refusal status byte, 0 = none
	var inputAbandoned atomic.Bool // detach drain gave up with input unsent (M15)
	sendQueue := make(chan []byte, inputSendQueueCap)
	// Closure M15 (delta2): dedicated input-closed signal, always
	// selectable in the sender loop. The previous design learned
	// about closure only via receiving from sendQueue, which is
	// deselected once pending reaches capacity — with a wedged
	// keeper the detach timer was then never armed and the user
	// stayed trapped in raw mode indefinitely.
	inputClosedCh := make(chan struct{})
	go func() {
		var pending [][]byte
		var inFlight [][]byte
		inputOpen := true
		retryTimer := time.NewTimer(0)
		if !retryTimer.Stop() {
			<-retryTimer.C
		}
		var retryC <-chan time.Time
		// M15: detach must complete in bounded time even when
		// the keeper's input queue stays full behind a wedged
		// child (RefusedFull retry would otherwise loop
		// forever with the user trapped in raw mode). Armed
		// when the input side closes; on expiry the remaining
		// unsent input is abandoned (reported), never retried.
		var detachTimer *time.Timer
		var detachC <-chan time.Time
		closedC := inputClosedCh
		defer func() {
			if detachTimer != nil {
				detachTimer.Stop()
			}
		}()
		for {
			if retryC == nil && len(inFlight) < inputAckWindow && len(pending) > 0 {
				chunk := pending[0]
				pending = pending[1:]
				if err := writeLocked(frameInput, chunk); err != nil {
					return
				}
				inFlight = append(inFlight, chunk)
				continue
			}
			if !inputOpen && len(pending) == 0 && len(inFlight) == 0 {
				// Input side detached/EOF and every chunk was
				// acknowledged: end the attach cleanly.
				conn.Close()
				return
			}
			var queueC chan []byte
			if inputOpen && len(pending) < inputSendQueueCap {
				queueC = sendQueue
			}
			select {
			case <-closedC:
				// Input side ended (detach/EOF). Arm the drain
				// grace unconditionally — even with pending at
				// capacity (closure M15 delta2). Do NOT set
				// inputOpen=false here (closure M15 delta3):
				// that deselects queueC and can strand buffered
				// sendQueue chunks behind the clean-exit check.
				// inputOpen flips only when sendQueue itself
				// reports closed (queueC !open case below).
				closedC = nil
				if detachTimer == nil {
					detachTimer = time.NewTimer(detachDrainGrace)
					detachC = detachTimer.C
				}
			case chunk, open := <-queueC:
				if !open {
					inputOpen = false
					if detachTimer == nil {
						detachTimer = time.NewTimer(detachDrainGrace)
						detachC = detachTimer.C
					}
				} else {
					pending = append(pending, chunk)
				}
			case <-detachC:
				inputAbandoned.Store(true)
				conn.Close()
				return
			case status := <-ackCh:
				switch status {
				case inputAckAccepted:
					if len(inFlight) > 0 {
						inFlight = inFlight[1:]
					}
				case inputAckRefusedFull:
					if len(inFlight) > 0 {
						chunk := inFlight[0]
						inFlight = inFlight[1:]
						pending = append([][]byte{chunk}, pending...)
						retryTimer.Reset(inputRetryBackoff)
						retryC = retryTimer.C
					}
				default:
					inputRefused.Store(int64(status))
					conn.Close()
					return
				}
			case <-retryC:
				retryC = nil
			case <-done:
				return
			}
		}
	}()

	// Input goroutine: stdin -> chunk queue, Ctrl+\ detach aware.
	// Reads run on their own goroutine so a lone ESC (held as a
	// possible paste-marker prefix) can be flushed after a short
	// idle timeout instead of sticking in the client (vim Esc).
	var stdinEOF atomic.Bool
	go func() {
		// Closure M15 delta3: LIFO order closes sendQueue FIRST
		// (registered last, runs first) so the sender drains
		// buffered chunks before observing inputClosedCh;
		// closing inputClosedCh first raced ahead and silently
		// dropped buffered input on healthy keepers.
		defer close(inputClosedCh)
		defer close(sendQueue)
		type readRes struct {
			data []byte
			err  error
		}
		reads := make(chan readRes, 4)
		go func() {
			buf := make([]byte, 8192)
			for {
				n, rerr := stdin.Read(buf)
				var cp []byte
				if n > 0 {
					cp = append([]byte{}, buf[:n]...)
				}
				select {
				case reads <- readRes{data: cp, err: rerr}:
				case <-done:
					return
				}
				if rerr != nil {
					return
				}
			}
		}()
		scanner := &detachScanner{}
		// ESC-prefix flush on an on-demand timer: armed only
		// while the scanner holds a possible split marker, so an
		// idle attach costs zero periodic wakeups.
		var flushTimer *time.Timer
		var flushC <-chan time.Time
		defer func() {
			if flushTimer != nil {
				flushTimer.Stop()
			}
		}()
		armFlush := func() {
			if scanner.inPaste || len(scanner.pending) == 0 {
				if flushTimer != nil {
					flushTimer.Stop()
					flushC = nil
				}
				return
			}
			if flushTimer == nil {
				flushTimer = time.NewTimer(60 * time.Millisecond)
			} else {
				flushTimer.Reset(60 * time.Millisecond)
			}
			flushC = flushTimer.C
		}
		// Closure M15: forwarded chunks go through a LOCAL
		// backlog drained into sendQueue by the same select
		// loop. Scanning (and therefore detach detection) never
		// blocks behind a full send queue / wedged keeper: the
		// Ctrl+\\ byte is always reached promptly. The backlog
		// is hard-capped (closure M15 delta2): beyond the cap,
		// forward payload is dropped while scanning continues —
		// memory stays bounded against endless stdin flooding,
		// and the sender reports abandonment at grace expiry.
		var backlog [][]byte
		pushBacklog := func(chunk []byte) {
			if len(backlog) < inputSendQueueCap {
				backlog = append(backlog, chunk)
			} else {
				// Closure M15 delta3: never drop silently —
				// the final detach/EOF report must say input
				// was dropped even if the wedge later clears.
				inputAbandoned.Store(true)
			}
		}
		flushBacklog := func() {
			for len(backlog) > 0 {
				select {
				case sendQueue <- backlog[0]:
					backlog = backlog[1:]
				default:
					return
				}
			}
		}
		// exitBacklog drains what fits into sendQueue on
		// detach/EOF and flags any residue as dropped
		// (closure M15b delta4: returning with a non-empty
		// backlog previously discarded those chunks silently).
		exitBacklog := func() {
			flushBacklog()
			if len(backlog) > 0 {
				inputAbandoned.Store(true)
			}
		}
		for {
			flushBacklog()
			var spaceC chan []byte
			var head []byte
			if len(backlog) > 0 {
				head = backlog[0]
				spaceC = sendQueue
			}
			select {
			case r := <-reads:
				if len(r.data) > 0 {
					forward, detach := scanner.feed(r.data, termFile != nil)
					if len(forward) > 0 {
						pushBacklog(forward)
					}
					if detach {
						exitBacklog()
						detached.Store(true)
						return
					}
					armFlush()
				}
				if r.err != nil {
					stdinEOF.Store(true)
					exitBacklog()
					return
				}
			case spaceC <- head:
				backlog = backlog[1:]
			case <-flushC:
				flushC = nil
				// Only a lone ESC flushes on idle. A held
				// sequence prefix (possible paste marker or
				// detach CSI split across reads) stays held
				// until the next input resolves it, so its
				// head never leaks into the child's input.
				if !scanner.inPaste && scanner.canFlushPending() {
					pushBacklog(scanner.flushPending())
				}
			case <-done:
				return
			}
		}
	}()

	// Output loop runs on this goroutine until the connection ends.
	stdoutTTY := false
	if f, ok := stdout.(*os.File); ok {
		_, terr := termGet(f)
		stdoutTTY = terr == nil
	}
	var exitCode *int
	var fatalMsg string
	var stdoutBroken bool
	cleared := false
	for {
		typ, payload, rerr := readFrame(conn)
		if rerr != nil {
			break
		}
		switch typ {
		case frameOutput:
			if !cleared {
				cleared = true
				if stdoutTTY {
					_, _ = stdout.Write([]byte(attachClearSeq))
				}
			}
			if _, werr := stdout.Write(payload); werr != nil {
				// Redirected stdout closed (e.g. piped to
				// head): stop consuming frames, detach locally.
				stdoutBroken = true
			}
		case frameExited:
			var em exitedMsg
			_ = json.Unmarshal(payload, &em)
			code := em.Code
			exitCode = &code
		case frameError:
			var em errorMsg
			_ = json.Unmarshal(payload, &em)
			if em.Fatal {
				fatalMsg = em.Msg
			}
		case frameInputAck:
			if len(payload) > 0 {
				select {
				case ackCh <- payload[0]:
				default:
					// ackCh is several times the send window;
					// a full queue means the sender is wedged.
					// Fail visibly instead of dropping the ack.
					inputRefused.Store(int64(payload[0]))
					conn.Close()
				}
			}
		}
		if exitCode != nil || fatalMsg != "" || stdoutBroken {
			break
		}
	}
	// Closing conn unblocks the input goroutine's next write/read cycle;
	// stdin Read still blocked there is that goroutine's own lifetime
	// (process exit reaps it). Restore terminal before reporting.
	restore()
	if termFile != nil && stdoutTTY {
		// Unwind TUI modes the child may have left enabled in
		// the outer terminal (the app is still running and will
		// not emit its exit sequences for this terminal).
		_, _ = stdout.Write([]byte(detachModeReset))
	}
	if sig := sigReceived.Load(); sig != 0 {
		return 128 + int(sig)
	}
	if stdoutBroken {
		fmt.Fprintln(stderr, "rc: detached (output closed; session keeps running)")
		return 0
	}
	if exitCode != nil {
		fmt.Fprintf(stderr, "\nrc: process exited (%d)\n", *exitCode)
		return *exitCode
	}
	if fatalMsg != "" {
		fmt.Fprintf(stderr, "\nrc: detached: %s\n", fatalMsg)
		return 1
	}
	if reason := inputRefused.Load(); reason != 0 {
		fmt.Fprintf(stderr, "\nrc: detached: session input refused (status %d; another client may have taken control)\n", reason)
		return 1
	}
	if detached.Load() || stdinEOF.Load() {
		if inputAbandoned.Load() {
			fmt.Fprintln(stderr, "rc: detached (session keeps running; some unsent input was dropped)")
		} else {
			fmt.Fprintln(stderr, "rc: detached (session keeps running)")
		}
		return 0
	}
	// Connection ended while stdin was still open: the keeper died
	// or the session ended abnormally. Never report this as a
	// clean detach.
	fmt.Fprintln(stderr, "rc: connection lost (session may have ended; see 'rc ls')")
	return 1
}

// detachCSIWidth reports whether data (starting at ESC) is a
// terminal encoding of Ctrl+\\ other than the raw 0x1c byte:
// kitty CSI-u (ESC[92;<mod>u) or xterm modifyOtherKeys
// (ESC[27;<mod>;92~) with the ctrl modifier bit set. Returns
// (width, true) on a match, (>0, false) when data is a possible
// prefix split across chunks (caller holds it as pending), and
// (0, false) when it is not a detach sequence.
func detachCSIWidth(data []byte) (int, bool) {
	if len(data) < 3 || data[1] != '[' {
		return 0, false
	}
	// Parameter bytes are 0x30-0x3f (digits, semicolons, ...); the
	// final byte is 0x40-0x7e. These forms are short; anything
	// longer is not ours.
	end := -1
	for i := 2; i < len(data) && i <= 14; i++ {
		if data[i] >= 0x40 && data[i] <= 0x7e {
			end = i
			break
		}
		if data[i] < 0x30 || data[i] > 0x3f {
			return 0, false
		}
	}
	if end < 0 {
		if len(data) > 14 {
			return 0, false
		}
		if detachCSIPrefixPossible(string(data[2:])) {
			return 1, false
		}
		return 0, false
	}
	params := strings.Split(string(data[2:end]), ";")
	ctrl := func(mod int) bool { return mod >= 2 && (mod-1)&4 != 0 }
	// Kitty terminals that report key events append an event-type
	// subparameter to the modifier (ESC[92;5:1u press, :2 repeat,
	// :3 release); only the base modifier decides here.
	modOf := func(s string) (int, bool) {
		if i := strings.IndexByte(s, ':'); i >= 0 {
			s = s[:i]
		}
		mod, err := strconv.Atoi(s)
		return mod, err == nil
	}
	switch data[end] {
	case 'u': // kitty: ESC[<key>;<mod>u
		if len(params) == 2 && params[0] == "92" {
			if mod, ok := modOf(params[1]); ok && ctrl(mod) {
				return end + 1, true
			}
		}
	case '~': // modifyOtherKeys: ESC[27;<mod>;<key>~
		if len(params) == 3 && params[0] == "27" && params[2] == "92" {
			if mod, ok := modOf(params[1]); ok && ctrl(mod) {
				return end + 1, true
			}
		}
	}
	return 0, false
}

// detachCSIPrefixPossible reports whether p (CSI parameter bytes
// seen so far, no final byte yet) could still grow into a detach
// sequence: a prefix of "92"/"92;<mod>" or "27"/"27;<mod>;92".
// The modifier may carry a kitty event-type subparameter
// ("92;5:<ev>"), so digits may be followed by ':' and more digits.
func detachCSIPrefixPossible(p string) bool {
	digits := func(s string) bool {
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
	// modField reports whether s could still grow into a modifier
	// field: digits, optionally followed by ':' and event digits
	// (either side may be empty while the sequence is arriving).
	modField := func(s string) bool {
		head, tail, hasTail := strings.Cut(s, ":")
		if !digits(head) {
			return false
		}
		return !hasTail || digits(tail)
	}
	if p == "" || strings.HasPrefix("92", p) || strings.HasPrefix("27", p) {
		return true
	}
	if rest, ok := strings.CutPrefix(p, "92;"); ok {
		return modField(rest)
	}
	if rest, ok := strings.CutPrefix(p, "27;"); ok {
		mod, tail, hasTail := strings.Cut(rest, ";")
		if !modField(mod) {
			return false
		}
		if !hasTail {
			return true
		}
		return strings.HasPrefix("92", tail)
	}
	return false
}

func (s *detachScanner) flushPending() []byte {
	out := s.pending
	s.pending = nil
	return out
}

// canFlushPending reports whether held bytes are safe to forward
// after an idle gap: only a lone ESC (a real Esc keypress, e.g.
// vim). A longer held prefix may still complete into a
// bracketed-paste marker or a kitty/modifyOtherKeys Ctrl+\
// sequence whose tail was split across reads; forwarding the head
// now would leak escape codes into the child's input when the
// tail arrives later. Held sequence prefixes stay held until the
// next input resolves them (feed re-scans pending + new bytes).
func (s *detachScanner) canFlushPending() bool {
	return len(s.pending) == 1 && s.pending[0] == 0x1b
}

var (
	pasteStartMarker = []byte("\x1b[200~")
	pasteEndMarker   = []byte("\x1b[201~")
)

// detachScanner tracks bracketed-paste regions so Ctrl+\ inside a
// paste stays literal input; outside paste it requests detach.
type detachScanner struct {
	inPaste bool
	pending []byte // possible marker prefix split across chunks
}

func (s *detachScanner) feed(chunk []byte, canDetach bool) (forward []byte, detach bool) {
	data := append(append([]byte{}, s.pending...), chunk...)
	s.pending = nil
	marker := pasteStartMarker
	if s.inPaste {
		marker = pasteEndMarker
	}
	for i := 0; i < len(data); i++ {
		if !s.inPaste && canDetach && data[i] == detachKeyByte {
			s.pending = nil
			return data[:i], true
		}
		if !s.inPaste && canDetach && data[i] == 0x1b {
			// Kitty/modifyOtherKeys terminals encode Ctrl+\ as a
			// CSI sequence (ESC[92;<mod>u or ESC[27;<mod>;92~), not
			// the raw 0x1c byte. Recognize both forms; a possible
			// prefix split across chunks is held as pending.
			if n, done := detachCSIWidth(data[i:]); done {
				s.pending = nil
				return data[:i], true
			} else if n > 0 {
				s.pending = append([]byte{}, data[i:]...)
				return data[:i], false
			}
		}
		if data[i] == 0x1b {
			if len(data)-i >= len(marker) {
				if string(data[i:i+len(marker)]) == string(marker) {
					s.inPaste = !s.inPaste
					marker = pasteEndMarker
					if !s.inPaste {
						marker = pasteStartMarker
					}
					i += len(marker) - 1
					continue
				}
			} else if strings.HasPrefix(string(marker), string(data[i:])) {
				// Possible split marker: hold from ESC onward.
				s.pending = append([]byte{}, data[i:]...)
				return data[:i], false
			}
		}
	}
	return data, false
}
