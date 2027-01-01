package main

import (
	"strings"
	"testing"
	"time"
)

func vtSnap(t *testing.T, v *VT) string {
	t.Helper()
	text, _ := v.Snapshot(5000, 1<<20)
	return text
}

func TestVTPlainTextAndSGR(t *testing.T) {
	v := NewVT(10, 5)
	v.Write([]byte("hello\r\n\x1b[31mRED\x1b[0m plain\r\n"))
	got := vtSnap(t, v)
	if !strings.Contains(got, "hello\n") {
		t.Fatalf("plain line missing: %q", got)
	}
	if !strings.Contains(got, "\x1b[31mRED\x1b[0m plain") {
		t.Fatalf("SGR rendering wrong: %q", got)
	}
}

func TestVTOnlySGRInSnapshot(t *testing.T) {
	v := NewVT(10, 5)
	v.Write([]byte("\x1b[2J\x1b[H\x1b]52;c;evil\x07\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\ \x1b[?2004hX"))
	got := vtSnap(t, v)
	for i := 0; i < len(got); i++ {
		if got[i] == 0x1b {
			if i+1 >= len(got) || got[i+1] != '[' {
				t.Fatalf("non-CSI escape in snapshot: %q", got)
			}
			// must be SGR (ends with m before text)
			j := i + 2
			for j < len(got) && got[j] != 'm' && got[j] != 'K' && got[j] != 'J' {
				j++
			}
			if j >= len(got) || got[j] != 'm' {
				t.Fatalf("non-SGR escape in snapshot: %q", got)
			}
			i = j
		}
	}
	if strings.Contains(got, "evil") || strings.Contains(got, "http") {
		t.Fatalf("OSC payload leaked into snapshot: %q", got)
	}
	if !v.BracketedPaste() {
		t.Fatal("bracketed paste mode not tracked")
	}
}

func TestVTCursorAddressingAndErase(t *testing.T) {
	v := NewVT(10, 5)
	v.Write([]byte("ABCDEFGHIJ\r\nKLMN"))
	v.Write([]byte("\x1b[1;3HXY")) // overwrite at row1 col3
	got := vtSnap(t, v)
	if !strings.Contains(got, "ABXYEFGHIJ") {
		t.Fatalf("CUP overwrite wrong: %q", got)
	}
	v.Write([]byte("\x1b[2;1H\x1b[2K")) // go to line 2, erase it
	got = vtSnap(t, v)
	if strings.Contains(got, "KLMN") {
		t.Fatalf("EL2 did not erase: %q", got)
	}
	if !strings.Contains(got, "ABXYEFGHIJ") {
		t.Fatalf("EL2 erased wrong line: %q", got)
	}
}

func TestVTAltScreen(t *testing.T) {
	v := NewVT(10, 5)
	v.Write([]byte("MAIN"))
	v.Write([]byte("\x1b[?1049hALT"))
	got := vtSnap(t, v)
	if !strings.Contains(got, "ALT") || strings.Contains(got, "MAIN") {
		t.Fatalf("alt screen wrong: %q", got)
	}
	v.Write([]byte("\x1b[?1049l"))
	got = vtSnap(t, v)
	if !strings.Contains(got, "MAIN") {
		t.Fatalf("main screen not restored: %q", got)
	}
}

func TestVTScrollbackAndTruncation(t *testing.T) {
	v := NewVT(10, 3)
	for i := 0; i < 10; i++ {
		v.Write([]byte(strings.Repeat("x", 1) + "\r\n"))
		v.Write([]byte{byte('0' + i)})
	}
	// 10 lines through a 3-row screen: oldest in scrollback.
	text, trunc := v.Snapshot(4, 1<<20)
	if !trunc {
		t.Fatal("expected truncation to maxLines=4")
	}
	if !strings.Contains(text, "9") {
		t.Fatalf("tail missing: %q", text)
	}
	lines := strings.Split(text, "\n")
	if len(lines) != 4 {
		t.Fatalf("want 4 lines, got %d: %q", len(lines), text)
	}
}

// TestVTReplay: late-attach repaint renders scrollback + every
// screen row with the cursor, tail-bounded scrollback only, and
// the alternate grid alone while alt screen is active.
func TestVTReplay(t *testing.T) {
	v := NewVT(10, 3)
	v.Write([]byte("a\r\nb\r\nc\r\nd\r\ne"))
	lines, cx, cy, rows, alt := v.Replay(1 << 20)
	if alt || rows != 3 || cx != 1 || cy != 2 {
		t.Fatalf("replay meta = cx=%d cy=%d rows=%d alt=%v, want 1/2/3/false", cx, cy, rows, alt)
	}
	if got := strings.Join(lines, "|"); got != "a|b|c|d|e" {
		t.Fatalf("replay lines = %q, want a|b|c|d|e", got)
	}
	// Byte budget bounds scrollback only: screen rows always ship.
	lines, _, _, _, _ = v.Replay(3)
	if got := strings.Join(lines, "|"); got != "b|c|d|e" {
		t.Fatalf("budgeted replay lines = %q, want b|c|d|e", got)
	}
	// Alt screen: only the alternate grid, no scrollback/main.
	// (Alt entry keeps the cursor where the main screen left it,
	// so ALT lands on the last row at cx=1+3.)
	v.Write([]byte("\x1b[?1049hALT"))
	lines, cx, cy, _, alt = v.Replay(1 << 20)
	if !alt || cx != 4 || cy != 2 {
		t.Fatalf("alt replay meta = cx=%d cy=%d alt=%v, want 4/2/true", cx, cy, alt)
	}
	if len(lines) != 3 || lines[0] != "" || lines[1] != "" || lines[2] != " ALT" {
		t.Fatalf("alt replay lines = %q, want [.. .. ALT]", lines)
	}
}

func TestVTQueries(t *testing.T) {
	v := NewVT(10, 5)
	v.Write([]byte("ab\x1b[6n"))
	resp := v.TakeResponses()
	if len(resp) != 1 || string(resp[0]) != "\x1b[1;3R" {
		t.Fatalf("CPR wrong: %q", resp)
	}
	v.Write([]byte("\x1b[c\x1b[?25l\x1b[5n"))
	resp = v.TakeResponses()
	if len(resp) != 2 || string(resp[0]) != "\x1b[?62;22c" || string(resp[1]) != "\x1b[0n" {
		t.Fatalf("DA/DSR wrong: %q", resp)
	}
	// Drained: second take must be empty (exactly-once answering).
	if r := v.TakeResponses(); len(r) != 0 {
		t.Fatalf("responses not drained: %q", r)
	}
}

func TestVTWrapAndWideChar(t *testing.T) {
	v := NewVT(4, 5)
	v.Write([]byte("abcdefg")) // wraps at col 4
	got := vtSnap(t, v)
	if !strings.Contains(got, "abcd\nefg") {
		t.Fatalf("wrap wrong: %q", got)
	}
	v2 := NewVT(4, 5)
	v2.Write([]byte("ab\xe4\xb8\xadZ")) // wide char at cols 2-3 fills the line; Z wraps
	got = vtSnap(t, v2)
	if !strings.Contains(got, "ab\xe4\xb8\xad\nZ") {
		t.Fatalf("wide char wrong: %q", got)
	}
	// Wide char at last column wraps leaving a blank.
	v3 := NewVT(3, 5)
	v3.Write([]byte("ab\xe4\xb8\xad"))
	got = vtSnap(t, v3)
	if !strings.Contains(got, "ab\n\xe4\xb8\xad") {
		t.Fatalf("wide-at-edge wrong: %q", got)
	}
}

func TestVTSGR256AndRGB(t *testing.T) {
	v := NewVT(10, 3)
	v.Write([]byte("\x1b[38;5;196mA\x1b[38;2;10;20;30mB\x1b[48;5;9mC"))
	got := vtSnap(t, v)
	if !strings.Contains(got, "\x1b[38;5;196mA") {
		t.Fatalf("256 color wrong: %q", got)
	}
	if !strings.Contains(got, "38;2;10;20;30") {
		t.Fatalf("rgb wrong: %q", got)
	}
	if !strings.Contains(got, "48;5;9") {
		t.Fatalf("bg 256 wrong: %q", got)
	}
	// Colon form.
	v.Write([]byte("\x1b[38:5:42mD"))
	got = vtSnap(t, v)
	if !strings.Contains(got, "38;5;42") {
		t.Fatalf("colon 256 wrong: %q", got)
	}
}

func TestVTResizeAndInsertDelete(t *testing.T) {
	v := NewVT(6, 3)
	v.Write([]byte("ABCDEF\r\nGHIJKL\r\nMNOPQR"))
	v.Resize(4, 2)
	got := vtSnap(t, v)
	if !strings.Contains(got, "ABCD") || !strings.Contains(got, "MNOP") {
		t.Fatalf("resize shrink wrong: %q", got)
	}
	v2 := NewVT(6, 3)
	v2.Write([]byte("ABCDEF\x1b[1;2H\x1b[2@"))
	got = vtSnap(t, v2)
	// Inserting 2 blanks at col 2 pushes EF off the 6-col edge.
	if !strings.HasPrefix(strings.Split(got, "\n")[0], "A  BCD") {
		t.Fatalf("ICH wrong: %q", got)
	}
	v2.Write([]byte("\x1b[1;1H\x1b[P"))
	got = vtSnap(t, v2)
	if strings.HasPrefix(strings.Split(got, "\n")[0], "ABC") {
		t.Fatalf("DCH wrong (should delete first cell): %q", got)
	}
}

func TestVTIncompleteUTF8AcrossChunks(t *testing.T) {
	v := NewVT(10, 3)
	v.Write([]byte{0xe4, 0xb8}) // first two bytes of a wide char
	v.Write([]byte{0xad, 'Z'})
	got := vtSnap(t, v)
	if !strings.Contains(got, "\xe4\xb8\xadZ") {
		t.Fatalf("split utf8 wrong: %q", got)
	}
}

func TestVTStaysBoundedOnFlood(t *testing.T) {
	v := NewVT(20, 5)
	chunk := []byte(strings.Repeat("y", 100) + "\r\n")
	for i := 0; i < 5000; i++ {
		v.Write(chunk)
	}
	if len(v.scroll) > v.scrollCapLines {
		t.Fatalf("scrollback unbounded: %d lines", len(v.scroll))
	}
	cells := 0
	for _, l := range v.scroll {
		cells += len(l)
	}
	if cells > vtMaxScrollbackCells {
		t.Fatalf("scrollback cells unbounded: %d", cells)
	}
	text, _ := v.Snapshot(100, 16<<10)
	if len(text) > 16<<10+4096 {
		t.Fatalf("snapshot unbounded: %d bytes", len(text))
	}
}

// Regression: ESC inside OSC not followed by '\' aborts into the new
// escape sequence (xterm); ESC X (SOS) then consumes until ST.
func TestVTOSCEscAbortsIntoSOS(t *testing.T) {
	v := NewVT(40, 5)
	v.Write([]byte("\x1b]0;ti\x1bXtle\x07after\x1b\\done"))
	text, _ := v.Snapshot(10, 1<<20)
	if !strings.Contains(text, "done") || strings.Contains(text, "tle") || strings.Contains(text, "after") {
		t.Fatalf("OSC ESC abort wrong: %q", text)
	}
}

// Regression: DECSTBM + origin mode homes to the scroll-region top.
func TestVTDecstbmOriginHome(t *testing.T) {
	v := NewVT(20, 6)
	v.Write([]byte("\x1b[3;5r\x1b[?6h\x1b[HX"))
	lines := strings.Split(vtSnap(t, v), "\n")
	if len(lines) < 3 || lines[2] != "X" {
		t.Fatalf("origin home wrong: %q", strings.Join(lines, "|"))
	}
}

// Regression: colon-separated RGB SGR (38:2::r:g:b) parses.
func TestVTColonRGB(t *testing.T) {
	v := NewVT(20, 3)
	v.Write([]byte("\x1b[38:2::10:20:30mX\x1b[0m\x1b[48:2::1:2:3mY"))
	text, _ := v.Snapshot(5, 1<<20)
	if !strings.Contains(text, "38;2;10;20;30") || !strings.Contains(text, "48;2;1;2;3") {
		t.Fatalf("colon RGB wrong: %q", text)
	}
}

// Regression: unbounded combining-char accumulation is capped.
func TestVTCombiningCap(t *testing.T) {
	v := NewVT(20, 3)
	v.Write([]byte("e"))
	for i := 0; i < 200; i++ {
		v.Write([]byte("́"))
	}
	text, _ := v.Snapshot(5, 1<<20)
	if n := len([]rune(text)); n > 64 {
		t.Fatalf("combining cluster unbounded: %d runes", n)
	}
}

// Regression (M1): snapshot cost must stay proportional to the byte
// budget, not quadratic in total scrollback (probe: ~2s for SGR-dense
// full-width lines before the fix).
func TestVTSnapshotCostBounded(t *testing.T) {
	v := NewVT(1000, 50)
	line := "\x1b[31m" + strings.Repeat("x", 1000) + "\x1b[0m\r\n"
	chunk := []byte(strings.Repeat(line, 500))
	for i := 0; i < 6; i++ { // 3000 lines into scrollback+screen
		v.Write(chunk)
	}
	start := time.Now()
	text, _ := v.Snapshot(10000, 1<<20)
	elapsed := time.Since(start)
	if elapsed > time.Second {
		t.Fatalf("snapshot took %v for 1MiB budget (quadratic re-join?)", elapsed)
	}
	if len(text) > 1<<20 {
		t.Fatalf("snapshot exceeds byte budget: %d", len(text))
	}
}

// Regression (L3): REP amplification is budgeted per Write chunk.
func TestVTREPAmplificationBounded(t *testing.T) {
	v := NewVT(80, 24)
	var b strings.Builder
	b.WriteString("a")
	b.WriteString(strings.Repeat("\x1b[10000b", 20000))
	start := time.Now()
	v.Write([]byte(b.String()))
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("REP flood took %v (unbounded repeat work)", elapsed)
	}
}

// Regression: private/intermediate-prefixed CSI forms must never run
// as the plain operation (Kitty keyboard CSI >1u restore-cursor,
// modifyOtherKeys CSI >4;2m). Only ?h/?l modes, DA (c), and DECXCPR
// (?6n) keep their prefixed meaning.
func TestVTPrivateCSIGuards(t *testing.T) {
	v := NewVT(20, 5)
	v.Write([]byte("abcde"))
	v.Write([]byte("\x1b[H"))     // cursor home
	v.Write([]byte("\x1b[>1u"))   // Kitty pop: must NOT restore cursor (no-op here)
	v.Write([]byte("\x1b[>4;2m")) // modifyOtherKeys: must NOT set underline/dim
	v.Write([]byte("Z"))          // lands at home, overwriting 'a'
	got := vtSnap(t, v)
	if !strings.HasPrefix(got, "Zbcde") {
		t.Fatalf("private CSI moved cursor or corrupted screen: %q", got)
	}
	if strings.Contains(got, "\x1b[4m") || strings.Contains(got, "\x1b[2m") {
		t.Fatalf("modifyOtherKeys leaked into SGR state: %q", got)
	}
	// DECXCPR ?6n answers with the DEC form ?row;colR.
	v.Write([]byte("\x1b[2;3H\x1b[?6n"))
	resp := v.TakeResponses()
	if len(resp) != 1 || string(resp[0]) != "\x1b[?2;3R" {
		t.Fatalf("DECXCPR response = %q, want [\\x1b[?2;3R]", resp)
	}
	// Plain 6n still answers CPR without '?'.
	v.Write([]byte("\x1b[6n"))
	resp = v.TakeResponses()
	if len(resp) != 1 || string(resp[0]) != "\x1b[2;3R" {
		t.Fatalf("CPR response = %q, want [\\x1b[2;3R]", resp)
	}
	// ?1000s must not save the cursor: a later plain CSI u restores
	// the position saved by the plain CSI s, not the ?1000s point.
	v.Write([]byte("\x1b[3;4H\x1b[s"))      // plain save at 3;4
	v.Write([]byte("\x1b[1;1H\x1b[?1000s")) // must be ignored
	v.Write([]byte("\x1b[u"))               // restore -> 3;4
	v.Write([]byte("Q"))
	got = vtSnap(t, v)
	lines := strings.Split(got, "\n")
	if len(lines) < 3 || !strings.HasPrefix(lines[2], "   Q") {
		t.Fatalf("cursor restore used ?1000s save point instead of plain save: %q", got)
	}
	// DEC private modes still work through the guard.
	v.Write([]byte("\x1b[?2004h"))
	if !v.BracketedPaste() {
		t.Fatal("?2004h stopped working through private guard")
	}
	// Intermediate-prefixed plain finals are ignored too.
	v.Write([]byte("\x1b[2;1H\x1b[1 q")) // DECSCUSR form, cursor stays
	v.Write([]byte("W"))
	got = vtSnap(t, v)
	lines = strings.Split(got, "\n")
	if len(lines) < 2 || lines[1] != "W" {
		t.Fatalf("CSI q with intermediate moved cursor: %q", got)
	}
}

// Regression: mode 1049 saves/restores the main-screen cursor and
// margins independently of ESC 7 saves made inside the alternate
// screen; UTF-8 C1 string introducers are consumed, not printed;
// ESC % G is swallowed; emoji blocks are wide.
func TestVTAltSaveMarginsAndC1(t *testing.T) {
	v := NewVT(20, 6)
	v.Write([]byte("prompt> "))
	// Main-screen save point via 1049 entry at cols 9..10 (after "prompt> ").
	v.Write([]byte("\x1b[?1049h"))
	v.Write([]byte("\x1b[3;5H\x1b7")) // move + save INSIDE alt (must not clobber 1049 save)
	v.Write([]byte("\x1b[2;4r"))      // alt margins 2..4; must not leak to main on exit
	if v.scrollTop != 1 || v.scrollBot != 3 {
		t.Fatalf("alt margins not active inside alt: top=%d bot=%d", v.scrollTop, v.scrollBot)
	}
	v.Write([]byte("\x1b[?1049l"))
	if v.scrollTop != 0 || v.scrollBot != 5 {
		t.Fatalf("alt margins leaked to main screen: top=%d bot=%d, want 0/5", v.scrollTop, v.scrollBot)
	}
	v.Write([]byte("X")) // lands at the 1049-saved main position (end of "prompt> ")
	got := vtSnap(t, v)
	if !strings.HasPrefix(got, "prompt> X") {
		t.Fatalf("1049 exit did not restore main cursor: %q", got)
	}
	// C1 APC/DCS bodies (UTF-8 encoded U+009F / U+0090) are consumed.
	v2 := NewVT(20, 4)
	v2.Write([]byte("ab\xc2\x9fsecret\xc2\x9cc\xd0\x90d")) // APC...ST then c, DCS-ish bytes, d
	got2 := vtSnap(t, v2)
	if strings.Contains(got2, "secret") {
		t.Fatalf("C1 APC body leaked onto grid: %q", got2)
	}
	if !strings.HasPrefix(got2, "abc\u0410d") {
		t.Fatalf("output after UTF-8 C1 ST did not render (parser wedged?): %q", got2)
	}
	// C1 ST split across Write calls (lead byte in one chunk).
	v2b := NewVT(20, 4)
	v2b.Write([]byte("x\xc2\x9d2;title\xc2"))
	v2b.Write([]byte("\x9cy"))
	if got := vtSnap(t, v2b); !strings.HasPrefix(got, "xy") {
		t.Fatalf("split UTF-8 C1 ST did not terminate OSC: %q", got)
	}
	// ESC % G swallowed (reset sequence).
	v3 := NewVT(20, 4)
	v3.Write([]byte("x\x1b%Gy"))
	if got3 := vtSnap(t, v3); !strings.HasPrefix(got3, "xy") {
		t.Fatalf("ESC %% G not swallowed: %q", got3)
	}
	// Emoji presentation blocks are wide: ✅ (U+2705) takes 2 cells.
	v4 := NewVT(10, 3)
	v4.Write([]byte("a✅b"))
	got4 := vtSnap(t, v4)
	if !strings.HasPrefix(got4, "a✅b") {
		t.Fatalf("wide emoji rendering broken: %q", got4)
	}
	v4.Write([]byte("\x1b[6n"))
	resp := v4.TakeResponses()
	// 'a'(1) + ✅(2) + 'b'(1) => cursor at col 5 (1-based report 1;5).
	if len(resp) != 1 || string(resp[0]) != "\x1b[1;5R" {
		t.Fatalf("cursor after wide emoji = %q, want CPR 1;5", resp)
	}
}

// Regression (delta D-H1): restoring saved margins after a shrink
// must clamp to the grid instead of panicking the keeper, and an
// unpaired alt-screen exit must keep sane defaults.
func TestVTRestoreMarginsAfterResizeAndUnpairedExit(t *testing.T) {
	sane := func(v *VT) {
		if v.cy < 0 || v.cy >= v.rows || v.scrollTop < 0 ||
			v.scrollBot >= v.rows || v.scrollTop >= v.scrollBot {
			t.Fatalf("insane state cy=%d rows=%d scrollTop=%d scrollBot=%d",
				v.cy, v.rows, v.scrollTop, v.scrollBot)
		}
	}
	v := NewVT(80, 24)
	v.Write([]byte("\x1b[15;20r\x1b[?6h\x1b[?1049h"))
	v.Resize(80, 10)
	v.Write([]byte("\x1b[?1049l\x1b[K"))
	sane(v)

	v2 := NewVT(80, 24)
	v2.Write([]byte("\x1b[15;20r\x1b[?6h\x1b7"))
	v2.Resize(80, 10)
	v2.Write([]byte("\x1b8\x1b[K"))
	sane(v2)

	v3 := NewVT(80, 24)
	v3.Write([]byte("\x1b[?47h\x1b[?1049l"))
	sane(v3)
	if !v3.autowrap {
		t.Fatal("unpaired 1049l disabled autowrap (zero savedAlt)")
	}
	if v3.scrollBot != v3.rows-1 {
		t.Fatalf("unpaired 1049l collapsed scrollBot=%d", v3.scrollBot)
	}
}

// Regression (delta D-L2): text-presentation symbols are width 1;
// only Emoji_Presentation pictographs are width 2.
func TestRuneWidthPresentation(t *testing.T) {
	cases := []struct {
		r    rune
		want int
	}{
		{'✓', 1}, {'✔', 1}, {'★', 1}, {'⚠', 1}, {'⚙', 1}, {'♠', 1},
		{'✅', 2}, {'✈', 2}, {'⚡', 2}, {'中', 2}, {'a', 1},
	}
	for _, c := range cases {
		if got := runeWidth(c.r); got != c.want {
			t.Errorf("runeWidth(%q U+%04X)=%d want %d", c.r, c.r, got, c.want)
		}
	}
}
