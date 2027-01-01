package main

// Keeper-side terminal emulator: one instance per session owns the
// screen grid + bounded scrollback between the PTY and all remote
// observers. Local attach bypasses it (raw passthrough); the emulator
// still observes the stream so remote snapshots stay correct, and it
// is the single answerer of terminal queries (CPR/DA) when no local
// client is attached. Snapshots render as SGR-only styled text,
// compatible with the existing browser renderer (see NATIVE.md §4).

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// 10000 lines matches the server's maximum snapshot depth
	// (maxCaptureLines): retention beyond the largest deliverable
	// snapshot would be unobservable remotely. The cell cap below
	// is the real memory bound on wide sessions (10000 lines at
	// 100 cols already reaches it).
	vtDefaultScrollbackLines = 10000
	vtMaxScrollbackCells     = 1 << 20
	vtMaxCols                = 1000
	vtMaxRows                = 1000
)

type vtColor struct {
	kind byte // 0 default, 1 basic(0-15), 2 indexed256, 3 rgb
	idx  uint8
	r    uint8
	g    uint8
	b    uint8
}

type vtSGR struct {
	fg        vtColor
	bg        vtColor
	bold      bool
	dim       bool
	italic    bool
	underline bool
	blink     bool
	reverse   bool
	strike    bool
}

type vtCell struct {
	text  string // rune cluster; "" = wide continuation or blank
	width int    // 1 or 2; 0 = continuation
	sgr   vtSGR
}

func blankCell(sgr vtSGR) vtCell { return vtCell{text: "", width: 1, sgr: sgr} }

type savedCursor struct {
	x, y      int
	sgr       vtSGR
	origin    bool
	autowrap  bool
	wrapPend  bool
	charsetG1 bool
	g0, g1    int
	scrollTop int
	scrollBot int
}

type vtState int

const (
	vtGround vtState = iota
	vtEsc
	vtCSI
	vtOSC
	vtStr     // DCS/APC/PM/SOS body, ends at ST
	vtStrEsc  // ESC inside a string body
	vtCharset // after ESC ( ) * + : next byte designates
	vtHash    // after ESC #: next byte is the selector
)

type VT struct {
	cols, rows int

	screen  [][]vtCell
	alt     [][]vtCell // non-nil while alt screen active (saved main grid)
	mainScr [][]vtCell // saved main grid while in alt
	scroll  [][]vtCell // scrollback lines (main screen only)

	cx, cy      int
	wrapPending bool
	sgr         vtSGR
	insertMode  bool
	originMode  bool
	autowrap    bool
	bracketed   bool
	appCursor   bool
	g0, g1      int
	g1Active    bool
	saved       savedCursor
	savedAlt    savedCursor
	scrollTop   int
	scrollBot   int
	lastChar    string

	state       vtState
	pending     []byte // incomplete UTF-8 tail in ground state
	scrollCells int    // running cell count of scrollback (incremental trim)
	repBudget   int    // remaining REP expansions allowed this Write (amplification bound)
	csiParam    []byte
	csiInter    []byte
	csiPriv     byte // '?', '>', '=', '<' or 0
	oscEsc      bool
	strC2       bool // 0xC2 lead seen inside vtStr/vtOSC (UTF-8 C1 ST check)
	responses   [][]byte
	// Reusable CSI parse scratch (dispatch is synchronous, so
	// no retention hazards): avoids per-sequence allocations on
	// the cursor-move/SGR hot path.
	segScratch  [][]int
	flatScratch []int

	scrollCapLines int
}

func clampSize(cols, rows int) (int, int) {
	if cols < 1 {
		cols = 80
	}
	if rows < 1 {
		rows = 24
	}
	if cols > vtMaxCols {
		cols = vtMaxCols
	}
	if rows > vtMaxRows {
		rows = vtMaxRows
	}
	return cols, rows
}

func newGrid(cols, rows int) [][]vtCell {
	g := make([][]vtCell, rows)
	for y := range g {
		line := make([]vtCell, cols)
		for x := range line {
			line[x] = blankCell(vtSGR{})
		}
		g[y] = line
	}
	return g
}

func NewVT(cols, rows int) *VT {
	cols, rows = clampSize(cols, rows)
	v := &VT{
		cols: cols, rows: rows,
		autowrap:       true,
		scrollCapLines: vtDefaultScrollbackLines,
	}
	v.screen = newGrid(cols, rows)
	v.scrollBot = rows - 1
	// Default saved states are sane full-screen margins so an
	// unpaired ESC 8 / mode 1049l cannot collapse margins to 0.
	def := savedCursor{autowrap: true, scrollBot: rows - 1}
	v.saved, v.savedAlt = def, def
	return v
}

func (v *VT) Size() (int, int)     { return v.cols, v.rows }
func (v *VT) BracketedPaste() bool { return v.bracketed }
func (v *VT) AppCursorKeys() bool  { return v.appCursor }
func (v *VT) InAltScreen() bool    { return v.alt != nil }

// TakeResponses drains queued terminal-query answers (CPR/DA/...).
func (v *VT) TakeResponses() [][]byte {
	out := v.responses
	v.responses = nil
	return out
}

func (v *VT) queueResponse(b []byte) {
	if len(v.responses) < 1024 {
		v.responses = append(v.responses, b)
	}
}

// Write feeds one raw PTY output chunk through the parser.
func (v *VT) Write(p []byte) {
	v.repBudget = 65536
	data := append(v.pending, p...)
	v.pending = nil
	for len(data) > 0 {
		switch v.state {
		case vtGround:
			n := v.groundStep(data)
			if n == 0 { // incomplete UTF-8 at chunk end
				v.pending = append(v.pending, data...)
				return
			}
			data = data[n:]
		case vtEsc:
			b := data[0]
			data = data[1:]
			v.escStep(b)
		case vtCSI:
			b := data[0]
			data = data[1:]
			v.csiStep(b)
		case vtOSC:
			b := data[0]
			data = data[1:]
			if v.strC2 {
				v.strC2 = false
				if b == 0x9c { // UTF-8 C1 ST terminates OSC
					v.state = vtGround
					continue
				}
			} else if b == 0xc2 {
				v.strC2 = true
				continue
			}
			if v.oscEsc {
				v.oscEsc = false
				if b == '\\' {
					v.state = vtGround
				} else {
					// ESC inside OSC not followed by '\' aborts
					// the sequence (xterm behavior); reprocess
					// the byte as an escape initiator.
					v.state = vtEsc
					v.escStep(b)
				}
				continue
			}
			if b == 0x07 {
				v.state = vtGround
			} else if b == 0x1b {
				v.oscEsc = true
			}
		case vtStr:
			b := data[0]
			data = data[1:]
			if v.strC2 {
				v.strC2 = false
				if b == 0x9c { // UTF-8 C1 ST terminates the string
					v.state = vtGround
					continue
				}
			} else if b == 0xc2 {
				v.strC2 = true
				continue
			}
			if b == 0x1b {
				v.state = vtStrEsc
			}
		case vtStrEsc:
			b := data[0]
			data = data[1:]
			if b == '\\' {
				v.state = vtGround
			} else {
				v.state = vtEsc
				v.escStep(b)
			}
		case vtCharset:
			b := data[0]
			data = data[1:]
			v.charsetStep(b)
			v.state = vtGround
		case vtHash:
			b := data[0]
			data = data[1:]
			if b == '8' {
				v.decaln()
			}
			v.state = vtGround
		}
	}
}

// groundStep consumes one unit (control byte or rune) from the head of
// data; returns 0 only for an incomplete UTF-8 sequence at the tail.
func (v *VT) groundStep(data []byte) int {
	b := data[0]
	if b < 0x80 {
		switch {
		case b == 0x1b:
			v.state = vtEsc
		case b == '\r':
			v.cx = 0
			v.wrapPending = false
		case b == '\n' || b == 0x0b || b == 0x0c:
			v.linefeed()
		case b == '\b':
			if v.cx > 0 {
				v.cx--
			}
			v.wrapPending = false
		case b == '\t':
			next := (v.cx/8 + 1) * 8
			if next > v.cols-1 {
				next = v.cols - 1
			}
			v.cx = next
			v.wrapPending = false
		case b == 0x0e: // SO: G1 charset
			v.g1Active = true
		case b == 0x0f: // SI: G0 charset
			v.g1Active = false
		case b >= 0x20 && b != 0x7f:
			v.putRune(rune(b))
		}
		return 1
	}
	if !utf8.FullRune(data) {
		return 0
	}
	r, size := utf8.DecodeRune(data)
	if r == utf8.RuneError && size == 1 {
		v.putRune(0xFFFD)
		return 1
	}
	// Single-byte C1 forms arriving as UTF-8 runes: CSI/OSC entry.
	if r == 0x9B {
		v.state = vtCSI
		v.csiParam = v.csiParam[:0]
		v.csiInter = nil
		v.csiPriv = 0
		return size
	}
	if r == 0x9D {
		v.state = vtOSC
		v.oscEsc = false
		return size
	}
	// C1 string introducers (DCS/SOS/PM/APC): consume the string
	// body like the ESC-prefixed forms instead of printing it.
	if r == 0x90 || r == 0x98 || r == 0x9E || r == 0x9F {
		v.state = vtStr
		return size
	}
	if r == 0x9C { // ST: stray terminator, ignore
		return size
	}
	v.putRune(r)
	return size
}

var decSpecial = map[rune]rune{
	'`': '◆', 'a': '▒', 'b': '␉', 'c': '␌', 'd': '␍', 'e': '␊',
	'f': '°', 'g': '±', 'h': '␤', 'i': '␋', 'j': '┘', 'k': '┐',
	'l': '┌', 'm': '└', 'n': '┼', 'o': '⎺', 'p': '⎻', 'q': '─',
	'r': '⎼', 's': '⎽', 't': '├', 'u': '┤', 'v': '┴', 'w': '┬',
	'x': '│', 'y': '≤', 'z': '≥', '{': 'π', '|': '≠', '}': '£', '~': '·',
	'_': ' ',
}

func (v *VT) activeCharset() int {
	if v.g1Active {
		return v.g1
	}
	return v.g0
}

// putRune places one decoded rune (post charset mapping) at the cursor.
func (v *VT) putRune(r rune) {
	if cs := v.activeCharset(); cs == 1 {
		if mapped, ok := decSpecial[r]; ok {
			r = mapped
		}
	}
	if isUnicodeControl(r) {
		r = 0xFFFD
	}
	if isCombining(r) {
		v.appendCombining(r)
		return
	}
	w := runeWidth(r)
	if w == 0 {
		v.appendCombining(r)
		return
	}
	if v.wrapPending {
		if v.autowrap {
			v.cx = 0
			v.wrapPending = false
			v.linefeed()
		} else {
			v.wrapPending = false
			v.cx = v.cols - 1
			if w == 2 && v.cols >= 2 {
				v.cx = v.cols - 2
			}
		}
	}
	if w == 2 && v.cx >= v.cols-1 {
		// Wide char at the last column: blank it and wrap (xterm rule).
		if v.cols >= 1 {
			v.setCell(v.cx, v.cy, blankCell(v.sgr))
		}
		if v.autowrap {
			v.cx = 0
			v.linefeed()
		} else {
			return
		}
	}
	if v.insertMode {
		v.insertCells(v.cx, v.cy, w)
	}
	text := string(r)
	v.setCell(v.cx, v.cy, vtCell{text: text, width: w, sgr: v.sgr})
	if w == 2 && v.cx+1 < v.cols {
		v.setCell(v.cx+1, v.cy, vtCell{text: "", width: 0, sgr: v.sgr})
	}
	v.lastChar = text
	v.cx += w
	if v.cx >= v.cols {
		v.cx = v.cols - 1
		v.wrapPending = v.autowrap
	}
}

func (v *VT) appendCombining(r rune) {
	// Attach to the most recently placed cell on the cursor line.
	y := v.cy
	x := v.cx - 1
	if v.wrapPending {
		x = v.cols - 1
	}
	for x > 0 && v.screen[y][x].width == 0 {
		x--
	}
	if x < 0 || x >= v.cols {
		return
	}
	c := &v.screen[y][x]
	if c.width == 0 {
		return
	}
	// Bound combining growth per cell (a hostile stream of millions
	// of marks after one glyph must not grow keeper memory).
	if utf8.RuneCountInString(c.text) >= 24 {
		return
	}
	c.text += string(r)
}

// isUnicodeControl reports C1 controls and bidi/format controls that
// must never reach snapshot text verbatim (visual spoofing).
func isUnicodeControl(r rune) bool {
	switch {
	case r >= 0x80 && r <= 0x9F:
		return true
	case r == 0x061C || r == 0x200E || r == 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x206F:
		return true
	case r == 0x200B, r == 0xE0001, (r >= 0xE0020 && r <= 0xE007F):
		// Zero-width space and Unicode tag characters: invisible
		// smuggling vectors with no rendering purpose here.
		return true
	}
	return false
}

func isCombining(r rune) bool {
	if r == 0x200D || (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	return unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r)
}

func runeWidth(r rune) int {
	if r == 0 {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

func isWideRune(r rune) bool {
	switch {
	case r < 0x1100:
		return false
	case r <= 0x115F, // Hangul Jamo
		r == 0x231A, r == 0x231B, r == 0x2329, r == 0x232A,
		r >= 0x23E9 && r <= 0x23F3, r == 0x23F8, r == 0x23F9, r == 0x23FA,
		// BMP symbols with Emoji_Presentation=yes only: the broad
		// 2600-27BF block is mostly text-presentation (width 1 in
		// xterm/wcwidth), so enumerate the pictographs explicitly.
		r == 0x203C || r == 0x2049 || r == 0x2122 || r == 0x2139 ||
			(r >= 0x2194 && r <= 0x2199) || r == 0x21A9 || r == 0x21AA ||
			r == 0x2328 || r == 0x23CF || r == 0x24C2 ||
			r == 0x25AA || r == 0x25AB || r == 0x25B6 || r == 0x25C0 ||
			(r >= 0x25FB && r <= 0x25FE) ||
			(r >= 0x2600 && r <= 0x2604) || r == 0x260E || r == 0x2611 ||
			r == 0x2614 || r == 0x2615 || r == 0x2618 || r == 0x261D ||
			r == 0x2620 || r == 0x2622 || r == 0x2623 || r == 0x2626 ||
			r == 0x262A || r == 0x262E || r == 0x262F || r == 0x2638 ||
			r == 0x2639 || r == 0x263A || r == 0x2640 || r == 0x2642 ||
			(r >= 0x2648 && r <= 0x2653) || r == 0x265F || r == 0x2668 ||
			r == 0x267B || r == 0x267E || r == 0x267F ||
			(r >= 0x2692 && r <= 0x2697) || r == 0x26A1 || r == 0x26AA ||
			r == 0x26AB || r == 0x26B0 || r == 0x26B1 || r == 0x26BD ||
			r == 0x26BE || r == 0x26C4 || r == 0x26C5 || r == 0x26C8 ||
			r == 0x26CE || r == 0x26CF || r == 0x26D0 || r == 0x26D1 ||
			r == 0x26D3 || r == 0x26D4 || r == 0x26E9 || r == 0x26EA ||
			(r >= 0x26F0 && r <= 0x26F5) || (r >= 0x26F7 && r <= 0x26FA) ||
			r == 0x26FD || r == 0x2702 || r == 0x2705 || r == 0x2708 ||
			r == 0x2709 || r == 0x270A || r == 0x270B || r == 0x270C ||
			r == 0x270D || r == 0x270F || r == 0x2712 || r == 0x2716 ||
			r == 0x271D || r == 0x2721 || r == 0x2728 || r == 0x2733 ||
			r == 0x2734 || r == 0x2744 || r == 0x2747 || r == 0x274C ||
			r == 0x274E || (r >= 0x2753 && r <= 0x2755) || r == 0x2757 ||
			r == 0x2763 || r == 0x2764 || (r >= 0x2795 && r <= 0x2797) ||
			r == 0x27A1 || r == 0x27B0 || r == 0x27BF || r == 0x2934 ||
			r == 0x2935 || (r >= 0x2B05 && r <= 0x2B07) || r == 0x2B1B ||
			r == 0x2B1C || r == 0x2B50 || r == 0x2B55,
		r >= 0x2E80 && r <= 0x303E,
		r >= 0x3040 && r <= 0xA4CF,
		r >= 0xAC00 && r <= 0xD7A3,
		r >= 0xF900 && r <= 0xFAFF,
		r >= 0xFE10 && r <= 0xFE19,
		r >= 0xFE30 && r <= 0xFE6F,
		r >= 0xFF00 && r <= 0xFF60,
		r >= 0xFFE0 && r <= 0xFFE6,
		// Supplementary pictographs (Emoji_Presentation blocks);
		// Mahjong/Domino/cards (1F030-1F093) and ornamental
		// dingbats (1F650-1F67F) are text-width, excluded.
		r >= 0x1F000 && r <= 0x1F02F, r == 0x1F0CF, r == 0x1F18E,
		r >= 0x1F191 && r <= 0x1F19A, r == 0x1F201, r == 0x1F202,
		r == 0x1F21A, r == 0x1F22F, r >= 0x1F232 && r <= 0x1F23A,
		r == 0x1F250 || r == 0x1F251,
		r >= 0x1F300 && r <= 0x1F5FF,
		r >= 0x1F600 && r <= 0x1F64F,
		r >= 0x1F680 && r <= 0x1F6FF,
		r >= 0x1F900 && r <= 0x1F9FF,
		r >= 0x1FA70 && r <= 0x1FAFF,
		r >= 0x20000 && r <= 0x2FFFD,
		r >= 0x30000 && r <= 0x3FFFD:
		return true
	}
	return false
}

func (v *VT) setCell(x, y int, c vtCell) {
	if x < 0 || y < 0 || x >= v.cols || y >= v.rows {
		return
	}
	line := v.screen[y]
	// Clear a wide partner orphaned by overwriting either half.
	if line[x].width == 2 && x+1 < v.cols && line[x+1].width == 0 {
		line[x+1] = blankCell(line[x+1].sgr)
	}
	if line[x].width == 0 && x-1 >= 0 && line[x-1].width == 2 {
		line[x-1] = blankCell(line[x-1].sgr)
	}
	line[x] = c
}

func normalizeLine(line []vtCell) {
	for x := 0; x < len(line); x++ {
		if line[x].width == 0 {
			if x == 0 || line[x-1].width != 2 {
				line[x] = vtCell{text: "", width: 1, sgr: line[x].sgr}
			}
		}
		if line[x].width == 2 && x+1 >= len(line) {
			line[x] = vtCell{text: "", width: 1, sgr: line[x].sgr}
		}
	}
}

func (v *VT) insertCells(x, y, n int) {
	if x < 0 || y < 0 || y >= v.rows || n < 1 {
		return
	}
	line := v.screen[y]
	for i := len(line) - 1; i >= x; i-- {
		if i+n < len(line) {
			line[i+n] = line[i]
		}
	}
	for i := x; i < x+n && i < len(line); i++ {
		line[i] = blankCell(v.sgr)
	}
	normalizeLine(line)
}

func (v *VT) deleteCells(x, y, n int) {
	if x < 0 || y < 0 || y >= v.rows || n < 1 {
		return
	}
	line := v.screen[y]
	for i := x; i < len(line); i++ {
		if i+n < len(line) {
			line[i] = line[i+n]
		} else {
			line[i] = blankCell(v.sgr)
		}
	}
	normalizeLine(line)
}

func (v *VT) linefeed() {
	v.wrapPending = false
	if v.cy == v.scrollBot {
		v.scrollUpRegion(v.scrollTop, v.scrollBot, 1)
	} else if v.cy < v.rows-1 {
		v.cy++
	}
}

func (v *VT) reverseIndex() {
	v.wrapPending = false
	if v.cy == v.scrollTop {
		v.scrollDownRegion(v.scrollTop, v.scrollBot, 1)
	} else if v.cy > 0 {
		v.cy--
	}
}

// scrollUpRegion moves lines up within [top,bot]; lines leaving the
// top enter scrollback only in the main screen with full margins.
func (v *VT) scrollUpRegion(top, bot, n int) {
	if top < 0 || bot >= v.rows || top > bot {
		return
	}
	if n > bot-top+1 {
		n = bot - top + 1 // work bound: at most region height
	}
	toScrollback := top == 0 && bot == v.rows-1 && v.alt == nil
	for i := 0; i < n; i++ {
		if toScrollback {
			// Transfer the row: the shift below overwrites its
			// header slot, so no copy is needed.
			v.pushScrollbackOwned(v.screen[top])
		}
		copy(v.screen[top:bot], v.screen[top+1:bot+1])
		botLine := newLineCells(v.cols, v.sgr)
		v.screen[bot] = botLine
	}
}

func (v *VT) scrollDownRegion(top, bot, n int) {
	if top < 0 || bot >= v.rows || top > bot {
		return
	}
	if n > bot-top+1 {
		n = bot - top + 1 // work bound: at most region height
	}
	for i := 0; i < n; i++ {
		copy(v.screen[top+1:bot+1], v.screen[top:bot])
		v.screen[top] = newLineCells(v.cols, v.sgr)
	}
}

func newLineCells(cols int, sgr vtSGR) []vtCell {
	line := make([]vtCell, cols)
	for i := range line {
		line[i] = blankCell(sgr)
	}
	return line
}

func (v *VT) pushScrollback(line []vtCell) {
	cp := make([]vtCell, len(line))
	copy(cp, line)
	v.scroll = append(v.scroll, cp)
	v.scrollCells += len(cp)
	v.trimScrollback()
}

// pushScrollbackOwned transfers ownership of line (no copy);
// the caller must not reuse the slice afterwards.
func (v *VT) pushScrollbackOwned(line []vtCell) {
	v.scroll = append(v.scroll, line)
	v.scrollCells += len(line)
	v.trimScrollback()
}

func (v *VT) trimScrollback() {
	for len(v.scroll) > v.scrollCapLines || v.scrollCells > vtMaxScrollbackCells {
		if len(v.scroll) == 0 {
			break
		}
		v.scrollCells -= len(v.scroll[0])
		v.scroll[0] = nil // do not pin evicted rows in the backing array
		v.scroll = v.scroll[1:]
	}
	if len(v.scroll) == 0 {
		v.scrollCells = 0
	}
}

func (v *VT) escStep(b byte) {
	switch b {
	case '[':
		v.state = vtCSI
		v.csiParam = v.csiParam[:0]
		v.csiInter = nil
		v.csiPriv = 0
	case ']':
		v.state = vtOSC
		v.oscEsc = false
	case 'P', 'X', '^', '_':
		v.state = vtStr
	case '(', ')', '*', '+':
		v.state = vtCharset
		v.csiPriv = b // remember which set is designated
	case '#':
		v.state = vtHash
	case '%':
		// ESC % X selects UTF-8 mode (emitted by `reset`); the
		// following byte is the selector, consumed silently via
		// the charset-designation path (no g0/g1 assignment).
		v.state = vtCharset
		v.csiPriv = '%'
	case '7':
		v.saveCursor()
		v.state = vtGround
	case '8':
		v.restoreCursor()
		v.state = vtGround
	case 'c':
		v.fullReset()
		v.state = vtGround
	case 'D':
		v.linefeed()
		v.state = vtGround
	case 'E':
		v.cx = 0
		v.linefeed()
		v.state = vtGround
	case 'M':
		v.reverseIndex()
		v.state = vtGround
	case 0x1b:
		// ESC ESC: stay in escape state.
	case '\\':
		v.state = vtGround
	default:
		v.state = vtGround
	}
}

func (v *VT) charsetStep(b byte) {
	kind := 0 // 0 = ASCII/DEC supplemental default, 1 = DEC special
	if b == '0' {
		kind = 1
	}
	switch v.csiPriv {
	case '(':
		v.g0 = kind
	case ')':
		v.g1 = kind
	}
}

func (v *VT) decaln() {
	for y := range v.screen {
		for x := range v.screen[y] {
			v.screen[y][x] = vtCell{text: "E", width: 1, sgr: v.sgr}
		}
	}
}

func (v *VT) snapshotCursor() savedCursor {
	return savedCursor{
		x: v.cx, y: v.cy, sgr: v.sgr, origin: v.originMode,
		autowrap: v.autowrap, wrapPend: v.wrapPending,
		charsetG1: v.g1Active, g0: v.g0, g1: v.g1,
		scrollTop: v.scrollTop, scrollBot: v.scrollBot,
	}
}

func (v *VT) applySavedCursor(s savedCursor) {
	v.cx = clampInt(s.x, 0, v.cols-1)
	v.cy = clampInt(s.y, 0, v.rows-1)
	v.sgr = s.sgr
	v.originMode = s.origin
	v.autowrap = s.autowrap
	v.wrapPending = s.wrapPend
	v.g1Active = s.charsetG1
	v.g0, v.g1 = s.g0, s.g1
	// Saved margins may predate a terminal shrink: clamp them to
	// the current grid before clampCursor uses them as bounds.
	v.scrollTop, v.scrollBot = s.scrollTop, s.scrollBot
	if v.scrollTop < 0 || v.scrollBot >= v.rows || v.scrollTop >= v.scrollBot {
		if v.scrollTop < 0 {
			v.scrollTop = 0
		}
		if v.scrollBot >= v.rows {
			v.scrollBot = v.rows - 1
		}
		if v.scrollTop >= v.scrollBot {
			v.scrollTop, v.scrollBot = 0, v.rows-1
		}
	}
	v.clampCursor()
}

func (v *VT) saveCursor() {
	v.saved = v.snapshotCursor()
}

func (v *VT) restoreCursor() {
	v.applySavedCursor(v.saved)
}

func clampInt(x, lo, hi int) int {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func (v *VT) fullReset() {
	cols, rows := v.cols, v.rows
	*v = *NewVT(cols, rows)
}

func (v *VT) enterAlt(saveCursor bool) {
	if v.alt != nil {
		return
	}
	if saveCursor {
		// Mode 1049: the main-screen cursor/margins save lives
		// in savedAlt, independent of ESC 7 saves inside the
		// alternate screen (which write v.saved).
		v.savedAlt = v.snapshotCursor()
		v.scrollTop, v.scrollBot = 0, v.rows-1
	}
	v.mainScr = v.screen
	v.alt = newGrid(v.cols, v.rows)
	v.screen = v.alt
}

func (v *VT) exitAlt(restoreCursor bool) {
	if v.alt == nil {
		return
	}
	v.screen = v.mainScr
	v.alt = nil
	v.mainScr = nil
	if restoreCursor {
		v.applySavedCursor(v.savedAlt)
	}
}

func (v *VT) eraseRange(x0, y0, x1, y1 int) {
	for y := y0; y <= y1 && y < v.rows; y++ {
		if y < 0 {
			continue
		}
		lo, hi := 0, v.cols-1
		if y == y0 {
			lo = x0
		}
		if y == y1 {
			hi = x1
		}
		for x := lo; x <= hi && x < v.cols; x++ {
			if x >= 0 {
				v.screen[y][x] = blankCell(v.sgr)
			}
		}
		normalizeLine(v.screen[y])
	}
}

func (v *VT) eraseDisplay(mode int) {
	switch mode {
	case 0:
		v.eraseRange(v.cx, v.cy, v.cols-1, v.rows-1)
	case 1:
		v.eraseRange(0, 0, v.cx, v.cy)
	case 2, 3:
		v.eraseRange(0, 0, v.cols-1, v.rows-1)
		if mode == 3 {
			v.scroll = nil
			v.scrollCells = 0
		}
	}
}

func (v *VT) eraseLine(mode int) {
	switch mode {
	case 0:
		for x := v.cx; x < v.cols; x++ {
			v.screen[v.cy][x] = blankCell(v.sgr)
		}
	case 1:
		for x := 0; x <= v.cx && x < v.cols; x++ {
			v.screen[v.cy][x] = blankCell(v.sgr)
		}
	case 2:
		for x := 0; x < v.cols; x++ {
			v.screen[v.cy][x] = blankCell(v.sgr)
		}
	}
	normalizeLine(v.screen[v.cy])
}

func (v *VT) csiStep(b byte) {
	switch {
	case b >= 0x30 && b <= 0x3f:
		if len(v.csiParam) == 0 && (b == '?' || b == '>' || b == '=' || b == '<') {
			v.csiPriv = b
		} else if len(v.csiParam) < 128 {
			v.csiParam = append(v.csiParam, b)
		}
	case b >= 0x20 && b <= 0x2f:
		if len(v.csiInter) < 16 {
			v.csiInter = append(v.csiInter, b)
		}
	case b >= 0x40 && b <= 0x7e:
		v.dispatchCSI(b)
		v.state = vtGround
	case b == 0x1b:
		v.state = vtEsc
	default:
		// C0/DEL inside CSI: ignored, sequence continues (xterm).
	}
}

// csiSegments parses params as ';'-separated segments, each a list of
// ':'-separated subparams (-1 = missing). Leading private byte excluded.
func (v *VT) csiSegments() [][]int {
	if len(v.csiParam) == 0 {
		return nil
	}
	segs := v.segScratch
	idx := 0
	start := 0
	for i := 0; i <= len(v.csiParam); i++ {
		if i < len(v.csiParam) && v.csiParam[i] != ';' {
			continue
		}
		var subs []int
		if idx < len(segs) {
			subs = segs[idx][:0]
		}
		subStart := start
		for j := start; j <= i; j++ {
			if j < i && v.csiParam[j] != ':' {
				continue
			}
			tok := v.csiParam[subStart:j]
			if len(tok) == 0 {
				subs = append(subs, -1)
			} else {
				n := 0
				ok := true
				for _, c := range tok {
					if c < '0' || c > '9' {
						ok = false
						break
					}
					n = n*10 + int(c-'0')
					if n > 100000 {
						n = 100000
					}
				}
				if !ok {
					n = -1
				}
				subs = append(subs, n)
			}
			subStart = j + 1
		}
		if idx < len(segs) {
			segs[idx] = subs
		} else {
			segs = append(segs, subs)
		}
		idx++
		start = i + 1
	}
	v.segScratch = segs
	return segs[:idx]
}

func (v *VT) flattenSegs(segs [][]int) []int {
	out := v.flatScratch[:0]
	for _, s := range segs {
		out = append(out, s...)
	}
	v.flatScratch = out
	return out
}

func paramOr(params []int, i, def int) int {
	if i >= len(params) || params[i] < 0 {
		return def
	}
	return params[i]
}

func (v *VT) clampCursor() {
	v.cx = clampInt(v.cx, 0, v.cols-1)
	lo, hi := 0, v.rows-1
	if v.originMode {
		lo, hi = v.scrollTop, v.scrollBot
	}
	v.cy = clampInt(v.cy, lo, hi)
}

func (v *VT) originRow(r int) int {
	// r is 1-based row param (already defaulted to >=1 by caller).
	base := 0
	hi := v.rows - 1
	if v.originMode {
		base = v.scrollTop
		hi = v.scrollBot
	}
	return clampInt(base+r-1, base, hi)
}

func (v *VT) dispatchCSI(final byte) {
	segs := v.csiSegments()
	params := v.flattenSegs(segs)
	n1 := paramOr(params, 0, 1)
	// Private ('?', '>', '<', '=') and intermediate-prefixed forms
	// of most finals are different operations (Kitty keyboard
	// CSI >…u / <…u, modifyOtherKeys CSI >4;2m) or undefined —
	// never execute them as the plain operation. Only the
	// handlers that explicitly distinguish prefixes may run:
	// DEC modes (?h/?l), device attributes (c), and DECXCPR (?6n).
	if v.csiPriv != 0 || len(v.csiInter) != 0 {
		noInter := len(v.csiInter) == 0
		switch final {
		case 'h':
			if noInter && v.csiPriv == '?' {
				v.setModes(params, true)
			}
		case 'l':
			if noInter && v.csiPriv == '?' {
				v.setModes(params, false)
			}
		case 'c':
			if noInter {
				v.answerDeviceAttrs(params)
			}
		case 'n':
			if noInter && v.csiPriv == '?' && paramOr(params, 0, 0) == 6 {
				v.queueResponse([]byte(fmt.Sprintf("\x1b[?%d;%dR", v.cy+1, v.cx+1)))
			}
		}
		return
	}
	switch final {
	case '@':
		v.insertCells(v.cx, v.cy, n1)
	case 'A':
		v.cy -= n1
		v.wrapPending = false
		v.clampCursor()
	case 'B', 'e':
		v.cy += n1
		v.wrapPending = false
		v.clampCursor()
	case 'C', 'a':
		v.cx += n1
		v.wrapPending = false
		v.clampCursor()
	case 'D':
		v.cx -= n1
		v.wrapPending = false
		v.clampCursor()
	case 'E':
		v.cy += n1
		v.cx = 0
		v.wrapPending = false
		v.clampCursor()
	case 'F':
		v.cy -= n1
		v.cx = 0
		v.wrapPending = false
		v.clampCursor()
	case 'G':
		v.cx = n1 - 1
		v.wrapPending = false
		v.clampCursor()
	case 'd':
		v.cy = v.originRow(n1)
		v.wrapPending = false
	case 'H', 'f':
		row := paramOr(params, 0, 1)
		col := paramOr(params, 1, 1)
		v.cy = v.originRow(row)
		v.cx = clampInt(col-1, 0, v.cols-1)
		v.wrapPending = false
	case 'I':
		if n1 > v.cols { // tabs beyond the right edge are no-ops
			n1 = v.cols
		}
		for i := 0; i < n1; i++ {
			next := (v.cx/8 + 1) * 8
			v.cx = next
		}
		v.wrapPending = false
		v.clampCursor()
	case 'Z':
		if n1 > v.cols {
			n1 = v.cols
		}
		for i := 0; i < n1; i++ {
			v.cx -= 8
		}
		v.wrapPending = false
		v.clampCursor()
	case 'J':
		v.eraseDisplay(paramOr(params, 0, 0))
	case 'K':
		v.eraseLine(paramOr(params, 0, 0))
	case 'L':
		if v.cy >= v.scrollTop && v.cy <= v.scrollBot {
			v.scrollDownRegion(v.cy, v.scrollBot, n1)
		}
	case 'M':
		if v.cy >= v.scrollTop && v.cy <= v.scrollBot {
			v.scrollUpRegion(v.cy, v.scrollBot, n1)
		}
	case 'P':
		v.deleteCells(v.cx, v.cy, n1)
	case 'X':
		for x := v.cx; x < v.cx+n1 && x < v.cols; x++ {
			v.screen[v.cy][x] = blankCell(v.sgr)
		}
		normalizeLine(v.screen[v.cy])
	case 'S':
		v.scrollUpRegion(v.scrollTop, v.scrollBot, n1)
	case 'T':
		v.scrollDownRegion(v.scrollTop, v.scrollBot, n1)
	case 'b':
		if v.lastChar != "" {
			// Bounded repeat work per sequence and per Write
			// chunk (documented subset): REP is the classic
			// amplification vector (bytes in -> runes processed).
			if n1 > 10000 {
				n1 = 10000
			}
			if n1 > v.repBudget {
				n1 = v.repBudget
			}
			v.repBudget -= n1
			r := []rune(v.lastChar)[0]
			for i := 0; i < n1; i++ {
				v.putRune(r)
			}
		}
	case 'c':
		v.answerDeviceAttrs(params)
	case 'g':
		// Tab clear: ignore (fixed tab stops).
	case 'h':
		v.setModes(params, true)
	case 'l':
		v.setModes(params, false)
	case 'm':
		if len(v.csiInter) == 0 {
			v.applySGR(segs)
		}
	case 'n':
		v.answerDSR(params)
	case 'q':
		// DECLL / cursor style (space intermediate): ignore.
	case 'r':
		v.setMargins(params)
	case 's':
		v.saveCursor()
	case 'u':
		v.restoreCursor()
	case 't':
		v.answerWinOps(params)
	default:
		// Unknown CSI final: consumed and ignored (fail-safe).
	}
}

func (v *VT) answerDeviceAttrs(params []int) {
	switch v.csiPriv {
	case '>':
		v.queueResponse([]byte("\x1b[>0;277;0c"))
	case '=':
		// Tertiary DA: no response (documented subset limit).
	case '?':
		// '?' prefix on DA is not standard; ignore.
	default:
		if len(v.csiInter) == 0 {
			v.queueResponse([]byte("\x1b[?62;22c"))
		}
	}
	_ = params
}

func (v *VT) answerDSR(params []int) {
	switch paramOr(params, 0, 0) {
	case 5:
		v.queueResponse([]byte("\x1b[0n"))
	case 6:
		v.queueResponse([]byte(fmt.Sprintf("\x1b[%d;%dR", v.cy+1, v.cx+1)))
	}
}

func (v *VT) answerWinOps(params []int) {
	switch paramOr(params, 0, 0) {
	case 11:
		v.queueResponse([]byte("\x1b[1t"))
	case 14:
		// Pixel size is approximate (8x16 cells); char size via
		// ioctl is authoritative for local clients.
		v.queueResponse([]byte(fmt.Sprintf("\x1b[4;%d;%dt", v.rows*16, v.cols*8)))
	case 18:
		v.queueResponse([]byte(fmt.Sprintf("\x1b[8;%d;%dt", v.rows, v.cols)))
	}
	// Resize requests (8;h;w t) are refused: the PTY owner (local
	// terminal or keeper defaults) controls size.
}

func (v *VT) setModes(params []int, on bool) {
	if v.csiPriv == '?' {
		for _, m := range params {
			switch m {
			case 1:
				v.appCursor = on
			case 6:
				v.originMode = on
				if on {
					v.cx, v.cy = 0, v.scrollTop
				} else {
					v.cx, v.cy = 0, 0
				}
				v.wrapPending = false
			case 7:
				v.autowrap = on
			case 12:
				// cursor blinking: tracked nowhere (rendering only)
			case 25:
				// cursor visibility: rendering-only, untracked
			case 47, 1047:
				if on {
					v.enterAlt(false)
				} else {
					v.exitAlt(false)
				}
			case 1048:
				if on {
					v.saveCursor()
				} else {
					v.restoreCursor()
				}
			case 1049:
				if on {
					v.enterAlt(true)
				} else {
					v.exitAlt(true)
				}
			case 2004:
				v.bracketed = on
			case 1000, 1002, 1003, 1006, 1004, 1005, 1015, 1016:
				// mouse reporting: passthrough only, untracked
			}
		}
		return
	}
	for _, m := range params {
		switch m {
		case 4:
			v.insertMode = on
		case 20:
			// LNM newline mode: ignore (subset).
		case 12:
			// SRM echo mode: ignore.
		}
	}
}

func (v *VT) setMargins(params []int) {
	top := paramOr(params, 0, 1)
	bot := paramOr(params, 1, v.rows)
	if top < 1 {
		top = 1
	}
	if bot > v.rows {
		bot = v.rows
	}
	if bot-top >= 1 {
		v.scrollTop = top - 1
		v.scrollBot = bot - 1
	} else {
		v.scrollTop, v.scrollBot = 0, v.rows-1
	}
	if v.originMode {
		v.cx, v.cy = 0, v.scrollTop
	} else {
		v.cx, v.cy = 0, 0
	}
	v.wrapPending = false
}

// applySGR consumes SGR segments. Plain ';' segments carry one value
// each (extended colors consume following segments); ':' segments
// carry subparams in one token (38:2:r:g:b, 4:3, 58:...).
func (v *VT) applySGR(segs [][]int) {
	if len(segs) == 0 {
		v.sgr = vtSGR{}
		return
	}
	i := 0
	for i < len(segs) {
		seg := segs[i]
		i++
		if len(seg) == 0 {
			v.sgr = vtSGR{}
			continue
		}
		if len(seg) > 1 {
			// Colon form in a single token.
			switch seg[0] {
			case 38:
				v.sgr.fg = extColor(seg[1:])
			case 48:
				v.sgr.bg = extColor(seg[1:])
			case 58:
				// underline color: consumed, not rendered.
			case 4:
				v.sgr.underline = true
			}
			continue
		}
		code := seg[0]
		if code < 0 {
			code = 0
		}
		switch {
		case code == 0:
			v.sgr = vtSGR{}
		case code == 1:
			v.sgr.bold = true
		case code == 2:
			v.sgr.dim = true
		case code == 3:
			v.sgr.italic = true
		case code == 4:
			v.sgr.underline = true
		case code == 5:
			v.sgr.blink = true
		case code == 7:
			v.sgr.reverse = true
		case code == 9:
			v.sgr.strike = true
		case code == 22:
			v.sgr.bold, v.sgr.dim = false, false
		case code == 23:
			v.sgr.italic = false
		case code == 24:
			v.sgr.underline = false
		case code == 25:
			v.sgr.blink = false
		case code == 27:
			v.sgr.reverse = false
		case code == 29:
			v.sgr.strike = false
		case code >= 30 && code <= 37:
			v.sgr.fg = vtColor{kind: 1, idx: uint8(code - 30)}
		case code == 38:
			v.sgr.fg, i = consumeExtColor(segs, i)
		case code == 39:
			v.sgr.fg = vtColor{}
		case code >= 40 && code <= 47:
			v.sgr.bg = vtColor{kind: 1, idx: uint8(code - 40)}
		case code == 48:
			v.sgr.bg, i = consumeExtColor(segs, i)
		case code == 49:
			v.sgr.bg = vtColor{}
		case code == 58:
			_, i = consumeExtColor(segs, i)
		case code == 59:
			// default underline color: nothing to consume.
		case code >= 90 && code <= 97:
			v.sgr.fg = vtColor{kind: 1, idx: uint8(code - 90 + 8)}
		case code >= 100 && code <= 107:
			v.sgr.bg = vtColor{kind: 1, idx: uint8(code - 100 + 8)}
		}
	}
}

func extColor(args []int) vtColor {
	if len(args) >= 2 && args[0] == 5 {
		return vtColor{kind: 2, idx: uint8(clampInt(args[1], 0, 255))}
	}
	if len(args) >= 4 && args[0] == 2 {
		// Colon form: 38:2:<cs>:r:g:b (cs may be empty = -1), or
		// the short 38:2:r:g:b. Four values after the mode means
		// the first is the colorspace id and must be skipped.
		rest := args[1:]
		if len(rest) >= 4 {
			rest = rest[1:]
		}
		return vtColor{kind: 3, r: uint8(clampInt(rest[0], 0, 255)), g: uint8(clampInt(rest[1], 0, 255)), b: uint8(clampInt(rest[2], 0, 255))}
	}
	return vtColor{}
}

func consumeExtColor(segs [][]int, i int) (vtColor, int) {
	// segs[i] is the mode segment (5 or 2); following segments hold values.
	if i >= len(segs) || len(segs[i]) == 0 {
		return vtColor{}, i
	}
	mode := segs[i][0]
	i++
	if mode == 5 {
		if i >= len(segs) || len(segs[i]) == 0 {
			return vtColor{}, i
		}
		c := vtColor{kind: 2, idx: uint8(clampInt(segs[i][0], 0, 255))}
		return c, i + 1
	}
	if mode == 2 {
		// ';' form carries exactly r;g;b (colorspace id exists only
		// in the ':' form handled by extColor).
		if len(segs)-i < 3 {
			return vtColor{}, len(segs)
		}
		return vtColor{kind: 3, r: uint8(clampInt(segs[i][0], 0, 255)), g: uint8(clampInt(segs[i+1][0], 0, 255)), b: uint8(clampInt(segs[i+2][0], 0, 255))}, i + 3
	}
	return vtColor{}, i
}

func (c vtColor) codes(fg bool) string {
	if c.kind == 0 {
		return ""
	}
	base := 30
	if !fg {
		base = 40
	}
	switch c.kind {
	case 1:
		if c.idx < 8 {
			return fmt.Sprintf("%d", base+int(c.idx))
		}
		if fg {
			return fmt.Sprintf("%d", 90+int(c.idx)-8)
		}
		return fmt.Sprintf("%d", 100+int(c.idx)-8)
	case 2:
		ext := 48
		if fg {
			ext = 38
		}
		return fmt.Sprintf("%d;5;%d", ext, c.idx)
	case 3:
		ext := 48
		if fg {
			ext = 38
		}
		return fmt.Sprintf("%d;2;%d;%d;%d", ext, c.r, c.g, c.b)
	}
	return ""
}

func sgrCodes(s vtSGR) string {
	// Bright basic colors must use 90s/100s, handled in vtColor.codes.
	var parts []string
	if s.bold {
		parts = append(parts, "1")
	}
	if s.dim {
		parts = append(parts, "2")
	}
	if s.italic {
		parts = append(parts, "3")
	}
	if s.underline {
		parts = append(parts, "4")
	}
	if s.blink {
		parts = append(parts, "5")
	}
	if s.reverse {
		parts = append(parts, "7")
	}
	if s.strike {
		parts = append(parts, "9")
	}
	if v := s.fg.codes(true); v != "" {
		parts = append(parts, v)
	}
	if v := s.bg.codes(false); v != "" {
		parts = append(parts, v)
	}
	return strings.Join(parts, ";")
}

func renderLine(line []vtCell) string {
	// Trim trailing blank cells only when they carry default SGR;
	// erase-background blanks (styled) are meaningful content.
	end := len(line)
	for end > 0 {
		c := line[end-1]
		if c.width == 1 && c.text == "" && c.sgr == (vtSGR{}) {
			end--
			continue
		}
		break
	}
	var b strings.Builder
	cur := vtSGR{}
	active := false
	for x := 0; x < end; x++ {
		c := line[x]
		if c.width == 0 {
			continue // wide continuation
		}
		if c.sgr != cur {
			if active {
				b.WriteString("\x1b[0m")
			}
			if codes := sgrCodes(c.sgr); codes != "" {
				b.WriteString("\x1b[" + codes + "m")
				active = true
			} else {
				active = false
			}
			cur = c.sgr
		}
		if c.text == "" {
			b.WriteByte(' ')
		} else {
			b.WriteString(c.text)
		}
	}
	if active {
		b.WriteString("\x1b[0m")
	}
	return b.String()
}

func lineBlank(line []vtCell) bool {
	for _, c := range line {
		if c.width != 1 || c.text != "" || c.sgr != (vtSGR{}) {
			return false
		}
	}
	return true
}

// Snapshot renders scrollback + screen (main) or screen only (alt) as
// SGR-only styled text, tail-bounded by lines/bytes. The tail window
// is selected before rendering so cost stays proportional to the
// requested bound, not to total scrollback.
func (v *VT) Snapshot(maxLines, maxBytes int) (string, bool) {
	if maxLines < 1 {
		maxLines = 1
	}
	if maxBytes < 1 {
		maxBytes = 1 << 20
	}
	var refs [][]vtCell
	if v.alt == nil {
		refs = append(refs, v.scroll...)
	}
	refs = append(refs, v.screen...)
	// Drop trailing blank lines (all-default SGR only).
	for len(refs) > 0 && lineBlank(refs[len(refs)-1]) {
		refs = refs[:len(refs)-1]
	}
	truncated := false
	if len(refs) > maxLines {
		refs = refs[len(refs)-maxLines:]
		truncated = true
	}
	// Render from the tail under the byte budget and join once:
	// cost stays proportional to the returned size, never to total
	// scrollback, and vtMu is not held for quadratic re-joins.
	var rev []string
	used := 0
	for i := len(refs) - 1; i >= 0; i-- {
		line := renderLine(refs[i])
		sep := 0
		if len(rev) > 0 {
			sep = 1
		}
		if len(rev) > 0 && used+sep+len(line) > maxBytes {
			truncated = true
			break
		}
		rev = append(rev, line)
		used += sep + len(line)
	}
	lines := make([]string, len(rev))
	for j, l := range rev {
		lines[len(rev)-1-j] = l
	}
	text := strings.Join(lines, "\n")
	if len(text) > maxBytes {
		// Single oversized line (e.g. huge combining cluster):
		// hard-truncate at a rune boundary.
		text = text[:maxBytes]
		for len(text) > 0 && !utf8.ValidString(text) {
			text = text[:len(text)-1]
		}
		// Drop a trailing incomplete escape (e.g. cut SGR reset):
		// find the last ESC; if no CSI-final byte / BEL follows it
		// within the truncated text, cut from the ESC.
		if i := strings.LastIndexByte(text, 0x1b); i >= 0 {
			rest := text[i+1:]
			complete := false
			for j := 0; j < len(rest); j++ {
				c := rest[j]
				if c == '[' || c == ']' || (c >= 0x20 && c <= 0x3f) {
					continue // introducer, param/intermediate bytes
				}
				if (c >= 0x40 && c <= 0x7e) || c == 0x07 {
					complete = true
				}
				break
			}
			if !complete {
				text = text[:i]
			}
		}
		truncated = true
	}
	return text, truncated
}

// Replay renders the retained history + screen for a late local
// attach: scrollback lines (main screen only, tail-bounded by
// maxScrollBytes) followed by every screen row, so a fresh
// terminal can be repainted exactly. Rendering from emulator
// state (not the raw byte-stream suffix) avoids re-executing
// stale cursor-relative updates, terminal queries and
// side-effect sequences the child emitted while nobody was
// attached. cx, cy is the 0-based cursor in screen coordinates
// and rows the screen height; alt reports an active alternate
// screen (lines then holds the alternate grid only, no
// scrollback).
func (v *VT) Replay(maxScrollBytes int) (lines []string, cx, cy, rows int, alt bool) {
	alt = v.alt != nil
	rows = v.rows
	cx, cy = v.cx, v.cy
	if alt {
		lines = make([]string, 0, len(v.screen))
		for _, row := range v.screen {
			lines = append(lines, renderLine(row))
		}
		return lines, cx, cy, rows, alt
	}
	if maxScrollBytes < 0 {
		maxScrollBytes = 0
	}
	var rev []string
	used := 0
	for i := len(v.scroll) - 1; i >= 0; i-- {
		line := renderLine(v.scroll[i])
		cost := len(line)
		if used > 0 {
			cost += 2 // CRLF separator before this line
		}
		if used+cost > maxScrollBytes {
			break
		}
		rev = append(rev, line)
		used += cost
	}
	lines = make([]string, 0, len(rev)+len(v.screen))
	for j := len(rev) - 1; j >= 0; j-- {
		lines = append(lines, rev[j])
	}
	for _, row := range v.screen {
		lines = append(lines, renderLine(row))
	}
	return lines, cx, cy, rows, alt
}

// Resize changes dimensions: content is preserved by index (no
// rewrap), surplus top lines enter scrollback (main screen only).
func (v *VT) Resize(cols, rows int) {
	cols, rows = clampSize(cols, rows)
	if cols == v.cols && rows == v.rows {
		return
	}
	resizeGrid := func(g [][]vtCell) [][]vtCell {
		out := newGrid(cols, rows)
		for y := 0; y < rows && y < len(g); y++ {
			for x := 0; x < cols && x < len(g[y]); x++ {
				out[y][x] = g[y][x]
			}
			normalizeLine(out[y])
		}
		return out
	}
	if v.alt == nil && rows < v.rows {
		for y := 0; y < v.rows-rows; y++ {
			v.pushScrollback(resizedLine(v.screen[y], cols))
		}
		shifted := make([][]vtCell, 0, rows)
		for y := v.rows - rows; y < v.rows; y++ {
			shifted = append(shifted, resizedLine(v.screen[y], cols))
		}
		for len(shifted) < rows {
			shifted = append(shifted, newLineCells(cols, vtSGR{}))
		}
		v.screen = shifted
	} else if v.alt == nil {
		// In alt mode v.screen aliases v.alt and is resized once
		// below; resizing here too would redo the same grid.
		v.screen = resizeGrid(v.screen)
	}
	if v.alt != nil {
		v.alt = resizeGrid(v.alt)
		v.screen = v.alt
		if v.mainScr != nil {
			v.mainScr = resizeGrid(v.mainScr)
		}
	}
	// Scrollback lines keep their original widths (rendering trims).
	if rows < v.rows && v.alt == nil {
		// Content shifted up by the shrink; keep the cursor with it.
		v.cy -= v.rows - rows
	}
	v.cols, v.rows = cols, rows
	v.scrollTop, v.scrollBot = 0, rows-1
	v.cx = clampInt(v.cx, 0, cols-1)
	v.cy = clampInt(v.cy, 0, rows-1)
	v.wrapPending = false
}

func resizedLine(line []vtCell, cols int) []vtCell {
	out := newLineCells(cols, vtSGR{})
	for x := 0; x < cols && x < len(line); x++ {
		out[x] = line[x]
	}
	normalizeLine(out)
	return out
}
