//go:build unix

package main

// Native PTY allocation (stdlib syscall ioctls only, CGO_ENABLED=0).
// Platform specifics live in pty_darwin.go / pty_linux.go; see NATIVE.md
// section 3 for the empirically established Darwin sequence.

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

type winsize struct {
	Row, Col, Xpixel, Ypixel uint16
}

func ioctlPtr(fd uintptr, req uintptr, arg unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

func setWinsizeFd(f *os.File, cols, rows int) error {
	return setWinsizeFdInt(int(f.Fd()), cols, rows)
}

// setWinsizeFdInt is setWinsizeFd by raw fd. Keeper paths use it
// with the cached master fd so no os.File.Fd() call resets the
// O_NONBLOCK flag the keeper installs (closure M07 delta2: Go's
// os.File.Fd() re-asserts its recorded blocking mode).
func setWinsizeFdInt(fd int, cols, rows int) error {
	if cols < 1 {
		cols = 1
	}
	if rows < 1 {
		rows = 1
	}
	if cols > 1000 {
		cols = 1000
	}
	if rows > 1000 {
		rows = 1000
	}
	ws := winsize{Row: uint16(rows), Col: uint16(cols)}
	return ioctlPtr(uintptr(fd), syscall.TIOCSWINSZ, unsafe.Pointer(&ws))
}

func getWinsizeFd(f *os.File) (int, int, error) {
	var ws winsize
	if err := ioctlPtr(f.Fd(), syscall.TIOCGWINSZ, unsafe.Pointer(&ws)); err != nil {
		return 0, 0, err
	}
	return int(ws.Col), int(ws.Row), nil
}

// ptyPair is one allocated master/slave pair. The slave fd is handed to
// the child as stdio and closed by the keeper right after Start; the
// slave path is retained so resizes can reopen it (Darwin winsize
// ioctls only work on the slave — see pty_darwin.go).
type ptyPair struct {
	master    *os.File
	slave     *os.File // nil after closeSlave
	slavePath string
	// fd is the cached master descriptor, captured ONCE at open.
	// Keeper hot paths must use it instead of master.Fd(): every
	// os.File.Fd() call re-asserts Go's recorded file mode and
	// silently clears an externally installed O_NONBLOCK
	// (closure M07 delta2, measured on Darwin).
	fd int
}

func (p *ptyPair) closeSlave() {
	if p.slave != nil {
		p.slave.Close()
		p.slave = nil
	}
}

// Resize applies new dimensions. Darwin: reopen slave by path, set
// size there, close (before spawn, size the keeper's own slave fd).
// Linux: the master accepts TIOCSWINSZ directly.
func (p *ptyPair) resize(cols, rows int) error {
	if p.slave != nil {
		return setWinsizeFd(p.slave, cols, rows)
	}
	return platformResize(p, cols, rows)
}

func (p *ptyPair) reopenSlaveSetWinsize(cols, rows int) error {
	// O_NOCTTY: the keeper is a session leader without a controlling
	// terminal; a plain open would adopt the slave as its ctty and
	// break the child's TIOCSCTTY with EPERM.
	f, err := os.OpenFile(p.slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return fmt.Errorf("reopen slave for resize: %w", err)
	}
	defer f.Close()
	return setWinsizeFd(f, cols, rows)
}
