//go:build darwin

package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Darwin PTY ioctls from <sys/ttycom.h> (verified against the macOS SDK
// headers and live probes; see NATIVE.md section 3). The Linux/FreeBSD
// TIOCGPTN/TIOCSPTLCK numbers return ENOTTY on Darwin masters.
const (
	tiocptygrant = 0x20007454 // _IO('t', 84)          grantpt
	tiocptyunlk  = 0x20007452 // _IO('t', 82)          unlockpt
	tiocptygname = 0x40807453 // _IOC(IOC_OUT,'t',83,128) ptsname
)

func openPTY() (*ptyPair, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	fail := func(err error) (*ptyPair, error) {
		master.Close()
		return nil, err
	}
	if err := ioctlPtr(master.Fd(), tiocptygrant, nil); err != nil {
		return fail(fmt.Errorf("TIOCPTYGRANT: %w", err))
	}
	var nameBuf [128]byte
	if err := ioctlPtr(master.Fd(), tiocptygname, unsafe.Pointer(&nameBuf[0])); err != nil {
		return fail(fmt.Errorf("TIOCPTYGNAME: %w", err))
	}
	name := ""
	for _, b := range nameBuf {
		if b == 0 {
			break
		}
		name += string(rune(b))
	}
	if len(name) < 5 || name[0] != '/' {
		return fail(fmt.Errorf("TIOCPTYGNAME: invalid slave name %q", name))
	}
	if err := ioctlPtr(master.Fd(), tiocptyunlk, nil); err != nil {
		return fail(fmt.Errorf("TIOCPTYUNLK: %w", err))
	}
	// O_NOCTTY is load-bearing: a session leader without a ctty would
	// otherwise adopt this slave (see pty.go reopenSlaveSetWinsize).
	slave, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return fail(fmt.Errorf("open slave %s: %w", name, err))
	}
	return &ptyPair{master: master, slave: slave, slavePath: name, fd: int(master.Fd())}, nil
}

// Darwin masters reject TIOCSWINSZ (ENOTTY); sizing happens on an
// opened slave fd. Closing/reopening the slave resets the size, so
// callers must set the desired size on the fd they open.
func platformResize(p *ptyPair, cols, rows int) error {
	if p.slavePath == "" {
		return fmt.Errorf("pty slave path unknown")
	}
	return p.reopenSlaveSetWinsize(cols, rows)
}
