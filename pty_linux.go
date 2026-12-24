//go:build linux

package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Linux PTY allocation: /dev/ptmx + unlock + unit ioctl, slave under
// /dev/pts/. syscall.TIOCGPTN/TIOCSPTLCK/TIOCSWINSZ exist in stdlib.
func openPTY() (*ptyPair, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}
	fail := func(err error) (*ptyPair, error) {
		master.Close()
		return nil, err
	}
	unlock := 0
	if err := ioctlPtr(master.Fd(), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err != nil {
		return fail(fmt.Errorf("TIOCSPTLCK: %w", err))
	}
	var unit uint32
	if err := ioctlPtr(master.Fd(), syscall.TIOCGPTN, unsafe.Pointer(&unit)); err != nil {
		return fail(fmt.Errorf("TIOCGPTN: %w", err))
	}
	name := fmt.Sprintf("/dev/pts/%d", unit)
	slave, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return fail(fmt.Errorf("open slave %s: %w", name, err))
	}
	return &ptyPair{master: master, slave: slave, slavePath: name, fd: int(master.Fd())}, nil
}

// Linux masters accept TIOCSWINSZ directly.
func platformResize(p *ptyPair, cols, rows int) error {
	// Cached fd: calling master.Fd() here would reset the
	// keeper's O_NONBLOCK mode (closure M07 delta2).
	return setWinsizeFdInt(p.fd, cols, rows)
}
