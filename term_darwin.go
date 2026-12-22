//go:build darwin

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// Termios get/set for the local client's stdin (Darwin TIOCGETA/SETA).
// stdlib syscall.Termios is 72 bytes on darwin/arm64.

func termGet(f *os.File) (*syscall.Termios, error) {
	var tio syscall.Termios
	if err := ioctlPtr(f.Fd(), syscall.TIOCGETA, unsafe.Pointer(&tio)); err != nil {
		return nil, err
	}
	return &tio, nil
}

func termSet(f *os.File, tio *syscall.Termios) error {
	return ioctlPtr(f.Fd(), syscall.TIOCSETA, unsafe.Pointer(tio))
}
