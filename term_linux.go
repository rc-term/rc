//go:build linux

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// Termios get/set for the local client's stdin (Linux TCGETS/TCSETS).

func termGet(f *os.File) (*syscall.Termios, error) {
	var tio syscall.Termios
	if err := ioctlPtr(f.Fd(), syscall.TCGETS, unsafe.Pointer(&tio)); err != nil {
		return nil, err
	}
	return &tio, nil
}

func termSet(f *os.File, tio *syscall.Termios) error {
	return ioctlPtr(f.Fd(), syscall.TCSETS, unsafe.Pointer(tio))
}
