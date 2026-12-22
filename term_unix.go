//go:build unix

package main

import (
	"os"
	"syscall"
)

// cfmakeraw equivalent for the local attach client. Restoration is
// exact: callers keep the struct from termGet and termSet it back.
func termMakeRaw(tio *syscall.Termios) {
	tio.Iflag &^= syscall.BRKINT | syscall.ICRNL | syscall.INPCK | syscall.ISTRIP | syscall.IXON
	tio.Oflag &^= syscall.OPOST
	tio.Cflag &^= syscall.CSIZE | syscall.PARENB
	tio.Cflag |= syscall.CS8
	tio.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.IEXTEN | syscall.ISIG
	// VMIN/VTIME indices differ per OS (Darwin 16/17, Linux 6/5);
	// use the syscall constants, never hard-coded slots.
	if len(tio.Cc) > syscall.VMIN && len(tio.Cc) > syscall.VTIME {
		tio.Cc[syscall.VTIME] = 0
		tio.Cc[syscall.VMIN] = 1
	}
}

func stdinTermios() (*os.File, *syscall.Termios, bool) {
	f := os.Stdin
	tio, err := termGet(f)
	if err != nil {
		return f, nil, false
	}
	return f, tio, true
}
