//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

var errDaemonRunning = errors.New("daemon already running for this data directory")

type daemonLock struct {
	f *os.File
}

func acquireDaemonLock(dataDir string) (*daemonLock, error) {
	path := filepath.Join(dataDir, "daemon.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errDaemonRunning
	}
	return &daemonLock{f: f}, nil
}

func (l *daemonLock) Close() {
	if l == nil || l.f == nil {
		return
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}

// daemonLockHeld reports whether another live daemon holds the data-dir flock.
func daemonLockHeld(dataDir string) (bool, error) {
	l, err := acquireDaemonLock(dataDir)
	if err == nil {
		l.Close()
		return false, nil
	}
	if errors.Is(err, errDaemonRunning) {
		return true, nil
	}
	return false, err
}
