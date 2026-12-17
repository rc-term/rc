//go:build unix

package main

import "syscall"

func execReplace(path string, argv, env []string) error {
	return syscall.Exec(path, argv, env)
}
