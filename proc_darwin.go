//go:build darwin

package main

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// pidStartToken returns a process-start identity token for pid (unix
// seconds of process start), used with meta.json to defeat PID reuse.
// Darwin stdlib exposes no KERN_PROC helper, so `ps -o lstart` is used
// (second granularity; the IPC socket hello is the stronger proof).
// Returns 0 when the pid does not exist.
func pidStartToken(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/ps", "-o", "lstart=", "-p", strconv.Itoa(pid))
	// lstart is locale-dependent ("dic" in it_IT); pin C locale.
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	out, err := cmd.Output()
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return 0
	}
	// ps lstart on Darwin: "Tue Dec 22 12:41:33 2026" (day space-padded).
	s = strings.Join(strings.Fields(s), " ")
	t, err := time.ParseInLocation("Mon Jan 2 15:04:05 2006", s, time.Local)
	if err != nil {
		return 0
	}
	return t.Unix()
}
