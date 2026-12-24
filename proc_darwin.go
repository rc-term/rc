//go:build darwin

package main

import "golang.org/x/sys/unix"

// pidStartToken returns a process-start identity token for pid:
// the p_starttime seconds from KERN_PROC_PID (the same epoch-second
// value the previous `ps -o lstart` implementation produced, so
// metadata written by older builds still verifies). Direct sysctl
// avoids a fork+exec of /bin/ps on every discovery/poll (measured
// ~2.7 ms per ps call; sysctl is microseconds) and removes the
// locale/DST parsing fragility of lstart timestamps. Second
// granularity remains; the IPC socket hello is the stronger proof.
// Returns 0 when the pid does not exist.
func pidStartToken(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil {
		return 0
	}
	return kp.Proc.P_starttime.Sec
}

// pidParentPID returns the parent pid of pid (0 when unknown).
// Used for tunnel-orphan attribution: a cloudflared started by
// a daemon that died is reparented to launchd (ppid 1).
func pidParentPID(pid int) int {
	if pid <= 0 {
		return 0
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil {
		return 0
	}
	return int(kp.Eproc.Ppid)
}
