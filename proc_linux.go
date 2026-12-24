//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
)

// pidStartToken returns boot-epoch + starttime-ticks for pid from
// /proc (field 22 of /proc/<pid>/stat plus btime from /proc/stat), a
// stable identity token that is never reused with the pid. Returns 0
// when the pid does not exist.
func pidStartToken(pid int) int64 {
	if pid <= 0 {
		return 0
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	s := string(data)
	// comm may contain spaces/parens; fields after the last ')' start
	// at field 3 (state). Field 22 (starttime) is index 19 after ')'.
	idx := strings.LastIndex(s, ")")
	if idx < 0 || idx+2 > len(s) {
		return 0
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) < 20 {
		return 0
	}
	startTicks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return 0
	}
	return startTicks + procBootTime()
}

// pidParentPID returns the parent pid of pid (0 when unknown).
// /proc/<pid>/stat field 4 (ppid) is index 1 after the last ')'.
func pidParentPID(pid int) int {
	if pid <= 0 {
		return 0
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	s := string(data)
	idx := strings.LastIndex(s, ")")
	if idx < 0 || idx+2 > len(s) {
		return 0
	}
	fields := strings.Fields(s[idx+2:])
	if len(fields) < 2 {
		return 0
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return ppid
}

func procBootTime() int64 {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "btime ") {
			v, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
			return v
		}
	}
	return 0
}
