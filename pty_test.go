//go:build unix

package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestOpenPTYChildControllingTerminal proves the Darwin/Linux PTY
// sequence end to end: child sees winsize on its stdio tty, opens
// /dev/tty (real controlling terminal), and output reaches the master.
func TestOpenPTYChildControllingTerminal(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("bash not available")
	}
	p, err := openPTY()
	if err != nil {
		t.Fatalf("openPTY: %v", err)
	}
	defer p.master.Close()
	if err := setWinsizeFd(p.slave, 111, 33); err != nil {
		t.Fatalf("setWinsizeFd: %v", err)
	}
	script := "stty size; tty; python3 -c 'import os; fd=os.open(\"/dev/tty\", os.O_RDWR); os.write(fd, b\"CTTY-OK\\n\")'; echo END"
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Stdin = p.slave
	cmd.Stdout = p.slave
	cmd.Stderr = p.slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	p.closeSlave()
	done := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		total := ""
		for {
			nr, err := p.master.Read(buf)
			if nr > 0 {
				total += string(buf[:nr])
			}
			if err != nil {
				break
			}
		}
		done <- total
	}()
	select {
	case out := <-done:
		if !strings.Contains(out, "33 111") {
			t.Fatalf("winsize not seen by child, out=%q", out)
		}
		if !strings.Contains(out, "CTTY-OK") {
			t.Fatalf("no controlling terminal, out=%q", out)
		}
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		t.Fatal("timed out reading master")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

func TestPidStartTokenSelf(t *testing.T) {
	tok := pidStartToken(os.Getpid())
	if tok <= 0 {
		t.Fatalf("pidStartToken(self) = %d, want > 0", tok)
	}
	if got := pidStartToken(os.Getpid()); got != tok {
		t.Fatalf("pidStartToken unstable: %d != %d", got, tok)
	}
	if got := pidStartToken(1 << 30); got != 0 {
		t.Fatalf("pidStartToken(nonexistent) = %d, want 0", got)
	}
}
