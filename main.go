package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	var shares stringList
	addr := flag.String("addr", "127.0.0.1:8787", "loopback listen address (127.0.0.1:port or [::1]:port)")
	flag.Var(&shares, "share", "tmux session name to share explicitly (repeatable)")
	poll := flag.Duration("poll", defaultPollInterval, "snapshot poll interval while clients are connected")
	maxLines := flag.Int("max-lines", defaultMaxLines, "maximum capture lines including scrollback")
	maxBytes := flag.Int("max-bytes", defaultMaxBytes, "maximum capture size in bytes (tail preserved)")
	maxClients := flag.Int("max-clients", defaultMaxClients, "maximum concurrent SSE subscribers")
	flag.Parse()

	logger := log.New(os.Stderr, "rc: ", log.LstdFlags)
	tmuxBin, err := exec.LookPath("tmux")
	if err != nil {
		logger.Fatalf("tmux not found in PATH: %v", err)
	}
	cfg := Config{
		Addr:       *addr,
		Share:      shares,
		Poll:       *poll,
		MaxLines:   *maxLines,
		MaxBytes:   *maxBytes,
		MaxClients: *maxClients,
		Tmux:       &Tmux{Bin: tmuxBin, Timeout: defaultTmuxTimeout},
		Logger:     logger,
	}
	app, err := NewServer(cfg)
	if err != nil {
		logger.Fatalf("configuration error: %v", err)
	}
	defer app.Close()

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		logger.Fatalf("listen %s: %v", cfg.Addr, err)
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); !ok || !tcp.IP.IsLoopback() {
		_ = ln.Close()
		logger.Fatalf("refusing non-loopback listener %s", ln.Addr())
	}

	httpSrv := &http.Server{
		Handler:           app,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          logger,
		// WriteTimeout is unset because /events is a long-lived SSE stream;
		// SSE writes use per-write deadlines instead.
	}

	if len(shares) == 0 {
		logger.Printf("warning: no sessions shared; pass -share <tmux-session>")
	}
	logger.Printf("listening on http://%s (shared sessions: %s)", ln.Addr().String(), strings.Join(shares, ", "))

	errCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil {
			logger.Printf("server error: %v", err)
		}
	}

	// Shutdown only the HTTP server and poller. Existing tmux sessions are never
	// attached, resized, interrupted or terminated.
	app.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Printf("shutdown error: %v", err)
	}
	logger.Printf("stopped")
}
