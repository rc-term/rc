package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func certFingerprintHex(t *testing.T, certPath string) string {
	t.Helper()
	data, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("no PEM block in test cert")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}

func TestOpaqueRelaySignalDial(t *testing.T) {
	cert := makeTestCert(t, []string{"relay.test"}, nil, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	fp := certFingerprintHex(t, cert.certPath)

	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "CANARY-RELAY-OK")
	}))
	target.StartTLS()
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "https://")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan [2]string, 1)
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- runRelayServe(ctx, relayOptions{
			publicListen: "127.0.0.1:0", controlListen: "127.0.0.1:0",
			certFile: cert.certPath, keyFile: cert.keyPath,
			token: strings.Repeat("ab", 32), pendingTimeout: 3 * time.Second, idleTimeout: 10 * time.Second,
			ready: func(pub, ctrl string) { readyCh <- [2]string{pub, ctrl} },
		})
	}()
	var addrs [2]string
	select {
	case addrs = <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not become ready")
	}
	publicAddr, controlAddr := addrs[0], addrs[1]

	// Wrong fingerprint must fail the TLS dial outright.
	if _, err := relayDialTLS(controlAddr, strings.Repeat("0", 64)); err == nil {
		t.Fatal("dial with wrong fingerprint succeeded")
	}

	cctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	go func() {
		_ = runRelayConnect(cctx, relayConnectOptions{
			relayAddr: controlAddr, token: strings.Repeat("ab", 32), fingerprint: fp,
			target: targetAddr, idleTimeout: 10 * time.Second,
		})
	}()

	phone := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,                                  // fresh relay stream per request
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // test target cert; product path verifies via rc TLS config
	}}
	getViaRelay := func() (string, error) {
		resp, err := phone.Get("https://" + publicAddr + "/")
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", err
		}
		if resp.StatusCode != 200 {
			return "", &relayStatusError{resp.StatusCode}
		}
		return string(b), nil
	}
	var body string
	deadline := time.Now().Add(5 * time.Second)
	for {
		var err error
		body, err = getViaRelay()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("phone request via relay failed: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(body, "CANARY-RELAY-OK") {
		t.Fatalf("body=%q want canary", body)
	}
	// Opacity proof: the phone's TLS peer certificate is the target's,
	// not the relay's — the relay spliced raw TLS end to end.
	resp, err := phone.Get("https://" + publicAddr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("no TLS peer certificate observed by phone")
	}
	if !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, target.Certificate().Raw) {
		t.Fatal("phone TLS terminated at the relay, not at the target")
	}

	// Wrong-token connector: phone traffic must fail (no authenticated
	// connector, pending streams expire).
	ccancel()
	bctx, bcancel := context.WithCancel(context.Background())
	defer bcancel()
	go func() {
		_ = runRelayConnect(bctx, relayConnectOptions{
			relayAddr: controlAddr, token: "wrong-token", fingerprint: fp,
			target: targetAddr, idleTimeout: time.Second,
		})
	}()
	time.Sleep(300 * time.Millisecond) // let the bad connector attempt auth
	if _, err := getViaRelay(); err == nil {
		t.Fatal("phone request via relay with only a wrong-token connector succeeded")
	}
}

type countingReader struct {
	data []byte
	pos  int
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.pos:])
	c.pos += n
	return n, nil
}

func TestReadRelayLineBounded(t *testing.T) {
	// 1 MiB without newline: must error after consuming only slightly
	// more than the limit, not the whole stream.
	big := make([]byte, 1<<20)
	for i := range big {
		big[i] = 'x'
	}
	cr := &countingReader{data: big}
	r := bufio.NewReader(cr)
	_, err := readRelayLine(r)
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("err=%v want too-long", err)
	}
	if cr.pos > relayLineLimit+8192 {
		t.Fatalf("consumed %d bytes before rejecting, want bounded near %d", cr.pos, relayLineLimit)
	}
	// Normal line still parses.
	r2 := bufio.NewReader(strings.NewReader("OPEN abc\n"))
	line, err := readRelayLine(r2)
	if err != nil || line != "OPEN abc" {
		t.Fatalf("line=%q err=%v", line, err)
	}
}

func TestSpliceHalfClose(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		n, _ := c.Read(buf) // reads until client half-close EOF (may need loop)
		got := string(buf[:n])
		for {
			nn, rerr := c.Read(buf)
			if nn > 0 {
				got += string(buf[:nn])
			}
			if rerr != nil {
				break
			}
		}
		time.Sleep(200 * time.Millisecond) // respond AFTER client half-close
		_, _ = c.Write([]byte("PONG:" + got))
	}()
	backendConn, err := net.Dial("tcp", backendLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer frontLn.Close()
	go func() {
		c, err := frontLn.Accept()
		if err != nil {
			return
		}
		spliceRelays(c, backendConn, 5*time.Second, context.Background())
	}()
	client, err := net.Dial("tcp", frontLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("PING")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := client.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			t.Skipf("CloseWrite unsupported: %v", err)
		}
	} else {
		t.Skip("CloseWrite unsupported")
	}
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if string(resp) != "PONG:PING" {
		t.Fatalf("half-close response=%q want PONG:PING (response lost after CloseWrite)", resp)
	}
}

func TestSpliceUnidirectionalSurvives(t *testing.T) {
	// SSE-like flow: client sends one request, then stays silent while
	// the backend streams responses for longer than idleTimeout. The
	// backend also READS between writes: under a per-direction idle
	// deadline the splice would half-close its read side mid-stream
	// (EOF here); with shared activity it must see EOF only after the
	// client fully closes.
	var sawEarlyEOF atomic.Bool
	backendDone := make(chan struct{})
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		defer close(backendDone)
		c, err := backendLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req := make([]byte, 5)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		for i := 0; i < 8; i++ {
			time.Sleep(80 * time.Millisecond)
			if _, err := c.Write([]byte("chunk")); err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
			var b [1]byte
			if _, err := c.Read(b[:]); err == io.EOF {
				sawEarlyEOF.Store(true)
			}
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _ = io.Copy(io.Discard, c) // until client close propagates
	}()
	backendConn, err := net.Dial("tcp", backendLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer frontLn.Close()
	go func() {
		c, err := frontLn.Accept()
		if err != nil {
			return
		}
		spliceRelays(c, backendConn, 300*time.Millisecond, context.Background())
	}()
	client, err := net.Dial("tcp", frontLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("HELLO")); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("read stream: %v", err)
	}
	if string(got) != strings.Repeat("chunk", 8) {
		t.Fatalf("unidirectional stream truncated: got %d bytes want %d", len(got), 5*8)
	}
	select {
	case <-backendDone:
	case <-time.After(3 * time.Second):
		t.Fatal("backend goroutine did not finish")
	}
	if sawEarlyEOF.Load() {
		t.Fatal("backend saw EOF mid-stream: idle request direction was half-closed despite active response flow")
	}
}

func TestRelayRejectsBadStreamMAC(t *testing.T) {
	cert := makeTestCert(t, []string{"relay.test"}, nil, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	fp := certFingerprintHex(t, cert.certPath)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan [2]string, 1)
	go func() {
		_ = runRelayServe(ctx, relayOptions{
			publicListen: "127.0.0.1:0", controlListen: "127.0.0.1:0",
			certFile: cert.certPath, keyFile: cert.keyPath,
			token: strings.Repeat("ab", 32), pendingTimeout: 3 * time.Second, idleTimeout: 10 * time.Second,
			ready: func(pub, ctrl string) { readyCh <- [2]string{pub, ctrl} },
		})
	}()
	var addrs [2]string
	select {
	case addrs = <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not become ready")
	}
	conn, err := relayDialTLS(addrs[1], fp)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(conn, "HELLO stream v1 %s %s\n", strings.Repeat("ab", 16), strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("stream with bad MAC was accepted (read succeeded)")
	}
}

func TestSpliceReapsIdle(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	backendConn, err := net.Dial("tcp", backendLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer frontLn.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := frontLn.Accept()
		if err != nil {
			return
		}
		spliceRelays(c, backendConn, 200*time.Millisecond, context.Background())
	}()
	client, err := net.Dial("tcp", frontLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// No traffic in either direction: the splice must reap itself.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fully idle splice was not reaped")
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("client connection still open after idle reap")
	}
}

func TestBufferedConnCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	serverSide := <-accepted
	defer serverSide.Close()
	bc := &bufferedConn{Conn: serverSide, r: bufio.NewReader(serverSide)}
	cw, ok := any(bc).(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("bufferedConn does not expose CloseWrite; splice half-close would silently no-op")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("client read err=%v want EOF after CloseWrite through wrapper", err)
	}
}

func TestRelayPendingPerIPCap(t *testing.T) {
	ctrlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlLn.Close()
	ctrlClient, err := net.Dial("tcp", ctrlLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlClient.Close()
	ctrlServer, err := ctrlLn.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlServer.Close()
	go func() { _, _ = io.Copy(io.Discard, ctrlClient) }()
	s := &relayServer{
		opts:          relayOptions{pendingTimeout: 30 * time.Second},
		pending:       make(map[string]*relayPending),
		pendingIPs:    make(map[string]int),
		controlConn:   ctrlServer,
		controlWriter: ctrlServer,
		controlMu:     &sync.Mutex{},
	}
	pubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pubLn.Close()
	go func() {
		for {
			c, err := pubLn.Accept()
			if err != nil {
				return
			}
			go s.handlePublic(c)
		}
	}()
	clients := make([]net.Conn, 0, 5)
	for i := 0; i < 5; i++ {
		c, err := net.Dial("tcp", pubLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		clients = append(clients, c)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		n := len(s.pending)
		s.mu.Unlock()
		if n == relayMaxPendingPerIP {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.mu.Lock()
	n := len(s.pending)
	s.mu.Unlock()
	if n != relayMaxPendingPerIP {
		t.Fatalf("pending=%d want per-IP cap %d", n, relayMaxPendingPerIP)
	}
	// Exactly one excess connection from the same source IP must
	// be refused. Which client loses the admission race is not
	// deterministic, so count outcomes instead of pinning one.
	isTimeout := func(err error) bool {
		ne, ok := err.(net.Error)
		return ok && ne.Timeout()
	}
	readErr := func(c net.Conn, d time.Duration) error {
		_ = c.SetReadDeadline(time.Now().Add(d))
		_, err := c.Read(make([]byte, 1))
		return err
	}
	refused := 0
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && refused == 0 {
		for _, c := range clients {
			if err := readErr(c, 50*time.Millisecond); err != nil && !isTimeout(err) {
				refused++
			}
		}
		if refused == 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if refused != 1 {
		t.Fatalf("refused=%d want exactly 1 excess connection refused", refused)
	}
	kept := 0
	for _, c := range clients {
		if err := readErr(c, 150*time.Millisecond); err != nil && isTimeout(err) {
			kept++
		}
	}
	if kept != len(clients)-1 {
		t.Fatalf("kept=%d want %d pending connections still open", kept, len(clients)-1)
	}
}

func TestValidateRelayTarget(t *testing.T) {
	// Production path: pinRelayTarget is the single validation +
	// resolution step used by the connector.
	for _, tg := range []string{"127.0.0.1:8788", "[::1]:8788", "localhost:8788"} {
		if _, err := pinRelayTarget(tg); err != nil {
			t.Errorf("%s rejected: %v", tg, err)
		}
	}
	if _, err := pinRelayTarget("192.168.1.10:8788"); err == nil {
		t.Error("LAN IPv4 target accepted; connector must stay loopback-only")
	}
	if _, err := pinRelayTarget("not-a-host.invalid:8788"); err == nil {
		t.Error("unresolvable hostname target accepted")
	}
	if _, err := pinRelayTarget("missing-port"); err == nil {
		t.Error("target without port accepted")
	}
}

func FuzzReadRelayLine(f *testing.F) {
	f.Add("HELLO control v1\n")
	f.Add("OPEN abc\n")
	f.Add("\n")
	f.Add("no-newline-at-all")
	f.Add(strings.Repeat("x", 600))
	f.Add(strings.Repeat("x", 600) + "\n")
	f.Fuzz(func(t *testing.T, s string) {
		r := bufio.NewReader(strings.NewReader(s))
		line, err := readRelayLine(r)
		if err == nil {
			if len(line) > relayLineLimit {
				t.Fatalf("accepted line of %d bytes > limit %d", len(line), relayLineLimit)
			}
			return
		}
		if err.Error() != "relay line too long" && !errors.Is(err, io.EOF) {
			t.Fatalf("unexpected error %v for input %q", err, s)
		}
	})
}

func TestSpliceCtxCancel(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	backendConn, err := net.Dial("tcp", backendLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer frontLn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := frontLn.Accept()
		if err != nil {
			return
		}
		spliceRelays(c, backendConn, time.Minute, ctx)
	}()
	client, err := net.Dial("tcp", frontLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("splice did not return after ctx cancel")
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("client connection still open after ctx cancel")
	}
}

type relayStatusError struct{ code int }

func (e *relayStatusError) Error() string { return fmt.Sprintf("status %d", e.code) }

// Pinned relay targets are literal IPs resolved once at startup.
func TestPinRelayTarget(t *testing.T) {
	addrs, err := pinRelayTarget("127.0.0.1:8787")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || addrs[0] != "127.0.0.1:8787" {
		t.Fatalf("pinned=%v", addrs)
	}
	addrs, err = pinRelayTarget("localhost:8787")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) == 0 {
		t.Fatal("localhost pinned to no addresses")
	}
	for _, a := range addrs {
		host, port, err := net.SplitHostPort(a)
		if err != nil {
			t.Fatalf("pinned addr %q: %v", a, err)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() || port != "8787" {
			t.Fatalf("pinned addr %q not a loopback IP:port", a)
		}
	}
	if _, err := pinRelayTarget("example.com:8787"); err == nil {
		t.Fatal("non-loopback target pinned")
	}
}

// Deleting the last pending stream for an IP removes its
// pendingIPs entry instead of leaking a zero counter.
func TestRelayPendingIPMapHygiene(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	s := &relayServer{
		pending:    map[string]*relayPending{},
		pendingIPs: map[string]int{},
	}
	s.pending["x"] = &relayPending{conn: srv}
	s.pendingIPs["127.0.0.1"] = 1
	if s.deletePendingLocked("x") == nil {
		t.Fatal("pending stream not found")
	}
	if len(s.pendingIPs) != 0 {
		t.Fatalf("pendingIPs leaked zero entry: %v", s.pendingIPs)
	}
}

// Pinning resolves exactly once and enforces loopback on the
// resolved addresses — including for "localhost".
func TestPinRelayTargetSingleLookupEnforcesLoopback(t *testing.T) {
	calls := 0
	orig := relayLookupHost
	relayLookupHost = func(host string) ([]string, error) {
		calls++
		return []string{"192.168.1.10"}, nil
	}
	defer func() { relayLookupHost = orig }()
	if _, err := pinRelayTarget("localhost:8788"); err == nil {
		t.Fatal("localhost resolving to a LAN IP was pinned")
	}
	if calls != 1 {
		t.Fatalf("pin made %d lookups, want exactly 1", calls)
	}
}

// There is no non-loopback target override: LAN targets are refused
// and the removed flag is now an unknown-flag usage error.
func TestRelayConnectRejectsNonLoopbackTarget(t *testing.T) {
	t.Setenv("RC_RELAY_TOKEN", strings.Repeat("ab", 32))
	fp := strings.Repeat("0", 64)
	base := []string{"--relay", "127.0.0.1:1", "--fingerprint", fp, "--target", "192.168.1.10:8788"}
	var errBuf bytes.Buffer
	if rc := cmdRelayConnect(base, io.Discard, &errBuf); rc != 2 {
		t.Fatalf("LAN target rc=%d want 2 (stderr=%q)", rc, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "not loopback") {
		t.Fatalf("LAN target stderr=%q want loopback refusal", errBuf.String())
	}
	errBuf.Reset()
	if rc := cmdRelayConnect(append(append([]string{}, base...), "--allow-nonloopback-target=true"), io.Discard, &errBuf); rc != 2 {
		t.Fatalf("removed flag rc=%d want 2 (stderr=%q)", rc, errBuf.String())
	}
}

func TestRelayTokenStrengthFloor(t *testing.T) {
	weak := []string{"", "short", "test-token", strings.Repeat("a", 31), strings.Repeat("ab", 15),
		// 32 hex chars are only 16 bytes of material.
		strings.Repeat("ab", 16),
		// A human passphrase is not 32 bytes of key material.
		"raw-passphrase-material-of-32+-bytes!!",
		// Control-padded hex must not sneak through base64 leniency.
		strings.Repeat("ab", 22) + "\n",
		// Odd-length all-hex is judged as (invalid) hex, not base64.
		strings.Repeat("a", 63)}
	for _, tok := range weak {
		if relayTokenStrongEnough(tok) {
			t.Errorf("weak token %q accepted", tok)
		}
	}
	strong := []string{
		strings.Repeat("ab", 32), // 32 bytes hex
		opensslRandB64Fixture,    // 32 bytes base64
	}
	for _, tok := range strong {
		if !relayTokenStrongEnough(tok) {
			t.Errorf("strong token %q rejected", tok)
		}
	}
	t.Setenv("RC_RELAY_TOKEN", "test-token")
	if _, err := relayTokenFromEnv(""); err == nil {
		t.Fatal("weak env token accepted")
	}
	t.Setenv("RC_RELAY_TOKEN", strings.Repeat("ab", 32))
	if _, err := relayTokenFromEnv(""); err != nil {
		t.Fatalf("strong env token rejected: %v", err)
	}
}

const opensslRandB64Fixture = "dGVzdC1yZWxheS10b2tlbi1tYXRlcmlhbC1mb3ItdGVzdHM="

type fakeAddrConn struct {
	net.Conn
	addr net.Addr
}

func (c *fakeAddrConn) RemoteAddr() net.Addr { return c.addr }

// One source cannot park more than relayMaxPreAuthPerIP pre-auth
// connections (checked at entry, before the first line is read).
func TestRelayPreAuthPerIPCapAtEntry(t *testing.T) {
	srv := &relayServer{
		opts:       relayOptions{token: strings.Repeat("ab", 32)},
		fails:      newRelayFailLimiter(),
		pending:    make(map[string]*relayPending),
		controlIPs: make(map[string]int),
	}
	var held []net.Conn
	for i := 0; i < relayMaxPreAuthPerIP; i++ {
		client, server := net.Pipe()
		held = append(held, client)
		go srv.handleControl(server, func() {})
	}
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond) // let holders park in first-line read
	client, server := net.Pipe()
	defer client.Close()
	go srv.handleControl(server, func() {})
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = client.Write([]byte("HELLO control v1\n"))
	buf := make([]byte, 64)
	n, err := client.Read(buf)
	if err == nil && strings.Contains(string(buf[:n]), "CHAL") {
		t.Fatal("over-cap connection received a challenge")
	}
	if err == nil && n > 0 {
		t.Fatalf("over-cap connection received %q, want refusal", buf[:n])
	}
}

func TestAcquireControlSlotGrantsConnectorIPHeadroom(t *testing.T) {
	srv := &relayServer{pending: make(map[string]*relayPending)}
	srv.controlConn = &fakeAddrConn{addr: &net.TCPAddr{IP: net.ParseIP("203.0.113.5"), Port: 443}}
	for i := 0; i < relayMaxPreAuthPerIP+2; i++ {
		if !srv.acquireControlSlot("203.0.113.5") {
			t.Fatalf("connector IP denied slot %d (authenticated headroom missing)", i)
		}
	}
	for i := 0; i < relayMaxPreAuthPerIP; i++ {
		if !srv.acquireControlSlot("198.51.100.9") {
			t.Fatalf("stranger IP denied slot %d within cap", i)
		}
	}
	if srv.acquireControlSlot("198.51.100.9") {
		t.Fatal("stranger IP exceeded per-IP cap")
	}
}

func TestHandleOpenRetriesTransientDialFailures(t *testing.T) {
	// Local target listener that accepts and holds.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	cert := makeTestCert(t, []string{"localhost"}, nil, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	pair, err := tls.LoadX509KeyPair(cert.certPath, cert.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	origDial := relayDialTLS
	defer func() { relayDialTLS = origDial }()
	var calls int
	relayDialTLS = func(addr, fingerprint string) (*tls.Conn, error) {
		calls++
		if calls <= 2 {
			return nil, errors.New("transient dial failure")
		}
		clientSide, serverSide := net.Pipe()
		go func() {
			defer serverSide.Close()
			srv := tls.Server(serverSide, &tls.Config{Certificates: []tls.Certificate{pair}})
			_ = srv.SetDeadline(time.Now().Add(3 * time.Second))
			if err := srv.Handshake(); err != nil {
				return
			}
			r := bufio.NewReader(srv)
			_, _ = r.ReadString('\n') // HELLO stream line
		}()
		return tls.Client(clientSide, &tls.Config{InsecureSkipVerify: true}), nil //nolint:gosec // test double
	}
	opts := relayConnectOptions{
		relayAddr:   "127.0.0.1:1",
		token:       strings.Repeat("ab", 32),
		targetAddrs: []string{ln.Addr().String()},
		idleTimeout: time.Second,
		dialSem:     make(chan struct{}, relayMaxPreAuthPerIP),
	}
	id := strings.Repeat("cd", 16)
	done := make(chan struct{})
	go func() {
		opts.handleOpen(context.Background(), id)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleOpen did not return after successful retry + splice end")
	}
	if calls != 3 {
		t.Fatalf("relayDialTLS calls=%d, want 3 (2 failures + success)", calls)
	}
	if len(opts.dialSem) != 0 {
		t.Fatal("dial semaphore not released after handleOpen")
	}
}

func TestRelayRemoteIPBucketsIPv6By64(t *testing.T) {
	mk := func(ip string) net.Conn {
		return &fakeAddrConn{addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 443}}
	}
	a := relayRemoteIP(mk("2606:4700:4700::1111"))
	b := relayRemoteIP(mk("2606:4700:4700::2222"))
	c := relayRemoteIP(mk("2606:4700:4701::1111"))
	if a == "" || a != b {
		t.Fatalf("same /64 must share a bucket: %q vs %q", a, b)
	}
	if a == c {
		t.Fatalf("different /64 must not share a bucket: %q", a)
	}
	if got := relayRemoteIP(mk("203.0.113.9")); got != "203.0.113.9" {
		t.Fatalf("v4 key=%q", got)
	}
	if got := relayRemoteIP(mk("::ffff:203.0.113.9")); got != "203.0.113.9" {
		t.Fatalf("v4-mapped key=%q", got)
	}
}

func TestRelayControlLimiterViaHandleControl(t *testing.T) {
	srv := &relayServer{
		opts:       relayOptions{token: strings.Repeat("ab", 32)},
		fails:      newRelayFailLimiter(),
		pending:    make(map[string]*relayPending),
		controlIPs: make(map[string]int),
	}
	attempt := func(line string) {
		client, server := net.Pipe()
		defer client.Close()
		go srv.handleControl(server, func() {})
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := client.Write([]byte(line + "\n")); err != nil {
			return
		}
		buf := make([]byte, 64)
		_, _ = client.Read(buf) // CHAL or EOF; either way attempt is over
	}
	// Malformed first lines (including bad stream ids) count as failures.
	for i := 0; i < relayFailMax; i++ {
		attempt("GARBAGE")
		attempt("HELLO stream v1 not-a-valid-id 00")
	}
	// Blocked: a well-formed control HELLO must now be refused before
	// any CHAL is issued.
	client, server := net.Pipe()
	defer client.Close()
	go srv.handleControl(server, func() {})
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	// A blocked source may be refused before the HELLO is even read
	// (write fails on the closed pipe) — either way no CHAL may flow.
	_, _ = client.Write([]byte("HELLO control v1\n"))
	buf := make([]byte, 64)
	n, err := client.Read(buf)
	if err == nil && strings.Contains(string(buf[:n]), "CHAL") {
		t.Fatal("blocked source still received a challenge")
	}
}

func TestRelayFailLimiter(t *testing.T) {
	l := newRelayFailLimiter()
	ip := "203.0.113.7"
	for i := 0; i < relayFailMax-1; i++ {
		l.fail(ip)
		if l.blocked(ip) {
			t.Fatalf("blocked after %d failures, want threshold %d", i+1, relayFailMax)
		}
	}
	l.fail(ip)
	if !l.blocked(ip) {
		t.Fatalf("not blocked after %d failures", relayFailMax)
	}
	if l.blocked("203.0.113.8") {
		t.Fatal("unrelated IP blocked")
	}
	l.succeed(ip)
	if l.blocked(ip) {
		t.Fatal("still blocked after success reset")
	}
	// Entries stay bounded under a spray of distinct IPs.
	for i := 0; i < relayFailMaxEntries+100; i++ {
		l.fail(strings.Repeat("x", 1) + string(rune(i%250)) + string(rune(i/250)))
	}
	l.mu.Lock()
	n := len(l.m)
	l.mu.Unlock()
	if n > relayFailMaxEntries {
		t.Fatalf("limiter entries=%d exceeds cap %d", n, relayFailMaxEntries)
	}
}

// Promotion enforces the per-source-IP stream cap on top of the
// global cap, and release restores both counters.
func TestRelayPromotionPerIPCap(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	s := &relayServer{
		pending:    map[string]*relayPending{},
		pendingIPs: map[string]int{"127.0.0.1": 1},
		activeIPs:  map[string]int{"127.0.0.1": relayMaxStreamsPerIP},
	}
	p := &relayPending{conn: srv}
	s.pending["x"] = p
	s.mu.Lock()
	if _, ok := s.admitPromotionLocked("x", p); ok {
		t.Fatal("promotion admitted past per-IP stream cap")
	}
	s.activeIPs["127.0.0.1"] = relayMaxStreamsPerIP - 1
	srcIP, ok := s.admitPromotionLocked("x", p)
	s.mu.Unlock()
	if !ok {
		t.Fatal("promotion refused below per-IP cap")
	}
	if srcIP != "127.0.0.1" || s.streams != 1 || s.activeIPs["127.0.0.1"] != relayMaxStreamsPerIP {
		t.Fatalf("post-admit srcIP=%q streams=%d activeIPs=%v", srcIP, s.streams, s.activeIPs)
	}
	s.mu.Lock()
	s.releasePromotionLocked(srcIP)
	s.mu.Unlock()
	// The 15 pre-existing same-IP streams remain counted; ours is gone.
	if s.streams != 0 || s.activeIPs["127.0.0.1"] != relayMaxStreamsPerIP-1 {
		t.Fatalf("post-release streams=%d activeIPs=%v want 0/%d", s.streams, s.activeIPs, relayMaxStreamsPerIP-1)
	}
}
