package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingProxy forwards TCP between a client and the rc TLS listener,
// capturing every byte a relay could observe. When tamperAfter >= 0 it flips
// one byte at that cumulative offset in the server-to-client direction to
// simulate an actively malicious relay modifying the stream.
type recordingProxy struct {
	ln         net.Listener
	target     string
	tamperAt   int64
	mu         sync.Mutex
	recorded   bytes.Buffer
	tamperOnce sync.Once
	wg         sync.WaitGroup
}

func startRecordingProxy(t *testing.T, target string, tamperAt int64) *recordingProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &recordingProxy{ln: ln, target: target, tamperAt: tamperAt}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				p.handle(c)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		done := make(chan struct{})
		go func() { p.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	return p
}

func (p *recordingProxy) addr() string { return p.ln.Addr().String() }

func (p *recordingProxy) handle(client net.Conn) {
	defer client.Close()
	server, err := net.DialTimeout("tcp", p.target, 5*time.Second)
	if err != nil {
		return
	}
	defer server.Close()
	var offC2S, offS2C int64
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		var buf [8192]byte
		for {
			n, err := client.Read(buf[:])
			if n > 0 {
				chunk := buf[:n]
				p.mu.Lock()
				p.recorded.Write(chunk)
				p.mu.Unlock()
				offC2S += int64(n)
				if _, werr := server.Write(chunk); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		var buf [8192]byte
		for {
			n, err := server.Read(buf[:])
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				p.mu.Lock()
				p.recorded.Write(chunk)
				p.mu.Unlock()
				if p.tamperAt >= 0 {
					start := offS2C
					offS2C += int64(n)
					if start <= p.tamperAt && p.tamperAt < offS2C {
						p.tamperOnce.Do(func() { chunk[p.tamperAt-start] ^= 0xff })
					}
				} else {
					offS2C += int64(n)
				}
				if _, werr := client.Write(chunk); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	<-done
}

func (p *recordingProxy) bytes() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]byte(nil), p.recorded.Bytes()...)
}

// TestOpaqueRelaySeesOnlyCiphertext proves the P0 transport property: a
// relay forwarding raw TLS bytes between the browser and the Mac learns no
// enrollment secret, capability, session cookie, session name, or terminal
// content. The tamper subtest proves an active relay cannot modify the
// stream undetected (TLS record authentication rejects it).
func TestOpaqueRelaySeesOnlyCiphertext(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "relaycanary", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"relaycanary"}, nil)

	srv := httptest.NewUnstartedServer(f.web)
	srv.StartTLS()
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "https://")
	proxy := startRecordingProxy(t, target, -1)
	base := "https://" + proxy.addr()
	client := srv.Client()
	client.Timeout = 10 * time.Second

	capability, secret, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	enrollBody, _ := json.Marshal(map[string]string{"code": secret, "name": "RelayCanaryDevice"})
	req, _ := http.NewRequest(http.MethodPost, base+"/enroll/"+capability, bytes.NewReader(enrollBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RC-CSRF", "1")
	req.Header.Set("Origin", base)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("enroll via relay: %v", err)
	}
	cookie := resp.Header.Get("Set-Cookie")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("enroll via relay status=%d", resp.StatusCode)
	}
	token := ""
	if i := strings.Index(cookie, "="); i >= 0 {
		token = strings.SplitN(cookie[i+1:], ";", 2)[0]
	}
	if token == "" {
		t.Fatalf("no token in Set-Cookie %q", cookie)
	}

	const pasteCanary = "CANARY-PASTE-RELAY-9f27-do-not-leak"
	req, _ = http.NewRequest(http.MethodGet, base+"/api/sessions/"+sid+"/snapshot", nil)
	req.Header.Set("Cookie", sessionCookieName+"="+token)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("snapshot via relay: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("snapshot via relay status=%d", resp.StatusCode)
	}

	pasteBody, _ := json.Marshal(map[string]string{"text": pasteCanary})
	req, _ = http.NewRequest(http.MethodPost, base+"/api/sessions/"+sid+"/paste", bytes.NewReader(pasteBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RC-CSRF", "1")
	req.Header.Set("X-RC-Request-Id", "relay-test-1")
	req.Header.Set("Origin", base)
	req.Header.Set("Cookie", sessionCookieName+"="+token)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("paste via relay: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("paste via relay status=%d", resp.StatusCode)
	}

	// Give the proxy a moment to record trailing bytes.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(proxy.bytes()) > 4096 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	captured := proxy.bytes()
	if len(captured) == 0 {
		t.Fatal("proxy captured no bytes; test is vacuous")
	}
	for _, needle := range []string{secret, capability, token, pasteCanary, "relaycanary", "RelayCanaryDevice"} {
		if bytes.Contains(captured, []byte(needle)) {
			t.Fatalf("relay captured plaintext %q (%d bytes observed)", needle, len(captured))
		}
	}

	// Active tampering: flip one byte in the server-to-client stream; the
	// TLS client must reject the connection rather than act on modified
	// content.
	proxy2 := startRecordingProxy(t, target, 64)
	base2 := "https://" + proxy2.addr()
	req, _ = http.NewRequest(http.MethodGet, base2+"/api/sessions/"+sid+"/snapshot", nil)
	req.Header.Set("Cookie", sessionCookieName+"="+token)
	ctx2, cancel := context.WithTimeout(req.Context(), 5*time.Second)
	defer cancel()
	resp, err = client.Do(req.WithContext(ctx2))
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		t.Fatalf("tampered relay stream accepted with status=%d; want TLS failure", resp.StatusCode)
	}
}
