package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
// enrollment secret, capability, session cookie, session name, device
// public key, or terminal content — in either direction — while PoP-signed
// traffic (enrollment with a device key, signed paste, signed snapshot
// read-back of the echoed canary) flows end-to-end. The tamper subtest
// proves an active relay cannot modify the stream undetected (TLS record
// authentication rejects it).
func TestOpaqueRelaySeesOnlyCiphertext(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "relaycanary", 80, 12, "/bin/cat")
	f := newWebFixture(t, e, []string{"relaycanary"}, func(c *Config) {
		c.RequirePoP = true
		c.PublicURL = "https://rc.test"
		c.PublicHosts = []string{"rc.test"}
		c.TLSListen = "127.0.0.1:8788"
		c.TLSCert = "/tmp/rc-test-cert.pem"
		c.TLSKey = "/tmp/rc-test-key.pem"
	})

	srv := httptest.NewUnstartedServer(f.web)
	srv.StartTLS()
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "https://")
	proxy := startRecordingProxy(t, target, -1)
	base := "https://" + proxy.addr()
	// TLS listeners accept only public Host values (loopback excluded);
	// dial stays on 127.0.0.1 but Host/Origin carry the public name.
	_, proxyPort, _ := net.SplitHostPort(proxy.addr())
	hostHeader := "rc.test:" + proxyPort
	client := srv.Client()
	client.Timeout = 10 * time.Second

	priv, pubkey := testDeviceKey(t)
	capability, secret, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	enrollBody, _ := json.Marshal(map[string]string{"code": secret, "name": "RelayCanaryDevice", "pubkey": pubkey})
	req, _ := http.NewRequest(http.MethodPost, base+"/enroll/"+capability, bytes.NewReader(enrollBody))
	req.Host = hostHeader
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RC-CSRF", "1")
	req.Header.Set("Origin", "https://"+hostHeader)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("enroll via relay: %v", err)
	}
	cookie := resp.Header.Get("Set-Cookie")
	deviceID := resp.Header.Get("X-RC-Device-Id")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("enroll via relay status=%d", resp.StatusCode)
	}
	token := ""
	if i := strings.Index(cookie, "="); i >= 0 {
		token = strings.SplitN(cookie[i+1:], ";", 2)[0]
	}
	if token == "" || deviceID == "" {
		t.Fatalf("enroll response missing token/deviceID (cookie=%q deviceID=%q)", cookie, deviceID)
	}
	cookieHdr := sessionCookieName + "=" + token

	// signedReq builds a PoP-signed request against baseURL: challenge from
	// the relay-fronted server, canonical over the decoded path, fetch to
	// the percent-encoded path (as the browser does for "$"-prefixed IDs).
	signedReq := func(baseURL, method, decodedPath string, body []byte) (*http.Response, error) {
		creq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/challenge", nil)
		creq.Host = hostHeader
		creq.Header.Set("Cookie", cookieHdr)
		cresp, err := client.Do(creq)
		if err != nil {
			return nil, err
		}
		defer cresp.Body.Close()
		if cresp.StatusCode != 200 {
			return nil, io.ErrUnexpectedEOF
		}
		var chal struct {
			Nonce string `json:"nonce"`
			Boot  string `json:"boot"`
		}
		if err := json.NewDecoder(cresp.Body).Decode(&chal); err != nil {
			return nil, err
		}
		bodyHash := sha256.Sum256(body)
		canonical := popDomain + "\n" + method + "\n" + decodedPath + "\n" + hex.EncodeToString(bodyHash[:]) + "\n" + deviceID + "\n" + chal.Nonce + "\n" + chal.Boot
		digest := sha256.Sum256([]byte(canonical))
		rNum, sNum, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			return nil, err
		}
		sig := make([]byte, 64)
		rNum.FillBytes(sig[:32])
		sNum.FillBytes(sig[32:])
		encPath := "/api/sessions/" + url.PathEscape(sid)
		switch {
		case strings.HasSuffix(decodedPath, "/paste"):
			encPath += "/paste"
		case strings.HasSuffix(decodedPath, "/snapshot"):
			encPath += "/snapshot"
		}
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		out, _ := http.NewRequest(method, baseURL+encPath, rdr)
		out.Host = hostHeader
		out.Header.Set("Cookie", cookieHdr)
		out.Header.Set(popNonceHeader, chal.Nonce)
		out.Header.Set(popBootHeader, chal.Boot)
		out.Header.Set(popSigHeader, base64.RawURLEncoding.EncodeToString(sig))
		if method == http.MethodPost {
			out.Header.Set("Content-Type", "application/json")
			out.Header.Set("X-RC-CSRF", "1")
			out.Header.Set("X-RC-Request-Id", "relay-test-1")
			out.Header.Set("Origin", "https://"+hostHeader)
		}
		return client.Do(out)
	}
	const pasteCanary = "CANARY-PASTE-RELAY-9f27-do-not-leak"
	pasteBody, _ := json.Marshal(map[string]string{"text": pasteCanary})
	resp, err = signedReq(base, http.MethodPost, "/api/sessions/"+sid+"/paste", pasteBody)
	if err != nil {
		t.Fatalf("signed paste via relay: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("signed paste via relay status=%d", resp.StatusCode)
	}

	// Read the echoed canary back over a signed snapshot (S2C direction):
	// the pane runs cat, so the pasted text is echoed into the snapshot.
	found := false
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !found {
		sresp, serr := signedReq(base, http.MethodGet, "/api/sessions/"+sid+"/snapshot", nil)
		if serr != nil {
			t.Fatalf("signed snapshot via relay: %v", serr)
		}
		bodyBytes, _ := io.ReadAll(sresp.Body)
		sresp.Body.Close()
		if sresp.StatusCode != 200 {
			t.Fatalf("signed snapshot via relay status=%d", sresp.StatusCode)
		}
		found = bytes.Contains(bodyBytes, []byte(pasteCanary))
		if !found {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !found {
		t.Fatal("pasted canary never appeared in snapshot read-back through relay")
	}

	// Give the proxy a moment to record trailing bytes.
	deadline = time.Now().Add(2 * time.Second)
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
	for _, needle := range []string{secret, capability, token, pasteCanary, pubkey, "relaycanary", "RelayCanaryDevice"} {
		if bytes.Contains(captured, []byte(needle)) {
			t.Fatalf("relay captured plaintext %q (%d bytes observed)", needle, len(captured))
		}
	}

	// Active tampering: flip one byte in the server-to-client stream; the
	// TLS client must reject the connection rather than act on modified
	// content. The request is a fully PoP-signed ceremony (challenge +
	// signed snapshot) driven through the tampering proxy.
	proxy2 := startRecordingProxy(t, target, 64)
	base2 := "https://" + proxy2.addr()
	if _, terr := signedReq(base2, http.MethodGet, "/api/sessions/"+sid+"/snapshot", nil); terr == nil {
		t.Fatal("tampered relay stream accepted; want TLS failure")
	}
}
