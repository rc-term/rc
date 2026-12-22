package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type testCert struct {
	certPath string
	keyPath  string
	pool     *x509.CertPool
	leaf     *x509.Certificate
}

func makeTestCert(t *testing.T, dnsNames []string, ips []net.IP, notBefore, notAfter time.Time) testCert {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rc test CA"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "rc server"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	dir := shortTempDir(t)
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, append(certPEM, caPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return testCert{certPath: certPath, keyPath: keyPath, pool: pool, leaf: leaf}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestLoadTLSValidation(t *testing.T) {
	now := time.Now()
	good := makeTestCert(t, []string{"rc.test"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour))
	base := DefaultConfig()
	base.TLSListen = "127.0.0.1:8788"
	base.TLSCert = good.certPath
	base.TLSKey = good.keyPath
	base.PublicURL = "https://rc.test"
	base.PublicHosts = []string{"rc.test"}

	tlsCfg, err := LoadTLS(base)
	if err != nil {
		t.Fatalf("LoadTLS valid: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS13 || tlsCfg.GetCertificate == nil {
		t.Fatalf("unexpected tls config: min=%x getCert=%v", tlsCfg.MinVersion, tlsCfg.GetCertificate != nil)
	}
	if _, err := tlsCfg.GetCertificate(nil); err != nil {
		t.Fatalf("GetCertificate on valid config: %v", err)
	}
	// Missing SAN for configured public host.
	cfg := base
	cfg.PublicURL = "https://other.test"
	cfg.PublicHosts = []string{"other.test"}
	if _, err := LoadTLS(cfg); err == nil {
		t.Fatal("certificate missing configured host accepted")
	}
	// Expired certificate.
	expired := makeTestCert(t, []string{"rc.test"}, nil, now.Add(-48*time.Hour), now.Add(-time.Hour))
	cfg = base
	cfg.TLSCert = expired.certPath
	cfg.TLSKey = expired.keyPath
	if _, err := LoadTLS(cfg); err == nil || !strings.Contains(err.Error(), "not valid") {
		t.Fatalf("expired cert error = %v", err)
	}
	// Missing key/cert files.
	cfg = base
	cfg.TLSKey = filepath.Join(t.TempDir(), "missing.pem")
	if _, err := LoadTLS(cfg); err == nil {
		t.Fatal("missing key accepted")
	}
	// Mismatched key.
	other := makeTestCert(t, []string{"rc.test"}, nil, now.Add(-time.Hour), now.Add(24*time.Hour))
	cfg = base
	cfg.TLSKey = other.keyPath
	if _, err := LoadTLS(cfg); err == nil {
		t.Fatal("mismatched key accepted")
	}
	// TLS private key permissions and symlink checks.
	cfg = base
	if err := os.Chmod(good.keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTLS(cfg); err == nil {
		t.Fatal("group/world-readable TLS key accepted")
	}
	if err := os.Chmod(good.keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(good.keyPath), "key-link.pem")
	if err := os.Symlink(good.keyPath, link); err != nil {
		t.Fatal(err)
	}
	cfg.TLSKey = link
	if _, err := LoadTLS(cfg); err == nil {
		t.Fatal("symlinked TLS key accepted")
	}
	cfg.TLSKey = good.keyPath
	if _, err := LoadTLS(cfg); err != nil {
		t.Fatalf("valid TLS key rejected: %v", err)
	}
}

func TestDaemonTLSEnrollmentAndVerification(t *testing.T) {
	e := newTmuxTestEnv(t)
	sid := e.startSession(t, "tls", 80, 12, "/bin/cat")
	dir := shortTempDir(t)
	port := freeTCPPort(t)
	now := time.Now()
	cert := makeTestCert(t, []string{"rc.test"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(24*time.Hour))
	paths := Paths{
		DataDir: dir,
		Config:  filepath.Join(dir, "config.json"),
		State:   filepath.Join(dir, "state.json"),
		RunDir:  filepath.Join(dir, "run"),
		Socket:  filepath.Join(dir, "rc.sock"),
		Log:     filepath.Join(dir, "daemon.log"),
	}
	cfg := DefaultConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.TLSListen = fmt.Sprintf("127.0.0.1:%d", port)
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", port)
	cfg.PublicHosts = []string{"rc.test"}
	cfg.RequirePoP = true
	cfg.TLSCert = cert.certPath
	cfg.TLSKey = cert.keyPath
	cfg.PollInterval = "60ms"
	cfg.MaxLines = 200
	cfg.MaxBytes = 64 << 10
	cfg.MaxClients = 4
	cfg.MaxConnections = 16
	d, err := newDaemon(paths, cfg, &daemonDeps{backend: &TmuxBackend{Tm: e.tm}, logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("newDaemon: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := d.setExposure(true, time.Hour, false); err != nil {
		t.Fatalf("setExposure: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.Stop(ctx)
	}()
	if d.TLSAddr() != fmt.Sprintf("127.0.0.1:%d", port) {
		t.Fatalf("TLSAddr = %q", d.TLSAddr())
	}

	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatalf("admin client: %v", err)
	}
	var shareResp AdminShareResponse
	if err := admin.do(http.MethodPost, "/admin/share", map[string]string{"session": "tls"}, &shareResp); err != nil {
		t.Fatalf("admin share: %v", err)
	}
	var pairResp AdminPairResponse
	if err := admin.do(http.MethodPost, "/admin/pair", struct{}{}, &pairResp); err != nil {
		t.Fatalf("admin pair: %v", err)
	}
	prefix := fmt.Sprintf("https://rc.test:%d/pair/", port)
	if !strings.HasPrefix(pairResp.URL, prefix) || !strings.Contains(pairResp.URL, "#") {
		t.Fatalf("pair URL = %q want prefix %q with fragment secret", pairResp.URL, prefix)
	}
	capAndSecret := strings.SplitN(strings.TrimPrefix(pairResp.URL, prefix), "#", 2)
	capability := capAndSecret[0]
	code := strings.SplitN(capAndSecret[1], ".", 2)[0]

	baseURL := fmt.Sprintf("https://rc.test:%d", port)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: cert.pool, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		},
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()

	// Certificate verification must not be disabled: default roots reject the test CA.
	badTransport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		},
	}
	badClient := &http.Client{Transport: badTransport, Timeout: 5 * time.Second}
	if _, err := badClient.Get(baseURL + "/pair"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "certificate") {
		t.Fatalf("untrusted certificate error = %v", err)
	}
	badTransport.CloseIdleConnections()
	// Hostname mismatch also fails verification.
	mismatchTransport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: cert.pool, MinVersion: tls.VersionTLS13, ServerName: "wrong.test"},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		},
	}
	if _, err := (&http.Client{Transport: mismatchTransport, Timeout: 5 * time.Second}).Get(baseURL + "/pair"); err == nil {
		t.Fatal("hostname mismatch accepted")
	}
	mismatchTransport.CloseIdleConnections()
	// TLS 1.2 must be rejected.
	tls12Transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: cert.pool, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		},
	}
	if _, err := (&http.Client{Transport: tls12Transport, Timeout: 5 * time.Second}).Get(baseURL + "/pair"); err == nil {
		t.Fatal("TLS 1.2 connection accepted")
	}
	tls12Transport.CloseIdleConnections()

	// Enrollment over HTTPS sets Secure, HttpOnly, SameSite=Strict cookie and HSTS.
	// require_pop is mandatory on remote listeners, so enrollment must
	// bind a device key.
	enrollPriv, enrollPubkey := testDeviceKey(t)
	enrollBody, _ := json.Marshal(map[string]string{"code": code, "name": "HTTPS Phone", "pubkey": enrollPubkey})
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/enroll/"+capability, strings.NewReader(string(enrollBody)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-RC-CSRF", "1")
	req.Header.Set("Origin", baseURL)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS enroll: %v", err)
	}
	enrollDeviceID := resp.Header.Get("X-RC-Device-Id")
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("HTTPS enroll status=%d body=%s", resp.StatusCode, data)
	}
	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Fatal("missing HSTS over TLS")
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected HTTPS cookie: %+v", cookies)
	}
	sessionCookie := cookies[0].Value
	// HTTPS authenticated list works; plain HTTP Origin mismatches are rejected.
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/api/sessions", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookie})
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	listBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("HTTPS list with cookie only status=%d body=%s, want 401 (PoP required)", resp.StatusCode, listBody)
	}
	_ = sid
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/api/sessions", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookie})
	req.Header.Set("Origin", "http://rc.test:"+fmt.Sprint(port))
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(body), "invalid origin") {
		t.Fatalf("http Origin over TLS status=%d body=%s want 403 invalid origin", resp.StatusCode, body)
	}
	// Host allowlist still applies over TLS.
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/api/sessions", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookie})
	req.Host = "evil.test"
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("evil Host over TLS status=%d", resp.StatusCode)
	}
	// Loopback Host values are never accepted on a TLS listener.
	req, _ = http.NewRequest(http.MethodGet, baseURL+"/api/sessions", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookie})
	req.Header.Set("Origin", baseURL)
	req.Host = "127.0.0.1:" + fmt.Sprint(port)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(body), "invalid host") {
		t.Fatalf("loopback Host over TLS status=%d body=%s want 403 invalid host", resp.StatusCode, body)
	}
	// SSE over TLS works with the Secure cookie plus a PoP signature
	// (cookie alone is rejected under require_pop).
	sseResp, err := func() (*http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		creq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/challenge", nil)
		creq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookie})
		cresp, err := client.Do(creq)
		if err != nil {
			return nil, err
		}
		defer cresp.Body.Close()
		if cresp.StatusCode != 200 {
			return nil, fmt.Errorf("challenge status=%d", cresp.StatusCode)
		}
		var chal struct {
			Nonce string `json:"nonce"`
			Boot  string `json:"boot"`
		}
		if err := json.NewDecoder(cresp.Body).Decode(&chal); err != nil {
			return nil, err
		}
		decodedPath := "/api/sessions/" + sid + "/events"
		emptyHash := sha256.Sum256(nil)
		canonical := popDomain + "\n" + http.MethodGet + "\n" + decodedPath + "\n" + hex.EncodeToString(emptyHash[:]) + "\n" + enrollDeviceID + "\n" + chal.Nonce + "\n" + chal.Boot
		digest := sha256.Sum256([]byte(canonical))
		rNum, sNum, err := ecdsa.Sign(rand.Reader, enrollPriv, digest[:])
		if err != nil {
			return nil, err
		}
		sig := make([]byte, 64)
		rNum.FillBytes(sig[:32])
		sNum.FillBytes(sig[32:])
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/sessions/"+strings.ReplaceAll(sid, "$", "%24")+"/events", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessionCookie})
		req.Header.Set(popNonceHeader, chal.Nonce)
		req.Header.Set(popBootHeader, chal.Boot)
		req.Header.Set(popSigHeader, base64.RawURLEncoding.EncodeToString(sig))
		return client.Do(req)
	}()
	if err != nil {
		t.Fatalf("HTTPS SSE: %v", err)
	}
	if sseResp.StatusCode != 200 {
		b, _ := io.ReadAll(sseResp.Body)
		sseResp.Body.Close()
		t.Fatalf("HTTPS SSE status=%d body=%s", sseResp.StatusCode, b)
	}
	sseResp.Body.Close()

	// Stopping daemon preserves tmux session.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := d.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if _, err := e.tm.SessionMeta(context.Background(), sid); err != nil {
		t.Fatalf("tmux session lost after daemon stop: %v", err)
	}
}

func TestDaemonTLSRepeatedShutdown(t *testing.T) {
	e := newTmuxTestEnv(t)
	dir := shortTempDir(t)
	port := freeTCPPort(t)
	cert := makeTestCert(t, []string{"rc.test"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	paths := Paths{
		DataDir: dir, Config: filepath.Join(dir, "config.json"), State: filepath.Join(dir, "state.json"),
		RunDir: filepath.Join(dir, "run"), Socket: filepath.Join(dir, "rc.sock"), Log: filepath.Join(dir, "daemon.log"),
	}
	cfg := DefaultConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.TLSListen = fmt.Sprintf("127.0.0.1:%d", port)
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", port)
	cfg.PublicHosts = []string{"rc.test"}
	cfg.RequirePoP = true
	cfg.TLSCert = cert.certPath
	cfg.TLSKey = cert.keyPath
	cfg.PollInterval = "60ms"
	cfg.MaxLines = 100
	cfg.MaxBytes = 32 << 10
	cfg.MaxClients = 4
	cfg.MaxConnections = 16
	baseURL := fmt.Sprintf("https://rc.test:%d", port)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: cert.pool, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	for i := 0; i < 5; i++ {
		d, err := newDaemon(paths, cfg, &daemonDeps{backend: &TmuxBackend{Tm: e.tm}, logger: log.New(io.Discard, "", 0)})
		if err != nil {
			t.Fatalf("iteration %d newDaemon: %v", i, err)
		}
		if err := d.Start(); err != nil {
			t.Fatalf("iteration %d Start: %v", i, err)
		}
		if err := d.setExposure(true, time.Hour, false); err != nil {
			t.Fatalf("iteration %d setExposure: %v", i, err)
		}
		var resp *http.Response
		for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
			resp, err = client.Get(baseURL + "/pair")
			if err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			_ = d.Stop(context.Background())
			t.Fatalf("iteration %d GET: %v", i, err)
		}
		resp.Body.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		start := time.Now()
		err = d.Stop(ctx)
		cancel()
		if err != nil {
			t.Fatalf("iteration %d Stop: %v (elapsed %s)", i, err, time.Since(start))
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("iteration %d Stop took %s", i, elapsed)
		}
	}
}

func TestCertReloaderReloadsAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	bump := time.Now().Add(time.Hour)
	writePair := func(notAfter time.Time) {
		t.Helper()
		c := makeTestCert(t, []string{"rc.test"}, nil, time.Now().Add(-time.Hour), notAfter)
		for _, p := range []struct{ from, to string }{{c.certPath, certPath}, {c.keyPath, keyPath}} {
			b, err := os.ReadFile(p.from)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p.to, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		bump = bump.Add(time.Second)
		if err := os.Chtimes(certPath, bump, bump); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(keyPath, bump, bump); err != nil {
			t.Fatal(err)
		}
	}
	writePair(time.Now().Add(24 * time.Hour))
	cfg := DefaultConfig()
	cfg.TLSListen = "127.0.0.1:8788"
	cfg.TLSCert = certPath
	cfg.TLSKey = keyPath
	cfg.PublicURL = "https://rc.test:8443"
	cfg.PublicHosts = []string{"rc.test"}
	tlsCfg, err := loadTLS(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg.GetCertificate == nil {
		t.Fatal("tls config has no GetCertificate")
	}
	c1, err := tlsCfg.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	firstExpiry := c1.Leaf.NotAfter
	// External renewal replaces both files: next handshake serves the new leaf.
	writePair(time.Now().Add(48 * time.Hour))
	c2, err := tlsCfg.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c2.Leaf.NotAfter.After(firstExpiry) {
		t.Fatalf("reload did not pick up new cert: expiry %s want after %s", c2.Leaf.NotAfter, firstExpiry)
	}
	// A corrupted replacement keeps serving the previous certificate.
	if err := os.WriteFile(keyPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	bump = bump.Add(time.Second)
	if err := os.Chtimes(keyPath, bump, bump); err != nil {
		t.Fatal(err)
	}
	c3, err := tlsCfg.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c3.Leaf.NotAfter.Equal(c2.Leaf.NotAfter) {
		t.Fatal("corrupt replacement displaced the previous certificate")
	}
	// An expired current certificate fails closed.
	r := &certReloader{certFile: certPath, keyFile: keyPath}
	expired := makeTestCert(t, []string{"rc.test"}, nil, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	pair, err := tls.LoadX509KeyPair(expired.certPath, expired.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pair.Leaf = leaf
	r.cur = &pair
	r.noteMods()
	// Files on disk are the corrupt key, so reload fails and the
	// expired current cert must not be served.
	if _, err := r.GetCertificate(nil); err == nil {
		t.Fatal("expired certificate was served; want fail-closed error")
	}
}

// While the key file is broken, repeated handshakes must not
// re-attempt the load or re-log on every call: one log per
// distinct failure, then recovery is logged once.
func TestCertReloaderFailureRateLimited(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	bump := time.Now().Add(time.Hour)
	writePair := func() {
		t.Helper()
		c := makeTestCert(t, []string{"rc.test"}, nil, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
		for _, p := range []struct{ from, to string }{{c.certPath, certPath}, {c.keyPath, keyPath}} {
			b, err := os.ReadFile(p.from)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p.to, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		bump = bump.Add(time.Second)
		if err := os.Chtimes(certPath, bump, bump); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(keyPath, bump, bump); err != nil {
			t.Fatal(err)
		}
	}
	writePair()
	var logMu sync.Mutex
	var logText strings.Builder
	r := &certReloader{
		certFile: certPath,
		keyFile:  keyPath,
		logf: func(f string, a ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			logText.WriteString(fmt.Sprintf(f, a...))
			logText.WriteString("\n")
		},
	}
	cur, err := r.load()
	if err != nil {
		t.Fatal(err)
	}
	r.cur = cur
	r.noteMods()
	count := func(sub string) int {
		logMu.Lock()
		defer logMu.Unlock()
		return strings.Count(logText.String(), sub)
	}
	// Break the key; five handshakes log the failure exactly once.
	if err := os.WriteFile(keyPath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(keyPath, bump.Add(time.Hour), bump.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		got, err := r.GetCertificate(nil)
		if err != nil {
			t.Fatal(err)
		}
		if got != cur {
			t.Fatal("previous certificate not served while reload fails")
		}
	}
	if n := count("reload failed"); n != 1 {
		t.Fatalf("failure logged %d times, want 1", n)
	}
	// Simulate the negative-cache window elapsing, restore valid
	// files: recovery is logged once and the new cert is served.
	r.mu.Lock()
	r.nextRetry = time.Time{}
	r.mu.Unlock()
	writePair()
	if _, err := r.GetCertificate(nil); err != nil {
		t.Fatal(err)
	}
	if n := count("reload recovered"); n != 1 {
		t.Fatalf("recovery logged %d times, want 1", n)
	}
	if _, err := r.GetCertificate(nil); err != nil {
		t.Fatal(err)
	}
	if n := count("reload recovered"); n != 1 {
		t.Fatalf("steady-state call re-logged recovery (%d)", n)
	}
}

// Loosening the key file's permissions (mtime/size unchanged) is
// detected as staleness: the reload is attempted, fails key
// validation, keeps serving the previous certificate, and logs.
func TestCertReloaderDetectsLoosenedKeyPermissions(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	c := makeTestCert(t, []string{"rc.test"}, nil, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	for _, p := range []struct{ from, to string }{{c.certPath, certPath}, {c.keyPath, keyPath}} {
		b, err := os.ReadFile(p.from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.to, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var logMu sync.Mutex
	var logText strings.Builder
	r := &certReloader{
		certFile: certPath,
		keyFile:  keyPath,
		logf: func(f string, a ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			logText.WriteString(fmt.Sprintf(f, a...))
			logText.WriteString("\n")
		},
	}
	cur, err := r.load()
	if err != nil {
		t.Fatal(err)
	}
	r.cur = cur
	r.noteMods()
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != cur {
		t.Fatal("previous certificate not served after loosened-key reload failure")
	}
	logMu.Lock()
	defer logMu.Unlock()
	if !strings.Contains(logText.String(), "reload failed") {
		t.Fatalf("loosened key permissions not detected (log=%q)", logText.String())
	}
}
