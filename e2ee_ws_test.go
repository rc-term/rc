package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/flynn/noise"
)

// Regression: the tunnel Host gate must tolerate ports and case
// (tunnels preserve the public Host, possibly with an explicit
// port) while refusing other hosts.
func TestE2EEHostMatches(t *testing.T) {
	cases := []struct {
		req, pub string
		want     bool
	}{
		{"rc.example.com", "rc.example.com", true},
		{"rc.example.com:443", "rc.example.com", true},
		{"RC.Example.COM", "rc.example.com", true},
		{"RC.Example.COM:8443", "rc.example.com", true},
		{"evil.example.com", "rc.example.com", false},
		{"rc.example.com.evil.com", "rc.example.com", false},
		{"", "rc.example.com", false},
	}
	for _, c := range cases {
		if got := e2eeHostMatches(c.req, c.pub); got != c.want {
			t.Errorf("e2eeHostMatches(%q,%q)=%v want %v", c.req, c.pub, got, c.want)
		}
	}
}

func e2eeTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(dir+"/state.json", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// Regression: bundle handlers serve the signed manifest (verified
// here with the Mac key, mirroring the verifier) and exact app
// bytes, and the public-Host gate returns the generic 404.
func TestE2EEBundleHandlers(t *testing.T) {
	store := e2eeTestStore(t)
	macPriv := testMacIdentity(t)
	pub := newBundlePublisher(macPriv, store)
	if _, err := pub.ensurePublished(); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.PublicURL = "https://rc.test"
	cfg.VerifierURL = "https://verify.example"
	cfg.E2EEListen = "127.0.0.1:8787"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	web, err := NewWebServer(WebOptions{Config: cfg, Backend: newFakeBackendForE2EE(t), Store: store, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer web.Close()
	e, err := NewE2EEServer(web, pub, macPriv, cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := e.Handler()

	// Manifest: signature over the canonical string must verify
	// with the Mac public key, sha must match the served app bytes.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://rc.test/bundle/manifest.json", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("manifest status=%d body=%q", rec.Code, rec.Body.String())
	}
	var man bundleManifest
	if err := json.Unmarshal(rec.Body.Bytes(), &man); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(man.Sig)
	if err != nil {
		t.Fatal(err)
	}
	canon := bundleManifestCanonical(man.Version, man.ExpiresUnix, man.SHA256)
	if !ed25519.Verify(macPriv.Public().(ed25519.PublicKey), []byte(canon), sig) {
		t.Fatal("manifest signature does not verify")
	}
	sum := sha256.Sum256(embeddedBundleAppJS)
	if man.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("manifest sha256 does not match embedded app")
	}

	// App bytes served verbatim.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://rc.test/bundle/app.js", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != string(embeddedBundleAppJS) {
		t.Fatalf("app.js status=%d len=%d want %d", rec.Code, rec.Body.Len(), len(embeddedBundleAppJS))
	}

	// Wrong public host: generic 404 even for the manifest.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://evil.test/bundle/manifest.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("wrong-host manifest status=%d, want 404", rec.Code)
	}
	// Host with explicit port still passes the gate.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://rc.test:8443/bundle/manifest.json", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("port-host manifest status=%d, want 200", rec.Code)
	}
}

func newFakeBackendForE2EE(t *testing.T) *FakeBackend {
	t.Helper()
	return newFakeTestEnv(t).fake
}

// Regression: a real websocket NN handshake against handleWS
// releases the pending slot after authentication, serves list,
// and enforces read-only on paste over the E2EE channel; closing
// the socket returns every slot.
func TestE2EEWSHandshakePendingReleaseAndReadOnly(t *testing.T) {
	store := e2eeTestStore(t)
	macPriv := testMacIdentity(t)
	macPub := macPriv.Public().(ed25519.PublicKey)
	pub := newBundlePublisher(macPriv, store)
	bundleVersion, err := pub.ensurePublished()
	if err != nil {
		t.Fatal(err)
	}

	env := newFakeTestEnv(t)
	sid := env.startSession(t, "work", 80, 24, "/bin/sh", "-c", "exec cat")
	meta, err := env.fake.ResolveSelector(context.Background(), "work")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AddShare(meta); err != nil {
		t.Fatal(err)
	}

	devPriv, spki := e2eeTestDeviceKey(t)
	capability, secret, _, err := store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	device, _, err := store.ConsumeEnrollmentWithPubkey(capability, secret, "testphone", spki)
	if err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.PublicURL = "https://rc.test"
	cfg.VerifierURL = "https://verify.example"
	cfg.E2EEListen = "127.0.0.1:8787"
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	web, err := NewWebServer(WebOptions{Config: cfg, Backend: env.fake, Store: store, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer web.Close()
	e, err := NewE2EEServer(web, pub, macPriv, cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(e.Handler())
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{Host: "rc.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "test done")

	// NN initiator flights over the wire (mirrors runNNInitiator,
	// transporting frames instead of calling the responder).
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cs, Pattern: noise.HandshakeNN, Initiator: true,
		Prologue: e2eePrologue(macPub),
	})
	if err != nil {
		t.Fatal(err)
	}
	flight1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	hB := append([]byte{}, hs.ChannelBinding()...)
	if err := ws.Write(ctx, websocket.MessageBinary, flight1); err != nil {
		t.Fatal(err)
	}
	_, flight2, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(flight2) < 32 {
		t.Fatalf("flight2 too short: %d", len(flight2))
	}
	erPub := flight2[:32]
	macSig, iSend, iRecv, err := hs.ReadMessage(nil, flight2)
	if err != nil {
		t.Fatal(err)
	}
	hPre2 := sha256.Sum256(append(append([]byte{}, hB...), erPub...))
	if !ed25519.Verify(macPub, e2eeMacSigDigest(hPre2[:]), macSig) {
		t.Fatal("Mac signature over flight2 did not verify")
	}
	hFinal := hs.ChannelBinding()
	frame := flight3Auth{DeviceID: device.ID, BundleVersion: bundleVersion}
	digest := e2eeDevSigDigest(hFinal, bundleVersion)
	r, s, signErr := ecdsa.Sign(rand.Reader, devPriv, digest)
	if signErr != nil {
		t.Fatal(signErr)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	frame.Sig = base64.RawURLEncoding.EncodeToString(sig)
	plain3, _ := json.Marshal(frame)
	ct3, err := iSend.Encrypt(nil, nil, plain3)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Write(ctx, websocket.MessageBinary, ct3); err != nil {
		t.Fatal(err)
	}

	readPlain := func() map[string]any {
		t.Helper()
		_, ct, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := iRecv.Decrypt(nil, nil, ct)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(pt, &m); err != nil {
			t.Fatalf("reply not JSON: %v (%q)", err, pt)
		}
		return m
	}
	writeOp := func(op map[string]any) {
		t.Helper()
		b, _ := json.Marshal(op)
		ct, err := iSend.Encrypt(nil, nil, b)
		if err != nil {
			t.Fatal(err)
		}
		if err := ws.Write(ctx, websocket.MessageBinary, ct); err != nil {
			t.Fatal(err)
		}
	}

	ready := readPlain()
	if ready["type"] != "ready" || ready["deviceId"] != device.ID {
		t.Fatalf("ready frame = %v", ready)
	}
	// Pending slot must be released after authentication while the
	// authenticated slot is held.
	if n := len(e.pending); n != 0 {
		t.Fatalf("pending slots after auth = %d, want 0 (released)", n)
	}
	if n := len(e.authed); n != 1 {
		t.Fatalf("authed slots after auth = %d, want 1", n)
	}

	writeOp(map[string]any{"op": "list", "rid": "r1"})
	reply := readPlain()
	if reply["ok"] != true || reply["rid"] != "r1" {
		t.Fatalf("list reply = %v", reply)
	}
	sessionsJSON, _ := json.Marshal(reply["sessions"])
	if !strings.Contains(string(sessionsJSON), `"name":"work"`) {
		t.Fatalf("list reply missing shared session: %s", sessionsJSON)
	}

	// Read-only posture is enforced on the E2EE paste path too.
	web.readOnlyHook = func() bool { return true }
	writeOp(map[string]any{"op": "paste", "rid": "r2", "sessionId": sid, "text": "hello"})
	reply = readPlain()
	if reply["ok"] != false {
		t.Fatalf("read-only paste reply = %v, want ok=false", reply)
	}
	if msg, _ := reply["error"].(string); !strings.Contains(msg, "read-only") {
		t.Fatalf("read-only paste error = %v, want read-only refusal", reply)
	}
	web.readOnlyHook = nil

	if err := ws.Close(websocket.StatusNormalClosure, "done"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, func() bool {
		return len(e.pending) == 0 && len(e.authed) == 0
	}, "all E2EE slots released after close")
}
