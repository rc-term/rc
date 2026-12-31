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
		{"[2606:4700::1]", "2606:4700::1", true},
		{"[2606:4700::1]:443", "2606:4700::1", true},
		{"rc.example.com:", "rc.example.com", false},
		{"rc.example.com:abc", "rc.example.com", false},
		{"rc.example.com:99999", "rc.example.com", false},
		{"[2606:4700::1]:abc", "2606:4700::1", false},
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
func TestBundleAppUIMarkers(t *testing.T) {
	s := string(embeddedBundleAppJS)
	for _, needle := range []string{"newSessionForm", "serverVersion", "goToLatest", "clipboardWrite", "op: 'create'"} {
		if !strings.Contains(s, needle) {
			t.Fatalf("bundle app.js missing %q", needle)
		}
	}
	// Enter lives inside the Keys row in the bundle skeleton, not
	// the composer row: the first id="enter" must come after the
	// advKeys container opens.
	enterAt := strings.Index(s, `id=\"enter\"`)
	advAt := strings.Index(s, `id=\"advKeys\"`)
	if enterAt < 0 || advAt < 0 || enterAt < advAt {
		t.Fatalf("bundle skeleton Enter placement: enter=%d advKeys=%d", enterAt, advAt)
	}
}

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
		rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
		defer rcancel()
		_, ct, err := ws.Read(rctx)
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

// e2eeAuthedConnForTest completes a returning-device NN handshake
// against srv and returns frame helpers. Caller owns ws cleanup
// via t.Cleanup registration inside.
func e2eeAuthedConnForTest(t *testing.T, wsURL string, macPub ed25519.PublicKey, devPriv *ecdsa.PrivateKey, deviceID string, bundleVersion uint32) (*websocket.Conn, func(map[string]any), func() map[string]any) {
	t.Helper()
	ctx := context.Background()
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{Host: "rc.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.CloseNow() })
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
	_, iSend, iRecv, err := hs.ReadMessage(nil, flight2)
	if err != nil {
		t.Fatal(err)
	}
	hFinal := hs.ChannelBinding()
	frame := flight3Auth{DeviceID: deviceID, BundleVersion: bundleVersion}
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
	_ = hB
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
	readPlain := func() map[string]any {
		t.Helper()
		rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
		defer rcancel()
		_, ct, err := ws.Read(rctx)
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
	ready := readPlain()
	if ready["type"] != "ready" || ready["deviceId"] != deviceID {
		t.Fatalf("ready frame = %v", ready)
	}
	return ws, writeOp, readPlain
}

func e2eeDeltaSetup(t *testing.T) (*E2EEServer, *fakeTestEnv, string, string, *ecdsa.PrivateKey, string, uint32, ed25519.PublicKey) {
	t.Helper()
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
	t.Cleanup(func() { web.Close() })
	e, err := NewE2EEServer(web, pub, macPriv, cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(e.Handler())
	t.Cleanup(srv.Close)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	return e, env, sid, wsURL, devPriv, device.ID, bundleVersion, macPub
}

// The E2EE create op starts + shares a session through the same
// core as the HTTP route, carries build info on list, dedupes by
// request id, and refuses invalid fields.
func TestE2EEWSCreateOpAndListBuildInfo(t *testing.T) {
	_, env, _, wsURL, devPriv, deviceID, bundleVersion, macPub := e2eeDeltaSetup(t)
	_, writeOp, readPlain := e2eeAuthedConnForTest(t, wsURL, macPub, devPriv, deviceID, bundleVersion)

	writeOp(map[string]any{"op": "list", "rid": "l1"})
	reply := readPlain()
	server, _ := reply["server"].(map[string]any)
	if reply["ok"] != true || server == nil || server["version"] == nil || server["commit"] == nil || server["date"] == nil {
		t.Fatalf("list reply missing server build info: %v", reply)
	}

	writeOp(map[string]any{"op": "create", "rid": "c1", "requestId": "create-e2ee-0001", "name": "e2eework", "cwd": "/some/folder", "command": "muse --continue"})
	reply = readPlain()
	if reply["ok"] != true || reply["name"] != "e2eework" || reply["id"] == nil || reply["cwd"] != "/some/folder" || reply["command"] != "muse" {
		t.Fatalf("create reply = %v", reply)
	}
	createdID, _ := reply["id"].(string)
	opts := env.fake.CreatedOpts()
	if len(opts) != 1 || opts[0].Name != "e2eework" || opts[0].Cwd != "/some/folder" || opts[0].Command != "muse --continue" {
		t.Fatalf("backend opts = %+v", opts)
	}
	// Shared by exact identity: snapshot over E2EE works.
	writeOp(map[string]any{"op": "snapshot", "rid": "s1", "sessionId": createdID})
	reply = readPlain()
	if reply["ok"] != true {
		t.Fatalf("snapshot of created session = %v", reply)
	}

	// Same request id: 409, no second spawn.
	writeOp(map[string]any{"op": "create", "rid": "c2", "requestId": "create-e2ee-0001", "name": "e2eework", "cwd": "/some/folder", "command": "muse --continue"})
	reply = readPlain()
	if reply["ok"] != false || reply["status"] != float64(http.StatusConflict) {
		t.Fatalf("duplicate create reply = %v, want 409", reply)
	}
	if got := len(env.fake.CreatedOpts()); got != 1 {
		t.Fatalf("duplicate create spawned again: opts=%d", got)
	}

	// Invalid name: 400.
	writeOp(map[string]any{"op": "create", "rid": "c3", "name": "bad name!"})
	reply = readPlain()
	if reply["ok"] != false || reply["status"] != float64(http.StatusBadRequest) {
		t.Fatalf("invalid create reply = %v, want 400", reply)
	}
}

// Regression (delta D-N1): the idle keepalive must ping instead of
// timing out reads (coder/websocket closes the conn on read
// timeout). With a 100ms ping interval the connection must still
// serve ops after several idle intervals.
func TestE2EEWSIdleKeepaliveDoesNotKillConn(t *testing.T) {
	e, _, _, wsURL, devPriv, deviceID, bundleVersion, macPub := e2eeDeltaSetup(t)
	e.readIdleDur = 100 * time.Millisecond
	ws, writeOp, _ := e2eeAuthedConnForTest(t, wsURL, macPub, devPriv, deviceID, bundleVersion)
	// Keep reading so the client library answers pings with pongs.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	readErr := make(chan error, 1)
	go func() {
		for {
			_, _, err := ws.Read(ctx)
			if err != nil {
				readErr <- err
				return
			}
		}
	}()
	time.Sleep(550 * time.Millisecond)
	writeOp(map[string]any{"op": "list", "rid": "after-idle"})
	// The background reader consumed the reply ciphertext; verify
	// the socket is still usable by observing no read error and
	// that a second op write does not fail. (Decryption of the
	// reply is covered by the subscribe test's single-reader
	// flow; here liveness is the property under test.)
	select {
	case err := <-readErr:
		t.Fatalf("connection died during idle keepalive window: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
}

// Regression (delta D-N3/D-N6): rapid unsubscribe/resubscribe must
// not desync the Noise stream, and a superseded subscription must
// not keep streaming duplicate snapshots.
func TestE2EEWSSubscribeToggleNoDesyncNoDuplicates(t *testing.T) {
	_, env, sid, wsURL, devPriv, deviceID, bundleVersion, macPub := e2eeDeltaSetup(t)
	_, writeOp, readPlain := e2eeAuthedConnForTest(t, wsURL, macPub, devPriv, deviceID, bundleVersion)
	expectSnapshot := func(wantText string) {
		t.Helper()
		deadline := time.Now().Add(6 * time.Second)
		for {
			m := readPlain()
			if m["type"] == "snapshot" {
				text, _ := m["snapshot"].(map[string]any)["text"].(string)
				if wantText == "" || strings.Contains(text, wantText) {
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting snapshot containing %q (last frame %v)", wantText, m)
			}
		}
	}
	readResult := func() map[string]any {
		t.Helper()
		for {
			m := readPlain()
			if m["type"] == "result" {
				return m
			}
		}
	}
	writeOp(map[string]any{"op": "subscribe", "rid": "sub1", "sessionId": sid})
	if m := readResult(); m["ok"] != true {
		t.Fatalf("subscribe reply = %v", m)
	}
	if err := env.fake.PasteText(context.Background(), sid, "m1"); err != nil {
		t.Fatal(err)
	}
	expectSnapshot("m1")
	// Toggle rapidly, then mutate once: exactly one stream may
	// deliver the next snapshot.
	for i := 0; i < 3; i++ {
		writeOp(map[string]any{"op": "unsubscribe", "sessionId": sid})
		writeOp(map[string]any{"op": "subscribe", "rid": "subX", "sessionId": sid})
		if m := readResult(); m["ok"] != true {
			t.Fatalf("resubscribe reply = %v", m)
		}
	}
	if err := env.fake.PasteText(context.Background(), sid, "m2"); err != nil {
		t.Fatal(err)
	}
	expectSnapshot("m2")
	// Any duplicate snapshot within a short window is an orphaned
	// subscription still streaming (delta D-N6). The hub polls at
	// a fixed interval, so wait past two intervals via a list op
	// round-trip plus a grace sleep, checking for extra frames by
	// attempting a read with a short-lived context is not possible
	// on the shared ctx; instead send list and require the NEXT
	// frame to be the list result (no interleaved duplicate).
	writeOp(map[string]any{"op": "list", "rid": "after-toggle"})
	for {
		m := readPlain()
		if m["type"] == "snapshot" {
			t.Fatalf("duplicate snapshot after toggle (orphaned subscription): %v", m)
		}
		if m["type"] == "result" && m["rid"] == "after-toggle" {
			break
		}
	}
}

// Regression (delta D-N4): paste ops queued behind a blocked op
// must be skipped after the WebSocket disconnects, never executed
// against the live terminal.
func TestE2EEWSQueuedPasteSkippedAfterDisconnect(t *testing.T) {
	e, env, sid, wsURL, devPriv, deviceID, bundleVersion, macPub := e2eeDeltaSetup(t)
	env.fake.PasteEntered = make(chan struct{}, 1)
	env.fake.PasteRelease = make(chan struct{})
	ws, writeOp, _ := e2eeAuthedConnForTest(t, wsURL, macPub, devPriv, deviceID, bundleVersion)
	writeOp(map[string]any{"op": "paste", "rid": "p1", "sessionId": sid, "text": "first"})
	select {
	case <-env.fake.PasteEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("first paste never entered backend")
	}
	writeOp(map[string]any{"op": "paste", "rid": "p2", "sessionId": sid, "text": "second-canary"})
	// Give the server read loop time to queue p2 behind p1.
	time.Sleep(300 * time.Millisecond)
	_ = ws.Close(websocket.StatusNormalClosure, "gone")
	close(env.fake.PasteRelease)
	waitFor(t, 3*time.Second, func() bool {
		return len(e.authed) == 0
	}, "authed slot released after disconnect")
	// The worker must have drained/skipped the queue before the
	// slot released; give any straggler a grace window, then
	// assert the canary never reached the backend.
	time.Sleep(300 * time.Millisecond)
	for _, in := range env.fake.Inputs(sid) {
		if strings.Contains(in, "second-canary") {
			t.Fatalf("queued paste executed after disconnect: inputs=%q", env.fake.Inputs(sid))
		}
	}
}
