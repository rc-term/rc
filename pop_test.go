package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testDeviceKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, base64.RawURLEncoding.EncodeToString(der)
}

func TestChallengePerDeviceCap(t *testing.T) {
	ws := &WebServer{popChallenges: make(map[string]popChallengeEntry)}
	for i := 0; i < popMaxChallengesPerDevice; i++ {
		if _, _, err := ws.issuePoPChallenge("dev-a"); err != nil {
			t.Fatalf("issue %d for dev-a: %v", i, err)
		}
	}
	if _, _, err := ws.issuePoPChallenge("dev-a"); err == nil {
		t.Fatal("dev-a exceeded per-device challenge cap")
	}
	if _, _, err := ws.issuePoPChallenge("dev-b"); err != nil {
		t.Fatalf("dev-b blocked by dev-a cap: %v", err)
	}
}

func TestPairJSAlgMatchesGo(t *testing.T) {
	raw, err := os.ReadFile("web/pair.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), deviceKeyAlg) {
		t.Fatalf("pair.js does not carry the Go key algorithm %q", deviceKeyAlg)
	}
	if !strings.Contains(string(raw), "rc-enroll-v1") {
		t.Fatal("pair.js missing enroll domain")
	}
}

func TestLastSeenRecordedOnlyAfterPoP(t *testing.T) {
	e := newFakeTestEnv(t)
	priv, pub := testDeviceKey(t)
	f := newWebFixture(t, e, nil, func(c *Config) { c.RequirePoP = true })
	capability, secret, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	dev, token, err := f.store.ConsumeEnrollmentWithPubkey(capability, secret, "Activity Phone", pub)
	if err != nil {
		t.Fatal(err)
	}
	f.token = token
	base := time.Now()
	f.store.now = func() time.Time { return base.Add(10 * time.Minute) }
	lastSeen := func() time.Time {
		f.store.mu.Lock()
		defer f.store.mu.Unlock()
		for _, d := range f.store.state.Devices {
			if d.ID == dev.ID {
				return d.LastSeenAt
			}
		}
		return time.Time{}
	}
	// Cookie-only bootstrap paths must not fabricate activity.
	if status, _, _ := f.get("/api/challenge", nil); status != http.StatusOK {
		t.Fatalf("challenge status=%d", status)
	}
	if status, _, _ := f.get("/", nil); status != http.StatusOK {
		t.Fatalf("static status=%d", status)
	}
	if got := lastSeen(); !got.Equal(dev.LastSeenAt) {
		t.Fatalf("cookie-only paths recorded activity: lastSeen=%v want %v", got, dev.LastSeenAt)
	}
	// A PoP-verified API call records activity at the (advanced) clock.
	headers := signPoP(t, f, priv, dev.ID, cookieHeader(token), http.MethodGet, "/api/sessions", "")
	if status, _, _ := f.get("/api/sessions", headers); status != http.StatusOK {
		t.Fatalf("signed sessions status=%d", status)
	}
	if got := lastSeen(); !got.Equal(base.Add(10 * time.Minute)) {
		t.Fatalf("PoP-verified call lastSeen=%v, want %v", got, base.Add(10*time.Minute))
	}
}

func TestPoPRejectsMismatchedProtoVersionAndAlg(t *testing.T) {
	e := newFakeTestEnv(t)
	priv, pub := testDeviceKey(t)
	f := newWebFixture(t, e, nil, func(c *Config) { c.RequirePoP = true })
	// Replace the fixture's keyless device with a keyed one.
	capability, secret, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	dev, token, err := f.store.ConsumeEnrollmentWithPubkey(capability, secret, "Versioned Phone", pub)
	if err != nil {
		t.Fatal(err)
	}
	if dev.ProtoVersion != currentProtoVersion || dev.KeyAlg != deviceKeyAlg {
		t.Fatalf("enrolled device proto=%d alg=%q, want %d/%q", dev.ProtoVersion, dev.KeyAlg, currentProtoVersion, deviceKeyAlg)
	}
	f.token = token
	headers := signPoP(t, f, priv, dev.ID, cookieHeader(token), http.MethodGet, "/api/sessions", "")
	if status, _, _ := f.get("/api/sessions", headers); status != http.StatusOK {
		t.Fatalf("valid v1 PoP = %d, want 200", status)
	}
	// A device record bound to a future protocol version or unknown
	// algorithm must fail closed even with an otherwise valid signature.
	f.store.mu.Lock()
	for i := range f.store.state.Devices {
		if f.store.state.Devices[i].ID == dev.ID {
			f.store.state.Devices[i].ProtoVersion = currentProtoVersion + 1
		}
	}
	f.store.mu.Unlock()
	headers = signPoP(t, f, priv, dev.ID, cookieHeader(token), http.MethodGet, "/api/sessions", "")
	if status, _, _ := f.get("/api/sessions", headers); status != http.StatusUnauthorized {
		t.Fatalf("future-proto PoP = %d, want 401", status)
	}
	f.store.mu.Lock()
	for i := range f.store.state.Devices {
		if f.store.state.Devices[i].ID == dev.ID {
			f.store.state.Devices[i].ProtoVersion = currentProtoVersion
			f.store.state.Devices[i].KeyAlg = "ecdsa-p384-spki"
		}
	}
	f.store.mu.Unlock()
	headers = signPoP(t, f, priv, dev.ID, cookieHeader(token), http.MethodGet, "/api/sessions", "")
	if status, _, _ := f.get("/api/sessions", headers); status != http.StatusUnauthorized {
		t.Fatalf("unknown-alg PoP = %d, want 401", status)
	}
}

func signPoP(t *testing.T, f *webFixture, priv *ecdsa.PrivateKey, deviceID, cookie, method, path, body string) map[string]string {
	t.Helper()
	status, _, chalBody := f.get("/api/challenge", map[string]string{"Cookie": cookie})
	if status != 200 {
		t.Fatalf("challenge status=%d body=%s", status, chalBody)
	}
	var chal struct {
		Nonce string `json:"nonce"`
		Boot  string `json:"boot"`
	}
	if err := json.Unmarshal(chalBody, &chal); err != nil {
		t.Fatal(err)
	}
	bodyHash := sha256.Sum256([]byte(body))
	canonical := popDomain + "\n" + method + "\n" + path + "\n" + hex.EncodeToString(bodyHash[:]) + "\n" + deviceID + "\n" + chal.Nonce + "\n" + chal.Boot
	digest := sha256.Sum256([]byte(canonical))
	rNum, sNum, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	rNum.FillBytes(sig[:32])
	sNum.FillBytes(sig[32:])
	return map[string]string{
		popNonceHeader: chal.Nonce,
		popBootHeader:  chal.Boot,
		popSigHeader:   base64.RawURLEncoding.EncodeToString(sig),
		"Cookie":       cookie,
	}
}

func enrollWithPubkey(t *testing.T, f *webFixture, pubkey string) (int, http.Header, string) {
	t.Helper()
	capability, code, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	body := mustJSON(t, map[string]string{"code": code, "name": "PoP Phone", "pubkey": pubkey})
	status, hdr, _ := f.post("/enroll/"+capability, body, map[string]string{"NoCookie": "1"})
	return status, hdr, capability
}

func cookieFromHdr(t *testing.T, hdr http.Header) string {
	t.Helper()
	for _, c := range hdr.Values("Set-Cookie") {
		if strings.HasPrefix(c, sessionCookieName+"=") {
			return strings.SplitN(c, ";", 2)[0]
		}
	}
	t.Fatalf("no session cookie in %v", hdr.Values("Set-Cookie"))
	return ""
}

func TestPoPEnrollmentBindsKeyAndSignsResponse(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	_, macPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.web.macIdentity = macPriv

	// Malformed pubkey: generic 404 and the enrollment is not consumed.
	capability, code, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	bad := mustJSON(t, map[string]string{"code": code, "name": "Bad", "pubkey": "!!!not-base64!!!"})
	if status, _, _ := f.post("/enroll/"+capability, bad, map[string]string{"NoCookie": "1"}); status != 404 {
		t.Fatalf("bad pubkey enroll status=%d want 404", status)
	}

	// Wrong-algorithm (P-384) and padded-base64 pubkeys: also generic 404
	// without consuming the enrollment.
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der384, err := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, badPub := range []string{
		base64.RawURLEncoding.EncodeToString(der384),
		base64.StdEncoding.EncodeToString(der384), // padded/wrong alphabet
	} {
		badBody := mustJSON(t, map[string]string{"code": code, "name": "Bad", "pubkey": badPub})
		if status, _, _ := f.post("/enroll/"+capability, badBody, map[string]string{"NoCookie": "1"}); status != 404 {
			t.Fatalf("wrong-algorithm pubkey enroll status=%d want 404", status)
		}
	}

	priv, pubkey := testDeviceKey(t)
	_ = priv
	good := mustJSON(t, map[string]string{"code": code, "name": "PoP Phone", "pubkey": pubkey})
	status, hdr, _ := f.post("/enroll/"+capability, good, map[string]string{"NoCookie": "1"})
	if status != 200 {
		t.Fatalf("enroll after bad-pubkey attempt status=%d want 200 (not consumed)", status)
	}
	deviceID := hdr.Get("X-RC-Device-Id")
	if deviceID == "" {
		t.Fatal("missing X-RC-Device-Id header")
	}
	sigB64u := hdr.Get("X-RC-Enroll-Sig")
	if sigB64u == "" {
		t.Fatal("missing X-RC-Enroll-Sig header")
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64u)
	if err != nil {
		t.Fatal(err)
	}
	devices := f.store.ListDevices()
	if len(devices) != 2 {
		t.Fatalf("devices=%d want 2 (fixture legacy + PoP)", len(devices))
	}
	var enrolled Device
	for _, d := range f.store.state.Devices {
		if d.ID == deviceID {
			enrolled = d
		}
	}
	if enrolled.PublicKey != pubkey {
		t.Fatalf("stored pubkey mismatch")
	}
	msg := enrollSignatureMessage(enrolled.ID, enrolled.PublicKey, enrolled.ExpiresAt.Unix(), capability)
	if !ed25519.Verify(macPriv.Public().(ed25519.PublicKey), msg, sig) {
		t.Fatal("enrollment signature does not verify against Mac identity")
	}
}

func TestPoPRequiredWhenDeviceKeyBound(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	priv, pubkey := testDeviceKey(t)
	status, hdr, _ := enrollWithPubkey(t, f, pubkey)
	if status != 200 {
		t.Fatalf("enroll status=%d", status)
	}
	cookie := cookieFromHdr(t, hdr)
	deviceID := hdr.Get("X-RC-Device-Id")

	// Cookie alone must fail (stolen-cookie replay), signed must pass.
	if st, _, _ := f.get("/api/sessions", map[string]string{"Cookie": cookie}); st != 401 {
		t.Fatalf("cookie-only status=%d want 401", st)
	}
	hdrs := signPoP(t, f, priv, deviceID, cookie, http.MethodGet, "/api/sessions", "")
	if st, _, _ := f.get("/api/sessions", hdrs); st != 200 {
		t.Fatalf("signed status=%d want 200", st)
	}
	// Replay of the same proof fails (single-use nonce).
	if st, _, _ := f.get("/api/sessions", hdrs); st != 401 {
		t.Fatalf("replayed proof status=%d want 401", st)
	}
	// Signature from a different device key fails.
	otherPriv, _ := testDeviceKey(t)
	hdrs2 := signPoP(t, f, otherPriv, deviceID, cookie, http.MethodGet, "/api/sessions", "")
	if st, _, _ := f.get("/api/sessions", hdrs2); st != 401 {
		t.Fatalf("wrong-key proof status=%d want 401", st)
	}
	// Legacy fixture device (no pubkey) still works cookie-only when
	// require_pop is off.
	if st, _, _ := f.get("/api/sessions", map[string]string{"Cookie": cookieHeader(f.token)}); st != 200 {
		t.Fatalf("legacy cookie-only status=%d want 200", st)
	}
}

func TestPoPRequireModeRejectsPubkeylessDevices(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, func(c *Config) { c.RequirePoP = true })

	// Enrollment without pubkey: generic 404, not consumed — same link then
	// enrolls successfully with a key.
	capability, code, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	noKey := mustJSON(t, map[string]string{"code": code, "name": "NoKey"})
	if status, _, body := f.post("/enroll/"+capability, noKey, map[string]string{"NoCookie": "1"}); status != 404 || string(body) != "Not Found\n" {
		t.Fatalf("pubkey-less enroll status=%d body=%q want generic 404", status, body)
	}
	_, pubkey := testDeviceKey(t)
	withKey := mustJSON(t, map[string]string{"code": code, "name": "PoP Phone", "pubkey": pubkey})
	if status, _, _ := f.post("/enroll/"+capability, withKey, map[string]string{"NoCookie": "1"}); status != 200 {
		t.Fatalf("enroll with key after pubkey-less attempt status=%d want 200", status)
	}
	// The fixture's legacy pubkey-less device is locked out entirely.
	if st, _, _ := f.get("/api/sessions", map[string]string{"Cookie": cookieHeader(f.token)}); st != 401 {
		t.Fatalf("legacy device list status=%d want 401 under require_pop", st)
	}
	if st, _, _ := f.get("/api/challenge", map[string]string{"Cookie": cookieHeader(f.token)}); st != 401 {
		t.Fatalf("legacy device challenge status=%d want 401 under require_pop", st)
	}
}

func TestPoPChallengeStoreSemantics(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	nonce, _, err := f.web.issuePoPChallenge("dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if f.web.consumePoPChallenge(nonce, "dev-other") {
		t.Fatal("challenge consumed by wrong device")
	}
	// Wrong-device presentation consumed it (single-use on any attempt).
	if f.web.consumePoPChallenge(nonce, "dev-1") {
		t.Fatal("challenge reusable after consumption attempt")
	}
	nonce2, _, err := f.web.issuePoPChallenge("dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if !f.web.consumePoPChallenge(nonce2, "dev-1") {
		t.Fatal("valid challenge rejected")
	}
	// A fresh server (daemon restart) knows no prior nonces and has a new
	// boot nonce.
	f2 := newWebFixture(t, e, nil, nil)
	if f2.web.consumePoPChallenge(nonce2, "dev-1") {
		t.Fatal("pre-restart challenge accepted after restart")
	}
	if string(f2.web.popBoot) == string(f.web.popBoot) {
		t.Fatal("boot nonce identical across restarts")
	}
}

func TestMacIdentityLoadOrCreate(t *testing.T) {
	dir := shortTempDir(t)
	path := filepath.Join(dir, "mac-identity.key")
	priv1, err := loadOrCreateMacIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("identity file mode=%o want 600", fi.Mode().Perm())
	}
	priv2, err := loadOrCreateMacIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(priv1) != string(priv2) {
		t.Fatal("identity changed across loads")
	}
	fp := macFingerprint(macPublicKeyB64u(priv1))
	if len(fp) != 19 || !strings.Contains(fp, "-") {
		t.Fatalf("fingerprint=%q malformed", fp)
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateMacIdentity(path); err == nil {
		t.Fatal("corrupt identity file accepted")
	}
	// Right length but seed/public halves inconsistent: also corrupt.
	bad := make([]byte, ed25519.PrivateKeySize)
	if _, err := rand.Read(bad); err != nil {
		t.Fatal(err)
	}
	bad[ed25519.SeedSize] ^= 0xff // guarantee public-half mismatch
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateMacIdentity(path); err == nil {
		t.Fatal("identity with mismatched seed/public halves accepted")
	}
}

func TestPoPTamperRejected(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	priv, pubkey := testDeviceKey(t)
	status, hdr, _ := enrollWithPubkey(t, f, pubkey)
	if status != 200 {
		t.Fatalf("enroll status=%d", status)
	}
	cookie := cookieFromHdr(t, hdr)
	deviceID := hdr.Get("X-RC-Device-Id")

	// Control: correctly signed request passes.
	hdrs := signPoP(t, f, priv, deviceID, cookie, http.MethodGet, "/api/sessions", "")
	if st, _, _ := f.get("/api/sessions", hdrs); st != 200 {
		t.Fatalf("control signed status=%d want 200", st)
	}
	// Body tamper: proof minted for bodyA presented with bodyB.
	bodyA := `{"text":"a"}`
	bodyB := `{"text":"b"}`
	hdrsBody := signPoP(t, f, priv, deviceID, cookie, http.MethodPost, "/api/sessions/nope/paste", bodyA)
	if st, _, _ := f.post("/api/sessions/nope/paste", bodyB, hdrsBody); st != 401 {
		t.Fatalf("body-tampered proof status=%d want 401", st)
	}
	// Method tamper (canonical): proof minted as GET presented as POST.
	hdrsMethod := signPoP(t, f, priv, deviceID, cookie, http.MethodGet, "/api/sessions/nope/paste", bodyB)
	if st, _, _ := f.post("/api/sessions/nope/paste", bodyB, hdrsMethod); st != 401 {
		t.Fatalf("method-tampered proof status=%d want 401", st)
	}
	// Path tamper: proof minted for /api/sessions presented elsewhere.
	hdrsPath := signPoP(t, f, priv, deviceID, cookie, http.MethodGet, "/api/sessions", "")
	if st, _, _ := f.get("/api/sessions/nope", hdrsPath); st != 401 {
		t.Fatalf("path-tampered proof status=%d want 401", st)
	}
	// Query tamper: proof minted without a query presented with one.
	hdrsQuery := signPoP(t, f, priv, deviceID, cookie, http.MethodGet, "/api/sessions", "")
	if st, _, _ := f.get("/api/sessions?probe=1", hdrsQuery); st != 401 {
		t.Fatalf("query-tampered proof status=%d want 401", st)
	}
	// Query signed exactly as requested passes.
	hdrsQueryOK := signPoP(t, f, priv, deviceID, cookie, http.MethodGet, "/api/sessions?probe=1", "")
	if st, _, _ := f.get("/api/sessions?probe=1", hdrsQueryOK); st != 200 {
		t.Fatalf("query-signed status=%d want 200", st)
	}
}

func TestPoPChallengeRateLimitIsPerDevice(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	_, attackerPub := testDeviceKey(t)
	_, victimPub := testDeviceKey(t)
	status, ahdr, _ := enrollWithPubkey(t, f, attackerPub)
	if status != 200 {
		t.Fatalf("attacker enroll status=%d", status)
	}
	attackerCookie := cookieFromHdr(t, ahdr)
	status, vhdr, _ := enrollWithPubkey(t, f, victimPub)
	if status != 200 {
		t.Fatalf("victim enroll status=%d", status)
	}
	victimCookie := cookieFromHdr(t, vhdr)

	// Attacker floods its own challenge bucket until limited: the
	// per-device pool cap (503) fires well before the rate bucket.
	sawLimit := false
	for i := 0; i < popRateLimit+20; i++ {
		st, _, _ := f.get("/api/challenge", map[string]string{"Cookie": attackerCookie})
		if st == http.StatusTooManyRequests || st == http.StatusServiceUnavailable {
			sawLimit = true
			break
		}
		if st != http.StatusOK {
			t.Fatalf("attacker challenge #%d status=%d want 200/429/503", i, st)
		}
	}
	if !sawLimit {
		t.Fatal("attacker challenge flood never hit the per-device limit")
	}
	// Victim (different device) is unaffected.
	if st, _, _ := f.get("/api/challenge", map[string]string{"Cookie": victimCookie}); st != 200 {
		t.Fatalf("victim challenge after attacker flood status=%d want 200", st)
	}
}

// The browser fetches percent-encoded URLs (tmux session IDs like "$123"
// travel as %24123) but signs the decoded canonical path. Proofs minted
// over the decoded form must verify against encoded requests — and must
// not verify against a different encoded ID.
func TestPoPEncodedPathAccepted(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	priv, pubkey := testDeviceKey(t)
	status, hdr, _ := enrollWithPubkey(t, f, pubkey)
	if status != 200 {
		t.Fatalf("enroll status=%d", status)
	}
	cookie := cookieFromHdr(t, hdr)
	deviceID := hdr.Get("X-RC-Device-Id")

	body := `{"text":"hi"}`
	hdrs := signPoP(t, f, priv, deviceID, cookie, http.MethodPost, "/api/sessions/$123/paste", body)
	if st, _, _ := f.post("/api/sessions/%24123/paste", body, hdrs); st == 401 {
		t.Fatalf("encoded paste signed with decoded canonical path: got 401, want pass-through (handler status)")
	}
	hdrsSnap := signPoP(t, f, priv, deviceID, cookie, http.MethodGet, "/api/sessions/$123/snapshot", "")
	if st, _, _ := f.get("/api/sessions/%24123/snapshot", hdrsSnap); st == 401 {
		t.Fatalf("encoded snapshot signed with decoded canonical path: got 401, want pass-through")
	}
	// Control: proof for $123 presented at %24124 must still fail.
	hdrsBad := signPoP(t, f, priv, deviceID, cookie, http.MethodPost, "/api/sessions/$123/paste", body)
	if st, _, _ := f.post("/api/sessions/%24124/paste", body, hdrsBad); st != 401 {
		t.Fatalf("proof replayed at different encoded ID status=%d want 401", st)
	}
}

func TestPoPOversizedBodyReturns413(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	priv, pubkey := testDeviceKey(t)
	status, hdr, _ := enrollWithPubkey(t, f, pubkey)
	if status != 200 {
		t.Fatalf("enroll status=%d", status)
	}
	cookie := cookieFromHdr(t, hdr)
	deviceID := hdr.Get("X-RC-Device-Id")
	body := `{"text":"` + strings.Repeat("x", maxRequestBody) + `"}`
	hdrs := signPoP(t, f, priv, deviceID, cookie, http.MethodPost, "/api/sessions/$123/paste", body)
	if st, _, _ := f.post("/api/sessions/%24123/paste", body, hdrs); st != 413 {
		t.Fatalf("oversized signed POST status=%d want 413", st)
	}
}

func TestPoPEnrollmentRejectsNonCanonicalPubkey(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	_, pubkey := testDeviceKey(t)
	capability, code, _, err := f.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	variants := []string{
		pubkey[:20] + "\n" + pubkey[20:], // Go decoder ignores \n; must reject
		pubkey[:20] + "\r" + pubkey[20:],
		pubkey + "=", // padding is non-canonical for raw base64url
	}
	for _, badPub := range variants {
		badBody := mustJSON(t, map[string]string{"code": code, "name": "Bad", "pubkey": badPub})
		if status, _, _ := f.post("/enroll/"+capability, badBody, map[string]string{"NoCookie": "1"}); status != 404 {
			t.Fatalf("non-canonical pubkey enroll status=%d want 404", status)
		}
	}
	good := mustJSON(t, map[string]string{"code": code, "name": "PoP Phone", "pubkey": pubkey})
	if status, _, _ := f.post("/enroll/"+capability, good, map[string]string{"NoCookie": "1"}); status != 200 {
		t.Fatalf("enroll after non-canonical attempts status=%d want 200 (not consumed)", status)
	}
}

// One device flooding /api/challenge far beyond the global API budget
// must not starve other devices: challenge issuance is exempt from the
// shared global limiter (its per-device limiter still applies).
func TestPoPChallengeExemptFromGlobalAPILimiter(t *testing.T) {
	e := newFakeTestEnv(t)
	f := newWebFixture(t, e, nil, nil)
	_, attackerPub := testDeviceKey(t)
	_, victimPub := testDeviceKey(t)
	status, ahdr, _ := enrollWithPubkey(t, f, attackerPub)
	if status != 200 {
		t.Fatalf("attacker enroll status=%d", status)
	}
	attackerCookie := cookieFromHdr(t, ahdr)
	status, vhdr, _ := enrollWithPubkey(t, f, victimPub)
	if status != 200 {
		t.Fatalf("victim enroll status=%d", status)
	}
	victimCookie := cookieFromHdr(t, vhdr)
	for i := 0; i < apiRateLimit+50; i++ {
		f.get("/api/challenge", map[string]string{"Cookie": attackerCookie})
	}
	if st, _, _ := f.get("/api/challenge", map[string]string{"Cookie": victimCookie}); st != 200 {
		t.Fatalf("victim challenge after global-budget flood status=%d want 200", st)
	}
}

func TestMacIdentityFailClosed(t *testing.T) {
	path := filepath.Join(shortTempDir(t), "mac-identity.key")
	if _, err := loadOrCreateMacIdentity(path); err != nil {
		t.Fatal(err)
	}
	// Loose permissions: fail closed, do not silently chmod.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateMacIdentity(path); err == nil {
		t.Fatal("loose-permission identity file accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateMacIdentity(path); err != nil {
		t.Fatalf("restored 0600 identity rejected: %v", err)
	}
	// Symlink: rejected even when the target is valid.
	link := path + "-link"
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := loadOrCreateMacIdentity(link); err == nil {
		t.Fatal("identity via symlink accepted")
	}
}
