package main

// Regression tests for the Astra Phase-2 security-semantics
// findings: H07 (dashboard/CLI permission parity), H08 (exposure
// expiry on open connections), H09 (unshare linearization), H10
// (verifier/relay origin separation), M06 (policy-generation
// mixing), M08 (atomic enrollment replacement), M09 (idempotent
// enrollment retry), M23 (cancellable tunnel startup).

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testP256SPKI(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(der)
}

func remoteTestConfig(t *testing.T, port int) Config {
	t.Helper()
	cfg := testDaemonConfig(port)
	cfg.E2EEListen = fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	cfg.VerifierURL = "https://verifier.example.com"
	cfg.PublicURL = fmt.Sprintf("https://rc.test:%d", port)
	cfg.PublicHosts = []string{"rc.test"}
	cfg.RequirePoP = true
	cfg.MaxDevices = 1
	return cfg
}

// H10: verifier origin must differ from the relay origin under
// normalization (case, trailing dot, default port, path).
func TestValidateConfigRejectsVerifierRelaySameOrigin(t *testing.T) {
	base := func(verifier, public string) Config {
		cfg := DefaultConfig()
		cfg.E2EEListen = "127.0.0.1:9999"
		cfg.VerifierURL = verifier
		cfg.PublicURL = public
		cfg.RequirePoP = true
		cfg.MaxDevices = 1
		return cfg
	}
	reject := []struct{ verifier, public string }{
		{"https://rc.example.com/rc", "https://rc.example.com"},
		{"https://rc.example.com:443/rc", "https://rc.example.com"},
		{"https://RC.Example.COM.", "https://rc.example.com"},
		{"https://rc.example.com", "https://rc.example.com:443"},
	}
	for _, tc := range reject {
		if err := ValidateConfig(base(tc.verifier, tc.public)); err == nil {
			t.Errorf("verifier %q vs public %q accepted, want same-origin rejection", tc.verifier, tc.public)
		}
	}
	accept := []struct{ verifier, public string }{
		{"https://rc-term.github.io/rc", "https://rc.example.com"},
		{"https://verify.example.com", "https://rc.example.com"},
		{"https://rc.example.com:8443/v", "https://rc.example.com"},
	}
	for _, tc := range accept {
		if err := ValidateConfig(base(tc.verifier, tc.public)); err != nil {
			t.Errorf("verifier %q vs public %q rejected: %v", tc.verifier, tc.public, err)
		}
	}
}

// H07 (server side): the read-only policy is retained across OFF;
// a bare enable restores it, an explicit read_only=false wins.
func TestExposeReadOnlyPolicyRetainedAcrossOff(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	cfg := remoteTestConfig(t, freeTCPPort(t))
	d := startTestDaemon(t, e, paths, cfg)
	_ = d
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	status := func() AdminStatus {
		var st AdminStatus
		if err := admin.do(http.MethodGet, "/admin/status", nil, &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	expose := func(body map[string]any) {
		t.Helper()
		if err := admin.do(http.MethodPost, "/admin/expose", body, nil); err != nil {
			t.Fatalf("expose %v: %v", body, err)
		}
	}
	expose(map[string]any{"enabled": true, "read_only": true})
	if st := status(); !st.Exposed || !st.ReadOnly {
		t.Fatalf("read-only on: exposed=%v readOnly=%v", st.Exposed, st.ReadOnly)
	}
	// exposure off (not the revoking rc off): policy retained.
	expose(map[string]any{"enabled": false})
	if st := status(); st.Exposed || st.ReadOnly || !st.ExposeReadOnly {
		t.Fatalf("after off: exposed=%v readOnly=%v exposeReadOnly=%v, want off + retained policy", st.Exposed, st.ReadOnly, st.ExposeReadOnly)
	}
	// Bare enable (dashboard O shape: no read_only field) must
	// restore read-only, never silently become writable.
	expose(map[string]any{"enabled": true})
	if st := status(); !st.Exposed || !st.ReadOnly {
		t.Fatalf("bare re-enable: exposed=%v readOnly=%v, want retained read-only", st.Exposed, st.ReadOnly)
	}
	// Explicit false (CLI rc on) wins.
	expose(map[string]any{"enabled": true, "read_only": false})
	if st := status(); !st.Exposed || st.ReadOnly {
		t.Fatalf("explicit writable: exposed=%v readOnly=%v", st.Exposed, st.ReadOnly)
	}
	// Retention also survives the revoking emergency off.
	expose(map[string]any{"enabled": true, "read_only": true})
	var off AdminOffResponse
	if err := admin.do(http.MethodPost, "/admin/off", struct{}{}, &off); err != nil {
		t.Fatal(err)
	}
	if st := status(); st.Exposed || !st.ExposeReadOnly {
		t.Fatalf("after rc off: exposed=%v exposeReadOnly=%v, want off + retained", st.Exposed, st.ExposeReadOnly)
	}
	expose(map[string]any{"enabled": true})
	if st := status(); !st.ReadOnly {
		t.Fatal("enable after emergency off silently became writable")
	}
}

// H07 (dashboard side): dashboard OFF is the suspending rc off
// (identical CLI semantics: gate+tunnel close, pending
// enrollments cancelled, device+read-only retained); dashboard
// ON derives intent from a fresh fetch (stale snapshot with
// Exposed=true while actually OFF turns ON, not OFF) and
// restores the retained read-only policy.
func TestDashboardToggleMatchesCLIAndRetainsReadOnly(t *testing.T) {
	e := newFakeTestEnv(t)
	paths := testDaemonPaths(t)
	cfg := remoteTestConfig(t, freeTCPPort(t))
	d := startTestDaemon(t, e, paths, cfg)
	admin, err := newAdminClient(paths)
	if err != nil {
		t.Fatal(err)
	}
	// Enroll the single device and leave a pending enrollment.
	capability, secret, _, err := d.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.store.ConsumeEnrollmentWithPubkey(capability, secret, "iPhone", testP256SPKI(t)); err != nil {
		t.Fatal(err)
	}
	pendingCap, _, _, err := d.store.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	// Turn ON read-only explicitly (CLI shape).
	if err := admin.do(http.MethodPost, "/admin/expose", map[string]any{"enabled": true, "read_only": true}, nil); err != nil {
		t.Fatal(err)
	}
	dash := &dashboard{paths: paths, out: &bytes.Buffer{}}
	st := AdminStatus{Exposed: true}
	msg := dash.toggleRemote(st, true)
	if !strings.Contains(msg, "suspended") {
		t.Fatalf("dashboard OFF msg=%q, want suspended wording", msg)
	}
	if n := d.store.ActiveDeviceCount(); n != 1 {
		t.Fatalf("device after dashboard OFF: %d active, want retained 1", n)
	}
	if d.store.ValidEnrollment(pendingCap) {
		t.Fatal("pending enrollment survived dashboard OFF")
	}
	// Stale snapshot claims Exposed=true; actual state is OFF.
	// Fresh fetch must win and turn ON (read-only retained).
	msg = dash.toggleRemote(st, true)
	if !strings.Contains(msg, "remote ON") || !strings.Contains(msg, "read-only") {
		t.Fatalf("dashboard ON from stale snapshot msg=%q", msg)
	}
	var live AdminStatus
	if err := admin.do(http.MethodGet, "/admin/status", nil, &live); err != nil {
		t.Fatal(err)
	}
	if !live.Exposed || !live.ReadOnly {
		t.Fatalf("after dashboard ON: exposed=%v readOnly=%v", live.Exposed, live.ReadOnly)
	}
}

// H08: reauth fails on an open connection whose exposure window
// is dead (wall deadline passed / gate off), even with a live
// device enrollment.
func TestE2EEReauthRequiresLiveExposure(t *testing.T) {
	dir := shortTempDir(t)
	st, err := NewStore(filepath.Join(dir, "state.json"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	capability, secret, _, err := st.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	dev, _, err := st.ConsumeEnrollmentWithPubkey(capability, secret, "iPhone", "")
	if err != nil {
		t.Fatal(err)
	}
	var live atomic.Bool
	web := &WebServer{store: st, exposureHook: func() bool { return live.Load() }}
	conn := &e2eeConn{e: &E2EEServer{web: web}, deviceID: dev.ID}
	live.Store(true)
	if _, ok := conn.reauth(); !ok {
		t.Fatal("reauth rejected with live exposure + live device")
	}
	live.Store(false)
	if _, ok := conn.reauth(); ok {
		t.Fatal("reauth accepted past exposure deadline (H08)")
	}
}

// M06: a write job admitted under generation N is stale after
// any exposure transition.
func TestE2EEJobGenerationBinding(t *testing.T) {
	var gen atomic.Uint64
	gen.Store(3)
	web := &WebServer{exposureGenHook: func() uint64 { return gen.Load() }}
	conn := &e2eeConn{e: &E2EEServer{web: web}}
	if conn.jobGenStale(3) {
		t.Fatal("job stale within its own generation")
	}
	gen.Store(4)
	if !conn.jobGenStale(3) {
		t.Fatal("job admitted at gen 3 not stale at gen 4 (M06)")
	}
	if conn.jobGenStale(4) {
		t.Fatal("job stale at its admission generation")
	}
}

// H09 store core: unshare invalidates the old generation;
// re-share mints a new one that the old authorization cannot use.
func TestShareGenerationLifecycle(t *testing.T) {
	dir := shortTempDir(t)
	st, err := NewStore(filepath.Join(dir, "state.json"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	meta := backendSession{
		ID: "aaaaaaaaaaaaaaaaaaaaaaaa", Name: "work", Command: "sleep",
		Created: 1, KeeperPID: os.Getpid(), KeeperStarted: 4242,
	}
	if _, _, err := st.AddShare(meta); err != nil {
		t.Fatal(err)
	}
	gen1, ok := st.MatchShareGen(meta)
	if !ok {
		t.Fatal("share not matched after AddShare")
	}
	if !st.ShareGenLive(meta.ID, gen1) {
		t.Fatal("fresh share generation not live")
	}
	if _, err := st.RemoveShare(meta.ID); err != nil {
		t.Fatal(err)
	}
	if st.ShareGenLive(meta.ID, gen1) {
		t.Fatal("pre-unshare generation still live after RemoveShare (H09)")
	}
	if _, ok := st.MatchShareGen(meta); ok {
		t.Fatal("removed share still matches")
	}
	if _, _, err := st.AddShare(meta); err != nil {
		t.Fatal(err)
	}
	gen2, ok := st.MatchShareGen(meta)
	if !ok || gen2 == gen1 {
		t.Fatalf("re-share generation = %d (prev %d, ok=%v), want fresh", gen2, gen1, ok)
	}
	if st.ShareGenLive(meta.ID, gen1) || !st.ShareGenLive(meta.ID, gen2) {
		t.Fatal("old generation validates against re-shared session (H09)")
	}
}

// M08: replacement enrollment creation is atomic — the previous
// pending link dies in the same lock hold that mints its successor.
func TestCreateReplacementEnrollmentAtomic(t *testing.T) {
	dir := shortTempDir(t)
	st, err := NewStore(filepath.Join(dir, "state.json"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	st.SetMaxDevices(1)
	oldCap, _, _, err := st.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	newCap, newSecret, _, err := st.CreateReplacementEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if st.ValidEnrollment(oldCap) {
		t.Fatal("pre-replacement enrollment still valid (M08)")
	}
	if !st.ValidEnrollment(newCap) {
		t.Fatal("replacement enrollment not valid")
	}
	if _, _, err := st.ConsumeEnrollmentWithPubkey(oldCap, "whatever", "x", ""); err == nil {
		t.Fatal("old enrollment redeemed after replacement")
	}
	if _, _, err := st.ConsumeEnrollmentWithPubkey(newCap, newSecret, "iPhone", ""); err != nil {
		t.Fatalf("replacement enrollment consume: %v", err)
	}
}

// M09 server side: DeviceByPubkey recovers the same device for
// an enrollment retry (hello/ready loss), and stops resolving
// after revocation.
func TestDeviceByPubkeyRetryRecovery(t *testing.T) {
	dir := shortTempDir(t)
	st, err := NewStore(filepath.Join(dir, "state.json"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	spki := testP256SPKI(t)
	capability, secret, _, err := st.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	dev, _, err := st.ConsumeEnrollmentWithPubkey(capability, secret, "iPhone", spki)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := st.DeviceByPubkey(spki)
	if !ok || got.ID != dev.ID {
		t.Fatalf("DeviceByPubkey = %v,%v want %s", got.ID, ok, dev.ID)
	}
	if _, ok := st.DeviceByPubkey(testP256SPKI(t)); ok {
		t.Fatal("foreign pubkey resolved to a device")
	}
	if _, err := st.Revoke(dev.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.DeviceByPubkey(spki); ok {
		t.Fatal("revoked device still resolves by pubkey")
	}
}

// Closure H08 (delta2): flight-3 enrollment is bound to the
// exposure generation at entry. A generation turnover before
// consume must fail without spending the capability; a turnover
// after consume must revoke the just-created device.
func TestFlight3EnrollGenerationBinding(t *testing.T) {
	// makeFlight builds a signed flight3Enroll and an E2EEServer
	// whose generation hook always returns genNow and whose live
	// hook returns live. entryGen is passed separately, modeling
	// admission-time capture (closure H08 delta3).
	makeFlight := func(t *testing.T, st *Store, genNow uint64, live bool, withGenHook bool) (*E2EEServer, []byte, string, string) {
		t.Helper()
		devicePriv, spki := e2eeTestDeviceKey(t)
		spkiRaw, err := base64.RawURLEncoding.DecodeString(spki)
		if err != nil {
			t.Fatal(err)
		}
		spkiHash := sha256.Sum256(spkiRaw)
		hFinal := sha256.Sum256([]byte("transcript-h08"))
		capability, secret, _, err := st.CreateEnrollment()
		if err != nil {
			t.Fatal(err)
		}
		r, s_, err := ecdsa.Sign(rand.Reader, devicePriv, e2eeEnrollSigDigest(hFinal[:], 2, capability, spkiHash))
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s_.FillBytes(sig[32:])
		f := flight3Enroll{Enroll: true, Capability: capability, Secret: secret, DeviceName: "phone", SPKI: spki, BundleVersion: 2, Sig: base64.RawURLEncoding.EncodeToString(sig)}
		plain, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		web := &WebServer{
			store:        st,
			limiter:      newRateLimiter(1024),
			logger:       log.New(io.Discard, "", 0),
			exposureHook: func() bool { return live },
		}
		if withGenHook {
			web.exposureGenHook = func() uint64 { return genNow }
		}
		return &E2EEServer{web: web}, plain, capability, spki
	}
	newStore := func(t *testing.T) *Store {
		t.Helper()
		st, err := NewStore(filepath.Join(shortTempDir(t), "state.json"), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		st.SetMaxDevices(1)
		return st
	}
	hFinal := sha256.Sum256([]byte("transcript-h08"))
	// Torn entry / turnover before commit: admission gen 1, hook
	// now reports 2. Rejected, capability NOT consumed, no device.
	st := newStore(t)
	e, plain, capab, _ := makeFlight(t, st, 2, true, true)
	if _, ok := e.authenticateFlight3(plain, hFinal[:], 1); ok {
		t.Fatal("enrollment committed across generation turnover (H08)")
	}
	if st.ActiveDeviceCount() != 0 {
		t.Fatal("device persisted despite turnover (H08)")
	}
	if !st.ValidEnrollment(capab) {
		t.Fatal("capability consumed by gate-refused enrollment (H08 delta3)")
	}
	// Wall-clock expiry with unchanged generation: hook live=false.
	st2 := newStore(t)
	e2, plain2, capab2, _ := makeFlight(t, st2, 1, false, true)
	if _, ok := e2.authenticateFlight3(plain2, hFinal[:], 1); ok {
		t.Fatal("enrollment committed into expired window (H08 delta3)")
	}
	if !st2.ValidEnrollment(capab2) {
		t.Fatal("capability consumed by expired-window enrollment")
	}
	// Gate present but no generation hook: fail closed.
	st3 := newStore(t)
	e3, plain3, _, _ := makeFlight(t, st3, 0, true, false)
	if _, ok := e3.authenticateFlight3(plain3, hFinal[:], 0); ok {
		t.Fatal("enrollment allowed with live hook but no gen hook (H08 delta3)")
	}
	// Stable generation + live: enrollment succeeds.
	st4 := newStore(t)
	e4, plain4, _, spki4 := makeFlight(t, st4, 1, true, true)
	if _, ok := e4.authenticateFlight3(plain4, hFinal[:], 1); !ok {
		t.Fatal("enrollment rejected under stable generation")
	}
	if st4.ActiveDeviceCount() != 1 {
		t.Fatal("stable-generation enrollment did not persist device")
	}
	// Recovery path respects the window too: same key, gen moved.
	e5, plain5, _, _ := makeFlight(t, st4, 2, true, true)
	_ = spki4
	// plain5 is a DIFFERENT keypair; rebuild recovery with the
	// enrolled key is covered by DeviceByPubkey+windowOK ordering
	// in code; here assert a fresh key still cannot commit across
	// turnover on the same store (cap already spent is fine).
	if _, ok := e5.authenticateFlight3(plain5, hFinal[:], 1); ok {
		t.Fatal("enrollment committed across turnover on recovery store (H08)")
	}
	if st4.ActiveDeviceCount() != 1 {
		t.Fatal("device count changed by refused enrollment")
	}
}

// Closure M23 regression: cancel lands BEFORE waitTunnelReady
// captures its channel (the capture race). The cancel bumps the
// generation, so the waiter must abort promptly on its first
// iteration instead of selecting on a nil channel until timeout
// or false-succeeding at the 1s probe.
func TestWaitTunnelReadyCancelBeforeCapture(t *testing.T) {
	d := &Daemon{exposeGen: 5, exposeCancel: make(chan struct{})}
	mt := &managedTunnel{done: make(chan struct{})}
	// OFF arrives before the waiter starts: cancel closes the
	// channel, nils it, and bumps the generation to 6.
	if ok, after := d.cancelExposureStartup(0); !ok || after != 6 {
		t.Fatalf("cancel = (%v,%d), want (true,6)", ok, after)
	}
	start := time.Now()
	err := d.waitTunnelReady(mt, 5)
	if err == nil {
		t.Fatal("waitTunnelReady false-succeeded for a cancelled generation")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("waitTunnelReady took %v to observe pre-capture cancel, want prompt abort", time.Since(start))
	}
}

// M23 mechanism: startup cancellation closes only the current
// generation's channel; a stale generation cannot cancel a
// newer startup.
func TestCancelExposureStartupGenerationGuard(t *testing.T) {
	ch := make(chan struct{})
	d := &Daemon{exposeGen: 7, exposeCancel: ch}
	d.cancelExposureStartup(3)
	select {
	case <-ch:
		t.Fatal("stale generation cancelled a newer startup")
	default:
	}
	d.cancelExposureStartup(7)
	select {
	case <-ch:
	default:
		t.Fatal("current generation cancel did not close the channel")
	}
	// Unconditional cancel (off/emergency) with no channel set is safe.
	d2 := &Daemon{}
	d2.cancelExposureStartup(0)
}

// L02: read-only config loading (doctor/verify path) never
// creates a missing file and never rewrites an existing one.
func TestLoadConfigReadOnlyNeverWrites(t *testing.T) {
	dir := shortTempDir(t)
	missing := filepath.Join(dir, "config.json")
	if _, exists, err := loadConfigReadOnly(missing); err != nil || exists {
		t.Fatalf("missing: exists=%v err=%v", exists, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("loadConfigReadOnly created the config file")
	}
	body := []byte("{\"listen\":\"127.0.0.1:9999\",\"public_url\":\"http://127.0.0.1:9999\"}\n")
	if err := os.WriteFile(missing, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := loadConfigReadOnly(missing); err != nil || !exists {
		t.Fatalf("existing: exists=%v err=%v", exists, err)
	}
	after, _ := os.ReadFile(missing)
	if string(after) != string(body) {
		t.Fatalf("config rewritten by read-only load: %q", after)
	}
}

// M07: a tracked input item whose waiter times out via conn
// death is cancelled, and the writer skips cancelled items
// (reporting false) instead of executing them late.
func TestAwaitInputWriteCancelSemantics(t *testing.T) {
	c := &kconn{done: make(chan struct{})}
	close(c.done)
	item := &inputItem{data: []byte("x"), done: make(chan bool, 1)}
	if awaitInputWrite(c, item) {
		t.Fatal("await reported success on dead conn")
	}
	if !item.cancelled.Load() {
		t.Fatal("item not cancelled after conn death")
	}
	k := &keeper{
		inputQueue: make(chan *inputItem, 4),
		inputDone:  make(chan struct{}),
	}
	go k.inputWriter()
	defer close(k.inputDone)
	cancelled := &inputItem{data: []byte("late"), done: make(chan bool, 1)}
	cancelled.cancelled.Store(true)
	k.inputQueue <- cancelled
	select {
	case ok := <-cancelled.done:
		if ok {
			t.Fatal("cancelled item reported write success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("writer never resolved cancelled item")
	}
}

// M10: changed app bytes advance the published version
// atomically with the digest; identical bytes are stable.
func TestBundleVersionAdvancesOnContentChange(t *testing.T) {
	dir := shortTempDir(t)
	st, err := NewStore(filepath.Join(dir, "state.json"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, macPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := func(app string) *bundlePublisher {
		return &bundlePublisher{macPriv: macPriv, store: st, app: []byte(app)}
	}
	v, err := pub("APP-V1").ensurePublished()
	if err != nil || v != 1 {
		t.Fatalf("first ensure = %d, %v", v, err)
	}
	if v, _ := pub("APP-V1").ensurePublished(); v != 1 {
		t.Fatalf("same bytes re-ensured at version %d, want stable 1", v)
	}
	v, err = pub("APP-V2-CHANGED").ensurePublished()
	if err != nil || v != 2 {
		t.Fatalf("changed bytes ensure = %d, %v, want version 2", v, err)
	}
	cur, min := st.BundleVersions()
	if cur != 2 || min != 2 {
		t.Fatalf("versions cur=%d min=%d after content change, want 2/2 (fresh floor rises)", cur, min)
	}
	man, err := pub("APP-V2-CHANGED").manifestJSON()
	if err != nil {
		t.Fatal(err)
	}
	var m bundleManifest
	if err := json.Unmarshal(man, &m); err != nil {
		t.Fatal(err)
	}
	if m.Version != 2 || m.SHA256 != pub("APP-V2-CHANGED").appSHA256Hex() {
		t.Fatalf("manifest = %+v, want v2 with new digest", m)
	}
}

// M16: bytes inside a bracketed paste never dispatch dashboard
// commands — a pasted 'o' cannot toggle, a pasted 'y' cannot
// confirm a revoke, and a pasted CR cannot submit the prompt.
func TestDashboardPasteNeverDispatches(t *testing.T) {
	st := AdminStatus{Sessions: []AdminSessionStatus{{ID: "id-one", Name: "one"}}}
	d := &dashboard{paths: Paths{}}
	act, _, _ := d.handleKeys([]byte("\x1b[200~o\x1b[201~"), st, false)
	if act != dashNone {
		t.Fatalf("paste dispatched action %v", act)
	}
	if d.pasting {
		t.Fatal("paste end marker did not clear pasting state")
	}
	// Confirm mode: pasted 'y' is inert; the revoke stays armed
	// until a REAL keypress answers it.
	d.mode = dashConfirmRevoke
	d.pendingRevokeID = "dev-1"
	if _, _, _ = d.handleKeys([]byte("\x1b[200~y\x1b[201~"), st, false); d.mode != dashConfirmRevoke {
		t.Fatal("pasted y answered the revoke confirmation")
	}
	// Prompt mode: pasted text lands in the prompt, pasted CR
	// does not submit.
	d.mode = dashPromptNew
	d.prompt = d.prompt[:0]
	act, _, _ = d.handleKeys([]byte("\x1b[200~claude\r\n\x1b[201~"), st, false)
	if act != dashNone {
		t.Fatalf("pasted CR submitted the prompt (%v)", act)
	}
	if string(d.prompt) != "claude" {
		t.Fatalf("prompt = %q, want pasted text only", d.prompt)
	}
}

// Closure M16: ESC+byte INSIDE a bracketed paste is payload.
// It must neither cancel modes nor clear pasting — otherwise
// the following pasted 'o' would dispatch toggleRemote.
func TestDashboardPasteEscIsPayload(t *testing.T) {
	st := AdminStatus{Sessions: []AdminSessionStatus{{ID: "id-one", Name: "one"}}}
	d := &dashboard{paths: Paths{}}
	act, _, _ := d.handleKeys([]byte("\x1b[200~\x1b\x6fo\x1b[201~"), st, false)
	if act != dashNone {
		t.Fatalf("pasted ESC+o dispatched action %v", act)
	}
	if d.pasting {
		t.Fatal("paste end marker did not clear pasting state")
	}
	// ESC inside the paste must not cancel an armed confirm.
	d.mode = dashConfirmRevoke
	d.pendingRevokeID = "dev-1"
	act, _, _ = d.handleKeys([]byte("\x1b[200~\x1by\x1b[201~"), st, false)
	if act != dashNone {
		t.Fatalf("pasted ESC+y dispatched action %v", act)
	}
	if d.mode != dashConfirmRevoke || d.pendingRevokeID != "dev-1" {
		t.Fatal("pasted ESC disarmed the revoke confirmation")
	}
}

// M17: prompt splitting honors quotes and rejects unclosed ones.
func TestSplitPromptArgs(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"claude", []string{"claude"}},
		{"python train.py --epochs 3", []string{"python", "train.py", "--epochs", "3"}},
		{`"/opt/my app/run" --name "a b"`, []string{"/opt/my app/run", "--name", "a b"}},
		{`echo 'single quoted' x\ y`, []string{"echo", "single quoted", "x y"}},
		{`say "a \"b\" c"`, []string{"say", `a "b" c`}},
	}
	for _, tc := range cases {
		got, err := splitPromptArgs(tc.in)
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%q = %v, want %v", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{`"unclosed`, `'unclosed`} {
		if _, err := splitPromptArgs(bad); err == nil {
			t.Errorf("%q accepted, want unclosed-quote error", bad)
		}
	}
}

// M22: CLI display fields are inert — controls, ESC sequences
// and bidi overrides never survive sanitize-before-truncate.
func TestTruncateDisplaySanitizes(t *testing.T) {
	in := "evil\x1b[31mRED\x1b[0m\nline2\u202egnu\u2066x"
	out := truncateDisplay(in, 48)
	for _, r := range out {
		if r < 0x20 || r == 0x7f || (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
			t.Fatalf("control/bidi rune %U survived truncation: %q", r, out)
		}
	}
	if strings.Contains(out, "RED") != true {
		t.Fatalf("visible text lost: %q", out)
	}
}

// H13 helper: live-vs-saved listener config comparison.
func TestLiveConfigDiffers(t *testing.T) {
	saved := Config{E2EEListen: "127.0.0.1:8787", VerifierURL: "https://v.example", PublicURL: "https://rc.example", TunnelMode: "managed", Listen: "127.0.0.1:8788", RequirePoP: true}
	same := AdminStatus{E2EEListen: saved.E2EEListen, VerifierURL: saved.VerifierURL, PublicURL: saved.PublicURL, TunnelMode: saved.TunnelMode, Listen: saved.Listen, RequirePoP: true}
	if liveConfigDiffers(same, saved) {
		t.Fatal("identical live config reported as differing")
	}
	stale := same
	stale.E2EEListen = ""
	if !liveConfigDiffers(stale, saved) {
		t.Fatal("daemon without e2ee_listen not detected as differing (the H13 trap)")
	}
}

// M05: helper diagnostics are sanitized and bounded.
func TestSanitizeHelperDiag(t *testing.T) {
	in := strings.Repeat("x", 5000) + "\nok line\n\x1b[31mRED\x1b[0m tail"
	out := sanitizeHelperDiag(in)
	if strings.ContainsRune(out, 0x1b) {
		t.Fatalf("ESC survived helper diag sanitize: %q", out[:80])
	}
	if len(out) > 600 {
		t.Fatalf("helper diag len=%d > 600", len(out))
	}
	if !strings.Contains(out, "RED") {
		t.Fatalf("visible helper text lost: %q", out)
	}
}
