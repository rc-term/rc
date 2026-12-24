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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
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

// H07 (dashboard side): dashboard OFF is the revoking rc off;
// dashboard ON derives intent from a fresh fetch (stale snapshot
// with Exposed=true while actually OFF turns ON, not OFF) and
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
	if !strings.Contains(msg, "revoked") {
		t.Fatalf("dashboard OFF msg=%q, want revocation wording", msg)
	}
	if n := d.store.ActiveDeviceCount(); n != 0 {
		t.Fatalf("device survived dashboard OFF: %d active", n)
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
