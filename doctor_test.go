package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func doctorPaths(t *testing.T) Paths {
	t.Helper()
	dir := shortTempDir(t)
	return Paths{
		DataDir:     dir,
		Config:      filepath.Join(dir, "config.json"),
		State:       filepath.Join(dir, "state.json"),
		RunDir:      filepath.Join(dir, "run"),
		Socket:      filepath.Join(dir, "rc.sock"),
		MacIdentity: filepath.Join(dir, "mac-identity.key"),
		Log:         filepath.Join(dir, "daemon.log"),
		BinDir:      filepath.Join(dir, "bin"),
		Bin:         filepath.Join(dir, "bin", "rc"),
		Plist:       filepath.Join(dir, DefaultLabel+".plist"),
		Label:       DefaultLabel,
	}
}

func runDoctorBuffers(paths Paths) (int, string, string) {
	var out, errOut bytes.Buffer
	code := runDoctor(paths, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestDoctorBaselineAndProblems(t *testing.T) {
	paths := doctorPaths(t)
	cfg := DefaultConfig()
	if err := saveConfig(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(paths.State, defaultDeviceTTL)
	if err != nil {
		t.Fatal(err)
	}
	enrollCap, enrollSecret, _, _ := st.CreateEnrollment()
	_, _, err = st.ConsumeEnrollmentWithPubkey(enrollCap, enrollSecret, "doctor-device", "")
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ := runDoctorBuffers(paths)
	if code != 0 {
		t.Fatalf("baseline doctor code=%d\n%s", code, out)
	}
	for _, want := range []string{"OK   tmux", "OK   config", "OK   state", "WARN daemon"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor output missing %q:\n%s", want, out)
		}
	}

	// Open data directory is a failure.
	if err := os.Chmod(paths.DataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runDoctorBuffers(paths)
	if code == 0 || !strings.Contains(out, "FAIL data directory") || !strings.Contains(errOut, "problem") {
		t.Fatalf("open data dir doctor code=%d out=%s err=%s", code, out, errOut)
	}
	_ = os.Chmod(paths.DataDir, 0o700)

	// Open config permissions fail.
	_ = os.Chmod(paths.Config, 0o644)
	code, out, _ = runDoctorBuffers(paths)
	if code == 0 || !strings.Contains(out, "FAIL config") {
		t.Fatalf("open config doctor code=%d out=%s", code, out)
	}
	_ = os.Chmod(paths.Config, 0o600)

	// Unsafe socket permissions fail.
	ln, err := net.Listen("unix", paths.Socket)
	if err != nil {
		t.Fatal(err)
	}
	ul := ln.(*net.UnixListener)
	ul.SetUnlinkOnClose(false)
	_ = os.Chmod(paths.Socket, 0o666)
	code, out, _ = runDoctorBuffers(paths)
	if code == 0 || !strings.Contains(out, "FAIL socket") {
		t.Fatalf("unsafe socket doctor code=%d out=%s", code, out)
	}
	_ = ln.Close()
	_ = os.Remove(paths.Socket)

	// Bad launchd plist fails; missing binary warns.
	if runtimeIsDarwin() {
		if err := os.MkdirAll(filepath.Dir(paths.Plist), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.Plist, []byte("<not-xml"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, out, _ = runDoctorBuffers(paths)
		if code == 0 || !strings.Contains(out, "FAIL launchd") {
			t.Fatalf("bad plist doctor code=%d out=%s", code, out)
		}
		// Group-writable plist fails.
		if err := os.WriteFile(paths.Plist, []byte("<plist/>"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(paths.Plist, 0o664); err != nil {
			t.Fatal(err)
		}
		code, out, _ = runDoctorBuffers(paths)
		if code == 0 || !strings.Contains(out, "FAIL launchd") {
			t.Fatalf("writable plist doctor code=%d out=%s", code, out)
		}
		// Valid plist with missing binary warns.
		if err := os.Chmod(paths.Plist, 0o644); err != nil {
			t.Fatal(err)
		}
		code, out, _ = runDoctorBuffers(paths)
		if code != 0 || !strings.Contains(out, "WARN launchd") {
			t.Fatalf("plist missing bin doctor code=%d out=%s", code, out)
		}
		// Valid plist and binary is OK.
		if err := os.MkdirAll(filepath.Dir(paths.Bin), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(paths.Bin, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		code, out, _ = runDoctorBuffers(paths)
		if code != 0 || !strings.Contains(out, "OK   launchd") {
			t.Fatalf("valid plist doctor code=%d out=%s", code, out)
		}
	}
}

func runtimeIsDarwin() bool {
	return runtime.GOOS == "darwin"
}

func TestDoctorTLSValidation(t *testing.T) {
	paths := doctorPaths(t)
	cert := makeTestCert(t, []string{"rc.test"}, nil, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	cfg := DefaultConfig()
	cfg.TLSListen = "127.0.0.1:8788"
	cfg.TLSCert = cert.certPath
	cfg.TLSKey = cert.keyPath
	cfg.PublicURL = "https://rc.test"
	cfg.PublicHosts = []string{"rc.test"}
	if err := saveConfig(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runDoctorBuffers(paths)
	if code != 0 || !strings.Contains(out, "OK   tls") {
		t.Fatalf("valid TLS doctor code=%d out=%s", code, out)
	}
	if err := os.Chmod(cert.keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runDoctorBuffers(paths)
	if code == 0 || !strings.Contains(out, "FAIL tls") {
		t.Fatalf("overly open TLS key doctor code=%d out=%s", code, out)
	}
	_ = os.Chmod(cert.keyPath, 0o600)
}

func doctorWithDevices(t *testing.T, mutate func(*Config), legacy, withKey bool) Paths {
	t.Helper()
	paths := doctorPaths(t)
	cfg := DefaultConfig()
	if mutate != nil {
		mutate(&cfg)
	}
	if err := saveConfig(paths.Config, cfg); err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(paths.State, defaultDeviceTTL)
	if err != nil {
		t.Fatal(err)
	}
	if legacy {
		capability, secret, _, err := st.CreateEnrollment()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.ConsumeEnrollmentWithPubkey(capability, secret, "legacy-phone", ""); err != nil {
			t.Fatal(err)
		}
	}
	if withKey {
		_, pubkey := testDeviceKey(t)
		capability, secret, _, err := st.CreateEnrollment()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.ConsumeEnrollmentWithPubkey(capability, secret, "pop-phone", pubkey); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadOrCreateMacIdentity(paths.MacIdentity); err != nil {
		t.Fatal(err)
	}
	return paths
}

func TestDoctorPoPMatrix(t *testing.T) {
	// Default config (require_pop off) with a legacy cookie-only device:
	// doctor must surface the downgrade surface informationally.
	paths := doctorWithDevices(t, nil, true, false)
	code, out, _ := runDoctorBuffers(paths)
	if code != 0 || !strings.Contains(out, "cookie-only: a stolen cookie alone grants access") {
		t.Fatalf("legacy default doctor code=%d out=%s", code, out)
	}
	if !strings.Contains(out, "OK   mac identity") {
		t.Fatalf("doctor missing mac identity OK line:\n%s", out)
	}

	// require_pop on with a legacy device: locked-out wording.
	paths = doctorWithDevices(t, func(c *Config) { c.RequirePoP = true }, true, false)
	code, out, _ = runDoctorBuffers(paths)
	if code != 0 || !strings.Contains(out, "locked out until re-paired") {
		t.Fatalf("legacy require_pop doctor code=%d out=%s", code, out)
	}
	if !strings.Contains(out, "OK   proof-of-possession") {
		t.Fatalf("doctor missing require_pop OK line:\n%s", out)
	}

	// require_pop on behind a TLS-terminating reverse proxy: relay WARN,
	// and no contradictory plain OK line for proof-of-possession.
	paths = doctorWithDevices(t, func(c *Config) {
		c.RequirePoP = true
		c.ReverseProxy = true
		c.PublicURL = "https://rc.example.com"
		c.PublicHosts = []string{"rc.example.com"}
	}, false, true)
	code, out, _ = runDoctorBuffers(paths)
	if code != 0 || !strings.Contains(out, "WARN relay-confidentiality") {
		t.Fatalf("reverse_proxy+require_pop doctor code=%d out=%s", code, out)
	}
	if strings.Contains(out, "OK   proof-of-possession") {
		t.Fatalf("doctor prints contradictory OK proof-of-possession line:\n%s", out)
	}

	// Remote TLS without require_pop warns.
	{
		paths := doctorPaths(t)
		cert := makeTestCert(t, []string{"rc.test"}, nil, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
		cfg := DefaultConfig()
		cfg.TLSListen = "127.0.0.1:8788"
		cfg.TLSCert = cert.certPath
		cfg.TLSKey = cert.keyPath
		cfg.PublicURL = "https://rc.test"
		cfg.PublicHosts = []string{"rc.test"}
		if err := saveConfig(paths.Config, cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := loadOrCreateMacIdentity(paths.MacIdentity); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runDoctorBuffers(paths)
		if code != 0 || !strings.Contains(out, "remote TLS is configured but require_pop is off") {
			t.Fatalf("remote TLS no-pop doctor code=%d out=%s", code, out)
		}
	}

	// Expired legacy devices do not trigger the cookie-only warning.
	{
		paths := doctorPaths(t)
		cfg := DefaultConfig()
		if err := saveConfig(paths.Config, cfg); err != nil {
			t.Fatal(err)
		}
		st, err := NewStore(paths.State, defaultDeviceTTL)
		if err != nil {
			t.Fatal(err)
		}
		st.now = func() time.Time { return time.Now().Add(-11 * 24 * time.Hour) }
		capability, secret, _, err := st.CreateEnrollment()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.ConsumeEnrollmentWithPubkey(capability, secret, "expired-phone", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := loadOrCreateMacIdentity(paths.MacIdentity); err != nil {
			t.Fatal(err)
		}
		code, out, _ := runDoctorBuffers(paths)
		if code != 0 || strings.Contains(out, "cookie-only: a stolen cookie alone grants access") {
			t.Fatalf("expired legacy doctor code=%d out=%s", code, out)
		}
	}

	// Corrupt Mac identity (seed/public mismatch) is a FAIL.
	paths = doctorWithDevices(t, nil, false, false)
	bad := make([]byte, ed25519.PrivateKeySize)
	if _, err := rand.Read(bad); err != nil {
		t.Fatal(err)
	}
	bad[ed25519.SeedSize] ^= 0xff
	if err := os.WriteFile(paths.MacIdentity, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runDoctorBuffers(paths)
	if code == 0 || !strings.Contains(out, "FAIL mac identity") {
		t.Fatalf("corrupt identity doctor code=%d out=%s", code, out)
	}
}
