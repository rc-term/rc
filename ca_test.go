package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalCAInitIssueVerify(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, created, err := initLocalCA(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first init reported created=false")
	}
	fp1 := caFingerprint(ca.cert.Raw)
	if len(fp1) != 64 {
		t.Fatalf("fingerprint len=%d", len(fp1))
	}
	keyPath, certPath, profilePath := caPaths(dir)
	keyBytes1, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	// Second init must not regenerate anything.
	ca2, created2, err := initLocalCA(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if created2 || caFingerprint(ca2.cert.Raw) != fp1 {
		t.Fatal("second init regenerated the CA")
	}
	keyBytes2, _ := os.ReadFile(keyPath)
	if !bytes.Equal(keyBytes1, keyBytes2) {
		t.Fatal("second init rewrote the CA key")
	}
	// CA key must be 0600.
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ca key perms=%v err=%v want 0600", info.Mode().Perm(), err)
	}
	// Profile embeds the CA DER as a root payload.
	prof, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prof), "com.apple.security.root") ||
		!strings.Contains(string(prof), base64.StdEncoding.EncodeToString(ca.cert.Raw)) {
		t.Fatal("profile does not embed the CA certificate")
	}
	_ = certPath

	// Issue a DNS leaf and verify it chains to the CA.
	certOut := filepath.Join(dir, "tls-cert.pem")
	keyOut := filepath.Join(dir, "tls-key.pem")
	if _, err := issueLeaf(ca, "rc.example.com", certOut, keyOut); err != nil {
		t.Fatal(err)
	}
	if err := validateTLSPrivateKey(keyOut); err != nil {
		t.Fatalf("leaf key rejected by TLS key validation: %v", err)
	}
	pair, err := tls.LoadX509KeyPair(certOut, keyOut)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "rc.example.com", Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("leaf does not verify for rc.example.com: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "other.example.com", Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("leaf verified for a name it does not cover")
	}
	// IP-literal leaf gets an IP SAN.
	ipCert := filepath.Join(dir, "ip-cert.pem")
	ipKey := filepath.Join(dir, "ip-key.pem")
	if _, err := issueLeaf(ca, "203.0.113.7", ipCert, ipKey); err != nil {
		t.Fatal(err)
	}
	ipPair, err := tls.LoadX509KeyPair(ipCert, ipKey)
	if err != nil {
		t.Fatal(err)
	}
	ipLeaf, err := x509.ParseCertificate(ipPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(ipLeaf.IPAddresses) != 1 || !ipLeaf.IPAddresses[0].Equal(net.ParseIP("203.0.113.7")) {
		t.Fatalf("ip leaf SANs=%v", ipLeaf.IPAddresses)
	}
	// The leaf pair must satisfy rc's TLS loader end to end.
	cfg := DefaultConfig()
	cfg.TLSListen = "127.0.0.1:8788"
	cfg.TLSCert = certOut
	cfg.TLSKey = keyOut
	cfg.PublicURL = "https://rc.example.com:8443"
	cfg.PublicHosts = []string{"rc.example.com"}
	if _, err := loadTLS(cfg, nil); err != nil {
		t.Fatalf("loadTLS with rc-ca leaf: %v", err)
	}
	// A corrupted CA key fails closed on load.
	dir2 := t.TempDir()
	k2, c2, _ := caPaths(dir2)
	if err := os.WriteFile(k2, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	kb := certPEMBytes(t, certPath)
	if err := os.WriteFile(c2, kb, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLocalCA(dir2); err == nil {
		t.Fatal("corrupt CA key accepted")
	}
}

func TestLocalCANameConstraints(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, created, err := initLocalCA(dir, "rc.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("constrained init reported created=false")
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	verify := func(host string) error {
		certOut := filepath.Join(dir, "leaf.pem")
		keyOut := filepath.Join(dir, "leaf-key.pem")
		if _, err := issueLeaf(ca, host, certOut, keyOut); err != nil {
			return err // issuance refusal counts as rejection
		}
		pair, err := tls.LoadX509KeyPair(certOut, keyOut)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		_, err = leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err
	}
	if err := verify("rc.example.com"); err != nil {
		t.Fatalf("constrained host leaf rejected: %v", err)
	}
	if err := verify("evil.example.com"); err == nil {
		t.Fatal("leaf outside name constraints verified")
	}
	// Documented Go PermittedDNSDomains semantics: subdomains of
	// the constrained host verify; IP SANs never do.
	if err := verify("sub.rc.example.com"); err != nil {
		t.Fatalf("subdomain leaf rejected: %v", err)
	}
	if err := verify("203.0.113.7"); err == nil {
		t.Fatal("IP leaf verified under DNS-constrained CA")
	}
}

func TestLocalCAIPConstraints(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, _, err := initLocalCA(dir, "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	verify := func(host string) error {
		t.Helper()
		certOut := filepath.Join(dir, "leaf.pem")
		keyOut := filepath.Join(dir, "leaf-key.pem")
		if _, err := issueLeaf(ca, host, certOut, keyOut); err != nil {
			return err // issuance refusal counts as rejection
		}
		pair, err := tls.LoadX509KeyPair(certOut, keyOut)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		_, err = leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		return err
	}
	if err := verify("203.0.113.7"); err != nil {
		t.Fatalf("constrained IP leaf rejected: %v", err)
	}
	if err := verify("203.0.113.8"); err == nil {
		t.Fatal("other-IP leaf verified under IP-constrained CA")
	}
	if err := verify("rc.example.com"); err == nil {
		t.Fatal("DNS leaf verified under IP-constrained CA")
	}
}

func certPEMBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCmdCA(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := Paths{DataDir: dataDir}
	var outBuf, errBuf bytes.Buffer
	if code := cmdCA(paths, []string{"issue", "rc.example.com"}, &outBuf, &errBuf); code != 1 {
		t.Fatalf("issue before init code=%d want 1", code)
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := cmdCA(paths, []string{"init", "rc.example.com"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("init code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "ca fingerprint") {
		t.Fatalf("init output=%q", outBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := cmdCA(paths, []string{"issue", "rc.example.com"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("issue code=%d err=%q", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(paths.DataDir, "tls-cert.pem")); err != nil {
		t.Fatalf("leaf cert not written: %v", err)
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := cmdCA(paths, []string{"bogus"}, &outBuf, &errBuf); code != 2 {
		t.Fatalf("bogus subcommand code=%d want 2", code)
	}
	// Sanity: profile file parses as PEM-free plist text with the root type.
	prof, err := os.ReadFile(filepath.Join(paths.DataDir, rcCAProfile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(prof)
	if block != nil {
		t.Fatal("profile unexpectedly contains a PEM block")
	}
}

func TestLocalCAKeyAndInitGuards(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, created, err := initLocalCA(dir, "rc.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first init reported created=false")
	}
	keyPath, certPath, _ := caPaths(dir)
	// Loose CA key permissions must be rejected on load.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLocalCA(dir); err == nil {
		t.Fatal("CA key with 0644 permissions loaded")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLocalCA(dir); err != nil {
		t.Fatalf("CA key with 0600 rejected: %v", err)
	}
	// Re-init with the same constraint is fine; a different one
	// must fail loudly instead of being silently ignored.
	if _, created, err := initLocalCA(dir, "rc.example.com"); err != nil || created {
		t.Fatalf("re-init same constraint: created=%v err=%v", created, err)
	}
	if _, _, err := initLocalCA(dir, "other.example.com"); err == nil {
		t.Fatal("re-init with mismatched constraint accepted")
	}
	// A cert without its key must never be overwritten.
	dir2 := t.TempDir()
	if err := os.Chmod(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	_, certPath2, _ := caPaths(dir2)
	if err := os.WriteFile(certPath2, certPEMBytes(t, certPath), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := initLocalCA(dir2, ""); err == nil {
		t.Fatal("init with orphan cert accepted")
	}
	// issueLeaf self-verifies: a leaf outside the CA constraints
	// is refused before anything is written to disk.
	certOut := filepath.Join(dir, "bad-leaf.pem")
	keyOut := filepath.Join(dir, "bad-leaf-key.pem")
	if _, err := issueLeaf(ca, "203.0.113.7", certOut, keyOut); err == nil {
		t.Fatal("IP leaf issued under DNS-constrained CA")
	}
	for _, p := range []string{certOut, keyOut} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("refused leaf wrote %s (stat err=%v)", p, err)
		}
	}
}

func TestCmdCARequiresHostnameConstraintByDefault(t *testing.T) {
	mkPaths := func() Paths {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return Paths{DataDir: dir}
	}
	var outBuf, errBuf bytes.Buffer
	paths := mkPaths()
	if code := cmdCA(paths, []string{"init"}, &outBuf, &errBuf); code != 2 {
		t.Fatalf("bare init code=%d want 2 (err=%q)", code, errBuf.String())
	}
	outBuf.Reset()
	errBuf.Reset()
	if code := cmdCA(paths, []string{"init", "rc.example.com"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("init with hostname code=%d err=%q", code, errBuf.String())
	}
	prof, err := os.ReadFile(filepath.Join(paths.DataDir, "rc-ca.mobileconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prof), "single hostname") || strings.Contains(string(prof), "UNCONSTRAINED") {
		t.Fatalf("constrained profile description wrong:\n%s", prof)
	}
	// Explicit opt-in path warns loudly and labels the profile.
	paths2 := mkPaths()
	outBuf.Reset()
	errBuf.Reset()
	if code := cmdCA(paths2, []string{"init", "--unconstrained"}, &outBuf, &errBuf); code != 0 {
		t.Fatalf("unconstrained init code=%d err=%q", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "UNCONSTRAINED") {
		t.Fatalf("unconstrained init missing warning: %q", errBuf.String())
	}
	prof2, err := os.ReadFile(filepath.Join(paths2.DataDir, "rc-ca.mobileconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prof2), "WARNING: trusts an UNCONSTRAINED") {
		t.Fatalf("unconstrained profile description wrong:\n%s", prof2)
	}
	// Hostname and --unconstrained together are contradictory.
	paths3 := mkPaths()
	if code := cmdCA(paths3, []string{"init", "rc.example.com", "--unconstrained"}, &outBuf, &errBuf); code != 2 {
		t.Fatalf("host+unconstrained code=%d want 2", code)
	}
}
