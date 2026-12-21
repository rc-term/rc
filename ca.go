package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Local private CA for single-hostname TLS when no public ACME path
// is in play (first home test, DuckDNS hostnames, CGNAT port sets).
// The CA key never leaves this Mac. The phone trusts the CA only
// after the owner installs the generated profile and enables full
// trust in iOS Settings. Stdlib x509 only — no ACME implementation
// here; for publicly trusted certificates run lego/certbot DNS-01
// externally and let rc's hot reload pick the pair up.

const (
	rcCAKeyFile  = "rc-ca.key"
	rcCACertFile = "rc-ca.pem"
	rcCAProfile  = "rc-ca.mobileconfig"
	rcCAValidity = 10 * 365 * 24 * time.Hour
	// 397d from issuance (NotBefore is backdated 1h) stays inside
	// the 398-day baseline Apple documents for issued certificates.
	rcLeafValidity = 397 * 24 * time.Hour
)

type localCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func caPaths(dataDir string) (keyPath, certPath, profilePath string) {
	return filepath.Join(dataDir, rcCAKeyFile),
		filepath.Join(dataDir, rcCACertFile),
		filepath.Join(dataDir, rcCAProfile)
}

func caSubjectKeyID(pub *ecdsa.PublicKey) []byte {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	sum := sha1.Sum(spki)
	return sum[:]
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func loadLocalCA(dataDir string) (*localCA, error) {
	keyPath, certPath, _ := caPaths(dataDir)
	if err := validateTLSPrivateKey(keyPath); err != nil {
		return nil, fmt.Errorf("rc CA key: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return nil, errors.New("rc CA key is not an EC private key")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse rc CA key: %w", err)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	block, _ = pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("rc CA cert is not a certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse rc CA cert: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("rc CA cert is not a CA certificate")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("rc CA key does not match rc CA cert")
	}
	return &localCA{key: key, cert: cert}, nil
}

// caConstraintsMatch reports whether cert carries exactly the
// name constraints initLocalCA would create for host: one DNS
// name (plus Go subdomain semantics) with all IP ranges excluded,
// or one IP prefix with DNS pinned to .invalid.
func caConstraintsMatch(cert *x509.Certificate, host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		var prefix *net.IPNet
		if ip4 := ip.To4(); ip4 != nil {
			prefix = &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}
		} else {
			prefix = &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}
		}
		if len(cert.PermittedIPRanges) != 1 {
			return false
		}
		got := cert.PermittedIPRanges[0]
		if !got.IP.Equal(prefix.IP) || got.Mask.String() != prefix.Mask.String() {
			return false
		}
		for _, d := range cert.PermittedDNSDomains {
			if d == ".invalid" {
				return true
			}
		}
		return false
	}
	hasDNS := false
	for _, d := range cert.PermittedDNSDomains {
		if d == host {
			hasDNS = true
		}
	}
	if !hasDNS {
		return false
	}
	hasV4, hasV6 := false, false
	for _, n := range cert.ExcludedIPRanges {
		ones, bits := n.Mask.Size()
		if ones != 0 {
			continue
		}
		if bits == 32 {
			hasV4 = true
		} else if bits == 128 {
			hasV6 = true
		}
	}
	return hasV4 && hasV6
}

// initLocalCA creates the CA key/cert/profile on first use. If a CA
// already exists it is loaded and reported, never overwritten:
// regenerating would silently invalidate the phone's trust. When
// constrainHost is non-empty the new CA carries critical name
// constraints for that single host, so a leaked CA key cannot
// mint trusted certificates for any other name on the phone. A
// constrainHost that does not match an existing CA is an error,
// never silently ignored.
func initLocalCA(dataDir, constrainHost string) (ca *localCA, created bool, err error) {
	keyPath, certPath, profilePath := caPaths(dataDir)
	if _, err := os.Stat(keyPath); err == nil {
		ca, err := loadLocalCA(dataDir)
		if err != nil {
			return nil, false, err
		}
		if constrainHost != "" {
			host, herr := normalizeHostname(constrainHost)
			if herr != nil {
				return nil, false, fmt.Errorf("invalid constraint hostname: %w", herr)
			}
			if !caConstraintsMatch(ca.cert, host) {
				return nil, false, fmt.Errorf("existing rc CA is not constrained for %s; refusing to silently ignore the constraint (remove %s and %s to recreate the CA)", host, certPath, keyPath)
			}
		}
		if _, serr := os.Stat(profilePath); serr != nil {
			if werr := writeFileAtomic(profilePath, caProfile(ca.cert), 0o644); werr != nil {
				return nil, false, werr
			}
		}
		return ca, false, nil
	}
	if _, err := os.Stat(certPath); err == nil {
		return nil, false, fmt.Errorf("rc CA cert exists at %s without its key at %s; refusing to overwrite (restore the key, or remove both files to recreate the CA)", certPath, keyPath)
	}
	if err := ensurePrivateDir(dataDir); err != nil {
		return nil, false, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, false, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"rc local CA"},
			CommonName:   "rc local CA",
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(rcCAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          caSubjectKeyID(&key.PublicKey),
	}
	if constrainHost != "" {
		host, herr := normalizeHostname(constrainHost)
		if herr != nil {
			return nil, false, fmt.Errorf("invalid constraint hostname: %w", herr)
		}
		if ip := net.ParseIP(host); ip != nil {
			// IP-constrained CA: permit only this address. DNS
			// names are pinned to a never-resolving .invalid
			// domain so real DNS SANs cannot verify under it.
			var prefix *net.IPNet
			if ip4 := ip.To4(); ip4 != nil {
				prefix = &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)}
			} else {
				prefix = &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}
			}
			tmpl.PermittedIPRanges = []*net.IPNet{prefix}
			tmpl.PermittedDNSDomainsCritical = true
			tmpl.PermittedDNSDomains = []string{".invalid"}
		} else {
			// DNS-constrained CA: the host and its subdomains (Go
			// PermittedDNSDomains semantics), and no IP SAN at all.
			tmpl.PermittedDNSDomainsCritical = true
			tmpl.PermittedDNSDomains = []string{host}
			tmpl.ExcludedIPRanges = []*net.IPNet{
				{IP: net.ParseIP("0.0.0.0"), Mask: net.CIDRMask(0, 32)},
				{IP: net.ParseIP("::"), Mask: net.CIDRMask(0, 128)},
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, false, fmt.Errorf("create rc CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, false, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, false, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, false, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return nil, false, err
	}
	if err := writeFileAtomic(profilePath, caProfile(cert), 0o644); err != nil {
		return nil, false, err
	}
	return &localCA{key: key, cert: cert}, true, nil
}

// caPermitsHost reports whether cert's name constraints allow host
// (DNS). An unconstrained cert (no permitted domains/ranges) permits
// everything.
func caPermitsHost(cert *x509.Certificate, host string) bool {
	if len(cert.PermittedDNSDomains) == 0 && len(cert.PermittedIPRanges) == 0 {
		return true
	}
	for _, d := range cert.PermittedDNSDomains {
		if d == host {
			return true
		}
	}
	return false
}

// ensureCAForHosts loads (or creates) the rc CA guaranteeing its
// constraints permit every DNS host in hosts. An existing
// DNS-constrained CA is reissued under the SAME key with the union
// of old and new permitted names (trust anchor key unchanged; the
// regenerated profile should be reinstalled on the phone). An
// IP-constrained CA is never silently converted — that is an
// explicit operator decision. created reports any anchor change.
func ensureCAForHosts(dataDir string, hosts []string) (*localCA, bool, error) {
	keyPath, certPath, profilePath := caPaths(dataDir)
	var want []string
	seen := make(map[string]bool)
	for _, h := range hosts {
		hn, err := normalizeHostname(h)
		if err != nil {
			return nil, false, fmt.Errorf("invalid CA host %q: %w", h, err)
		}
		if !seen[hn] {
			seen[hn] = true
			want = append(want, hn)
		}
	}
	if len(want) == 0 {
		return nil, false, errors.New("ensureCAForHosts: no hosts")
	}
	if _, err := os.Stat(keyPath); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, err
		}
		ca, created, err := initLocalCA(dataDir, want[0])
		if err != nil || len(want) == 1 {
			return ca, created, err
		}
		// Fall through to the expansion path with the fresh CA.
		return expandCAConstraints(ca, certPath, profilePath, want)
	}
	ca, err := loadLocalCA(dataDir)
	if err != nil {
		return nil, false, err
	}
	missing := false
	for _, h := range want {
		if !caPermitsHost(ca.cert, h) {
			missing = true
			break
		}
	}
	if !missing {
		if _, serr := os.Stat(profilePath); serr != nil {
			if werr := writeFileAtomic(profilePath, caProfile(ca.cert), 0o644); werr != nil {
				return nil, false, werr
			}
		}
		return ca, false, nil
	}
	return expandCAConstraints(ca, certPath, profilePath, want)
}

func expandCAConstraints(ca *localCA, certPath, profilePath string, want []string) (*localCA, bool, error) {
	old := ca.cert
	if len(old.PermittedIPRanges) > 0 {
		return nil, false, fmt.Errorf("existing rc CA is IP-constrained; refusing to convert it to DNS names (remove the CA key/cert in %s to recreate it for %s)", filepath.Dir(certPath), strings.Join(want, ", "))
	}
	domains := append([]string{}, old.PermittedDNSDomains...)
	have := make(map[string]bool, len(domains))
	for _, d := range domains {
		have[d] = true
	}
	for _, h := range want {
		if !have[h] {
			domains = append(domains, h)
		}
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, false, err
	}
	notAfter := old.NotAfter
	if time.Until(notAfter) < 24*time.Hour {
		notAfter = time.Now().Add(rcCAValidity)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               old.Subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              old.KeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        old.MaxPathLenZero,
		SubjectKeyId:          old.SubjectKeyId,
	}
	if len(domains) > 0 {
		tmpl.PermittedDNSDomainsCritical = true
		tmpl.PermittedDNSDomains = domains
		tmpl.ExcludedIPRanges = old.ExcludedIPRanges
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ca.key.PublicKey, ca.key)
	if err != nil {
		return nil, false, fmt.Errorf("reissue rc CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, false, err
	}
	if err := writeFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return nil, false, err
	}
	if err := writeFileAtomic(profilePath, caProfile(cert), 0o644); err != nil {
		return nil, false, err
	}
	return &localCA{key: ca.key, cert: cert}, true, nil
}

func caFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func randomUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-0000-0000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func caProfile(cert *x509.Certificate) []byte {
	b64 := base64.StdEncoding.EncodeToString(cert.Raw)
	desc := "Trusts the rc local CA on this Mac for its single hostname."
	if len(cert.PermittedDNSDomains) == 0 && len(cert.PermittedIPRanges) == 0 {
		desc = "WARNING: trusts an UNCONSTRAINED rc local CA on this Mac. Anyone with the CA key can mint certificates trusted by this device for any site until this profile is removed."
	}
	s := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
	<key>PayloadIdentifier</key>
	<string>dev.rc.ca.profile</string>
	<key>PayloadUUID</key>
	<string>` + randomUUID() + `</string>
	<key>PayloadDisplayName</key>
	<string>rc local CA</string>
	<key>PayloadDescription</key>
	<string>` + desc + `</string>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>PayloadIdentifier</key>
			<string>dev.rc.ca.cert</string>
			<key>PayloadUUID</key>
			<string>` + randomUUID() + `</string>
			<key>PayloadDisplayName</key>
			<string>rc local CA</string>
			<key>CertType</key>
			<string>X.509</string>
			<key>PayloadCertificateFileName</key>
			<string>rc-ca.cer</string>
			<key>PayloadContent</key>
			<data>` + b64 + `</data>
		</dict>
	</array>
</dict>
</plist>
`
	return []byte(s)
}

// issueLeaf mints a server leaf for host (DNS name or IP literal)
// signed by the local CA and writes cert/key files. The leaf is
// served alone: clients trust it through the installed CA root.
func issueLeaf(ca *localCA, host, certOut, keyOut string) (fingerprint string, err error) {
	host, err = normalizeHostname(host)
	if err != nil {
		return "", fmt.Errorf("invalid hostname: %w", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, err := randomSerial()
	if err != nil {
		return "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(rcLeafValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId:        ca.cert.SubjectKeyId,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return "", fmt.Errorf("create leaf certificate: %w", err)
	}
	// Self-verify before writing anything: a leaf that violates
	// the CA's own name constraints must never reach disk.
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return "", fmt.Errorf("parse generated leaf: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	if _, verr := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); verr != nil {
		return "", fmt.Errorf("generated leaf does not verify against rc CA for %s: %w", host, verr)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return "", err
	}
	if err := writeFileAtomic(keyOut, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return "", err
	}
	if err := writeFileAtomic(certOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", err
	}
	return caFingerprint(der), nil
}

func cmdCA(paths Paths, args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintf(stderr, "rc: usage: rc ca init <hostname> | rc ca issue <hostname> [--cert FILE] [--key FILE] | rc ca profile\n")
		return 2
	}
	if len(args) == 0 {
		return usage()
	}
	_, caCertPath, profilePath := caPaths(paths.DataDir)
	switch args[0] {
	case "init":
		constrainHost := ""
		bad := false
		for _, a := range args[1:] {
			switch {
			case strings.HasPrefix(a, "-"):
				bad = true
			case constrainHost == "":
				constrainHost = a
			default:
				bad = true
			}
		}
		if bad || constrainHost == "" {
			return usage()
		}
		ca, created, err := initLocalCA(paths.DataDir, constrainHost)
		if err != nil {
			fmt.Fprintf(stderr, "rc: %v\n", err)
			return 1
		}
		if created {
			fmt.Fprintf(stdout, "rc CA created\n")
		} else {
			fmt.Fprintf(stdout, "rc CA already initialized (unchanged)\n")
		}
		fmt.Fprintf(stdout, "ca fingerprint (sha256): %s\n", caFingerprint(ca.cert.Raw))
		fmt.Fprintf(stdout, "ca cert: %s\nprofile: %s\n", caCertPath, profilePath)
		fmt.Fprintf(stdout, "On the iPhone: open the profile (AirDrop/Mail/Files), install it, then enable full trust in Settings > General > About > Certificate Trust Settings.\n")
		return 0
	case "profile":
		if len(args) != 1 {
			return usage()
		}
		ca, err := loadLocalCA(paths.DataDir)
		if err != nil {
			fmt.Fprintf(stderr, "rc: %v (run rc ca init first)\n", err)
			return 1
		}
		if err := writeFileAtomic(profilePath, caProfile(ca.cert), 0o644); err != nil {
			fmt.Fprintf(stderr, "rc: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "profile: %s\n", profilePath)
		return 0
	case "issue":
		if len(args) < 2 {
			return usage()
		}
		host := args[1]
		certOut := filepath.Join(paths.DataDir, "tls-cert.pem")
		keyOut := filepath.Join(paths.DataDir, "tls-key.pem")
		for i := 2; i < len(args); i++ {
			switch {
			case args[i] == "--cert" && i+1 < len(args):
				certOut = args[i+1]
				i++
			case args[i] == "--key" && i+1 < len(args):
				keyOut = args[i+1]
				i++
			case strings.HasPrefix(args[i], "--cert="):
				certOut = strings.TrimPrefix(args[i], "--cert=")
			case strings.HasPrefix(args[i], "--key="):
				keyOut = strings.TrimPrefix(args[i], "--key=")
			default:
				return usage()
			}
		}
		ca, err := loadLocalCA(paths.DataDir)
		if err != nil {
			fmt.Fprintf(stderr, "rc: %v (run rc ca init first)\n", err)
			return 1
		}
		fp, err := issueLeaf(ca, host, certOut, keyOut)
		if err != nil {
			fmt.Fprintf(stderr, "rc: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "leaf issued for %s\ncert: %s\nkey: %s\nfingerprint (sha256): %s\n", host, certOut, keyOut, fp)
		fmt.Fprintf(stdout, "Set tls_cert/tls_key in config.json to those paths, then rc restart. Ensure the phone has the rc CA profile installed with full trust enabled.\n")
		return 0
	default:
		return usage()
	}
}
