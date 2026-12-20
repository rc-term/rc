package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadOrCreateConfig(t *testing.T) {
	dir := shortTempDir(t)
	cfgPath := filepath.Join(dir, "config.json")
	cfg, err := loadOrCreateConfig(cfgPath)
	if err != nil {
		t.Fatalf("create default config: %v", err)
	}
	if cfg.Listen != defaultListen || cfg.PublicURL != defaultPubURL || cfg.PollInterval != "350ms" || cfg.MaxClients != defaultMaxClients {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	info, err := os.Stat(cfgPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %v err=%v", info.Mode().Perm(), err)
	}
	// Reload round trip.
	cfg2, err := loadOrCreateConfig(cfgPath)
	if err != nil || cfg2.Listen != cfg.Listen {
		t.Fatalf("reload: %+v err=%v", cfg2, err)
	}
	// Overly open permissions fail closed.
	if err := os.Chmod(cfgPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateConfig(cfgPath); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("open config error = %v", err)
	}
	_ = os.Chmod(cfgPath, 0o600)
	// Unknown fields, malformed JSON, invalid values, oversized files.
	for i, body := range []string{
		`{"listen":"127.0.0.1:8787","unknown":1}`,
		`{"listen":`,
		`{"listen":"0.0.0.0:8787"}`,
		`{"public_url":"http://example.com"}`,
		`{"poll_interval":"1ms"}`,
		`{"max_clients":0,"max_connections":1}`,
		`{"listen":"127.0.0.1:8787"} {"listen":"127.0.0.1:8787"}`,
		`{"listen":"127.0.0.1:8787"} trailing`,
		`{"public_url":"http://127.0.0.1:8787","public_hosts":["rc.example.com"]}`,
	} {
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadOrCreateConfig(cfgPath); err == nil {
			t.Errorf("invalid config %d accepted", i)
		}
	}
	if err := os.WriteFile(cfgPath, []byte(strings.Repeat(" ", 70<<10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateConfig(cfgPath); err == nil {
		t.Fatal("oversized config accepted")
	}

	// SaveConfig validates and preserves mode.
	custom := DefaultConfig()
	custom.Listen = "127.0.0.1:9999"
	custom.PublicURL = "http://127.0.0.1:9999"
	custom.DeviceTTLDays = 7
	if err := saveConfig(cfgPath, custom); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	reloaded, err := loadOrCreateConfig(cfgPath)
	if err != nil || reloaded.Listen != custom.Listen || reloaded.DeviceTTLDays != 7 {
		t.Fatalf("saved config mismatch: %+v err=%v", reloaded, err)
	}
	bad := custom
	bad.Listen = "0.0.0.0:1"
	if err := saveConfig(cfgPath, bad); err == nil {
		t.Fatal("saveConfig accepted invalid config")
	}
	// Data dir too open fails closed.
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateConfig(filepath.Join(dir, "other.json")); err == nil {
		t.Fatal("open data dir accepted")
	}
	_ = os.Chmod(dir, 0o700)
}

func TestParsePublicURLAndHosts(t *testing.T) {
	good := []string{
		"http://127.0.0.1:8787",
		"http://localhost:8787",
		"http://[::1]:8787",
		"https://rc.example.com",
		"https://rc.example.com:8443/",
	}
	for _, s := range good {
		u, err := parsePublicURL(s)
		if err != nil {
			t.Errorf("parsePublicURL(%q): %v", s, err)
			continue
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			t.Errorf("unexpected scheme %q", u.Scheme)
		}
	}
	bad := []string{
		"", "ftp://example.com", "https://", "https://user:pass@example.com",
		"https://example.com/path", "https://example.com/?x=1", "https://example.com/#frag",
		"https://example.com:99999", "javascript:alert(1)", "https://example.com:abc",
	}
	for _, s := range bad {
		if _, err := parsePublicURL(s); err == nil {
			t.Errorf("parsePublicURL(%q) accepted", s)
		}
	}
	cfg := DefaultConfig()
	cfg.PublicHosts = []string{"RC.Example.com", "localhost"}
	hosts := AllowedHosts(cfg)
	for _, h := range []string{"rc.example.com", "localhost", "127.0.0.1", "::1"} {
		if _, ok := hosts[h]; !ok {
			t.Errorf("AllowedHosts missing %q", h)
		}
	}
	if _, ok := hosts["evil.com"]; ok {
		t.Error("AllowedHosts included evil.com")
	}
	cfg2 := DefaultConfig()
	cfg2.PublicHosts = []string{"[::1]"}
	if _, ok := AllowedHosts(cfg2)["::1"]; !ok {
		t.Error("AllowedHosts did not normalize bracketed IPv6")
	}
	cfg3 := DefaultConfig()
	cfg3.PublicHosts = []string{"rc.example.com"}
	if err := ValidateConfig(cfg3); err == nil {
		t.Error("non-loopback public_hosts accepted with loopback HTTP public_url")
	}
}

func TestConfigJSONRoundTrip(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DeviceTTLDays = 7
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.DeviceTTLDays != 7 {
		t.Fatalf("roundtrip = %+v", decoded)
	}
	if _, err := parsePollInterval(""); err != nil {
		t.Fatal(err)
	}
	if d, err := parsePollInterval("100ms"); err != nil || d != 100*time.Millisecond {
		t.Fatalf("parsePollInterval = %v err=%v", d, err)
	}
}

func TestLegacyReverseProxyKeyRejected(t *testing.T) {
	// The reverse_proxy mode was removed: TLS always terminates on this
	// machine. A legacy config carrying the key must fail closed at load
	// (strict unknown-field decoding), never silently ignore it.
	legacy := []byte(`{"listen":"127.0.0.1:8787","public_url":"https://rc.example.com","reverse_proxy":true}`)
	dir := shortTempDir(t)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateConfig(path); err == nil {
		t.Fatal("legacy reverse_proxy config loaded without error; load must reject it")
	}
	// https without a local TLS listener stays invalid.
	c := DefaultConfig()
	c.PublicURL = "https://rc.example.com"
	if err := ValidateConfig(c); err == nil {
		t.Fatal("https public_url without local TLS listener accepted")
	}
}

func TestLoopbackHostnameNonCanonicalForms(t *testing.T) {
	for _, h := range []string{"localhost", "sub.localhost", "127.0.0.1", "127.0.0.2", "::1", "0::1", "::ffff:127.0.0.1", "[::1]"} {
		if !isLoopbackHostname(h) {
			t.Errorf("isLoopbackHostname(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"rc.example.com", "127.0.0.1.evil.com", "localhost.evil.com", "10.0.0.1", "192.168.1.1"} {
		if isLoopbackHostname(h) {
			t.Errorf("isLoopbackHostname(%q) = true, want false", h)
		}
	}
	cfg := DefaultConfig()
	cfg.PublicHosts = []string{"127.0.0.2", "0::1", "sub.localhost", "rc.example.com"}
	for h := range PublicAllowedHosts(cfg) {
		if isLoopbackHostname(h) {
			t.Errorf("PublicAllowedHosts contains loopback host %q", h)
		}
	}
	if _, ok := PublicAllowedHosts(cfg)["rc.example.com"]; !ok {
		t.Error("PublicAllowedHosts missing rc.example.com")
	}
}

func TestValidateConfigRemoteInvariants(t *testing.T) {
	base := func() Config {
		c := DefaultConfig()
		c.TLSListen = "127.0.0.1:8788"
		c.TLSCert = "/tmp/rc-test-cert.pem"
		c.TLSKey = "/tmp/rc-test-key.pem"
		c.PublicURL = "https://rc.example.com"
		c.PublicHosts = []string{"rc.example.com"}
		c.RequirePoP = true
		return c
	}
	if err := ValidateConfig(base()); err != nil {
		t.Fatalf("valid remote config rejected: %v", err)
	}
	bad := []struct {
		name string
		mod  func(*Config)
	}{
		{"no require_pop", func(c *Config) { c.RequirePoP = false }},
		{"max_devices 0", func(c *Config) { c.MaxDevices = 0 }},
		{"max_devices 2", func(c *Config) { c.MaxDevices = 2 }},
		{"device ttl 31", func(c *Config) { c.DeviceTTLDays = 31 }},
		{"loopback public_url", func(c *Config) { c.PublicURL = "https://127.0.0.1:8788" }},
	}
	for _, tc := range bad {
		c := base()
		tc.mod(&c)
		if err := ValidateConfig(c); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestValidateConfigDirectListen(t *testing.T) {
	mk := func() Config {
		c := DefaultConfig()
		c.DirectListen = "[::]:8443"
		c.TLSCert = "/tmp/rc-test-cert.pem"
		c.TLSKey = "/tmp/rc-test-key.pem"
		c.PublicURL = "https://rc.example.com:8443"
		c.PublicHosts = []string{"rc.example.com"}
		c.RequirePoP = true
		return c
	}
	if err := ValidateConfig(mk()); err != nil {
		t.Fatalf("valid direct config rejected: %v", err)
	}
	bad := []struct {
		name string
		mod  func(*Config)
	}{
		{"ipv4 wildcard", func(c *Config) { c.DirectListen = "0.0.0.0:8443" }},
		{"ipv4 loopback", func(c *Config) { c.DirectListen = "127.0.0.1:8443" }},
		{"ipv6 loopback", func(c *Config) { c.DirectListen = "[::1]:8443" }},
		{"link-local", func(c *Config) { c.DirectListen = "[fe80::1]:8443" }},
		{"ula", func(c *Config) { c.DirectListen = "[fd12::1]:8443" }},
		{"hostname", func(c *Config) { c.DirectListen = "rc.example.com:8443" }},
		{"empty host", func(c *Config) { c.DirectListen = ":8443" }},
		{"no require_pop", func(c *Config) { c.RequirePoP = false }},
		{"with tls_listen", func(c *Config) { c.TLSListen = "127.0.0.1:8788" }},
		{"without cert", func(c *Config) { c.TLSCert = "" }},
		{"http public_url", func(c *Config) { c.PublicURL = "http://rc.example.com:8443" }},
		{"loopback public_url", func(c *Config) {
			c.PublicURL = "https://127.0.0.1:8443"
			c.PublicHosts = []string{"127.0.0.1"}
		}},
		{"dual differing ports", func(c *Config) { c.DirectListenV4 = "192.168.1.50:9999" }},
		{"dual ipv4 primary", func(c *Config) {
			c.DirectListen = "192.168.1.50:8443"
			c.DirectListenV4 = "192.168.1.51:8443"
		}},
		{"v4 ipv6 literal", func(c *Config) { c.DirectListenV4 = "[2606:4700:4700::1111]:8443" }},
		{"v4 loopback", func(c *Config) { c.DirectListenV4 = "127.0.0.1:8443" }},
	}
	for _, tc := range bad {
		c := mk()
		tc.mod(&c)
		if err := ValidateConfig(c); err == nil {
			t.Errorf("%s: accepted, want error", tc.name)
		}
	}
	// Global literal is accepted.
	c := mk()
	c.DirectListen = "[2606:4700:4700::1111]:8443"
	if err := ValidateConfig(c); err != nil {
		t.Errorf("global literal rejected: %v", err)
	}
	// LAN IPv4 literal (MAP-E port-forward target) is accepted.
	c = mk()
	c.DirectListen = "192.168.1.50:8443"
	if err := ValidateConfig(c); err != nil {
		t.Errorf("LAN IPv4 literal rejected: %v", err)
	}
	// Link-local IPv4 is rejected.
	c = mk()
	c.DirectListen = "169.254.10.20:8443"
	if err := ValidateConfig(c); err == nil {
		t.Errorf("link-local IPv4 accepted, want error")
	}
	// Dual-stack: [::] primary + LAN IPv4 companion on the same port.
	c = mk()
	c.DirectListenV4 = "192.168.1.50:8443"
	if err := ValidateConfig(c); err != nil {
		t.Errorf("dual-stack valid rejected: %v", err)
	}
	// IPv4-only direct listener is accepted.
	c = mk()
	c.DirectListen = ""
	c.DirectListenV4 = "192.168.1.50:8443"
	if err := ValidateConfig(c); err != nil {
		t.Errorf("v4-only direct rejected: %v", err)
	}
}

func TestValidateConfigMaxDevices(t *testing.T) {
	for _, n := range []int{0, 1, 2, 1000} {
		cfg := DefaultConfig()
		cfg.MaxDevices = n
		if err := ValidateConfig(cfg); err != nil {
			t.Errorf("max_devices=%d rejected: %v", n, err)
		}
	}
	for _, n := range []int{-1, 1001} {
		cfg := DefaultConfig()
		cfg.MaxDevices = n
		if err := ValidateConfig(cfg); err == nil {
			t.Errorf("max_devices=%d accepted, want error", n)
		}
	}
}

func TestDefaultDeviceTTL(t *testing.T) {
	if got := DefaultConfig().DeviceTTLDays; got != 10 {
		t.Fatalf("default device TTL = %d days, want 10", got)
	}
}
