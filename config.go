package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Version           = "0.1.0-rc.1"
	DefaultLabel      = "dev.rc.daemon"
	defaultListen     = "127.0.0.1:8787"
	defaultPubURL     = "http://127.0.0.1:8787"
	defaultPoll       = 350 * time.Millisecond
	defaultMaxLines   = 2000
	defaultMaxBytes   = 256 << 10
	defaultMaxClients = 8
	defaultDeviceTTL  = 10 * 24 * time.Hour
	defaultMaxConns   = 64
)

// Paths are the per-user files and directories used by rc. Overrides are only
// environment based (RC_HOME, RC_BIN_DIR) to keep tests isolated.
type Paths struct {
	DataDir        string
	Config         string
	State          string
	MacIdentity    string
	RunDir         string
	Socket         string
	Log            string
	BinDir         string
	Bin            string
	LaunchAgentDir string
	Plist          string
	Label          string
}

func ResolvePaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolve home directory: %w", err)
	}
	data := os.Getenv("RC_HOME")
	if data == "" {
		data = filepath.Join(home, ".rc")
	}
	data, err = filepath.Abs(data)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve RC_HOME: %w", err)
	}
	binDir := os.Getenv("RC_BIN_DIR")
	if binDir == "" {
		binDir = filepath.Join(home, ".local", "bin")
	}
	binDir, err = filepath.Abs(binDir)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve bin directory: %w", err)
	}
	launchDir := filepath.Join(home, "Library", "LaunchAgents")
	return Paths{
		DataDir:        data,
		Config:         filepath.Join(data, "config.json"),
		State:          filepath.Join(data, "state.json"),
		MacIdentity:    filepath.Join(data, "mac-identity.key"),
		RunDir:         filepath.Join(data, "run"),
		Socket:         filepath.Join(data, "rc.sock"),
		Log:            filepath.Join(data, "daemon.log"),
		BinDir:         binDir,
		Bin:            filepath.Join(binDir, "rc"),
		LaunchAgentDir: launchDir,
		Plist:          filepath.Join(launchDir, DefaultLabel+".plist"),
		Label:          DefaultLabel,
	}, nil
}

// DDNSConfig configures the optional foreground `rc ddns` updater.
// Token lives in the 0600 config file; it is never logged or printed.
type DDNSConfig struct {
	Provider     string `json:"provider"` // cloudflare|desec|duckdns|webhook
	Hostname     string `json:"hostname"`
	Token        string `json:"token,omitempty"`
	ZoneID       string `json:"zone_id,omitempty"`      // cloudflare only
	Zone         string `json:"zone,omitempty"`         // desec only: zone domain when it differs from the last two hostname labels (e.g. a dedicated subdomain zone)
	WebhookURL   string `json:"webhook_url,omitempty"`  // webhook only
	PublishIPv4  bool   `json:"publish_ipv4,omitempty"` // publish egress-discovered A record
	PollInterval string `json:"poll_interval,omitempty"`
}

func validZoneIDChars(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func validateDDNSConfig(d *DDNSConfig, hosts map[string]struct{}, pubHost string) error {
	switch d.Provider {
	case "cloudflare", "desec", "duckdns", "webhook":
	default:
		return fmt.Errorf("ddns.provider %q must be cloudflare, desec, duckdns or webhook", d.Provider)
	}
	norm, err := normalizeHostname(d.Hostname)
	if err != nil {
		return fmt.Errorf("invalid ddns.hostname: %w", err)
	}
	normPub, _ := normalizeHostname(pubHost)
	if _, ok := hosts[norm]; !ok && norm != normPub {
		return errors.New("ddns.hostname must be listed in public_hosts or match public_url host")
	}
	if len(d.Token) > 512 || hasControl(d.Token) {
		return errors.New("ddns.token is invalid")
	}
	switch d.Provider {
	case "cloudflare":
		if d.Token == "" || d.ZoneID == "" {
			return errors.New("ddns cloudflare requires token and zone_id (Zone:DNS:Edit scoped token)")
		}
		if len(d.ZoneID) > 64 || !validZoneIDChars(d.ZoneID) {
			return errors.New("ddns.zone_id is invalid")
		}
	case "desec", "duckdns":
		if d.Token == "" {
			return errors.New("ddns " + d.Provider + " requires token")
		}
		if d.Provider == "desec" && d.Zone != "" {
			zoneNorm, err := normalizeHostname(d.Zone)
			if err != nil {
				return fmt.Errorf("invalid ddns.zone: %w", err)
			}
			if norm != zoneNorm && !strings.HasSuffix(norm, "."+zoneNorm) {
				return errors.New("ddns.hostname is not within ddns.zone")
			}
		}
	case "webhook":
		if d.WebhookURL == "" {
			return errors.New("ddns webhook requires webhook_url")
		}
		wu, err := url.Parse(d.WebhookURL)
		if err != nil || wu.Host == "" || wu.User != nil {
			return errors.New("ddns.webhook_url is invalid")
		}
		if wu.Scheme == "http" && !isLoopbackHostname(wu.Hostname()) {
			return errors.New("ddns.webhook_url must use https (http only for loopback)")
		}
		if wu.Scheme != "https" && wu.Scheme != "http" {
			return errors.New("ddns.webhook_url must use https")
		}
	}
	_, err = d.pollInterval()
	return err
}

func (d *DDNSConfig) pollInterval() (time.Duration, error) {
	if d == nil || d.PollInterval == "" {
		return 30 * time.Second, nil
	}
	dur, err := time.ParseDuration(d.PollInterval)
	if err != nil {
		return 0, fmt.Errorf("invalid ddns.poll_interval: %w", err)
	}
	if dur < 10*time.Second || dur > time.Hour {
		return 0, errors.New("ddns.poll_interval must be between 10s and 1h")
	}
	return dur, nil
}

type Config struct {
	Listen          string      `json:"listen"`
	PublicURL       string      `json:"public_url"`
	TLSListen       string      `json:"tls_listen,omitempty"`
	TLSCert         string      `json:"tls_cert,omitempty"`
	TLSKey          string      `json:"tls_key,omitempty"`
	PublicHosts     []string    `json:"public_hosts,omitempty"`
	RequirePoP      bool        `json:"require_pop,omitempty"`
	MaxDevices      int         `json:"max_devices,omitempty"`
	DirectListen    string      `json:"direct_listen,omitempty"`
	DirectListenV4  string      `json:"direct_listen_v4,omitempty"` // optional IPv4 companion listener (same port, same expose gate)
	E2EEListen      string      `json:"e2ee_listen,omitempty"`      // loopback ciphertext listener behind an opaque tunnel (Cloudflare Tunnel/ngrok TCP)
	VerifierURL     string      `json:"verifier_url,omitempty"`     // independent static verifier origin URL (https, no fragment/query)
	TunnelMode      string      `json:"tunnel_mode,omitempty"`      // "", "managed" (rc owns cloudflared), "external" (owner-run tunnel)
	CloudflaredPath string      `json:"cloudflared_path,omitempty"` // cloudflared executable (default: PATH lookup)
	TunnelConfig    string      `json:"tunnel_config,omitempty"`    // cloudflared.yml for managed mode (absolute path)
	PCPEnabled      bool        `json:"pcp_enabled,omitempty"`      // request temporary PCP mappings while exposure is on
	DDNS            *DDNSConfig `json:"ddns,omitempty"`
	PollInterval    string      `json:"poll_interval,omitempty"`
	MaxLines        int         `json:"max_lines,omitempty"`
	MaxBytes        int         `json:"max_bytes,omitempty"`
	MaxClients      int         `json:"max_clients,omitempty"`
	DeviceTTLDays   int         `json:"device_ttl_days,omitempty"`
	MaxConnections  int         `json:"max_connections,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		Listen:         defaultListen,
		PublicURL:      defaultPubURL,
		PollInterval:   defaultPoll.String(),
		MaxLines:       defaultMaxLines,
		MaxBytes:       defaultMaxBytes,
		MaxClients:     defaultMaxClients,
		MaxDevices:     1,
		DeviceTTLDays:  int(defaultDeviceTTL / (24 * time.Hour)),
		MaxConnections: defaultMaxConns,
	}
}

func ensurePrivateDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("directory %s has permissions %o; require 0700 (run: chmod 700 %s)", path, info.Mode().Perm(), path)
	}
	if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
		return fmt.Errorf("directory %s is not owned by the current user", path)
	}
	return nil
}

// errSyncUncertain means the atomic rename already replaced the file (the
// new content is visible and in-memory state must match it) but syncing the
// parent directory afterwards failed, so the rename may not survive a power
// loss. Callers that roll back in-memory state on persistence errors must
// special-case this error and commit instead of rolling back: restoring the
// prior snapshot would resurrect consumed enrollments or revoked devices in
// memory while disk already holds the new state.
var errSyncUncertain = errors.New("file replaced but directory sync failed; change is visible but may not survive a crash")

// syncDirHook syncs a directory so a rename inside it is crash-durable.
// Overridable in tests for fault injection.
var syncDirHook = func(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	// The rename is visible from here on; only its crash durability depends
	// on syncing the parent directory. A failure is reported as
	// errSyncUncertain (never as a plain failure) so transactional callers
	// commit rather than roll back to a state disk no longer holds.
	if err := syncDirHook(dir); err != nil {
		return fmt.Errorf("%w: sync directory %s: %v", errSyncUncertain, dir, err)
	}
	return nil
}

func loadOrCreateConfig(path string) (Config, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := ensurePrivateDir(dir); err != nil {
			return Config{}, err
		}
	}
	cfg := DefaultConfig()
	info, err := os.Lstat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("stat config: %w", err)
		}
		if err := saveConfig(path, cfg); err != nil {
			return Config{}, err
		}
		return cfg, nil
	}
	if !info.Mode().IsRegular() {
		return Config{}, fmt.Errorf("config %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return Config{}, fmt.Errorf("config %s has permissions %o; require 0600 (run: chmod 600 %s)", path, info.Mode().Perm(), path)
	}
	if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
		return Config{}, fmt.Errorf("config %s owned by a different user", path)
	}
	if info.Size() > 64<<10 {
		return Config{}, errors.New("config file too large")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	cfg, migrated, err := decodeConfigWithMigration(data)
	if err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if err := ValidateConfig(cfg); err != nil {
		return Config{}, err
	}
	if migrated {
		if err := persistMigratedConfig(path, data, cfg); err != nil {
			return Config{}, err
		}
	}
	return cfg, nil
}

// legacyConfigKeys are fields from older rc versions that current
// builds deliberately no longer accept. Their presence triggers the
// transactional migration below instead of a hard load failure.
var legacyConfigKeys = map[string]bool{"reverse_proxy": true}

func configJSONKeys() map[string]bool {
	keys := make(map[string]bool)
	t := reflect.TypeOf(Config{})
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			continue
		}
		keys[name] = true
	}
	return keys
}

func strictDecodeConfig(data []byte) (Config, error) {
	cfg := DefaultConfig()
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Config{}, errors.New("config file contains trailing data")
	}
	return cfg, nil
}

// repairConfigInvariants applies security-strengthening repairs that
// are always safe for upgraded installs: remote listeners gain
// mandatory PoP and single-owner device limits, device TTL is clamped
// to the supported range. Reports whether anything changed.
func repairConfigInvariants(cfg *Config) bool {
	changed := false
	remote := cfg.TLSListen != "" || cfg.DirectListen != "" || cfg.DirectListenV4 != "" || cfg.E2EEListen != ""
	if remote && !cfg.RequirePoP {
		cfg.RequirePoP = true
		changed = true
	}
	if remote && cfg.MaxDevices != 1 {
		cfg.MaxDevices = 1
		changed = true
	}
	if cfg.DeviceTTLDays > 30 {
		cfg.DeviceTTLDays = 30
		changed = true
	}
	if cfg.DeviceTTLDays < 1 {
		cfg.DeviceTTLDays = int(defaultDeviceTTL / (24 * time.Hour))
		changed = true
	}
	return changed
}

// decodeConfigWithMigration decodes config data, transparently
// migrating supported legacy shapes instead of failing:
//   - the removed reverse_proxy key (insecure TLS-terminating proxy
//     mode) is dropped and never reactivated; a legacy https
//     public_url without any local TLS listener falls back to the
//     loopback default (the original hostname stays recoverable from
//     the automatic backup for `rc setup`),
//   - single-owner invariants are repaired (see above).
//
// Unknown fields other than known legacy keys still fail closed.
// The returned cfg is NOT yet validated or persisted.
func decodeConfigWithMigration(data []byte) (Config, bool, error) {
	cfg, err := strictDecodeConfig(data)
	if err == nil {
		return cfg, repairConfigInvariants(&cfg), nil
	}
	var raw map[string]json.RawMessage
	if jerr := json.Unmarshal(data, &raw); jerr != nil {
		return Config{}, false, err
	}
	known := configJSONKeys()
	legacyFound := false
	for k := range raw {
		if known[k] {
			continue
		}
		if legacyConfigKeys[k] {
			legacyFound = true
			continue
		}
		return Config{}, false, err
	}
	if !legacyFound {
		return Config{}, false, err
	}
	delete(raw, "reverse_proxy")
	reencoded, jerr := json.Marshal(raw)
	if jerr != nil {
		return Config{}, false, err
	}
	cfg, derr := strictDecodeConfig(reencoded)
	if derr != nil {
		return Config{}, false, derr
	}
	changed := true
	if repairConfigInvariants(&cfg) {
		changed = true
	}
	// A legacy https public_url without local TLS cannot validate in
	// the current model (no proxy mode): fall back to the loopback
	// default. The original host remains in the backup file and is
	// recovered by `rc setup`.
	if u, perr := parsePublicURL(cfg.PublicURL); perr == nil && u.Scheme == "https" &&
		cfg.TLSListen == "" && cfg.DirectListen == "" && cfg.DirectListenV4 == "" && cfg.E2EEListen == "" {
		cfg.PublicURL = defaultPubURL
	}
	return cfg, changed, nil
}

// persistMigratedConfig transactionally replaces the on-disk config
// with its migrated form: the original bytes are first preserved as
// config.json.bak-<timestamp> (0600, exclusive create), then the new
// config is atomically renamed over the original. A plain write
// failure restores the original bytes; a post-rename directory-sync
// failure (errSyncUncertain) commits, mirroring store semantics.
func persistMigratedConfig(path string, original []byte, cfg Config) error {
	dir := filepath.Dir(path)
	backupPath := ""
	for i := 0; i < 100; i++ {
		suffix := ""
		if i > 0 {
			suffix = fmt.Sprintf("-%d", i)
		}
		candidate := filepath.Join(dir, ".rc-config-backup-"+time.Now().Format("20060102-150405")+suffix)
		f, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return fmt.Errorf("backup config: %w", err)
		}
		if _, err := f.Write(original); err != nil {
			f.Close()
			return fmt.Errorf("backup config: %w", err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("backup config: %w", err)
		}
		backupPath = candidate
		break
	}
	if backupPath == "" {
		return errors.New("backup config: could not create a unique backup file")
	}
	if err := saveConfig(path, cfg); err != nil {
		if errors.Is(err, errSyncUncertain) {
			return nil
		}
		if rerr := writeFileAtomic(path, original, 0o600); rerr != nil {
			return fmt.Errorf("migrate config: %v (rollback also failed: %v; original preserved at %s)", err, rerr, backupPath)
		}
		return fmt.Errorf("migrate config: %w (original config restored from %s)", err, backupPath)
	}
	return nil
}

func setupHostnameFromURL(raw string) (string, bool) {
	u, err := parsePublicURL(raw)
	if err != nil || u.Scheme != "https" {
		return "", false
	}
	h := hostFromURL(u)
	if h == "" || isLoopbackHostname(h) {
		return "", false
	}
	if _, err := normalizeHostname(h); err != nil {
		return "", false
	}
	return h, true
}

// setupPublicHostname picks the LAN HTTPS hostname for `rc setup`:
// the configured https public host, else the host preserved in the
// newest migration backup, else <mac-hostname>.local (mDNS on LAN).
func setupPublicHostname(paths Paths, cfg Config) string {
	if h, ok := setupHostnameFromURL(cfg.PublicURL); ok {
		return h
	}
	matches, _ := filepath.Glob(filepath.Join(paths.DataDir, ".rc-config-backup-*"))
	sort.Strings(matches)
	for i := len(matches) - 1; i >= 0; i-- {
		data, err := os.ReadFile(matches[i])
		if err != nil {
			continue
		}
		var raw map[string]json.RawMessage
		if json.Unmarshal(data, &raw) != nil {
			continue
		}
		var pub string
		if v, ok := raw["public_url"]; ok && json.Unmarshal(v, &pub) == nil {
			if h, ok := setupHostnameFromURL(pub); ok {
				return h
			}
		}
	}
	if hn, err := os.Hostname(); err == nil && hn != "" {
		hn = strings.ToLower(strings.TrimSuffix(strings.ToLower(hn), ".local")) + ".local"
		if _, err := normalizeHostname(hn); err == nil {
			return hn
		}
	}
	return "rc.local"
}

func pickFreeTCPPort() (int, error) {
	for port := 8788; port <= 8797; port++ {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err == nil {
			_ = ln.Close()
			return port, nil
		}
	}
	return 0, errors.New("no free port in 8788-8797 for rc setup")
}

// lanHostname returns this Mac's mDNS .local hostname.
func lanHostname() string {
	hn, err := os.Hostname()
	if err == nil && hn != "" {
		hn = strings.ToLower(strings.TrimSuffix(strings.ToLower(hn), ".local")) + ".local"
		if _, err := normalizeHostname(hn); err == nil {
			return hn
		}
	}
	return "rc.local"
}

// lanIPv4Address returns a private (RFC1918) IPv4 address of this
// Mac, preferring en0. Only private addresses qualify: binding one
// can never be reached from the Internet, which is exactly the
// LAN-only guarantee `rc setup lan` makes. Empty when none exists.
func lanIPv4Address() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	pick := func(wantName string) string {
		for _, iface := range ifaces {
			if wantName != "" && iface.Name != wantName {
				continue
			}
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipnet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				ip := ipnet.IP.To4()
				if ip != nil && ip.IsPrivate() && !ip.IsLoopback() {
					return ip.String()
				}
			}
		}
		return ""
	}
	if ip := pick("en0"); ip != "" {
		return ip
	}
	return pick("")
}

// configureSetupLAN prepares a LAN-only deployment reachable only on
// the local network: mDNS .local hostname (no public DNS involved),
// listener bound to this Mac's private LAN IPv4 address ONLY (never
// a routable address, so exposure cannot reach the Internet), rc CA
// permitting the .local name alongside any existing public hostname.
// Exposure stays OFF until `rc expose on`.
func configureSetupLAN(paths Paths, cfg Config) (Config, string, bool, bool, error) {
	cfg.E2EEListen = ""
	cfg.TunnelMode = ""
	cfg.CloudflaredPath = ""
	cfg.TunnelConfig = ""
	cfg.VerifierURL = ""
	host := lanHostname()
	ip := lanIPv4Address()
	if ip == "" {
		return cfg, host, false, false, errors.New("no private LAN IPv4 address found on this Mac (connect to the home Wi-Fi/LAN and retry)")
	}
	port, err := pickFreeTCPPort()
	if err != nil {
		return cfg, host, false, false, err
	}
	hosts := []string{host}
	if h, ok := setupHostnameFromURL(cfg.PublicURL); ok && h != host {
		hosts = append(hosts, h)
	}
	ca, caChanged, err := ensureCAForHosts(paths.DataDir, hosts)
	if err != nil {
		return cfg, host, false, false, fmt.Errorf("rc CA: %w", err)
	}
	certPath := filepath.Join(paths.DataDir, "rc-tls.pem")
	keyPath := filepath.Join(paths.DataDir, "rc-tls.key")
	if _, err := issueLeaf(ca, host, certPath, keyPath); err != nil {
		return cfg, host, caChanged, false, fmt.Errorf("issue LAN certificate for %s: %w", host, err)
	}
	cfg.DirectListen = ""
	cfg.DirectListenV4 = fmt.Sprintf("%s:%d", ip, port)
	cfg.TLSListen = ""
	cfg.TLSCert = certPath
	cfg.TLSKey = keyPath
	cfg.PublicURL = fmt.Sprintf("https://%s:%d", host, port)
	cfg.PublicHosts = []string{host}
	repairConfigInvariants(&cfg)
	if err := ValidateConfig(cfg); err != nil {
		return cfg, host, caChanged, false, err
	}
	return cfg, host, caChanged, true, nil
}

func configureSetup(paths Paths, cfg Config, lan bool) (Config, string, bool, bool, error) {
	if lan {
		return configureSetupLAN(paths, cfg)
	}
	// Switching away from E2EE mode: drop its listener/verifier so
	// exactly one remote mode remains active.
	clearedE2EE := cfg.E2EEListen != "" || cfg.TunnelMode != "" || cfg.CloudflaredPath != "" || cfg.TunnelConfig != "" || cfg.VerifierURL != ""
	cfg.E2EEListen = ""
	cfg.TunnelMode = ""
	cfg.CloudflaredPath = ""
	cfg.TunnelConfig = ""
	cfg.VerifierURL = ""
	host := setupPublicHostname(paths, cfg)
	remote := cfg.TLSListen != "" || cfg.DirectListen != "" || cfg.DirectListenV4 != ""
	if remote {
		changed := repairConfigInvariants(&cfg) || clearedE2EE
		if h, ok := setupHostnameFromURL(cfg.PublicURL); ok {
			host = h
		}
		if err := ValidateConfig(cfg); err != nil {
			return cfg, host, false, false, err
		}
		return cfg, host, false, changed, nil
	}
	port, err := pickFreeTCPPort()
	if err != nil {
		return cfg, host, false, false, err
	}
	ca, created, err := initLocalCA(paths.DataDir, host)
	if err != nil {
		return cfg, host, false, false, fmt.Errorf("rc CA: %w", err)
	}
	certPath := filepath.Join(paths.DataDir, "rc-tls.pem")
	keyPath := filepath.Join(paths.DataDir, "rc-tls.key")
	if _, err := issueLeaf(ca, host, certPath, keyPath); err != nil {
		return cfg, host, created, false, fmt.Errorf("issue LAN certificate for %s: %w (an existing rc CA may be constrained to a different hostname; remove %s to recreate it, or choose that hostname)", host, err, filepath.Join(paths.DataDir, "rc-ca.key"))
	}
	cfg.DirectListen = fmt.Sprintf("[::]:%d", port)
	cfg.TLSListen = ""
	cfg.TLSCert = certPath
	cfg.TLSKey = keyPath
	cfg.PublicURL = fmt.Sprintf("https://%s:%d", host, port)
	cfg.PublicHosts = []string{host}
	repairConfigInvariants(&cfg)
	if err := ValidateConfig(cfg); err != nil {
		return cfg, host, created, false, err
	}
	return cfg, host, created, true, nil
}

// configureSetupE2EE prepares the Cloudflare-E2EE deployment: a
// loopback-only ciphertext listener (the tunnel terminates nothing;
// it forwards encrypted bytes to loopback HTTP), the independent
// verifier origin, and the public tunnel URL used for QR relay
// pinning. No certificates, DNS records, router or CA changes; the
// owner runs their own tunnel pointed at e2ee_listen. Any direct/TLS
// remote listeners are cleared so exactly one remote mode is active.
type setupE2EEOpts struct {
	TunnelMode      string
	CloudflaredPath string
	TunnelConfig    string
}

func configureSetupE2EE(cfg Config, verifierURL, publicURL, listen string) (Config, bool, error) {
	return configureSetupE2EEFull(cfg, verifierURL, publicURL, listen, setupE2EEOpts{})
}

func configureSetupE2EEFull(cfg Config, verifierURL, publicURL, listen string, opts setupE2EEOpts) (Config, bool, error) {
	if listen == "" {
		listen = "127.0.0.1:8787"
	}
	out := cfg
	out.E2EEListen = listen
	out.VerifierURL = verifierURL
	out.PublicURL = publicURL
	out.TLSListen = ""
	out.DirectListen = ""
	out.DirectListenV4 = ""
	// Stale LAN/direct artifacts would fail validation without a
	// listener (cert/key need TLSListen, PCP needs a direct listen).
	out.TLSCert = ""
	out.TLSKey = ""
	out.PCPEnabled = false
	out.TunnelMode = opts.TunnelMode
	out.CloudflaredPath = opts.CloudflaredPath
	out.TunnelConfig = opts.TunnelConfig
	if u, err := parsePublicURL(publicURL); err == nil {
		out.PublicHosts = []string{hostFromURL(u)}
	}
	changed := repairConfigInvariants(&out)
	if err := ValidateConfig(out); err != nil {
		return out, changed, err
	}
	return out, true, nil
}

func saveConfig(path string, cfg Config) error {
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := ensurePrivateDir(dir); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return writeFileAtomic(path, b, 0o600)
}

func parsePollInterval(s string) (time.Duration, error) {
	if s == "" {
		return defaultPoll, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid poll_interval: %w", err)
	}
	if d < minPollInterval || d > maxPollInterval {
		return 0, fmt.Errorf("poll_interval must be between %s and %s", minPollInterval, maxPollInterval)
	}
	return d, nil
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// validateDirectListen accepts an explicit non-loopback bind for the
// gated direct mode: the IPv6 wildcard ([::]), a global IPv6 literal, or
// a specific IPv4 literal (global, or LAN/RFC1918 for router port-forward
// deployments such as MAP-E inbound). Hostnames, empty hosts (dual-stack
// wildcard), loopback, link-local and ULA IPv6 binds are rejected. The
// listener additionally stays gated off until `rc expose on`.
func validateDirectListen(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid direct_listen %q: %w", addr, err)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid port in direct_listen %q", addr)
	}
	if host == "::" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("direct_listen host %q must be [::] or an IP literal", host)
	}
	if ip.To4() != nil {
		if ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return fmt.Errorf("direct_listen host %q is not a bindable IPv4 (loopback/link-local rejected; use the LAN address)", host)
		}
		return nil
	}
	if !isGlobalIPv6(ip) {
		return fmt.Errorf("direct_listen host %q is not a global IPv6 address", host)
	}
	return nil
}

// validateDirectListenV4 accepts an explicit IPv4 literal bind for
// the dual-stack companion listener: LAN address (MAP-E forward
// target) or global literal, never loopback/link-local/unspecified.
func validateDirectListenV4(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid direct_listen_v4 %q: %w", addr, err)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("invalid port in direct_listen_v4 %q", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("direct_listen_v4 host %q must be an IPv4 literal", host)
	}
	if ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return fmt.Errorf("direct_listen_v4 host %q is not a bindable IPv4 (loopback/link-local rejected; use the LAN address)", host)
	}
	return nil
}

// isGlobalIPv6 reports a globally routable unicast IPv6 address: not
// loopback, multicast, link-local, ULA/private, or unspecified. (Go's
// IsGlobalUnicast alone still returns true for ULA, hence IsPrivate.)
func isGlobalIPv6(ip net.IP) bool {
	if ip.To4() != nil || ip.IsUnspecified() {
		return false
	}
	if inPrefix(ip, "2001:db8::/32") {
		return false // documentation range, never globally routable
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() && !ip.IsLoopback() && !ip.IsMulticast()
}

func validateLoopbackListen(addr, field string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", field, addr, err)
	}
	if host != "127.0.0.1" && host != "::1" {
		return fmt.Errorf("%s must bind loopback 127.0.0.1 or ::1, got %q", field, host)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("invalid port in %s %q", field, addr)
	}
	return nil
}

func normalizeHostname(host string) (string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" || strings.ContainsAny(host, "/\\?#@ \t\r\n[]") || strings.Contains(host, "://") {
		return "", fmt.Errorf("invalid hostname %q", host)
	}
	if strings.ContainsAny(host, "\x00") {
		return "", errors.New("invalid hostname")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return "", fmt.Errorf("invalid hostname %q", host)
		}
	}
	return host, nil
}

// parseVerifierURL validates the independent verifier URL: a plain
// https origin with an optional path, no credentials, query or
// fragment. The QR fragment (Mac pin, relay, floor, enrollment
// capability) is appended by `rc pair` at enrollment time only.
func parseVerifierURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid verifier_url %q: %w", raw, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("invalid verifier_url %q: must be a plain https URL without credentials, query or fragment", raw)
	}
	return u, nil
}

// verifierOrigin returns scheme://host[:port] of the configured
// verifier URL (the only Origin the E2EE listener accepts).
func verifierOrigin(cfg Config) (string, error) {
	u, err := parseVerifierURL(cfg.VerifierURL)
	if err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host, nil
}

// isGitHubPagesHost reports whether u is a *.github.io host
// (case-insensitive, trailing-dot tolerant): project sites share
// one browser origin across the account.
func isGitHubPagesHost(u *url.URL) bool {
	if u == nil {
		return false
	}
	h := strings.TrimSuffix(hostFromURL(u), ".")
	return h == "github.io" || strings.HasSuffix(h, ".github.io")
}

func hostFromURL(u *url.URL) string {
	h := u.Hostname()
	return strings.ToLower(h)
}

func parsePublicURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid public_url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("public_url must use http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("public_url requires a host")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("public_url must not include credentials, path, query or fragment")
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return nil, errors.New("public_url has invalid port")
		}
	}
	if u.Scheme == "https" && u.Port() == "443" {
		u.Host = u.Hostname()
	}
	return u, nil
}

func ValidateConfig(cfg Config) error {
	if err := validateLoopbackListen(cfg.Listen, "listen"); err != nil {
		return err
	}
	if cfg.DirectListen != "" || cfg.DirectListenV4 != "" {
		if cfg.TLSListen != "" {
			return errors.New("direct_listen/direct_listen_v4 and tls_listen are mutually exclusive (direct_listen replaces tls_listen)")
		}
		if cfg.DirectListen != "" {
			if err := validateDirectListen(cfg.DirectListen); err != nil {
				return err
			}
		}
		if cfg.DirectListenV4 != "" {
			if err := validateDirectListenV4(cfg.DirectListenV4); err != nil {
				return err
			}
		}
		if cfg.DirectListen != "" && cfg.DirectListenV4 != "" {
			// Dual-stack shape: the primary listener must be the
			// IPv6 form and both must share one port, because
			// public_url carries a single port for both families
			// (Happy Eyeballs picks whichever family answers).
			host6, port6, _ := net.SplitHostPort(cfg.DirectListen)
			_, port4, _ := net.SplitHostPort(cfg.DirectListenV4)
			if host6 != "::" && (net.ParseIP(host6) == nil || net.ParseIP(host6).To4() != nil) {
				return errors.New("when direct_listen_v4 is set, direct_listen must be [::] or a global IPv6 literal")
			}
			if port6 != port4 {
				return errors.New("direct_listen and direct_listen_v4 must use the same port (public_url carries one port)")
			}
		}
	}
	if cfg.PCPEnabled && cfg.DirectListen == "" && cfg.DirectListenV4 == "" {
		return errors.New("pcp_enabled requires direct_listen or direct_listen_v4")
	}
	if cfg.TLSListen != "" || cfg.DirectListen != "" || cfg.DirectListenV4 != "" {
		if cfg.TLSListen != "" {
			if err := validateLoopbackListen(cfg.TLSListen, "tls_listen"); err != nil {
				return err
			}
		}
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			return errors.New("tls_listen/direct_listen/direct_listen_v4 requires tls_cert and tls_key")
		}
		if !filepath.IsAbs(cfg.TLSCert) || !filepath.IsAbs(cfg.TLSKey) {
			return errors.New("tls_cert and tls_key must be absolute paths")
		}
	} else if cfg.TLSCert != "" || cfg.TLSKey != "" {
		return errors.New("tls_cert/tls_key set without tls_listen, direct_listen or direct_listen_v4")
	}
	if cfg.E2EEListen != "" {
		if err := validateLoopbackListen(cfg.E2EEListen, "e2ee_listen"); err != nil {
			return err
		}
		if cfg.VerifierURL == "" {
			return errors.New("e2ee_listen requires verifier_url (the independent static verifier origin)")
		}
		if _, err := parseVerifierURL(cfg.VerifierURL); err != nil {
			return err
		}
	} else if cfg.VerifierURL != "" {
		return errors.New("verifier_url requires e2ee_listen")
	}
	switch cfg.TunnelMode {
	case "":
	case "external":
		if cfg.E2EEListen == "" {
			return errors.New("tunnel_mode=external requires e2ee_listen")
		}
	case "managed":
		if cfg.E2EEListen == "" {
			return errors.New("tunnel_mode=managed requires e2ee_listen")
		}
		if cfg.TunnelConfig == "" {
			return errors.New("tunnel_mode=managed requires tunnel_config (path to the cloudflared.yml rc will run)")
		}
		if !filepath.IsAbs(cfg.TunnelConfig) {
			return errors.New("tunnel_config must be an absolute path")
		}
	default:
		return fmt.Errorf("tunnel_mode %q must be \"managed\" or \"external\"", cfg.TunnelMode)
	}
	if cfg.CloudflaredPath != "" && cfg.TunnelMode != "managed" {
		return errors.New("cloudflared_path requires tunnel_mode=managed")
	}
	if cfg.CloudflaredPath != "" && !filepath.IsAbs(cfg.CloudflaredPath) {
		return errors.New("cloudflared_path must be an absolute path (the daemon's working directory is not the config's)")
	}
	if cfg.TunnelMode != "" && cfg.E2EEListen != "" {
		if _, port, err := net.SplitHostPort(cfg.E2EEListen); err == nil {
			if p, perr := strconv.Atoi(port); perr == nil && p == 0 {
				return errors.New("e2ee_listen with tunnel_mode requires a concrete port (not 0): the tunnel ingress and readiness probe need a fixed target")
			}
		}
	}
	if cfg.TunnelConfig != "" && cfg.TunnelMode != "managed" {
		return errors.New("tunnel_config requires tunnel_mode=managed")
	}
	// Single-owner remote invariants: every remote listener (direct or
	// behind an opaque relay) must require device-bound proof of
	// possession and must allow exactly one authorized device. No
	// configuration combination may silently weaken these factors.
	remote := cfg.TLSListen != "" || cfg.DirectListen != "" || cfg.DirectListenV4 != "" || cfg.E2EEListen != ""
	if remote && !cfg.RequirePoP {
		return errors.New("remote listeners (tls_listen/direct_listen/direct_listen_v4) require require_pop=true (device-bound proof of possession on every sensitive operation)")
	}
	if remote && cfg.MaxDevices != 1 {
		return errors.New("remote listeners require max_devices=1 (single-owner mode); set \"max_devices\": 1 or remove the remote listener")
	}
	u, err := parsePublicURL(cfg.PublicURL)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		localTLS := (cfg.TLSListen != "" || cfg.DirectListen != "" || cfg.DirectListenV4 != "") && cfg.TLSCert != "" && cfg.TLSKey != ""
		if !localTLS && cfg.E2EEListen == "" {
			return errors.New("https public_url requires tls_listen/direct_listen, tls_cert and tls_key (or e2ee_listen)")
		}
	}
	if u.Scheme == "http" && !isLoopbackHostname(hostFromURL(u)) {
		return errors.New("non-loopback public_url must use https")
	}
	hosts := make(map[string]struct{})
	for _, h := range cfg.PublicHosts {
		norm, err := normalizeHostname(h)
		if err != nil {
			return err
		}
		if strings.ContainsAny(norm, ":") && net.ParseIP(norm) == nil {
			return fmt.Errorf("invalid public_hosts entry %q", h)
		}
		if !isLoopbackHostname(norm) && (u.Scheme != "https" || ((cfg.TLSListen == "" && cfg.DirectListen == "" && cfg.DirectListenV4 == "") && cfg.E2EEListen == "")) {
			return errors.New("non-loopback public_hosts require an https public_url with local TLS")
		}
		hosts[norm] = struct{}{}
	}
	pubHost := hostFromURL(u)
	if _, ok := hosts[pubHost]; !ok {
		if _, err := normalizeHostname(pubHost); err != nil {
			return err
		}
	}
	if remote && (u.Scheme != "https" || isLoopbackHostname(pubHost)) {
		return errors.New("remote listeners require an https public_url with a non-loopback host")
	}
	if cfg.DDNS != nil {
		if err := validateDDNSConfig(cfg.DDNS, hosts, pubHost); err != nil {
			return err
		}
	}
	if _, err := parsePollInterval(cfg.PollInterval); err != nil {
		return err
	}
	if cfg.MaxLines < 1 || cfg.MaxLines > maxCaptureLines {
		return fmt.Errorf("max_lines must be between 1 and %d", maxCaptureLines)
	}
	if cfg.MaxBytes < minCaptureBytes || cfg.MaxBytes > maxCaptureBytes {
		return fmt.Errorf("max_bytes must be between %d and %d", minCaptureBytes, maxCaptureBytes)
	}
	if cfg.MaxClients < 1 || cfg.MaxClients > maxSSEClients {
		return fmt.Errorf("max_clients must be between 1 and %d", maxSSEClients)
	}
	if cfg.DeviceTTLDays < 1 || cfg.DeviceTTLDays > 30 {
		return errors.New("device_ttl_days must be between 1 and 30")
	}
	if cfg.MaxConnections < cfg.MaxClients || cfg.MaxConnections > 4096 {
		return fmt.Errorf("max_connections must be between max_clients (%d) and 4096", cfg.MaxClients)
	}
	if cfg.MaxDevices < 0 || cfg.MaxDevices > 1000 {
		return errors.New("max_devices must be between 0 (unlimited) and 1000")
	}
	return nil
}

// PublicAllowedHosts returns the TLS-listener Host allowlist: configured
// public hosts plus the public URL host, with loopback names removed.
// A public TLS socket must never accept loopback Host values — local
// administration uses the Unix socket, not a spoofable Host header.
func PublicAllowedHosts(cfg Config) map[string]struct{} {
	out := AllowedHosts(cfg)
	for h := range out {
		if isLoopbackHostname(h) {
			delete(out, h)
		}
	}
	return out
}

// AllowedHosts returns loopback names plus configured public hosts and the
// public URL host, all lowercase. It never trusts a wildcard.
func AllowedHosts(cfg Config) map[string]struct{} {
	out := map[string]struct{}{
		"localhost": {},
		"127.0.0.1": {},
		"::1":       {},
	}
	for _, h := range cfg.PublicHosts {
		if norm, err := normalizeHostname(h); err == nil {
			out[norm] = struct{}{}
		}
	}
	if u, err := parsePublicURL(cfg.PublicURL); err == nil {
		out[hostFromURL(u)] = struct{}{}
	}
	return out
}

// LoadTLS loads and validates the configured certificate/key pair. TLS 1.3 is
// the minimum version; certificate validation is never disabled.
func validateTLSPrivateKey(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat tls private key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("tls private key must be a regular file (not a symlink)")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("tls private key %s has permissions %o; require no group/world access (chmod 600 %s)", path, info.Mode().Perm(), path)
	}
	if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
		return errors.New("tls private key must be owned by the current user")
	}
	return nil
}

// certReloader serves the configured certificate/key pair and picks
// up external renewals (e.g. an operator-run lego/certbot DNS-01 job)
// without a daemon restart — restarting would also reset the
// exposure gate, which must stay off by default. Reloads go through
// exactly the same validation as the initial load; on any error the
// previous certificate keeps being served (covering the two-file
// non-atomic replacement window), unless it has expired, in which
// case handshakes fail closed.
type certReloader struct {
	certFile string
	keyFile  string
	hosts    []string // normalized hostnames the leaf must cover
	logf     func(format string, args ...any)

	mu        sync.Mutex
	cur       *tls.Certificate
	certMod   time.Time
	keyMod    time.Time
	certSize  int64
	keySize   int64
	nextRetry time.Time // negative-cache: earliest next failed-reload retry
	lastErr   string
}

func (r *certReloader) load() (*tls.Certificate, error) {
	if err := validateTLSPrivateKey(r.keyFile); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return nil, fmt.Errorf("load tls certificate: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("tls certificate is empty")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse tls certificate: %w", err)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("tls certificate is not valid at %s (valid %s to %s)", now.Format(time.RFC3339), leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339))
	}
	cert.Leaf = leaf
	for _, h := range r.hosts {
		if err := leaf.VerifyHostname(h); err != nil {
			return nil, fmt.Errorf("tls certificate does not cover host %q: %w", h, err)
		}
	}
	return &cert, nil
}

func (r *certReloader) recordStats(ci, ki os.FileInfo) {
	r.certMod = ci.ModTime()
	r.certSize = ci.Size()
	r.keyMod = ki.ModTime()
	r.keySize = ki.Size()
}

func (r *certReloader) noteMods() {
	ci, cerr := os.Stat(r.certFile)
	ki, kerr := os.Stat(r.keyFile)
	if cerr == nil && kerr == nil {
		r.recordStats(ci, ki)
	}
}

func (r *certReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	ci, cerr := os.Stat(r.certFile)
	ki, kerr := os.Stat(r.keyFile)
	stale := cerr != nil || kerr != nil || ki.Mode().Perm()&0o077 != 0 ||
		!ci.ModTime().Equal(r.certMod) || !ki.ModTime().Equal(r.keyMod) ||
		ci.Size() != r.certSize || ki.Size() != r.keySize
	// Negative cache: while files are broken, retry the expensive
	// load at most every 5s and log each distinct failure once, so
	// a handshake storm on an exposed listener cannot amplify
	// into unbounded log/CPU churn.
	if stale && (r.nextRetry.IsZero() || !now.Before(r.nextRetry)) {
		if nc, err := r.load(); err == nil {
			r.cur = nc
			if cerr == nil && kerr == nil {
				// Record the pre-load stats: a renewal landing
				// mid-load differs from them and reloads again.
				r.recordStats(ci, ki)
			}
			r.nextRetry = time.Time{}
			if r.logf != nil {
				if r.lastErr != "" {
					r.logf("rc: tls certificate reload recovered (expires %s)", nc.Leaf.NotAfter.Format(time.RFC3339))
				} else {
					r.logf("rc: tls certificate reloaded (expires %s)", nc.Leaf.NotAfter.Format(time.RFC3339))
				}
			}
			r.lastErr = ""
		} else {
			r.nextRetry = now.Add(5 * time.Second)
			if r.logf != nil && err.Error() != r.lastErr {
				r.logf("rc: tls certificate reload failed: %v (keeping previous certificate)", err)
			}
			r.lastErr = err.Error()
		}
	}
	if r.cur == nil {
		return nil, errors.New("no valid tls certificate loaded")
	}
	if time.Now().After(r.cur.Leaf.NotAfter) {
		return nil, fmt.Errorf("tls certificate expired at %s", r.cur.Leaf.NotAfter.Format(time.RFC3339))
	}
	return r.cur, nil
}

func LoadTLS(cfg Config) (*tls.Config, error) {
	return loadTLS(cfg, nil)
}

func loadTLS(cfg Config, logf func(format string, args ...any)) (*tls.Config, error) {
	if (cfg.TLSListen == "" && cfg.DirectListen == "" && cfg.DirectListenV4 == "") || cfg.TLSCert == "" || cfg.TLSKey == "" {
		return nil, errors.New("tls is not configured")
	}
	needed := []string{}
	if u, err := parsePublicURL(cfg.PublicURL); err == nil {
		needed = append(needed, hostFromURL(u))
	}
	for _, h := range cfg.PublicHosts {
		if norm, err := normalizeHostname(h); err == nil {
			needed = append(needed, norm)
		}
	}
	sort.Strings(needed)
	seen := make(map[string]bool)
	hosts := []string{}
	for _, h := range needed {
		if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	r := &certReloader{certFile: cfg.TLSCert, keyFile: cfg.TLSKey, hosts: hosts, logf: logf}
	first, err := r.load()
	if err != nil {
		return nil, err
	}
	r.cur = first
	r.noteMods()
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: r.GetCertificate,
	}, nil
}
