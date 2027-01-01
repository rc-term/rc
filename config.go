package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// BuildCommit and BuildDate are stamped at build time via
// -ldflags "-X main.BuildCommit=... -X main.BuildDate=..." (see
// the Makefile build target: short git SHA, "+dirty" when the
// tree was dirty, UTC build timestamp). Unstamped builds (plain
// `go build`) keep "unknown".
var (
	BuildCommit = "unknown"
	BuildDate   = "unknown"
)

// versionWithStamp renders a version with its build stamp, e.g.
// "0.1.0-rc.1+abc1234 built 2026-12-30" (date in yyyy-mm-dd form,
// as stamped by the Makefile). An unknown commit renders the
// bare version.
func versionWithStamp(version, commit, date string) string {
	if commit == "" || commit == "unknown" {
		return version
	}
	s := version + "+" + commit
	if date != "" && date != "unknown" {
		s += " built " + date
	}
	return s
}

// buildInfo is this binary's stamped version string.
func buildInfo() string {
	return versionWithStamp(Version, BuildCommit, BuildDate)
}

const (
	Version           = "0.1.0-rc.1"
	DefaultLabel      = "dev.rc.daemon"
	defaultListen     = "127.0.0.1:8787"
	defaultPubURL     = "http://127.0.0.1:8787"
	defaultPoll       = 350 * time.Millisecond
	defaultMaxLines   = 10000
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

type Config struct {
	Listen          string   `json:"listen"`
	PublicURL       string   `json:"public_url"`
	PublicHosts     []string `json:"public_hosts,omitempty"`
	RequirePoP      bool     `json:"require_pop,omitempty"`
	MaxDevices      int      `json:"max_devices,omitempty"`
	E2EEListen      string   `json:"e2ee_listen,omitempty"`      // loopback ciphertext listener behind an opaque tunnel (Cloudflare Tunnel/ngrok TCP)
	VerifierURL     string   `json:"verifier_url,omitempty"`     // independent static verifier origin URL (https, no fragment/query)
	TunnelMode      string   `json:"tunnel_mode,omitempty"`      // "", "managed" (rc owns cloudflared), "external" (owner-run tunnel)
	CloudflaredPath string   `json:"cloudflared_path,omitempty"` // cloudflared executable (default: PATH lookup)
	TunnelConfig    string   `json:"tunnel_config,omitempty"`    // cloudflared.yml for managed mode (absolute path)
	PollInterval    string   `json:"poll_interval,omitempty"`
	MaxLines        int      `json:"max_lines,omitempty"`
	MaxBytes        int      `json:"max_bytes,omitempty"`
	MaxClients      int      `json:"max_clients,omitempty"`
	DeviceTTLDays   int      `json:"device_ttl_days,omitempty"`
	MaxConnections  int      `json:"max_connections,omitempty"`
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

// decodeConfigFile reads and decodes the config file with all
// file-safety checks (regular file, 0600, owner, size) but no
// semantic validation. exists=false (with DefaultConfig) when
// the file is absent.
func decodeConfigFile(path string) (cfg Config, exists bool, migrated bool, data []byte, err error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := ensurePrivateDir(dir); err != nil {
			return Config{}, false, false, nil, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), false, false, nil, nil
		}
		return Config{}, false, false, nil, fmt.Errorf("stat config: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Config{}, false, false, nil, fmt.Errorf("config %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return Config{}, false, false, nil, fmt.Errorf("config %s has permissions %o; require 0600 (run: chmod 600 %s)", path, info.Mode().Perm(), path)
	}
	if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
		return Config{}, false, false, nil, fmt.Errorf("config %s owned by a different user", path)
	}
	if info.Size() > 64<<10 {
		return Config{}, false, false, nil, errors.New("config file too large")
	}
	data, err = os.ReadFile(path)
	if err != nil {
		return Config{}, false, false, nil, fmt.Errorf("read config: %w", err)
	}
	cfg, migrated, err = decodeConfigWithMigration(data)
	if err != nil {
		return Config{}, false, false, nil, fmt.Errorf("parse config: %w", err)
	}
	return cfg, true, migrated, data, nil
}

// loadConfigReadOnly decodes an existing config WITHOUT creating
// or migrating the file. Diagnostics (rc doctor / rc verify) use
// it so merely inspecting state can never rewrite configuration
// or mask the original error behind a migration failure.
func loadConfigReadOnly(path string) (Config, bool, error) {
	cfg, exists, _, _, err := decodeConfigFile(path)
	return cfg, exists, err
}

func loadOrCreateConfig(path string) (Config, error) {
	cfg, exists, migrated, data, err := decodeConfigFile(path)
	if err != nil {
		return Config{}, err
	}
	if !exists {
		if err := saveConfig(path, cfg); err != nil {
			return Config{}, err
		}
		return cfg, nil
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

// loadConfigForSetup reads an existing config for `rc setup`
// without semantic validation. Setup's job is to repair
// incomplete configurations (e2ee_listen without verifier_url,
// loopback public_url, ...), which strict loading would reject
// before any prompt or default could fix them. File-safety
// checks still apply, and the completed configuration is fully
// validated on save (configureSetupE2EEFull + saveConfig).
func loadConfigForSetup(path string) (Config, bool, error) {
	cfg, exists, _, _, err := decodeConfigFile(path)
	return cfg, exists, err
}

// legacyConfigKeys are fields from older rc versions that current
// builds deliberately no longer accept. Their presence triggers the
// transactional migration below instead of a hard load failure.
var legacyConfigKeys = map[string]bool{
	"reverse_proxy":    true,
	"tls_listen":       true,
	"tls_cert":         true,
	"tls_key":          true,
	"direct_listen":    true,
	"direct_listen_v4": true,
	"pcp_enabled":      true,
	"ddns":             true,
}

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
	remote := cfg.E2EEListen != ""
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
//   - removed legacy keys (reverse_proxy, the deleted direct/TLS
//     listener fields, pcp_enabled, ddns) are dropped and never
//     reactivated; a legacy https public_url without e2ee_listen
//     falls back to the loopback default (the original hostname
//     stays recoverable from the automatic backup for `rc setup`),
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
	for k := range legacyConfigKeys {
		delete(raw, k)
	}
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
	// Legacy direct/TLS configs also carry non-loopback public_hosts,
	// which cannot validate without e2ee_listen: drop those entries
	// (loopback hosts are kept). Only in this migration path — a
	// hand-written config with non-loopback hosts and no legacy keys
	// still fails closed at validation.
	if cfg.E2EEListen == "" {
		kept := cfg.PublicHosts[:0]
		for _, h := range cfg.PublicHosts {
			if isLoopbackHostname(h) {
				kept = append(kept, h)
			}
		}
		cfg.PublicHosts = kept
	}
	// A legacy https public_url without local TLS cannot validate in
	// the current model (no proxy mode): fall back to the loopback
	// default. The original host remains in the backup file and is
	// recovered by `rc setup`.
	if u, perr := parsePublicURL(cfg.PublicURL); perr == nil && u.Scheme == "https" &&
		cfg.E2EEListen == "" {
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

// normalizedOrigin renders scheme://host[:port] with the host
// lowercased, trailing dot removed and a default port dropped, so
// equivalent origins compare equal regardless of spelling.
func normalizedOrigin(u *url.URL) string {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	origin := u.Scheme + "://" + host
	// Numeric port comparison: ":0443" IS port 443 to every URL
	// parser, so string equality would admit a same-origin
	// verifier spelling (closure H10).
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			if (u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) {
				return origin
			}
			origin += ":" + strconv.Itoa(n)
		} else {
			origin += ":" + p
		}
	}
	return origin
}

// verifierOrigin returns scheme://host[:port] of the configured
// verifier URL (the only Origin the E2EE listener accepts).
func verifierOrigin(cfg Config) (string, error) {
	u, err := parseVerifierURL(cfg.VerifierURL)
	if err != nil {
		return "", err
	}
	// Normalized form so Origin matching compares like with like.
	return normalizedOrigin(u), nil
}

// verifierSharesRelayOrigin reports whether the configured
// verifier and public (relay) URLs resolve to the same normalized
// origin — the configuration ValidateConfig rejects.
func verifierSharesRelayOrigin(cfg Config) bool {
	vu, verr := parseVerifierURL(cfg.VerifierURL)
	if verr != nil {
		return false
	}
	pu, perr := parsePublicURL(cfg.PublicURL)
	if perr != nil {
		return false
	}
	return normalizedOrigin(vu) == normalizedOrigin(pu)
}

// isOfficialVerifierHost reports whether u is served from the
// official rc-term.github.io verifier origin.
func isOfficialVerifierHost(u *url.URL) bool {
	h := strings.TrimSuffix(hostFromURL(u), ".")
	return h == "rc-term.github.io"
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
	remote := cfg.E2EEListen != ""
	if remote && !cfg.RequirePoP {
		return errors.New("e2ee_listen requires require_pop=true (device-bound proof of possession on every sensitive operation)")
	}
	if remote && cfg.MaxDevices != 1 {
		return errors.New("remote listeners require max_devices=1 (single-owner mode); set \"max_devices\": 1 or remove the remote listener")
	}
	// The bootstrap verifier MUST live on a different origin than
	// the relay: whoever serves the verifier origin can read the
	// enrollment fragment and run code in the trusted origin, so
	// pointing it at the tunnel origin collapses the documented
	// trust separation (SECURITY.md). Compare normalized origins
	// (scheme + host, default ports dropped, paths ignored).
	if remote {
		vu, verr := parseVerifierURL(cfg.VerifierURL)
		pu, perr := parsePublicURL(cfg.PublicURL)
		if verr == nil && perr == nil && normalizedOrigin(vu) == normalizedOrigin(pu) {
			return errors.New("verifier_url must use a different origin than public_url: the independent bootstrap verifier must never share an origin with the untrusted relay")
		}
	}
	u, err := parsePublicURL(cfg.PublicURL)
	if err != nil {
		return err
	}
	if u.Scheme == "https" && cfg.E2EEListen == "" {
		return errors.New("https public_url requires e2ee_listen (remote access only via the encrypted tunnel listener)")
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
		if !isLoopbackHostname(norm) && (u.Scheme != "https" || cfg.E2EEListen == "") {
			return errors.New("non-loopback public_hosts require an https public_url with e2ee_listen")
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
