package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	stateVersion        = 1
	enrollmentTTL       = 5 * time.Minute
	maxPendingEnroll    = 8
	maxStateSize        = 1 << 20
	lastSeenPersistGate = 5 * time.Minute
)

var (
	errInvalidEnrollment = errors.New("invalid or expired enrollment")
	errUnauthorized      = errors.New("unauthorized")
	errDeviceNotFound    = errors.New("device not found")
	errAmbiguousDevice   = errors.New("device id is ambiguous")
	errShareNotFound     = errors.New("shared session not found")
)

type Device struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	TokenHash    string    `json:"token_hash"`
	PublicKey    string    `json:"pubkey,omitempty"`
	ProtoVersion int       `json:"proto_version,omitempty"`
	KeyAlg       string    `json:"key_alg,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type DeviceView struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Expired    bool      `json:"expired"`
	HasKey     bool      `json:"has_key,omitempty"`
}

type Share struct {
	SessionID string `json:"session_id"`
	Name      string `json:"name"`
	Created   int64  `json:"session_created"`
	// ServerPID is retained only so state files written by the old
	// tmux backend still load; legacy shares (KeeperPID == 0) never
	// match a keeper session and are cleared by `rc off`.
	ServerPID int `json:"tmux_server_pid,omitempty"`
	// Keeper identity (native backend): keeper PID + start token.
	KeeperPID     int       `json:"keeper_pid,omitempty"`
	KeeperStarted int64     `json:"keeper_started,omitempty"`
	AddedAt       time.Time `json:"added_at"`
}

type persistedState struct {
	Version int      `json:"version"`
	Devices []Device `json:"devices"`
	Shares  []Share  `json:"shares"`

	// ResharePending holds the exact share identities cleared by
	// the most recent revoking Off(), so enabling exposure again
	// restores precisely those sessions (delta5 D5-05) — never
	// explicitly unshared or never-shared ones. Entries leave the
	// set on restore, on manual share, on unshare, or when the
	// keeper no longer matches the recorded identity.
	ResharePending []Share `json:"reshare_pending,omitempty"`

	// E2EE bundle policy (additive; zero values are the
	// pre-E2EE defaults: nothing published, nothing required).
	BundleVersion    uint32 `json:"bundle_version,omitempty"`
	MinBundleVersion uint32 `json:"min_bundle_version,omitempty"`
	// BundleSHA is the SHA-256 (hex) of the app bytes published
	// at BundleVersion. A binary upgrade serving different bytes
	// at the same version would be rejected by pinned phones
	// (same-version hash pin), so content changes must advance
	// the version atomically with the digest (M10).
	BundleSHA string `json:"bundle_sha,omitempty"`
}

type enrollment struct {
	codeHash [32]byte
	expires  time.Time
}

type Store struct {
	mu          sync.Mutex
	path        string
	state       persistedState
	enrollments map[[32]byte]enrollment
	deviceTTL   time.Duration
	now         func() time.Time
	dirty       bool
	lastPersist time.Time
	maxDevices  int // 0 = unlimited; enforced at enrollment (single-owner mode: 1)
	// Share generations (memory-only): every add/remove of a
	// session bumps its generation, tombstones retained. Work
	// authorized under generation N (capture, paste, subscription
	// events) revalidates N at use time, so an unshare that
	// returns can never be followed by a capture or input that
	// was authorized before it — even across unshare+re-share of
	// the same session, which yields a different generation.
	shareGenCounter uint64
	shareGens       map[string]uint64
}

var errDeviceLimit = errors.New("device limit reached")

// SetMaxDevices sets the enrollment cap (0 = unlimited). Called by the
// daemon from config at startup; tests set it directly.
func (s *Store) SetMaxDevices(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxDevices = n
}

// ActiveDeviceCount reports non-expired devices (the enrollment budget).
func (s *Store) ActiveDeviceCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	n := 0
	for _, d := range s.state.Devices {
		if now.Before(d.ExpiresAt) {
			n++
		}
	}
	return n
}

// OldestActiveDevice returns the oldest non-expired device, for
// Mac-authorized replacement pairing (rc pair --replace).
func (s *Store) OldestActiveDevice() (DeviceView, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var best *Device
	for i := range s.state.Devices {
		d := &s.state.Devices[i]
		if !now.Before(d.ExpiresAt) {
			continue
		}
		if best == nil || d.CreatedAt.Before(best.CreatedAt) {
			best = d
		}
	}
	if best == nil {
		return DeviceView{}, false
	}
	return DeviceView{
		ID:        best.ID,
		Name:      best.Name,
		CreatedAt: best.CreatedAt,
		ExpiresAt: best.ExpiresAt,
		HasKey:    best.PublicKey != "",
	}, true
}

func NewStore(path string, deviceTTL time.Duration) (*Store, error) {
	if deviceTTL <= 0 {
		deviceTTL = defaultDeviceTTL
	}
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	s := &Store{
		path:        path,
		enrollments: make(map[[32]byte]enrollment),
		shareGens:   make(map[string]uint64),
		deviceTTL:   deviceTTL,
		now:         time.Now,
		state:       persistedState{Version: stateVersion},
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	info, err := os.Lstat(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat state: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("state %s is not a regular file", s.path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("state %s has permissions %o; require 0600 (run: chmod 600 %s)", s.path, info.Mode().Perm(), s.path)
	}
	if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
		return fmt.Errorf("state %s owned by a different user", s.path)
	}
	if info.Size() > maxStateSize {
		return errors.New("state file too large")
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return fmt.Errorf("read state: %w", err)
	}
	var st persistedState
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return fmt.Errorf("parse state: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("state file contains trailing data")
	}
	if st.Version != stateVersion {
		return fmt.Errorf("unsupported state version %d", st.Version)
	}
	seenID := make(map[string]bool)
	seenHash := make(map[string]bool)
	for i := range st.Devices {
		d := &st.Devices[i]
		if d.ID == "" || hasControl(d.ID) || seenID[d.ID] {
			return errors.New("invalid or duplicate device id in state")
		}
		seenID[d.ID] = true
		if !isHexSHA256(d.TokenHash) || seenHash[d.TokenHash] {
			return errors.New("invalid or duplicate device token hash in state")
		}
		seenHash[d.TokenHash] = true
		name, err := validateDeviceName(d.Name)
		if err != nil {
			return fmt.Errorf("invalid device name in state: %w", err)
		}
		d.Name = name
		if d.PublicKey != "" {
			if _, err := parseDevicePublicKey(d.PublicKey); err != nil {
				return fmt.Errorf("invalid device public key in state: %w", err)
			}
			// Devices enrolled before protocol versioning existed are
			// v1 by construction (the only protocol ever shipped).
			if d.ProtoVersion == 0 {
				d.ProtoVersion = currentProtoVersion
			}
			if d.KeyAlg == "" {
				d.KeyAlg = deviceKeyAlg
			}
		}
		if d.CreatedAt.IsZero() || d.ExpiresAt.IsZero() || d.ExpiresAt.Before(d.CreatedAt) {
			return errors.New("invalid device timestamps in state")
		}
	}
	seenSession := make(map[string]bool)
	for _, sh := range st.Shares {
		// Keeper shares pin KeeperPID (+start token); legacy tmux
		// shares pin ServerPID with KeeperPID 0. Either identity is
		// valid state (matching stays fail-closed).
		if !validBackendSessionID(sh.SessionID) || sh.Created <= 0 || (sh.KeeperPID <= 0 && sh.ServerPID <= 0) || sh.Name == "" || hasControl(sh.Name) {
			return errors.New("invalid shared session in state")
		}
		if seenSession[sh.SessionID] {
			return errors.New("duplicate shared session in state")
		}
		seenSession[sh.SessionID] = true
	}
	// Pending-restore records (delta5 D5-05) get the same identity
	// validation; entries already shared are dropped (superseded).
	seenPending := make(map[string]bool)
	pending := st.ResharePending[:0]
	for _, sh := range st.ResharePending {
		if !validBackendSessionID(sh.SessionID) || sh.Created <= 0 || (sh.KeeperPID <= 0 && sh.ServerPID <= 0) || sh.Name == "" || hasControl(sh.Name) {
			return errors.New("invalid pending-restore session in state")
		}
		if seenPending[sh.SessionID] {
			return errors.New("duplicate pending-restore session in state")
		}
		seenPending[sh.SessionID] = true
		if seenSession[sh.SessionID] {
			continue
		}
		pending = append(pending, sh)
	}
	st.ResharePending = pending
	s.state = st
	// Assign a live generation to every loaded share (closure
	// H09): generation 0 must never be issued by MatchShareGen
	// in-process, or an unshare+re-share across a restart would
	// validate against the plain-existence check.
	for _, sh := range st.Shares {
		s.bumpShareGenLocked(sh.SessionID)
	}
	return nil
}

func clonePersistedState(st persistedState) persistedState {
	out := persistedState{Version: st.Version, BundleVersion: st.BundleVersion, MinBundleVersion: st.MinBundleVersion, BundleSHA: st.BundleSHA}
	if st.Devices != nil {
		out.Devices = append([]Device(nil), st.Devices...)
	}
	if st.Shares != nil {
		out.Shares = append([]Share(nil), st.Shares...)
	}
	if st.ResharePending != nil {
		out.ResharePending = append([]Share(nil), st.ResharePending...)
	}
	return out
}

// commitMutation saves the current in-memory state and rolls back to the prior
// snapshot on any persistence error so callers never observe a half-committed
// authorization change.
func (s *Store) commitMutation(old persistedState, oldDirty bool) error {
	if err := s.saveLocked(); err != nil {
		s.state = old
		s.dirty = oldDirty
		return err
	}
	return nil
}

func (s *Store) saveLocked() error {
	if s.state.Devices == nil {
		s.state.Devices = []Device{}
	}
	if s.state.Shares == nil {
		s.state.Shares = []Share{}
	}
	b, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if len(b) > maxStateSize {
		// Refuse to persist a state the loader would reject on
		// restart (which would brick the daemon): callers roll
		// back via commitMutation, so nothing is lost.
		return fmt.Errorf("persist state: serialized state is %d bytes, over the %d-byte limit; remove stale devices/shares (rc revoke / rc unshare)", len(b), maxStateSize)
	}
	if err := writeFileAtomic(s.path, b, 0o600); err != nil {
		if errors.Is(err, errSyncUncertain) {
			// The rename already replaced state on disk, so the new
			// in-memory state is the truthful one: commit it (mark
			// clean) instead of letting callers roll back to a
			// snapshot disk no longer holds. Only crash durability
			// of that rename is uncertain.
			s.dirty = false
			s.lastPersist = s.now()
			return nil
		}
		return fmt.Errorf("persist state: %w", err)
	}
	s.dirty = false
	s.lastPersist = s.now()
	return nil
}

func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	return s.saveLocked()
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func hashTokenBytes(token string) [32]byte {
	return sha256.Sum256([]byte(token))
}

// parseDevicePublicKey parses a base64url SPKI device proof-of-possession
// public key and requires ECDSA on P-256 (the one curve WebCrypto browsers
// persist reliably in IndexedDB across iOS contexts).
func parseDevicePublicKey(pubkeyB64u string) (*ecdsa.PublicKey, error) {
	if len(pubkeyB64u) > 256 {
		return nil, errors.New("device public key too large")
	}
	// Strict canonical form: Go's decoder silently ignores \r/\n, which
	// would otherwise be persisted verbatim and injected into signed
	// messages. Reject controls and any non-canonical encoding (padding).
	if hasControl(pubkeyB64u) {
		return nil, errors.New("device public key contains control characters")
	}
	der, err := base64.RawURLEncoding.DecodeString(pubkeyB64u)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(der) != pubkeyB64u {
		return nil, errors.New("device public key is not canonical base64url")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("device public key must be ECDSA P-256")
	}
	return ec, nil
}

func randomToken(n int) (string, error) {
	if n < 16 {
		return "", errors.New("token entropy too low")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("secure random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validateDeviceName(name string) (string, error) {
	if !utf8.ValidString(name) {
		return "", errors.New("invalid utf-8")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Device"
	}
	if utf8.RuneCountInString(name) > 64 {
		return "", errors.New("device name too long (max 64 characters)")
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return "", errors.New("device name contains control characters")
		}
	}
	return name, nil
}

// CreateEnrollment creates a short-lived single-use enrollment in memory:
// a high-entropy capability carried in the URL path (server-verifiable, so
// the enrollment page can be gated without consuming anything) plus the
// enrollment secret carried in the URL fragment (never sent to the server
// in a URL; transmitted once in the enrollment POST body). Only hashes are
// stored.
func (s *Store) CreateEnrollment() (string, string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createEnrollmentLocked(false)
}

// CreateReplacementEnrollment atomically clears every pending
// enrollment and issues a fresh one under a single store lock
// hold, so no older link can be redeemed between the clear and
// the create (pair --replace linearization). The newest link
// always wins; a concurrent pairing's link is invalidated.
func (s *Store) CreateReplacementEnrollment() (string, string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.createEnrollmentLocked(true)
}

func (s *Store) createEnrollmentLocked(clearExisting bool) (string, string, time.Time, error) {
	now := s.now()
	for h, e := range s.enrollments {
		if !now.Before(e.expires) {
			delete(s.enrollments, h)
		}
	}
	if clearExisting {
		s.enrollments = make(map[[32]byte]enrollment)
	}
	if len(s.enrollments) >= maxPendingEnroll {
		return "", "", time.Time{}, errors.New("too many pending pairings; wait for an existing code to expire")
	}
	capability, err := randomToken(32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	secret, err := randomToken(32)
	if err != nil {
		return "", "", time.Time{}, err
	}
	exp := now.Add(enrollmentTTL)
	s.enrollments[hashTokenBytes(capability)] = enrollment{codeHash: hashTokenBytes(secret), expires: exp}
	return capability, secret, exp, nil
}

// CancelEnrollments drops every pending enrollment capability
// (memory-only state). Used by suspend-off so no redeemable
// capability survives into the next exposure window.
func (s *Store) CancelEnrollments() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enrollments = make(map[[32]byte]enrollment)
}

// ValidEnrollment reports whether capability names a live (unexpired,
// unconsumed) enrollment without consuming it, so enrollment page and
// asset requests — including browser prefetch and link previews — can be
// served safely. Expired entries are dropped.
func (s *Store) ValidEnrollment(capability string) bool {
	if capability == "" || len(capability) > 256 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h := hashTokenBytes(capability)
	e, ok := s.enrollments[h]
	if !ok {
		return false
	}
	if !s.now().Before(e.expires) {
		delete(s.enrollments, h)
		return false
	}
	return true
}

// ConsumeEnrollment redeems a single-use enrollment (capability + secret)
// and creates an independent device with a persistent opaque session
// token. Only hashes are stored. A mismatched secret does not consume the
// enrollment; a correct pair is deleted atomically under the store lock,
// and restored only if device persistence fails.
// ConsumeEnrollmentWithPubkey atomically redeems an enrollment,
// optionally binding a device proof-of-possession public key (SPKI,
// base64url, ECDSA P-256) to the new device. A malformed public key
// is rejected as an invalid enrollment before consumption, so it
// never burns a legitimate link.
// errEnrollmentWindow is returned when the exposure-window gate
// refuses an enrollment commit (closure H08 delta3). The
// capability is NOT consumed in this case.
var errEnrollmentWindow = errors.New("enrollment window changed; refusing to commit")

func (s *Store) ConsumeEnrollmentWithPubkey(capability, secret, name, pubkeyB64u string) (Device, string, error) {
	return s.consumeEnrollmentGated(capability, secret, name, pubkeyB64u, nil)
}

// ConsumeEnrollmentWithPubkeyGated is ConsumeEnrollmentWithPubkey
// with an atomic pre-commit gate: allow (when non-nil) is
// evaluated under s.mu immediately before the enrollment is
// consumed and the device persisted, so the commit linearizes
// at the gate check — no commit-then-revoke window. A false
// gate returns errEnrollmentWindow without consuming the
// capability. allow must be cheap and non-blocking.
func (s *Store) ConsumeEnrollmentWithPubkeyGated(capability, secret, name, pubkeyB64u string, allow func() bool) (Device, string, error) {
	return s.consumeEnrollmentGated(capability, secret, name, pubkeyB64u, allow)
}

func (s *Store) consumeEnrollmentGated(capability, secret, name, pubkeyB64u string, allow func() bool) (Device, string, error) {
	name, err := validateDeviceName(name)
	if err != nil {
		return Device{}, "", err
	}
	if pubkeyB64u != "" {
		if _, err := parseDevicePublicKey(pubkeyB64u); err != nil {
			return Device{}, "", errInvalidEnrollment
		}
	}
	if capability == "" || len(capability) > 256 || secret == "" || len(secret) > 256 {
		return Device{}, "", errInvalidEnrollment
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	h := hashTokenBytes(capability)
	e, ok := s.enrollments[h]
	if !ok || !now.Before(e.expires) {
		delete(s.enrollments, h)
		return Device{}, "", errInvalidEnrollment
	}
	codeHash := hashTokenBytes(secret)
	if subtle.ConstantTimeCompare(codeHash[:], e.codeHash[:]) != 1 {
		return Device{}, "", errInvalidEnrollment
	}
	// Single-owner cap: reject (without consuming) at the device limit.
	// Checked only after the secret matches, under the same lock, so the
	// generic web 404 carries no extra signal. The capability stays
	// redeemable after a Mac-side revoke within its TTL.
	if s.maxDevices > 0 {
		active := 0
		for _, d := range s.state.Devices {
			if now.Before(d.ExpiresAt) {
				active++
			}
		}
		if active >= s.maxDevices {
			return Device{}, "", errDeviceLimit
		}
	}
	// Atomic pre-commit gate (closure H08 delta3): evaluated
	// under s.mu after secret+limit validation, before the
	// capability is consumed or anything persists.
	if allow != nil && !allow() {
		return Device{}, "", errEnrollmentWindow
	}
	// Single-use: consume before any further work, restoring on any failure.
	delete(s.enrollments, h)
	restoreEnrollment := func() { s.enrollments[h] = e }

	// Regenerate on the (astronomically unlikely) ID collision: load()
	// rejects duplicate IDs, so persisting a duplicate would brick the
	// next daemon start.
	var deviceID string
	for {
		idBytes := make([]byte, 9)
		if _, err := rand.Read(idBytes); err != nil {
			restoreEnrollment()
			return Device{}, "", fmt.Errorf("secure random: %w", err)
		}
		deviceID = "dev-" + hex.EncodeToString(idBytes)
		collision := false
		for _, existing := range s.state.Devices {
			if existing.ID == deviceID {
				collision = true
				break
			}
		}
		if !collision {
			break
		}
	}
	rawToken, err := randomToken(32)
	if err != nil {
		restoreEnrollment()
		return Device{}, "", err
	}
	d := Device{
		ID:         deviceID,
		Name:       name,
		TokenHash:  hashToken(rawToken),
		PublicKey:  pubkeyB64u,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(s.deviceTTL),
	}
	if pubkeyB64u != "" {
		d.ProtoVersion = currentProtoVersion
		d.KeyAlg = deviceKeyAlg
	}
	oldDirty := s.dirty
	s.state.Devices = append(s.state.Devices, d)
	s.dirty = true
	if err := s.saveLocked(); err != nil {
		// Remove the in-memory device and restore the enrollment code so a
		// failed persistence creates no device and leaves the code retryable.
		s.state.Devices = s.state.Devices[:len(s.state.Devices)-1]
		s.dirty = oldDirty
		restoreEnrollment()
		return Device{}, "", err
	}
	return d, rawToken, nil
}

// Authenticate resolves a device session token. It fails closed for missing,
// unknown, expired or malformed tokens. It has no side effects: activity
// (last-seen) is recorded separately via TouchDevice, only after the
// caller has verified proof of possession (or full cookie auth for a
// keyless local device), never on the cookie-only bootstrap paths.
func (s *Store) Authenticate(token string) (Device, error) {
	if token == "" || len(token) > 256 {
		return Device{}, errUnauthorized
	}
	hash := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for i := range s.state.Devices {
		d := &s.state.Devices[i]
		if subtle.ConstantTimeCompare([]byte(d.TokenHash), []byte(hash)) != 1 {
			continue
		}
		if !now.Before(d.ExpiresAt) {
			return Device{}, errUnauthorized
		}
		return *d, nil
	}
	return Device{}, errUnauthorized
}

// TouchDevice records throttled device activity. Failures roll back the
// in-memory timestamp and are otherwise ignored: activity tracking must
// never turn a successful authenticated request into a failure.
func (s *Store) TouchDevice(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for i := range s.state.Devices {
		d := &s.state.Devices[i]
		if d.ID != id {
			continue
		}
		if now.Sub(d.LastSeenAt) > time.Minute {
			oldSeen := d.LastSeenAt
			oldDirty := s.dirty
			d.LastSeenAt = now
			s.dirty = true
			if now.Sub(s.lastPersist) > lastSeenPersistGate {
				if err := s.saveLocked(); err != nil {
					d.LastSeenAt = oldSeen
					s.dirty = oldDirty
				}
			}
		}
		return
	}
}

// DeviceByID resolves a live device by ID for channel-bound
// authentication (E2EE flight 3). Unlike Authenticate it takes no
// token: possession is proven by signature. Expired devices fail.
func (s *Store) DeviceByID(id string) (Device, bool) {
	if id == "" || len(id) > 256 {
		return Device{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.state.Devices {
		if d.ID == id {
			if !s.now().Before(d.ExpiresAt) {
				return Device{}, false
			}
			return d, true
		}
	}
	return Device{}, false
}

// DeviceByPubkey resolves a live device by its enrolled P-256
// public key (base64url SPKI). Used for enrollment-retry
// idempotence: a phone that lost the handshake "ready" frame can
// redeem its already-consumed enrollment again with the same key
// and recover the same device instead of being stranded at the
// cap. Possession is still proven by the flight-3 signature.
func (s *Store) DeviceByPubkey(pubkeyB64u string) (Device, bool) {
	if pubkeyB64u == "" || len(pubkeyB64u) > 256 {
		return Device{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.state.Devices {
		if d.PublicKey == pubkeyB64u {
			if !s.now().Before(d.ExpiresAt) {
				return Device{}, false
			}
			return d, true
		}
	}
	return Device{}, false
}

// BundleVersions reports the current published bundle version and the
// enforced minimum (0 until the first publish).
func (s *Store) BundleVersions() (current, minimum uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.BundleVersion, s.state.MinBundleVersion
}

// EnsureBundleVersion publishes shaHex iff nothing is published
// yet or the published digest differs (binary upgrade serving
// new app bytes): the version advances and the digest is
// recorded in the same persisted mutation, and the fresh-
// enrollment floor rises to the new version so a relay cannot
// replay a still-valid older signed bundle to a fresh profile.
// Same digest returns the current version unchanged. Rollback
// on persistence failure, like other mutations.
func (s *Store) EnsureBundleVersion(shaHex string) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.BundleVersion > 0 && s.state.BundleSHA == shaHex {
		return s.state.BundleVersion, nil
	}
	oldVersion, oldSHA, oldMin := s.state.BundleVersion, s.state.BundleSHA, s.state.MinBundleVersion
	oldDirty := s.dirty
	s.state.BundleVersion++
	s.state.BundleSHA = shaHex
	s.state.MinBundleVersion = s.state.BundleVersion
	s.dirty = true
	if err := s.saveLocked(); err != nil {
		s.state.BundleVersion, s.state.BundleSHA, s.state.MinBundleVersion = oldVersion, oldSHA, oldMin
		s.dirty = oldDirty
		return 0, err
	}
	return s.state.BundleVersion, nil
}

// PublishBundleVersion increments and persists the published bundle
// version for shaHex (explicit operator roll-forward; rollback on
// persistence failure, like other mutations). The minimum floor is
// left unchanged — raising it is EnsureBundleVersion's job.
func (s *Store) PublishBundleVersion(shaHex string) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	oldVersion, oldSHA := s.state.BundleVersion, s.state.BundleSHA
	oldDirty := s.dirty
	s.state.BundleVersion++
	s.state.BundleSHA = shaHex
	s.dirty = true
	if err := s.saveLocked(); err != nil {
		s.state.BundleVersion, s.state.BundleSHA = oldVersion, oldSHA
		s.dirty = oldDirty
		return 0, err
	}
	return s.state.BundleVersion, nil
}

// SetMinBundleVersion persists the minimum accepted bundle version.
// It may not exceed the currently published version (that would lock
// out every client); the owner lowers it only by publishing first.
func (s *Store) SetMinBundleVersion(v uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v > s.state.BundleVersion {
		return fmt.Errorf("minimum bundle version %d exceeds published version %d", v, s.state.BundleVersion)
	}
	oldMin := s.state.MinBundleVersion
	oldDirty := s.dirty
	s.state.MinBundleVersion = v
	s.dirty = true
	if err := s.saveLocked(); err != nil {
		s.state.MinBundleVersion = oldMin
		s.dirty = oldDirty
		return err
	}
	return nil
}

// ReconcileSingleOwner brings legacy persisted state in line with the
// single-owner invariants enforced for new enrollments: device
// expiries are clamped to maxTTL past creation, and if more than
// maxDevices devices are still active, all but the newest are
// revoked. Called at daemon startup when a remote listener is
// configured, so an upgraded install cannot silently keep excess
// devices or decade-long expiries the operator believes are gone.
// Returns whether state changed. Transactional like other mutations.
func (s *Store) ReconcileSingleOwner(maxDevices int, maxTTL time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	backup := append([]Device(nil), s.state.Devices...)
	oldDirty := s.dirty
	changed := false
	for i := range s.state.Devices {
		d := &s.state.Devices[i]
		if lim := d.CreatedAt.Add(maxTTL); d.ExpiresAt.After(lim) {
			d.ExpiresAt = lim
			changed = true
		}
	}
	if maxDevices > 0 {
		var active []int
		for i := range s.state.Devices {
			if now.Before(s.state.Devices[i].ExpiresAt) {
				active = append(active, i)
			}
		}
		if len(active) > maxDevices {
			sort.Slice(active, func(a, b int) bool {
				return s.state.Devices[active[a]].CreatedAt.After(s.state.Devices[active[b]].CreatedAt)
			})
			keep := make(map[int]bool, maxDevices)
			for _, idx := range active[:maxDevices] {
				keep[idx] = true
			}
			kept := s.state.Devices[:0]
			for i, d := range s.state.Devices {
				if keep[i] || !now.Before(d.ExpiresAt) {
					kept = append(kept, d)
				}
			}
			s.state.Devices = kept
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	s.dirty = true
	if err := s.saveLocked(); err != nil {
		s.state.Devices = backup
		s.dirty = oldDirty
		return false, err
	}
	return true, nil
}

func (s *Store) ListDevices() []DeviceView {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make([]DeviceView, 0, len(s.state.Devices))
	for _, d := range s.state.Devices {
		out = append(out, DeviceView{
			ID:         d.ID,
			Name:       d.Name,
			CreatedAt:  d.CreatedAt,
			LastSeenAt: d.LastSeenAt,
			ExpiresAt:  d.ExpiresAt,
			Expired:    !now.Before(d.ExpiresAt),
			HasKey:     d.PublicKey != "",
		})
	}
	return out
}

func (s *Store) Revoke(idOrPrefix string) (DeviceView, error) {
	idOrPrefix = strings.TrimSpace(idOrPrefix)
	if idOrPrefix == "" || len(idOrPrefix) > 128 {
		return DeviceView{}, errDeviceNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	match := -1
	for i, d := range s.state.Devices {
		if d.ID == idOrPrefix {
			match = i
			break
		}
		if strings.HasPrefix(d.ID, idOrPrefix) {
			if match >= 0 {
				return DeviceView{}, errAmbiguousDevice
			}
			match = i
		}
	}
	if match < 0 {
		return DeviceView{}, errDeviceNotFound
	}
	d := s.state.Devices[match]
	old := clonePersistedState(s.state)
	oldDirty := s.dirty
	s.state.Devices = append(s.state.Devices[:match], s.state.Devices[match+1:]...)
	s.dirty = true
	if err := s.commitMutation(old, oldDirty); err != nil {
		return DeviceView{}, err
	}
	return DeviceView{
		ID:         d.ID,
		Name:       d.Name,
		CreatedAt:  d.CreatedAt,
		LastSeenAt: d.LastSeenAt,
		ExpiresAt:  d.ExpiresAt,
		Expired:    !now.Before(d.ExpiresAt),
		HasKey:     d.PublicKey != "",
	}, nil
}

// Off atomically revokes all devices and clears all shared sessions in one
// state-file update. On failure nothing changes.
func (s *Store) Off() (devices int, shares int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	devices = len(s.state.Devices)
	shares = len(s.state.Shares)
	if devices == 0 && shares == 0 {
		// Still drop pending enrollments atomically: emergency off
		// must not leave a redeemable enrollment behind.
		s.enrollments = make(map[[32]byte]enrollment)
		return 0, 0, nil
	}
	old := clonePersistedState(s.state)
	oldDirty := s.dirty
	genSnap, genCounter := s.snapshotShareGensLocked()
	for _, sh := range old.Shares {
		s.bumpShareGenLocked(sh.SessionID)
	}
	s.state.Devices = []Device{}
	s.state.Shares = []Share{}
	// Record the exact identities just cleared for restore on the
	// next enable (delta5 D5-05). A repeated Off with no shares
	// leaves the recorded set untouched (early return above).
	if len(old.Shares) > 0 {
		s.state.ResharePending = append([]Share(nil), old.Shares...)
	}
	s.dirty = true
	if err := s.commitMutation(old, oldDirty); err != nil {
		s.restoreShareGensLocked(genSnap, genCounter)
		return 0, 0, err
	}
	// Clear enrollments under the same lock hold, after the commit:
	// a concurrent redemption either lands before Off (and is wiped
	// above) or after (and finds no live enrollment).
	s.enrollments = make(map[[32]byte]enrollment)
	return devices, shares, nil
}

func (s *Store) ClearPendingEnrollments() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enrollments = make(map[[32]byte]enrollment)
}

func (s *Store) AddShare(meta backendSession) (Share, bool, error) {
	if !validBackendSessionID(meta.ID) || meta.Created <= 0 || meta.KeeperPID <= 0 || meta.Name == "" || hasControl(meta.Name) {
		return Share{}, false, errors.New("invalid session metadata")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.state.Shares {
		if existing.SessionID == meta.ID &&
			existing.Name == meta.Name &&
			existing.Created == meta.Created &&
			existing.KeeperPID == meta.KeeperPID &&
			existing.KeeperStarted == meta.KeeperStarted {
			// Already shared exactly: a stale pending-restore
			// record for this session is superseded — drop and
			// persist it even on the dedupe path (delta5 D5-05).
			if hasPendingLocked(s.state, meta.ID) {
				old := clonePersistedState(s.state)
				oldDirty := s.dirty
				dropPendingLocked(&s.state, meta.ID)
				s.dirty = true
				if err := s.commitMutation(old, oldDirty); err != nil {
					return Share{}, false, err
				}
			}
			return existing, false, nil
		}
	}
	old := clonePersistedState(s.state)
	// A manual (or restored) share supersedes any pending restore
	// record for the same session (delta5 D5-05). The drop rides
	// along in this mutation's commit (rollback restores it).
	dropPendingLocked(&s.state, meta.ID)
	oldDirty := s.dirty
	genSnap, genCounter := s.snapshotShareGensLocked()
	// Drop stale records with the same name or id before pinning the new identity.
	filtered := s.state.Shares[:0]
	dropped := make(map[string]struct{})
	for _, existing := range s.state.Shares {
		if existing.SessionID == meta.ID || existing.Name == meta.Name {
			dropped[existing.SessionID] = struct{}{}
			continue
		}
		filtered = append(filtered, existing)
	}
	share := Share{
		SessionID:     meta.ID,
		Name:          meta.Name,
		Created:       meta.Created,
		KeeperPID:     meta.KeeperPID,
		KeeperStarted: meta.KeeperStarted,
		AddedAt:       s.now(),
	}
	s.state.Shares = append(filtered, share)
	// New share identity (and every dropped stale one) gets a
	// fresh generation: work authorized under the old records
	// can never validate against this share.
	s.bumpShareGenLocked(meta.ID)
	for sid := range dropped {
		if sid != meta.ID {
			s.bumpShareGenLocked(sid)
		}
	}
	s.dirty = true
	if err := s.commitMutation(old, oldDirty); err != nil {
		s.restoreShareGensLocked(genSnap, genCounter)
		return Share{}, false, err
	}
	return share, true, nil
}

// hasPendingLocked reports whether sid has a pending-restore
// record. Caller holds s.mu (or owns the state copy).
func hasPendingLocked(st persistedState, sid string) bool {
	for _, p := range st.ResharePending {
		if p.SessionID == sid {
			return true
		}
	}
	return false
}

// dropPendingLocked removes every pending-restore record for sid.
// Caller holds s.mu (or owns the state copy).
func dropPendingLocked(st *persistedState, sid string) {
	if len(st.ResharePending) == 0 {
		return
	}
	filtered := st.ResharePending[:0]
	for _, p := range st.ResharePending {
		if p.SessionID != sid {
			filtered = append(filtered, p)
		}
	}
	st.ResharePending = filtered
}

// PendingReshares returns a copy of the pending-restore set:
// exact share identities cleared by the last revoking Off().
func (s *Store) PendingReshares() []Share {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Share(nil), s.state.ResharePending...)
}

// DropPendingReshares removes pending-restore records for the
// given session IDs in one persisted mutation (used to forget
// identities whose keeper died or no longer matches exactly).
func (s *Store) DropPendingReshares(sids ...string) error {
	if len(sids) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := clonePersistedState(s.state)
	oldDirty := s.dirty
	changed := false
	for _, sid := range sids {
		if hasPendingLocked(s.state, sid) {
			dropPendingLocked(&s.state, sid)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	s.dirty = true
	return s.commitMutation(old, oldDirty)
}

// RestoreShare atomically consumes a pending-restore record and
// registers the share, ONLY if the pending record still exists
// with the exact identity (delta6 D5-06): the membership check
// and the commit happen under one s.mu hold, so a concurrent
// unshare (which removes the pending record under authGate) can
// never be undone by a stale restore loop that snapshotted the
// pending list earlier. Returns committed=false (no error) when
// the pending record is already gone.
func (s *Store) RestoreShare(meta backendSession) (Share, bool, error) {
	if !validBackendSessionID(meta.ID) || meta.Created <= 0 || meta.KeeperPID <= 0 || meta.Name == "" || hasControl(meta.Name) {
		return Share{}, false, errors.New("invalid session metadata")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for _, p := range s.state.ResharePending {
		if p.SessionID == meta.ID && p.Name == meta.Name && p.Created == meta.Created &&
			p.KeeperPID == meta.KeeperPID && p.KeeperStarted == meta.KeeperStarted {
			found = true
			break
		}
	}
	if !found {
		return Share{}, false, nil
	}
	old := clonePersistedState(s.state)
	oldDirty := s.dirty
	genSnap, genCounter := s.snapshotShareGensLocked()
	dropPendingLocked(&s.state, meta.ID)
	filtered := s.state.Shares[:0]
	dropped := make(map[string]struct{})
	for _, existing := range s.state.Shares {
		if existing.SessionID == meta.ID || existing.Name == meta.Name {
			dropped[existing.SessionID] = struct{}{}
			continue
		}
		filtered = append(filtered, existing)
	}
	share := Share{
		SessionID:     meta.ID,
		Name:          meta.Name,
		Created:       meta.Created,
		KeeperPID:     meta.KeeperPID,
		KeeperStarted: meta.KeeperStarted,
		AddedAt:       s.now(),
	}
	s.state.Shares = append(filtered, share)
	s.bumpShareGenLocked(meta.ID)
	for sid := range dropped {
		if sid != meta.ID {
			s.bumpShareGenLocked(sid)
		}
	}
	s.dirty = true
	if err := s.commitMutation(old, oldDirty); err != nil {
		s.restoreShareGensLocked(genSnap, genCounter)
		return Share{}, false, err
	}
	return share, true, nil
}

// bumpShareGenLocked assigns sid a fresh generation. Caller
// holds s.mu. The map lazily initializes so Store values built
// without NewStore (tests) stay safe.
func (s *Store) bumpShareGenLocked(sid string) {
	if s.shareGens == nil {
		s.shareGens = make(map[string]uint64)
	}
	s.shareGenCounter++
	s.shareGens[sid] = s.shareGenCounter
}

// snapshotShareGensLocked copies the generation state for
// rollback when a mutation's persistence fails. Caller holds s.mu.
func (s *Store) snapshotShareGensLocked() (map[string]uint64, uint64) {
	cp := make(map[string]uint64, len(s.shareGens))
	for k, v := range s.shareGens {
		cp[k] = v
	}
	return cp, s.shareGenCounter
}

func (s *Store) restoreShareGensLocked(cp map[string]uint64, counter uint64) {
	s.shareGens = cp
	s.shareGenCounter = counter
}

// MatchShareGen is MatchShare plus the session's current share
// generation, for callers that must revalidate authorization at
// use time (capture/paste/subscribe). Shares loaded from disk
// report generation 0 until the first add/remove bumps them.
func (s *Store) MatchShareGen(meta backendSession) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.state.Shares {
		if sh.SessionID != meta.ID || sh.Name != meta.Name || sh.Created != meta.Created {
			continue
		}
		if meta.KeeperPID > 0 && sh.KeeperPID == meta.KeeperPID && sh.KeeperStarted == meta.KeeperStarted {
			return s.shareGens[meta.ID], true
		}
	}
	return 0, false
}

// ShareGenLive reports whether sid is still shared under exactly
// generation gen. Generation 0 (disk-loaded shares) degrades to
// a plain existence check.
func (s *Store) ShareGenLive(sid string, gen uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exists := false
	for _, sh := range s.state.Shares {
		if sh.SessionID == sid {
			exists = true
			break
		}
	}
	if !exists {
		return false
	}
	if gen == 0 {
		return true
	}
	return s.shareGens[sid] == gen
}

func (s *Store) MatchShare(meta backendSession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.state.Shares {
		if sh.SessionID != meta.ID || sh.Name != meta.Name || sh.Created != meta.Created {
			continue
		}
		// Keeper sessions match only keeper-pinned shares; legacy
		// tmux-pinned shares (KeeperPID == 0) never match.
		if meta.KeeperPID > 0 && sh.KeeperPID == meta.KeeperPID && sh.KeeperStarted == meta.KeeperStarted {
			return true
		}
	}
	return false
}

func (s *Store) ListShares() []Share {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Share, len(s.state.Shares))
	copy(out, s.state.Shares)
	return out
}

func (s *Store) RemoveShare(query string) (int, error) {
	query = strings.TrimSpace(query)
	if query == "" || hasControl(query) {
		return 0, errShareNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	filtered := make([]Share, 0, len(s.state.Shares))
	removed := 0
	for _, sh := range s.state.Shares {
		if sh.SessionID == query || sh.Name == query {
			removed++
			continue
		}
		filtered = append(filtered, sh)
	}
	// An explicit unshare also cancels any pending restore for the
	// session, including while exposure is OFF (delta5 D5-05):
	// unsharing must never be undone by a later enable.
	pendingFiltered := make([]Share, 0, len(s.state.ResharePending))
	for _, p := range s.state.ResharePending {
		if p.SessionID == query || p.Name == query {
			removed++
			continue
		}
		pendingFiltered = append(pendingFiltered, p)
	}
	if removed == 0 {
		return 0, errShareNotFound
	}
	old := clonePersistedState(s.state)
	oldDirty := s.dirty
	genSnap, genCounter := s.snapshotShareGensLocked()
	for _, sh := range s.state.Shares {
		if sh.SessionID == query || sh.Name == query {
			s.bumpShareGenLocked(sh.SessionID)
		}
	}
	s.state.Shares = filtered
	s.state.ResharePending = pendingFiltered
	s.dirty = true
	if err := s.commitMutation(old, oldDirty); err != nil {
		s.restoreShareGensLocked(genSnap, genCounter)
		return 0, err
	}
	return removed, nil
}
