package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreEnrollmentDeviceLifecycle(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "state.json")
	s, err := NewStore(statePath, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	capability, code, exp, err := s.CreateEnrollment()
	if err != nil || len(capability) < 40 || len(code) < 40 || capability == code || time.Until(exp) > enrollmentTTL+time.Second {
		t.Fatalf("CreateEnrollment cap=%q code=%q exp=%v err=%v", capability, code, exp, err)
	}
	if !s.ValidEnrollment(capability) {
		t.Fatal("fresh capability not valid")
	}
	if s.ValidEnrollment(code) {
		t.Fatal("secret must not be usable as the path capability")
	}
	device, raw, err := s.ConsumeEnrollmentWithPubkey(capability, code, "  My iPhone  ", "")
	if err != nil {
		t.Fatalf("ConsumeEnrollment: %v", err)
	}
	if device.Name != "My iPhone" || raw == "" || len(raw) < 40 || device.TokenHash == raw || device.TokenHash != hashToken(raw) {
		t.Fatalf("unexpected device: %+v rawLen=%d", device, len(raw))
	}
	info, err := os.Stat(statePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %v err=%v", info.Mode().Perm(), err)
	}
	data, _ := os.ReadFile(statePath)
	if strings.Contains(string(data), raw) || strings.Contains(string(data), code) || strings.Contains(string(data), capability) {
		t.Fatal("raw token, enrollment secret or capability persisted in state")
	}
	// Enrollment replay fails.
	if _, _, err := s.ConsumeEnrollmentWithPubkey(capability, code, "Replay", ""); !errors.Is(err, errInvalidEnrollment) {
		t.Fatalf("replay error = %v", err)
	}
	// Device persists across store reload.
	s2, err := NewStore(statePath, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	auth, err := s2.Authenticate(raw)
	if err != nil || auth.ID != device.ID {
		t.Fatalf("authenticate after reload: %+v err=%v", auth, err)
	}
	if _, err := s2.Authenticate(raw + "x"); !errors.Is(err, errUnauthorized) {
		t.Fatalf("bad token error = %v", err)
	}
	if _, err := s2.Authenticate(""); !errors.Is(err, errUnauthorized) {
		t.Fatalf("empty token error = %v", err)
	}

	// Enrollment expiry.
	oldNow := s2.now
	base := oldNow()
	var cap2, code2 string
	s2.now = func() time.Time { return base }
	cap2, code2, _, err = s2.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	s2.now = func() time.Time { return base.Add(enrollmentTTL + time.Second) }
	if s2.ValidEnrollment(cap2) {
		t.Fatal("expired capability still valid")
	}
	if _, _, err := s2.ConsumeEnrollmentWithPubkey(cap2, code2, "Late", ""); !errors.Is(err, errInvalidEnrollment) {
		t.Fatalf("expired enrollment error = %v", err)
	}
	// Expired device is listed as expired and rejected by Authenticate.
	s2.now = func() time.Time { return base.Add(31 * 24 * time.Hour) }
	if _, err := s2.Authenticate(raw); !errors.Is(err, errUnauthorized) {
		t.Fatalf("expired device auth error = %v", err)
	}
	views := s2.ListDevices()
	if len(views) != 1 || !views[0].Expired {
		t.Fatalf("expired view: %+v", views)
	}
	// Revoke prefix (ambiguous/not found/unique).
	s2.now = oldNow
	cap3, code3, _, _ := s2.CreateEnrollment()
	d2, raw2, err := s2.ConsumeEnrollmentWithPubkey(cap3, code3, "Second", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Revoke("dev-"); !errors.Is(err, errAmbiguousDevice) {
		t.Fatalf("ambiguous revoke error = %v", err)
	}
	if _, err := s2.Revoke("nope"); !errors.Is(err, errDeviceNotFound) {
		t.Fatalf("missing revoke error = %v", err)
	}
	if _, err := s2.Revoke(device.ID[:12]); err != nil {
		t.Fatalf("prefix revoke: %v", err)
	}
	if _, err := s2.Authenticate(raw); !errors.Is(err, errUnauthorized) {
		t.Fatalf("revoked device still authenticates")
	}
	if _, _, err := s2.Off(); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Authenticate(raw2); !errors.Is(err, errUnauthorized) {
		t.Fatalf("off left device: %s", d2.ID)
	}
}

func TestStoreEnrollmentLimitsAndNames(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	s, err := NewStore(filepath.Join(dir, "state.json"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxPendingEnroll; i++ {
		if _, _, _, err := s.CreateEnrollment(); err != nil {
			t.Fatalf("enrollment %d: %v", i, err)
		}
	}
	if _, _, _, err := s.CreateEnrollment(); err == nil {
		t.Fatal("expected pending enrollment limit")
	}
	s.ClearPendingEnrollments()
	capability, code, _, _ := s.CreateEnrollment()
	for _, name := range []string{strings.Repeat("x", 65), "bad\x00name", "line\nbreak"} {
		if _, _, err := s.ConsumeEnrollmentWithPubkey(capability, code, name, ""); err == nil {
			t.Errorf("name %q accepted", name)
		}
	}
	// Wrong secret does not consume the enrollment.
	if _, _, err := s.ConsumeEnrollmentWithPubkey(capability, "wrong-secret", "Phone", ""); !errors.Is(err, errInvalidEnrollment) {
		t.Fatalf("wrong secret error = %v", err)
	}
	if !s.ValidEnrollment(capability) {
		t.Fatal("capability consumed by rejected attempts")
	}
	// Token wasn't consumed by invalid names; valid name works.
	if _, _, err := s.ConsumeEnrollmentWithPubkey(capability, code, "", ""); err != nil {
		t.Fatalf("consume with default name: %v", err)
	}
}

func TestStoreShareIdentityPin(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	path := filepath.Join(dir, "state.json")
	s, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	meta := backendSession{ID: "aaaaaaaaaaaaaaaaaaaaaaaa", Name: "work", Width: 80, Height: 24, Created: 1234, KeeperPID: 555, KeeperStarted: 99}
	sh, added, err := s.AddShare(meta)
	if err != nil || !added || sh.SessionID != "aaaaaaaaaaaaaaaaaaaaaaaa" || sh.KeeperPID != 555 {
		t.Fatalf("AddShare: %+v added=%v err=%v", sh, added, err)
	}
	if _, added, err := s.AddShare(meta); err != nil || added {
		t.Fatalf("duplicate AddShare added=%v err=%v", added, err)
	}
	if !s.MatchShare(meta) {
		t.Fatal("exact meta did not match")
	}
	renamed := meta
	renamed.Name = "other"
	if s.MatchShare(renamed) {
		t.Fatal("renamed session matched share")
	}
	reused := meta
	reused.KeeperPID++
	if s.MatchShare(reused) {
		t.Fatal("different keeper matched share")
	}
	recreated := meta
	recreated.Created++
	if s.MatchShare(recreated) {
		t.Fatal("recreated session matched share")
	}
	// Reload persistence.
	s2, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !s2.MatchShare(meta) {
		t.Fatal("share not persisted")
	}
	if _, _, err := s2.AddShare(renamed); err != nil {
		t.Fatal(err)
	}
	if s2.MatchShare(meta) || !s2.MatchShare(renamed) {
		t.Fatal("replaced share identity mismatch")
	}
	// Add another name, remove by name/id.
	m2 := backendSession{ID: "bbbbbbbbbbbbbbbbbbbbbbbb", Name: "two", Created: 44, KeeperPID: 555, KeeperStarted: 99}
	if _, _, err := s2.AddShare(m2); err != nil {
		t.Fatal(err)
	}
	if n, err := s2.RemoveShare("bbbbbbbbbbbbbbbbbbbbbbbb"); err != nil || n != 1 {
		t.Fatalf("RemoveShare id n=%d err=%v", n, err)
	}
	if n, err := s2.RemoveShare(renamed.Name); err != nil || n != 1 {
		t.Fatalf("RemoveShare name n=%d err=%v", n, err)
	}
	if _, err := s2.RemoveShare("missing"); !errors.Is(err, errShareNotFound) {
		t.Fatalf("missing RemoveShare error = %v", err)
	}
	if got := s2.ListShares(); len(got) != 0 {
		t.Fatalf("shares remain after removals: %v", got)
	}
}

func TestStoreStateValidationAndPermissions(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	// Open directory fails closed.
	openDir := filepath.Join(base, "open")
	if err := os.Mkdir(openDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(openDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(filepath.Join(openDir, "state.json"), time.Hour); err == nil {
		t.Fatal("store accepted 0755 data dir")
	}

	statePath := filepath.Join(base, "state.json")
	s, err := NewStore(statePath, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	capability, code, _, _ := s.CreateEnrollment()
	_, _, _ = s.ConsumeEnrollmentWithPubkey(capability, code, "dev", "")

	// Open state permissions fail closed.
	if err := os.Chmod(statePath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(statePath, time.Hour); err == nil {
		t.Fatal("store accepted 0644 state file")
	}
	if err := os.Chmod(statePath, 0o600); err != nil {
		t.Fatal(err)
	}

	badStates := []string{
		`{"version":2,"devices":[],"shares":[]}`,
		`{"version":1,"devices":[{"id":"d1","name":"x","token_hash":"bad","created_at":"2026-01-01T00:00:00Z","last_seen_at":"2026-01-01T00:00:00Z","expires_at":"2026-02-01T00:00:00Z"}],"shares":[]}`,
		`{"version":1,"devices":[],"shares":[{"session_id":"bad","name":"x","session_created":1,"tmux_server_pid":1,"added_at":"2026-01-01T00:00:00Z"}]}`,
		`{"version":1,"devices":[],"shares":[{"session_id":"$0","name":"x","session_created":1,"tmux_server_pid":0,"added_at":"2026-01-01T00:00:00Z"}]}`,
		`{"version":1,"devices":[],"unknown":true}`,
		`{"version":1,"devices":[],"shares":[]} trailing`,
		`{"version":1,"devices":[],"shares":[]}{"extra":true}`,
		`not-json`,
	}
	for i, st := range badStates {
		if err := os.WriteFile(statePath, []byte(st), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewStore(statePath, time.Hour); err == nil {
			t.Errorf("bad state %d accepted", i)
		}
	}
	// Oversized state rejected.
	if err := os.WriteFile(statePath, []byte(strings.Repeat(" ", maxStateSize+10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(statePath, time.Hour); err == nil {
		t.Fatal("oversized state accepted")
	}
	// Validate state JSON encoding for valid state.
	if err := os.WriteFile(statePath, []byte(`{"version":1,"devices":[],"shares":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"version":1}`), &persistedState{}); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateDirAndAtomicFile(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "private")
	if err := ensurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(dir)
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("private dir mode = %o", info.Mode().Perm())
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensurePrivateDir(dir); err == nil {
		t.Fatal("ensurePrivateDir accepted 0755")
	}
	path := filepath.Join(base, "file")
	if err := writeFileAtomic(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %o", fi.Mode().Perm())
	}
	if err := writeFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "new" {
		t.Fatalf("file content = %q", b)
	}
}

// TestWriteFileAtomicDirSyncFailure pins the post-rename contract: when the
// parent-directory sync fails after a successful rename, the new content is
// already on disk and the error is errSyncUncertain (so transactional
// callers commit instead of rolling back to state disk no longer holds).
func TestWriteFileAtomicDirSyncFailure(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "file")
	if err := writeFileAtomic(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := syncDirHook
	syncDirHook = func(string) error { return errors.New("injected dir sync failure") }
	defer func() { syncDirHook = orig }()

	err := writeFileAtomic(path, []byte("new"), 0o600)
	if !errors.Is(err, errSyncUncertain) {
		t.Fatalf("writeFileAtomic err = %v; want errSyncUncertain", err)
	}
	b, rerr := os.ReadFile(path)
	if rerr != nil || string(b) != "new" {
		t.Fatalf("post-rename content = %q err=%v; rename must already be visible", b, rerr)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode after dir-sync failure = %o", fi.Mode().Perm())
	}
}

// TestStoreDirSyncFailureCommitsVisibleState exercises the production store
// paths with an injected directory-sync failure: enrollment consumption and
// revocation must commit (disk and memory agree on the visible state) and
// must never restore a consumed enrollment or a revoked device, while a
// fresh reload from disk observes exactly the committed state.
func TestStoreDirSyncFailureCommitsVisibleState(t *testing.T) {
	dir := shortTempDir(t)
	path := filepath.Join(dir, "state.json")
	s, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	orig := syncDirHook
	syncDirHook = func(string) error { return errors.New("injected dir sync failure") }
	defer func() { syncDirHook = orig }()

	capability, code, _, err := s.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	dev, raw, err := s.ConsumeEnrollmentWithPubkey(capability, code, "Phone", "")
	if err != nil {
		t.Fatalf("ConsumeEnrollment with dir-sync failure: %v", err)
	}
	if got, err := s.Authenticate(raw); err != nil || got.ID != dev.ID {
		t.Fatalf("committed device does not authenticate in memory: %+v err=%v", got, err)
	}
	// The consumed enrollment must not have been restored: replay fails.
	if _, _, err := s.ConsumeEnrollmentWithPubkey(capability, code, "Again", ""); err == nil {
		t.Fatal("enrollment replay succeeded after dir-sync-failure commit")
	}
	if s.ValidEnrollment(capability) {
		t.Fatal("consumed enrollment visible again after dir-sync-failure commit")
	}
	// Revocation must commit too: no in-memory resurrection afterwards.
	if _, err := s.Revoke(dev.ID); err != nil {
		t.Fatalf("Revoke with dir-sync failure: %v", err)
	}
	if _, err := s.Authenticate(raw); err == nil {
		t.Fatal("revoked device still authenticates after dir-sync-failure commit")
	}

	// A reload from disk observes the same visible state (device revoked,
	// nothing resurrected).
	syncDirHook = orig
	s2, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.ListDevices(); len(got) != 0 {
		t.Fatalf("reloaded devices = %+v; want none", got)
	}
}

func TestStoreMutationsRollbackOnPersistenceFailure(t *testing.T) {
	dir := shortTempDir(t)
	path := filepath.Join(dir, "state.json")
	s, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	capability, code, _, _ := s.CreateEnrollment()
	dev, raw, err := s.ConsumeEnrollmentWithPubkey(capability, code, "Phone", "")
	if err != nil {
		t.Fatal(err)
	}
	meta := backendSession{ID: "cccccccccccccccccccccccc", Name: "work", Created: 100, KeeperPID: 200, KeeperStarted: 7}
	if _, _, err := s.AddShare(meta); err != nil {
		t.Fatal(err)
	}
	// Make the state directory read-only so atomic persistence fails.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)

	if _, err := s.Revoke(dev.ID); err == nil {
		t.Fatal("Revoke succeeded on unwritable state")
	}
	if got, err := s.Authenticate(raw); err != nil || got.ID != dev.ID {
		t.Fatalf("failed Revoke changed live auth: %+v err=%v", got, err)
	}
	newMeta := backendSession{ID: "dddddddddddddddddddddddd", Name: "new", Created: 101, KeeperPID: 200, KeeperStarted: 7}
	if _, added, err := s.AddShare(newMeta); err == nil || added {
		t.Fatalf("AddShare on unwritable state added=%v err=%v", added, err)
	}
	if s.MatchShare(newMeta) {
		t.Fatal("failed AddShare became active in memory")
	}
	if !s.MatchShare(meta) {
		t.Fatal("failed AddShare removed the prior share")
	}
	if _, err := s.RemoveShare("work"); err == nil {
		t.Fatal("RemoveShare succeeded on unwritable state")
	}
	if !s.MatchShare(meta) {
		t.Fatal("failed RemoveShare removed the share in memory")
	}
	if _, _, err := s.Off(); err == nil {
		t.Fatal("Off succeeded on unwritable state")
	}
	if _, err := s.Authenticate(raw); err != nil {
		t.Fatalf("failed Off changed live auth: %v", err)
	}
	if !s.MatchShare(meta) {
		t.Fatal("failed Off changed shares in memory")
	}
	// On-disk state still contains both device and share.
	reloaded, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded.Authenticate(raw); err != nil {
		t.Fatalf("on-disk state diverged after failed mutations: %v", err)
	}
	if !reloaded.MatchShare(meta) {
		t.Fatal("on-disk share missing after failed mutations")
	}

	// Restore writability and verify successful transactional operations.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	devices, shares, err := s.Off()
	if err != nil || devices != 1 || shares != 1 {
		t.Fatalf("Off success: devices=%d shares=%d err=%v", devices, shares, err)
	}
	if _, err := s.Authenticate(raw); !errors.Is(err, errUnauthorized) {
		t.Fatalf("device still authenticates after Off: %v", err)
	}
	if s.MatchShare(meta) {
		t.Fatal("share still matches after Off")
	}
	reloaded2, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded2.Authenticate(raw); !errors.Is(err, errUnauthorized) {
		t.Fatalf("device resurrected after persisted Off: %v", err)
	}
	if reloaded2.MatchShare(meta) {
		t.Fatal("share resurrected after persisted Off")
	}
}

func TestConsumeEnrollmentRollbackOnPersistenceFailure(t *testing.T) {
	dir := shortTempDir(t)
	path := filepath.Join(dir, "state.json")
	s, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	capability, code, _, err := s.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeEnrollmentWithPubkey(capability, code, "Phone", ""); err == nil {
		_ = os.Chmod(dir, 0o700)
		t.Fatal("ConsumeEnrollment succeeded on unwritable state")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dev, raw, err := s.ConsumeEnrollmentWithPubkey(capability, code, "Phone", "")
	if err != nil {
		t.Fatalf("enrollment code was not restored after failed persistence: %v", err)
	}
	if got, err := s.Authenticate(raw); err != nil || got.ID != dev.ID {
		t.Fatalf("persisted device cannot authenticate: %+v err=%v", got, err)
	}
	reloaded, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if views := reloaded.ListDevices(); len(views) != 1 || views[0].ID != dev.ID {
		t.Fatalf("unexpected persisted devices: %+v", views)
	}
}

func TestReconcileSingleOwnerTrimsLegacyState(t *testing.T) {
	dir := shortTempDir(t)
	path := filepath.Join(dir, "state.json")
	s, err := NewStore(path, 3650*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, pub1 := testDeviceKey(t)
	_, pub2 := testDeviceKey(t)
	cap1, code1, _, _ := s.CreateEnrollment()
	dev1, _, err := s.ConsumeEnrollmentWithPubkey(cap1, code1, "Old Phone", pub1)
	if err != nil {
		t.Fatal(err)
	}
	// Second device created later (distinct CreatedAt via clock step).
	base := s.now()
	s.now = func() time.Time { return base.Add(time.Hour) }
	cap2, code2, _, _ := s.CreateEnrollment()
	dev2, _, err := s.ConsumeEnrollmentWithPubkey(cap2, code2, "New Phone", pub2)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return base.Add(2 * time.Hour) }
	// Persistence failure rolls back in-memory state.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReconcileSingleOwner(1, 30*24*time.Hour); err == nil {
		_ = os.Chmod(dir, 0o700)
		t.Fatal("reconcile succeeded against read-only dir")
	}
	_ = os.Chmod(dir, 0o700)
	if views := s.ListDevices(); len(views) != 2 {
		t.Fatalf("failed reconcile mutated devices: %+v", views)
	}
	changed, err := s.ReconcileSingleOwner(1, 30*24*time.Hour)
	if err != nil || !changed {
		t.Fatalf("reconcile changed=%v err=%v", changed, err)
	}
	views := s.ListDevices()
	if len(views) != 1 || views[0].ID != dev2.ID {
		t.Fatalf("reconcile kept wrong devices: %+v (want newest %s)", views, dev2.ID)
	}
	// Expiry clamped to CreatedAt+30d regardless of the old 3650d TTL.
	s.mu.Lock()
	got := s.state.Devices[0]
	s.mu.Unlock()
	if lim := got.CreatedAt.Add(30 * 24 * time.Hour); !got.ExpiresAt.Equal(lim) {
		t.Fatalf("expiry=%v want clamp %v (dev1=%s)", got.ExpiresAt, lim, dev1.ID)
	}
	// Persisted: a fresh store sees the trimmed state.
	reloaded, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if views := reloaded.ListDevices(); len(views) != 1 || views[0].ID != dev2.ID {
		t.Fatalf("reloaded devices after reconcile: %+v", views)
	}
	// Idempotent second run.
	changed, err = s.ReconcileSingleOwner(1, 30*24*time.Hour)
	if err != nil || changed {
		t.Fatalf("second reconcile changed=%v err=%v, want no-op", changed, err)
	}
}

func TestDeviceProtoBackfillOnLoad(t *testing.T) {
	dir := shortTempDir(t)
	path := filepath.Join(dir, "state.json")
	s, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, pub := testDeviceKey(t)
	capability, code, _, _ := s.CreateEnrollment()
	dev, _, err := s.ConsumeEnrollmentWithPubkey(capability, code, "Phone", pub)
	if err != nil {
		t.Fatal(err)
	}
	// Strip the version fields to simulate pre-versioning state.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	devices := doc["devices"].([]any)
	devices[0].(map[string]any)["proto_version"] = 0
	delete(devices[0].(map[string]any), "key_alg")
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reloaded.mu.Lock()
	got := reloaded.state.Devices[0]
	reloaded.mu.Unlock()
	if got.ID != dev.ID || got.ProtoVersion != currentProtoVersion || got.KeyAlg != deviceKeyAlg {
		t.Fatalf("backfill proto=%d alg=%q, want %d/%q", got.ProtoVersion, got.KeyAlg, currentProtoVersion, deviceKeyAlg)
	}
}

func TestTouchDeviceLastSeenOnlyAfterExplicitTouch(t *testing.T) {
	dir := shortTempDir(t)
	path := filepath.Join(dir, "state.json")
	s, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	capability, code, _, _ := s.CreateEnrollment()
	dev, raw, err := s.ConsumeEnrollmentWithPubkey(capability, code, "Phone", "")
	if err != nil {
		t.Fatal(err)
	}
	base := s.now()
	s.now = func() time.Time { return base.Add(10 * time.Minute) }
	// Cookie authentication alone never records activity.
	if _, err := s.Authenticate(raw); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	if views := s.ListDevices(); len(views) != 1 || !views[0].LastSeenAt.Equal(dev.LastSeenAt) {
		t.Fatalf("Authenticate recorded activity: %+v", views)
	}
	// Touch rolls back the in-memory timestamp when persistence fails.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	s.TouchDevice(dev.ID)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if views := s.ListDevices(); len(views) != 1 || !views[0].LastSeenAt.Equal(dev.LastSeenAt) {
		t.Fatalf("failed touch changed in-memory LastSeenAt: %+v", views)
	}
	s.TouchDevice(dev.ID)
	views := s.ListDevices()
	if len(views) != 1 || !views[0].LastSeenAt.Equal(base.Add(10*time.Minute)) {
		t.Fatalf("touch did not persist LastSeenAt: %+v", views)
	}
	reloaded, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.ListDevices(); len(got) != 1 || !got[0].LastSeenAt.Equal(base.Add(10*time.Minute)) {
		t.Fatalf("reloaded LastSeenAt mismatch: %+v", got)
	}
}

func TestStoreMaxDevices(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(filepath.Join(dir, "state.json"), 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.SetMaxDevices(1)
	cap1, sec1, _, err := s.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	dev1, _, err := s.ConsumeEnrollmentWithPubkey(cap1, sec1, "phone-one", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.ActiveDeviceCount(); got != 1 {
		t.Fatalf("active=%d want 1", got)
	}
	cap2, sec2, _, err := s.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeEnrollmentWithPubkey(cap2, sec2, "phone-two", ""); !errors.Is(err, errDeviceLimit) {
		t.Fatalf("second enroll err=%v want errDeviceLimit", err)
	}
	// Not consumed: after revoking device one, the same link enrolls.
	if _, err := s.Revoke(dev1.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeEnrollmentWithPubkey(cap2, sec2, "phone-two", ""); err != nil {
		t.Fatalf("enroll after revoke with same link: %v", err)
	}
	// OldestActiveDevice picks the remaining device.
	oldest, ok := s.OldestActiveDevice()
	if !ok || oldest.Name != "phone-two" {
		t.Fatalf("oldest=%+v ok=%v", oldest, ok)
	}
	// Wrong secret at limit still yields the generic invalid error, not
	// the limit error (no signal before secret verification).
	cap3, _, _, err := s.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeEnrollmentWithPubkey(cap3, "wrong-secret", "phone-three", ""); !errors.Is(err, errInvalidEnrollment) {
		t.Fatalf("wrong secret at limit err=%v want errInvalidEnrollment", err)
	}
}

// Off must atomically drop pending enrollments: once Off returns,
// no previously issued enrollment can redeem, on both the
// devices-present and devices-empty paths.
func TestOffClearsPendingEnrollmentsAtomically(t *testing.T) {
	// Devices-empty path.
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	s, err := NewStore(filepath.Join(dir, "state.json"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cap1, sec1, _, err := s.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Off(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeEnrollmentWithPubkey(cap1, sec1, "late", ""); !errors.Is(err, errInvalidEnrollment) {
		t.Fatalf("enrollment survived Off (empty path): err=%v", err)
	}
	// Devices-present path.
	if _, _, err := s.Off(); err != nil {
		t.Fatal(err)
	}
	cap2, sec2, _, err := s.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeEnrollmentWithPubkey(cap2, sec2, "first", ""); err != nil {
		t.Fatalf("enroll first device: %v", err)
	}
	cap3, sec3, _, err := s.CreateEnrollment()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Off(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ConsumeEnrollmentWithPubkey(cap3, sec3, "late", ""); !errors.Is(err, errInvalidEnrollment) {
		t.Fatalf("enrollment survived Off (devices path): err=%v", err)
	}
	if got := s.ListDevices(); len(got) != 0 {
		t.Fatalf("devices remain after Off: %v", got)
	}
}

// Regression: saving refuses state over the loader ceiling instead
// of persisting a file the next start would reject (daemon brick).
func TestStoreSaveRefusesOversizeState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	s, err := NewStore(path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	for i := 0; i < 9000; i++ {
		s.state.Devices = append(s.state.Devices, Device{
			ID:   fmt.Sprintf("dev-%06d-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", i),
			Name: strings.Repeat("n", 64), PublicKey: strings.Repeat("A", 88), TokenHash: strings.Repeat("B", 64),
		})
	}
	s.dirty = true
	err = s.saveLocked()
	s.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "over the") {
		t.Fatalf("oversize save err = %v, want ceiling refusal", err)
	}
	if _, serr := os.Stat(path); !os.IsNotExist(serr) {
		t.Fatalf("oversize state was persisted (stat err=%v)", serr)
	}
}
