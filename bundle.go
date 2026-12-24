package main

// Signed frontend bundle publisher (E2EE mode).
//
// The Mac serves its own application bundle (bundle/app.js, embedded
// at build time) through the ciphertext tunnel together with a
// manifest signed by the Mac Ed25519 identity. The universal verifier
// (independent static origin) verifies signature, expiry, monotonic
// version and SHA-256 before executing anything. Publishing is a
// local store increment — ordinary frontend updates after a binary
// upgrade need no GitHub publication and no host redeploy.

import (
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

//go:embed bundle/app.js
var embeddedBundleAppJS []byte

const (
	bundleManifestDomain = "rc-bundle-v1\n"
	bundleManifestTTL    = 14 * 24 * time.Hour
	bundleAppName        = "app.js"
)

type bundlePublisher struct {
	macPriv ed25519.PrivateKey
	store   *Store
	app     []byte
}

func newBundlePublisher(macPriv ed25519.PrivateKey, store *Store) *bundlePublisher {
	return &bundlePublisher{macPriv: macPriv, store: store, app: embeddedBundleAppJS}
}

func (p *bundlePublisher) appSHA256Hex() string {
	sum := sha256.Sum256(p.app)
	return hex.EncodeToString(sum[:])
}

// ensurePublished publishes the embedded bytes: version 1 on
// first use; on a binary upgrade whose app bytes differ from
// the published digest, the version advances atomically with
// the new digest (pinned phones reject same-version different
// hashes, so changed bytes MUST roll the version — M10). Same
// bytes return the current version unchanged.
func (p *bundlePublisher) ensurePublished() (uint32, error) {
	return p.store.EnsureBundleVersion(p.appSHA256Hex())
}

// publish bumps the published version for the currently embedded
// bytes (explicit operator roll-forward via /admin/bundle).
func (p *bundlePublisher) publish() (uint32, error) {
	return p.store.PublishBundleVersion(p.appSHA256Hex())
}

func (p *bundlePublisher) versions() (uint32, uint32) {
	return p.store.BundleVersions()
}

type bundleManifest struct {
	Version     uint32 `json:"version"`
	ExpiresUnix int64  `json:"expiresUnix"`
	SHA256      string `json:"sha256"`
	App         string `json:"app"`
	Sig         string `json:"sig"`
}

func bundleManifestCanonical(version uint32, expiresUnix int64, sha256Hex string) string {
	return fmt.Sprintf("%s%d\n%d\n%s", bundleManifestDomain, version, expiresUnix, sha256Hex)
}

// manifestJSON renders the currently published signed manifest.
// Expiry is recomputed per request (signing is cheap) so a long-lived
// daemon never serves a stale-expiry manifest.
func (p *bundlePublisher) manifestJSON() ([]byte, error) {
	current, _ := p.store.BundleVersions()
	if current == 0 {
		return nil, fmt.Errorf("bundle not published")
	}
	expires := time.Now().Add(bundleManifestTTL).Unix()
	sum := p.appSHA256Hex()
	sig := ed25519.Sign(p.macPriv, []byte(bundleManifestCanonical(current, expires, sum)))
	man := bundleManifest{
		Version:     current,
		ExpiresUnix: expires,
		SHA256:      sum,
		App:         bundleAppName,
		Sig:         base64.StdEncoding.EncodeToString(sig),
	}
	return json.Marshal(man)
}

// appBytes returns the exact embedded bundle bytes.
func (p *bundlePublisher) appBytes() []byte { return p.app }
