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
	"strings"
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

// ensurePublished publishes version 1 on first use.
func (p *bundlePublisher) ensurePublished() (uint32, error) {
	current, _ := p.store.BundleVersions()
	if current == 0 {
		return p.store.PublishBundleVersion()
	}
	return current, nil
}

// publish bumps the published version for the currently embedded bytes
// (used after a binary upgrade so clients roll forward).
func (p *bundlePublisher) publish() (uint32, error) {
	return p.store.PublishBundleVersion()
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

// bundleManifestVerify is the Go-side mirror of the verifier checks,
// used by tests and `rc doctor`-style diagnostics: signature, expiry,
// schema shape. Version policy (monotonic/floor) is client+server
// state, not part of the signature check.
func bundleManifestVerify(man bundleManifest, macPub ed25519.PublicKey, now time.Time) error {
	if man.Version == 0 || man.App != bundleAppName {
		return fmt.Errorf("invalid manifest fields")
	}
	sumBytes, err := hex.DecodeString(man.SHA256)
	if err != nil || len(sumBytes) != 32 || strings.ToLower(man.SHA256) != man.SHA256 {
		return fmt.Errorf("invalid manifest sha256")
	}
	sig, err := base64.StdEncoding.DecodeString(man.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid manifest signature encoding")
	}
	if now.Unix() > man.ExpiresUnix {
		return fmt.Errorf("manifest expired")
	}
	canon := bundleManifestCanonical(man.Version, man.ExpiresUnix, man.SHA256)
	if !ed25519.Verify(macPub, []byte(canon), sig) {
		return fmt.Errorf("manifest signature invalid")
	}
	return nil
}
