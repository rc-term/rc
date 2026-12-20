package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// The Mac identity key pins the server across enrollments: its public half
// travels inside the QR pairing fragment (never over the network), and the
// enrollment response is signed with the private half so the phone can
// verify it enrolled with the Mac it scanned. The private key never leaves
// this file (0600 in the 0700 data dir); losing it means re-pairing devices.

func loadOrCreateMacIdentity(path string) (ed25519.PrivateKey, error) {
	// Fail closed like every other secret file in rc: the identity must be
	// a regular file owned by the current user with no group/world access.
	// (Silently chmod-ing a loose file would hide a possible exposure.)
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("mac identity file %s is not a regular file", path)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("mac identity file %s has permissions %o; require 0600 (chmod 600 %s)", path, info.Mode().Perm(), path)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
			return nil, fmt.Errorf("mac identity file %s is not owned by the current user", path)
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil, fmt.Errorf("read mac identity: %w", rerr)
		}
		if len(data) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("mac identity file %s is corrupt (want %d bytes)", path, ed25519.PrivateKeySize)
		}
		if err := validateMacIdentityBytes(data); err != nil {
			return nil, fmt.Errorf("mac identity file %s is corrupt: %w", path, err)
		}
		return ed25519.PrivateKey(data), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat mac identity: %w", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate mac identity: %w", err)
	}
	if err := writeFileAtomic(path, priv, 0o600); err != nil {
		return nil, fmt.Errorf("store mac identity: %w", err)
	}
	return priv, nil
}

// validateMacIdentityBytes checks that the stored public half matches the
// seed half, so a corrupted-but-right-length file fails loudly at load
// instead of producing signatures every phone rejects.
func validateMacIdentityBytes(data []byte) error {
	if len(data) != ed25519.PrivateKeySize {
		return fmt.Errorf("want %d bytes", ed25519.PrivateKeySize)
	}
	derived := ed25519.NewKeyFromSeed(data[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(derived[ed25519.SeedSize:], data[ed25519.SeedSize:]) != 1 {
		return errors.New("public half does not match seed")
	}
	return nil
}

func macPublicKeyB64u(priv ed25519.PrivateKey) string {
	if len(priv) != ed25519.PrivateKeySize {
		return ""
	}
	pub := priv.Public().(ed25519.PublicKey)
	return base64.RawURLEncoding.EncodeToString(pub)
}

// macFingerprint renders the first 8 bytes of SHA-256(public key) as grouped
// hex for eyeball comparison between the Mac terminal and the phone UI.
func macFingerprint(pubB64u string) string {
	raw, err := base64.RawURLEncoding.DecodeString(pubB64u)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(raw)
	hex16 := hex.EncodeToString(sum[:8])
	out := ""
	for i := 0; i < len(hex16); i += 4 {
		if i > 0 {
			out += "-"
		}
		out += hex16[i : i+4]
	}
	return out
}

func enrollSignatureMessage(deviceID, devicePubkeyB64u string, expiresUnix int64, capability string) []byte {
	h := sha256.New()
	capHash := sha256.Sum256([]byte(capability))
	keyAlg := ""
	if devicePubkeyB64u != "" {
		keyAlg = deviceKeyAlg
	}
	fmt.Fprintf(h, "rc-enroll-v1\n%s\n%s\n%s\n%d\n%x", keyAlg, deviceID, devicePubkeyB64u, expiresUnix, capHash)
	return h.Sum(nil)
}
