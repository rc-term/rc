package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/big"
	"net/http"
	"time"
)

// Device-bound proof of possession (PoP), in the spirit of the DPoP pattern
// (RFC 9449): a paired device holds a non-extractable WebCrypto signing key
// and proves possession on every /api/* request with a fresh signature over
// a server-issued, single-use challenge nonce plus a per-boot nonce. A
// stolen bearer cookie alone is therefore useless from another machine.
// Enforcement is a server-side decision (config require_pop, or the device
// having a registered public key) — never client negotiation, and there is
// no cookie-only fallback once a device key is bound.

const popDomain = "rc-pop-v1"

// currentProtoVersion is the single compiled-in device protocol
// version. It is never negotiated and never configurable: a device
// bound to any other version fails PoP verification closed and must
// be re-paired. deviceKeyAlg names the one accepted device key type.
const (
	currentProtoVersion = 1
	deviceKeyAlg        = "ecdsa-p256-spki"
)

type popChallengeEntry struct {
	deviceID string
	exp      time.Time
}

func (s *WebServer) popRequired(device Device) bool {
	return s.cfg.RequirePoP || device.PublicKey != ""
}

func (s *WebServer) issuePoPChallenge(deviceID string) (string, time.Time, error) {
	nonce, err := randomToken(32)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now()
	exp := now.Add(popChallengeTTL)
	s.popMu.Lock()
	defer s.popMu.Unlock()
	deviceCount := 0
	for k, e := range s.popChallenges {
		if !now.Before(e.exp) {
			delete(s.popChallenges, k)
			continue
		}
		if e.deviceID == deviceID {
			deviceCount++
		}
	}
	// Per-device cap first: one (stolen) cookie must not fill the
	// global pool and starve the legitimate device's challenges.
	if deviceCount >= popMaxChallengesPerDevice {
		return "", time.Time{}, errTooManyChallenges
	}
	if len(s.popChallenges) >= popMaxChallenges {
		return "", time.Time{}, errTooManyChallenges
	}
	s.popChallenges[nonce] = popChallengeEntry{deviceID: deviceID, exp: exp}
	return nonce, exp, nil
}

// clearPoPChallenges invalidates every outstanding challenge. Called
// on exposure disable so a window boundary cannot carry authorization
// into the next one.
func (s *WebServer) clearPoPChallenges() {
	s.popMu.Lock()
	defer s.popMu.Unlock()
	s.popChallenges = map[string]popChallengeEntry{}
}

func (s *WebServer) consumePoPChallenge(nonce, deviceID string) bool {
	if nonce == "" {
		return false
	}
	s.popMu.Lock()
	defer s.popMu.Unlock()
	e, ok := s.popChallenges[nonce]
	if !ok {
		return false
	}
	// Single-use: any presentation consumes the challenge.
	delete(s.popChallenges, nonce)
	return e.deviceID == deviceID && time.Now().Before(e.exp)
}

// popRequestPath is the path (plus query, when present) bound into the PoP
// signature, so a proof minted for one URL cannot be replayed against a
// different query string. The path is the decoded form (Go's r.URL.Path);
// the client percent-decodes the path portion of the URL it fetches before
// signing and appends the raw query, matching this exactly.
func popRequestPath(r *http.Request) string {
	p := r.URL.Path
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		p += "?" + r.URL.RawQuery
	}
	return p
}

func popCanonicalDigest(method, path, bodyHashHex, deviceID, nonceB64u, bootB64u string) []byte {
	h := sha256.New()
	h.Write([]byte(popDomain + "\n" + method + "\n" + path + "\n" + bodyHashHex + "\n" + deviceID + "\n" + nonceB64u + "\n" + bootB64u))
	return h.Sum(nil)
}

// popBodyHash reads and replaces the request body (bounded like the JSON
// handlers) and returns the hex SHA-256 of its exact bytes.
func popBodyHash(r *http.Request) (string, error) {
	if r.Method != http.MethodPost {
		sum := sha256.Sum256(nil)
		return hex.EncodeToString(sum[:]), nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxRequestBody {
		return "", errBodyTooLarge
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

type errString string

func (e errString) Error() string { return string(e) }

const (
	errTooManyChallenges = errString("too many outstanding proof-of-possession challenges")
	errBodyTooLarge      = errString("request body too large")
)

func (s *WebServer) verifyPoP(r *http.Request, device Device, bodyHashHex string) bool {
	if device.PublicKey != "" && (device.ProtoVersion != currentProtoVersion || device.KeyAlg != deviceKeyAlg) {
		return false
	}
	nonce := r.Header.Get(popNonceHeader)
	boot := r.Header.Get(popBootHeader)
	sigB64u := r.Header.Get(popSigHeader)
	if nonce == "" || boot == "" || sigB64u == "" || device.PublicKey == "" {
		return false
	}
	bootRaw, err := base64.RawURLEncoding.DecodeString(boot)
	if err != nil || subtle.ConstantTimeCompare(bootRaw, s.popBoot) != 1 {
		return false
	}
	// Consume before signature verification so probing cannot reuse a nonce.
	if !s.consumePoPChallenge(nonce, device.ID) {
		return false
	}
	pub, err := parseDevicePublicKey(device.PublicKey)
	if err != nil {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64u)
	if err != nil || len(sig) != 64 {
		return false
	}
	rNum := new(big.Int).SetBytes(sig[:32])
	sNum := new(big.Int).SetBytes(sig[32:])
	digest := popCanonicalDigest(r.Method, popRequestPath(r), bodyHashHex, device.ID, nonce, boot)
	return ecdsa.Verify(pub, digest, rNum, sNum)
}
