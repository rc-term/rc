package main

// Application-layer authenticated encryption channel (CF-E2EE mode).
//
// Construction: Noise_NN_25519_AESGCM_SHA256 (flynn/noise) with
// transcript-bound signatures:
//   - Flight 1 (phone -> Mac): ephemeral ei_pub only. No phone identity
//     or signature is produced before the Mac is authenticated.
//   - Flight 2 (Mac -> phone): er_pub plus an ee-encrypted payload
//     carrying the Mac Ed25519 signature over
//     SHA256("rc-nn-mac-v1\x00" || h_pre2), where h_pre2 is the Noise
//     handshake hash after mixing both ephemerals (and the empty
//     flight-1 payload) but before payload encryption.
//   - Flight 3 (phone -> Mac): first transport frame under the Split
//     keys, carrying either an authentication proof for an enrolled
//     device or a single-use enrollment, signed with the device P-256
//     key over SHA256(domain || h_final || bundleVersion...) where
//     h_final is the handshake hash after flight 2's payload.
//
// The phone's X25519 key is ephemeral and memory-only; the only
// persistent phone key is the existing ECDSA P-256 identity (domain
// separated from PoP: "rc-pop-v1\n" vs the binary domains below). The
// Mac sends no sensitive data before flight 3 verifies. There is no
// negotiation and no downgrade path: one pattern, one suite, version
// bound in the prologue.

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/flynn/noise"
)

const (
	e2eeProloguePrefix  = "rc-e2ee-v2\n"
	e2eeMacSigDomain    = "rc-nn-mac-v1\x00"
	e2eeDevSigDomain    = "rc-nn-dev-v1\x00"
	e2eeEnrollSigDomain = "rc-nn-enroll-v1\x00"

	// e2eeMaxFlight bounds handshake/transport frame payloads at the WS
	// layer as well; snapshots are capped by config MaxBytes upstream.
	e2eeMaxFrameByte = 1 << 20
)

var (
	errE2EEHandshake = errors.New("e2ee handshake failed")
	errE2EEAuth      = errors.New("e2ee authentication failed")
)

// e2eePrologue binds the Mac identity into every handshake: the phone
// knows macPub from QR enrollment (or the stored pin), so a substituted
// Mac identity changes the transcript and fails both signatures.
func e2eePrologue(macPub ed25519.PublicKey) []byte {
	out := make([]byte, 0, len(e2eeProloguePrefix)+len(macPub))
	out = append(out, e2eeProloguePrefix...)
	out = append(out, macPub...)
	return out
}

func e2eeMacSigDigest(hPre2 []byte) []byte {
	h := sha256.New()
	h.Write([]byte(e2eeMacSigDomain))
	h.Write(hPre2)
	return h.Sum(nil)
}

func e2eeDevSigDigest(hFinal []byte, bundleVersion uint32) []byte {
	h := sha256.New()
	h.Write([]byte(e2eeDevSigDomain))
	h.Write(hFinal)
	var vb [4]byte
	binary.BigEndian.PutUint32(vb[:], bundleVersion)
	h.Write(vb[:])
	return h.Sum(nil)
}

func e2eeEnrollSigDigest(hFinal []byte, bundleVersion uint32, capability string, spkiHash [32]byte) []byte {
	h := sha256.New()
	h.Write([]byte(e2eeEnrollSigDomain))
	h.Write(hFinal)
	var vb [4]byte
	binary.BigEndian.PutUint32(vb[:], bundleVersion)
	h.Write(vb[:])
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(capability)))
	h.Write(lb[:])
	h.Write([]byte(capability))
	h.Write(spkiHash[:])
	return h.Sum(nil)
}

func verifyRawECDSASignature(pub *ecdsa.PublicKey, digest, sig []byte) bool {
	if pub == nil || len(sig) != 64 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(pub, digest, r, s)
}

// e2eeResponder is the Mac side of one NN handshake. A fresh instance
// per connection: no shared mutable handshake state.
type e2eeResponder struct {
	hs      *noise.HandshakeState
	macPriv ed25519.PrivateKey
	erPub   []byte
	eiPub   []byte
	hB      []byte
	sendCS  *noise.CipherState
	recvCS  *noise.CipherState
	hFinal  []byte
}

func newE2EEResponder(macPriv ed25519.PrivateKey) (*e2eeResponder, error) {
	if len(macPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("e2ee: Mac identity key required")
	}
	// Generate the responder ephemeral explicitly so er_pub is known
	// before flight 2 is composed (the Mac signature covers it).
	curve := ecdh.X25519()
	ephPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("e2ee ephemeral: %w", err)
	}
	erPub := ephPriv.PublicKey().Bytes()
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)
	// flynn always generates the sending ephemeral from Config.Random;
	// feed it our freshly generated key bytes so er_pub is known before
	// flight 2 is composed. The reader is single-handshake scoped.
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cs,
		Pattern:     noise.HandshakeNN,
		Initiator:   false,
		Prologue:    e2eePrologue(macPriv.Public().(ed25519.PublicKey)),
		Random:      &e2eeEphemeralReader{seed: ephPriv.Bytes()},
	})
	if err != nil {
		return nil, fmt.Errorf("e2ee handshake state: %w", err)
	}
	return &e2eeResponder{hs: hs, macPriv: macPriv, erPub: erPub}, nil
}

// e2eeEphemeralReader yields the chosen ephemeral private-key bytes
// (cyclically, so any read length yields the seed in order). flynn's
// DH25519 key generation reads exactly 32 bytes for the private key.
type e2eeEphemeralReader struct {
	seed []byte
	off  int
}

func (r *e2eeEphemeralReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.seed[r.off%len(r.seed)]
		r.off++
	}
	return len(p), nil
}

// readFlight1 consumes the phone's ephemeral-only first flight.
func (r *e2eeResponder) readFlight1(flight1 []byte) error {
	if len(flight1) != 32 {
		return errE2EEHandshake
	}
	if _, _, _, err := r.hs.ReadMessage(nil, flight1); err != nil {
		return errE2EEHandshake
	}
	r.eiPub = append([]byte{}, flight1...)
	r.hB = append([]byte{}, r.hs.ChannelBinding()...)
	return nil
}

// flight2 signs h_pre2 = SHA256(hB || er_pub) (the Noise handshake hash
// after mixing both ephemerals; the ee MixKey step does not alter h in
// flynn's MixKey) and returns the encrypted flight. Transport states
// follow flynn's raw Split order: responder receives on cs1, sends on
// cs2.
func (r *e2eeResponder) flight2() ([]byte, error) {
	hPre2 := sha256.Sum256(append(append([]byte{}, r.hB...), r.erPub...))
	macSig := ed25519.Sign(r.macPriv, e2eeMacSigDigest(hPre2[:]))
	msg2, cs1, cs2, err := r.hs.WriteMessage(nil, macSig)
	if err != nil {
		return nil, errE2EEHandshake
	}
	r.recvCS, r.sendCS = cs1, cs2
	r.hFinal = append([]byte{}, r.hs.ChannelBinding()...)
	return msg2, nil
}

// transport returns the per-direction transport cipher states. The
// first frame under recvCS must be the flight-3 authentication frame.
func (r *e2eeResponder) transport() (send, recv *noise.CipherState) {
	return r.sendCS, r.recvCS
}

func (r *e2eeResponder) hFinalDigestInput() []byte { return r.hFinal }

// flight3Auth is the enrolled-device authentication frame (inside the
// AEAD transport). Sig is the raw 64-byte ECDSA signature, base64url.
type flight3Auth struct {
	DeviceID      string `json:"deviceId"`
	BundleVersion uint32 `json:"bundleVersion"`
	Sig           string `json:"sig"`
}

// flight3Enroll redeems a single-use QR enrollment inside the channel.
type flight3Enroll struct {
	Enroll        bool   `json:"enroll"`
	Capability    string `json:"cap"`
	Secret        string `json:"secret"`
	DeviceName    string `json:"name"`
	SPKI          string `json:"spki"`
	BundleVersion uint32 `json:"bundleVersion"`
	Sig           string `json:"sig"`
}

func decodeRawSig(s string) ([]byte, error) {
	sig, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(sig) != 64 {
		return nil, errE2EEAuth
	}
	return sig, nil
}

// verifyFlight3Auth checks an enrolled-device proof against the
// ENROLLED key (never a client-supplied one) and the bundle-version
// policy. The caller must still confirm device liveness/expiry under
// its own lock discipline.
func verifyFlight3Auth(dev Device, f flight3Auth, hFinal []byte, minBundleVersion uint32) error {
	if dev.PublicKey == "" || dev.ProtoVersion != currentProtoVersion || dev.KeyAlg != deviceKeyAlg {
		return errE2EEAuth
	}
	if f.BundleVersion < minBundleVersion {
		return errE2EEAuth
	}
	pub, err := parseDevicePublicKey(dev.PublicKey)
	if err != nil {
		return errE2EEAuth
	}
	sig, err := decodeRawSig(f.Sig)
	if err != nil {
		return err
	}
	digest := e2eeDevSigDigest(hFinal, f.BundleVersion)
	if !verifyRawECDSASignature(pub, digest, sig) {
		return errE2EEAuth
	}
	return nil
}

// verifyFlight3EnrollSig checks the enrollment proof signature against
// the SPKI presented for enrollment (binding it to this transcript) and
// the bundle-version policy. Redemption itself is store-atomic.
func verifyFlight3EnrollSig(f flight3Enroll, hFinal []byte, minBundleVersion uint32) error {
	if f.BundleVersion < minBundleVersion {
		return errE2EEAuth
	}
	pub, err := parseDevicePublicKey(f.SPKI)
	if err != nil {
		return errE2EEAuth
	}
	spkiRaw, err := base64.RawURLEncoding.DecodeString(f.SPKI)
	if err != nil {
		return errE2EEAuth
	}
	spkiHash := sha256.Sum256(spkiRaw)
	sig, err := decodeRawSig(f.Sig)
	if err != nil {
		return err
	}
	digest := e2eeEnrollSigDigest(hFinal, f.BundleVersion, f.Capability, spkiHash)
	if !verifyRawECDSASignature(pub, digest, sig) {
		return errE2EEAuth
	}
	return nil
}
