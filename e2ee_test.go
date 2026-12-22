package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/flynn/noise"
)

func testMacIdentity(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func e2eeTestDeviceKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return priv, base64.RawURLEncoding.EncodeToString(spki)
}

// e2eeTestInitiator mirrors the browser bundle's NN initiator using
// flynn directly: flight1, verify Mac sig over h_pre2, flight3 auth.
func runNNInitiator(t *testing.T, macPub ed25519.PublicKey, devPriv *ecdsa.PrivateKey, deviceID string, bundleVersion uint32, responder *e2eeResponder) (flight3Frame []byte, sendCS, recvCS *noise.CipherState) {
	t.Helper()
	cs := noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cs,
		Pattern:     noise.HandshakeNN,
		Initiator:   true,
		Prologue:    e2eePrologue(macPub),
	})
	if err != nil {
		t.Fatal(err)
	}
	flight1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	hB := append([]byte{}, hs.ChannelBinding()...)
	if err := responder.readFlight1(flight1); err != nil {
		t.Fatalf("responder readFlight1: %v", err)
	}
	flight2, err := responder.flight2()
	if err != nil {
		t.Fatal(err)
	}
	if len(flight2) < 32 {
		t.Fatalf("flight2 too short")
	}
	erPub := flight2[:32]
	macSig, iSend, iRecv, err := hs.ReadMessage(nil, flight2)
	if err != nil {
		t.Fatalf("initiator read flight2: %v", err)
	}
	hPre2 := sha256.Sum256(append(append([]byte{}, hB...), erPub...))
	if !ed25519.Verify(macPub, e2eeMacSigDigest(hPre2[:]), macSig) {
		t.Fatalf("Mac sig verify fail\n initiator hB=%x\n responder hB=%x\n erPub seen=%x\n responder erPub=%x\n ei seen by resp=%x\n initiator ei=%x",
			hB, responder.hB, erPub, responder.erPub, responder.eiPub, flight1)
	}
	hFinalI := hs.ChannelBinding()
	if string(hFinalI) != string(responder.hFinalDigestInput()) {
		t.Fatal("h_final mismatch between initiator and responder")
	}
	frame := flight3Auth{DeviceID: deviceID, BundleVersion: bundleVersion}
	digest := e2eeDevSigDigest(hFinalI, bundleVersion)
	r, s, err := ecdsa.Sign(rand.Reader, devPriv, digest)
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	frame.Sig = base64.RawURLEncoding.EncodeToString(sig)
	plain, _ := json.Marshal(frame)
	ct, err := iSend.Encrypt(nil, nil, plain)
	if err != nil {
		t.Fatal(err)
	}
	return ct, iSend, iRecv
}

func TestE2EEHandshakeAuthFlow(t *testing.T) {
	macPriv := testMacIdentity(t)
	macPub := macPriv.Public().(ed25519.PublicKey)
	devPriv, spki := e2eeTestDeviceKey(t)
	dev := Device{
		ID:           "dev-test1",
		PublicKey:    spki,
		ProtoVersion: currentProtoVersion,
		KeyAlg:       deviceKeyAlg,
	}

	resp, err := newE2EEResponder(macPriv)
	if err != nil {
		t.Fatal(err)
	}
	frame, _, iRecv := runNNInitiator(t, macPub, devPriv, dev.ID, 3, resp)
	sendCS, recvCS := resp.transport()
	pt, err := recvCS.Decrypt(nil, nil, frame)
	if err != nil {
		t.Fatalf("responder decrypt flight3: %v", err)
	}
	var f3 flight3Auth
	if err := json.Unmarshal(pt, &f3); err != nil {
		t.Fatal(err)
	}
	if err := verifyFlight3Auth(dev, f3, resp.hFinalDigestInput(), 3); err != nil {
		t.Fatalf("verifyFlight3Auth: %v", err)
	}
	// Transport both ways under Split keys.
	ct, err := sendCS.Encrypt(nil, nil, []byte("pong"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := iRecv.Decrypt(nil, nil, ct)
	if err != nil || string(got) != "pong" {
		t.Fatalf("initiator decrypt transport: %q err=%v", got, err)
	}
}

func TestE2EEAuthRejects(t *testing.T) {
	macPriv := testMacIdentity(t)
	macPub := macPriv.Public().(ed25519.PublicKey)
	devPriv, spki := e2eeTestDeviceKey(t)
	dev := Device{ID: "dev-test1", PublicKey: spki, ProtoVersion: currentProtoVersion, KeyAlg: deviceKeyAlg}

	t.Run("belowMinVersion", func(t *testing.T) {
		resp, _ := newE2EEResponder(macPriv)
		frame, _, _ := runNNInitiator(t, macPub, devPriv, dev.ID, 2, resp)
		_, recvCS := resp.transport()
		pt, err := recvCS.Decrypt(nil, nil, frame)
		if err != nil {
			t.Fatal(err)
		}
		var f3 flight3Auth
		_ = json.Unmarshal(pt, &f3)
		if err := verifyFlight3Auth(dev, f3, resp.hFinalDigestInput(), 3); err == nil {
			t.Fatal("expected rejection below minimum bundle version")
		}
	})

	t.Run("tamperedSignature", func(t *testing.T) {
		resp, _ := newE2EEResponder(macPriv)
		frame, _, _ := runNNInitiator(t, macPub, devPriv, dev.ID, 3, resp)
		_, recvCS := resp.transport()
		pt, _ := recvCS.Decrypt(nil, nil, frame)
		var f3 flight3Auth
		_ = json.Unmarshal(pt, &f3)
		sig, _ := base64.RawURLEncoding.DecodeString(f3.Sig)
		sig[0] ^= 0xff
		f3.Sig = base64.RawURLEncoding.EncodeToString(sig)
		if err := verifyFlight3Auth(dev, f3, resp.hFinalDigestInput(), 0); err == nil {
			t.Fatal("expected rejection of tampered signature")
		}
	})

	t.Run("wrongDeviceKey", func(t *testing.T) {
		otherPriv, _ := e2eeTestDeviceKey(t)
		resp, _ := newE2EEResponder(macPriv)
		frame, _, _ := runNNInitiator(t, macPub, otherPriv, dev.ID, 3, resp)
		_, recvCS := resp.transport()
		pt, _ := recvCS.Decrypt(nil, nil, frame)
		var f3 flight3Auth
		_ = json.Unmarshal(pt, &f3)
		if err := verifyFlight3Auth(dev, f3, resp.hFinalDigestInput(), 0); err == nil {
			t.Fatal("expected rejection of signature by unenrolled key")
		}
	})

	t.Run("flight3ReplayAcrossSessions", func(t *testing.T) {
		resp1, _ := newE2EEResponder(macPriv)
		frame, _, _ := runNNInitiator(t, macPub, devPriv, dev.ID, 3, resp1)
		resp2, _ := newE2EEResponder(macPriv)
		// Fresh initiator flight1 for session 2 but replay session 1's frame.
		cs := noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256)
		hs, _ := noise.NewHandshakeState(noise.Config{CipherSuite: cs, Pattern: noise.HandshakeNN, Initiator: true, Prologue: e2eePrologue(macPub)})
		f1, _, _, _ := hs.WriteMessage(nil, nil)
		if err := resp2.readFlight1(f1); err != nil {
			t.Fatal(err)
		}
		if _, err := resp2.flight2(); err != nil {
			t.Fatal(err)
		}
		_, recvCS2 := resp2.transport()
		if _, err := recvCS2.Decrypt(nil, nil, frame); err == nil {
			t.Fatal("expected AEAD rejection of replayed flight3")
		}
	})

	t.Run("keylessDeviceRejected", func(t *testing.T) {
		f3 := flight3Auth{DeviceID: "dev-legacy", BundleVersion: 9, Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64))}
		legacy := Device{ID: "dev-legacy"}
		if err := verifyFlight3Auth(legacy, f3, make([]byte, 32), 0); err == nil {
			t.Fatal("expected rejection of keyless legacy device")
		}
	})
}

func TestE2EEEnrollSigBinding(t *testing.T) {
	devPriv, spki := e2eeTestDeviceKey(t)
	spkiRaw, _ := base64.RawURLEncoding.DecodeString(spki)
	spkiHash := sha256.Sum256(spkiRaw)
	hFinal := sha256.Sum256([]byte("transcript"))
	capability := strings.Repeat("capability-token-value-0123456789", 1)

	sign := func(cap string) string {
		digest := e2eeEnrollSigDigest(hFinal[:], 2, cap, spkiHash)
		r, s, err := ecdsa.Sign(rand.Reader, devPriv, digest)
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return base64.RawURLEncoding.EncodeToString(sig)
	}
	f := flight3Enroll{Capability: capability, SPKI: spki, BundleVersion: 2, Sig: sign(capability)}
	if err := verifyFlight3EnrollSig(f, hFinal[:], 2); err != nil {
		t.Fatalf("valid enroll sig rejected: %v", err)
	}
	// Signature made for a different capability must not verify here.
	f2 := f
	f2.Capability = capability + "x"
	if err := verifyFlight3EnrollSig(f2, hFinal[:], 2); err == nil {
		t.Fatal("expected rejection: sig not bound to capability")
	}
	// Below-minimum version rejected even with valid signature shape.
	f3 := flight3Enroll{Capability: capability, SPKI: spki, BundleVersion: 1, Sig: sign(capability)}
	if err := verifyFlight3EnrollSig(f3, hFinal[:], 2); err == nil {
		t.Fatal("expected rejection below minimum version")
	}
}
