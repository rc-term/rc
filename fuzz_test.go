package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzValidatePasteText(f *testing.F) {
	for _, seed := range []string{"hello", "line1\nline2", "a\x00b", "a\rb", "", strings.Repeat("x", 100)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		status, msg := validatePasteText(text)
		if status == 0 {
			if text == "" || len(text) > maxPasteText || strings.ContainsRune(text, 0) || strings.ContainsRune(text, '\r') || !utf8.ValidString(text) {
				t.Fatalf("validator accepted invalid text len=%d", len(text))
			}
			if msg != "" {
				t.Fatalf("success with message %q", msg)
			}
			return
		}
		if msg == "" {
			t.Fatal("error status without message")
		}
	})
}

func FuzzSessionID(f *testing.F) {
	for _, seed := range []string{"$0", "$123", "$0;rm", "", "0", "%0", "$-1"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, id string) {
		ok := sessionIDRe.MatchString(id)
		if ok && (!strings.HasPrefix(id, "$") || strings.ContainsAny(id, " \t\n;|&`()")) {
			t.Fatalf("accepted dangerous id %q", id)
		}
		_ = ok
	})
}

func FuzzValidKey(f *testing.F) {
	for _, seed := range []string{"enter", "escape", "ctrl-c", "up", "bogus", "enter;rm", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, key string) {
		if ValidKey(key) {
			if _, ok := keyNames[key]; !ok {
				t.Fatalf("ValidKey accepted %q", key)
			}
			if strings.ContainsAny(key, "; \t\n$`") {
				t.Fatalf("key contains shell chars: %q", key)
			}
		}
	})
}

func FuzzParsePublicURL(f *testing.F) {
	for _, seed := range []string{"http://127.0.0.1:8787", "https://rc.example.com", "https://user@x/y?z", "not-a-url", "ftp://x"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		u, err := parsePublicURL(raw)
		if err != nil {
			return
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			t.Fatalf("scheme accepted: %q", u.Scheme)
		}
		if u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			t.Fatalf("invalid URL accepted: %q", raw)
		}
	})
}

func FuzzDecodeEnv(f *testing.F) {
	f.Add([]byte("A=1\x00B=2\x00"))
	f.Add([]byte("NOEQUALS\x00"))
	f.Add([]byte{0, 1, 2, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := decodeEnv(data)
		if err != nil {
			return
		}
		for _, kv := range env {
			key, _, ok := strings.Cut(kv, "=")
			if !ok || key == "" || hasControl(key) {
				t.Fatalf("invalid env entry accepted: %q", kv)
			}
		}
	})
}

// FuzzParseDevicePublicKey exercises the enrollment-supplied device
// public key parser: arbitrary attacker-controlled strings must never
// panic, and anything accepted must be a canonical P-256 key.
func FuzzParseDevicePublicKey(f *testing.F) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatalf("generate seed key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		f.Fatalf("marshal seed key: %v", err)
	}
	valid := base64.RawURLEncoding.EncodeToString(der)
	for _, seed := range []string{"", "AAAA", valid, valid + "=", valid[:len(valid)-2], strings.Repeat("A", 300)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, pubkeyB64u string) {
		pub, err := parseDevicePublicKey(pubkeyB64u)
		if pub == nil {
			if err == nil {
				t.Fatal("nil key with nil error")
			}
			return
		}
		if err != nil {
			t.Fatalf("key with error: %v %v", pub, err)
		}
		if pub.Curve != elliptic.P256() {
			t.Fatal("accepted non-P256 key")
		}
		if len(pubkeyB64u) > 256 || hasControl(pubkeyB64u) {
			t.Fatal("accepted oversized or control-bearing key")
		}
		reDER, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatalf("re-marshal accepted key: %v", err)
		}
		if base64.RawURLEncoding.EncodeToString(reDER) != pubkeyB64u {
			t.Fatal("accepted key does not round-trip canonically")
		}
	})
}

// FuzzVTWrite: arbitrary bytes into the terminal emulator must
// never panic, and snapshots must contain only CSI escape
// sequences (the SGR-only snapshot contract).
func FuzzVTWrite(f *testing.F) {
	for _, seed := range []string{
		"plain text",
		"\x1b[31mred\x1b[0m",
		"\x1b[?1049h alt \x1b[?1049l main",
		"\x1b]52;c;evil\x07after",
		"\x90dcs-body\x9cok",
		"\x1b[38;2;1;2;3mtruecolor",
		"\xff\xfe invalid utf8 \xc3\x28",
		strings.Repeat("\x1b[2J\x1b[H", 50),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
		v := NewVT(40, 10)
		v.Write([]byte(data))
		_ = v.TakeResponses()
		text, _ := v.Snapshot(100, 64<<10)
		for i := 0; i < len(text); i++ {
			if text[i] == 0x1b {
				if i+1 >= len(text) || text[i+1] != '[' {
					t.Fatalf("non-CSI escape in snapshot at %d: %q", i, text[max(0, i-10):min(len(text), i+20)])
				}
			}
		}
		v.Resize(10, 5)
		v.Write([]byte(data))
	})
}

// FuzzReadFrame: arbitrary bytes framed as IPC must never panic
// and never yield an over-limit payload.
func FuzzReadFrame(f *testing.F) {
	for _, seed := range []string{
		"\x02\x00\x00\x00\x05hello",
		"\x02\xff\xff\xff\xffjunk",
		"",
		"\x02\x00",
		"\x12\x00\x00\x00\x00",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data string) {
		r := strings.NewReader(data)
		for {
			_, payload, err := readFrame(r)
			if err != nil {
				return
			}
			if len(payload) > maxFrameBytes {
				t.Fatalf("payload %d bytes over limit", len(payload))
			}
		}
	})
}
