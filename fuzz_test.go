package main

import (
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
