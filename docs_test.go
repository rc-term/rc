package main

import (
	"os"
	"strings"
	"testing"
)

func TestDocsDescribeManagedTunnel(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	plan := read("PLAN.md")
	readme := read("README.md")
	if strings.Contains(plan, "no integrated sshd/cloudflared") {
		t.Fatal("PLAN.md still claims no integrated cloudflared; managed mode exists")
	}
	if !strings.Contains(plan, "managed") || !strings.Contains(plan, "fake") {
		t.Fatal("PLAN.md must describe the managed cloudflared lifecycle and its fake-executable tests")
	}
	if !strings.Contains(readme, "tunnel_mode=managed") {
		t.Fatal("README must document tunnel_mode=managed")
	}
	if !strings.Contains(readme, "rc on") {
		t.Fatal("README must document rc on")
	}
	if strings.Contains(readme, "there is **no\nautomated test for external `cloudflared`") {
		t.Fatal("README still claims the managed cloudflared lifecycle is untested")
	}
}

// The GitHub Pages copy of the verifier (docs/) must stay
// byte-identical to the canonical verifier/ sources: Pages serves
// docs/ from the default branch, and any drift would publish a
// different bootstrap than the one tested locally.
func TestDocsVerifierMatchesVerifierSources(t *testing.T) {
	for _, name := range []string{"index.html", "boot.js", "manifest.webmanifest", "icon-180.png", "icon-512.png"} {
		v, err := os.ReadFile("verifier/" + name)
		if err != nil {
			t.Fatal(err)
		}
		d, err := os.ReadFile("docs/" + name)
		if err != nil {
			t.Fatalf("docs/%s: %v (GitHub Pages copy missing?)", name, err)
		}
		if string(v) != string(d) {
			t.Fatalf("docs/%s differs from verifier/%s — re-copy the verifier sources", name, name)
		}
	}
	if _, err := os.Stat("docs/.nojekyll"); err != nil {
		t.Fatalf("docs/.nojekyll missing (Jekyll processing must stay off): %v", err)
	}
}
