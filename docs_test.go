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
	for _, stale := range []string{"no built-in tunnel supervisor", "optional step 9 service"} {
		if strings.Contains(readme, stale) || strings.Contains(plan, stale) {
			t.Fatalf("stale supervision claim %q still present", stale)
		}
	}
	sec := read("SECURITY.md")
	if strings.Contains(sec, "no built-in tunnel supervisor") {
		t.Fatal("SECURITY.md still claims no built-in tunnel supervisor")
	}
	// Delta-2 D2-N2: *.github.io origin sharing must be warned about.
	for name, doc := range map[string]string{"README": readme, "SECURITY": sec} {
		if !strings.Contains(doc, "github.io") || !strings.Contains(doc, "origin") {
			t.Fatalf("%s must warn that *.github.io project sites share one browser origin", name)
		}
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
	// Directory parity: no file may exist on only one side.
	list := func(dir string) map[string]bool {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, e := range entries {
			if e.IsDir() || e.Name() == ".nojekyll" {
				continue
			}
			m[e.Name()] = true
		}
		return m
	}
	vFiles, dFiles := list("verifier"), list("docs")
	for name := range vFiles {
		if !dFiles[name] {
			t.Fatalf("verifier/%s missing from docs/ (Pages copy drift)", name)
		}
	}
	for name := range dFiles {
		if !vFiles[name] {
			t.Fatalf("docs/%s has no verifier/ source (Pages copy drift)", name)
		}
	}
}
