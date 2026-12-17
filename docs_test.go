package main

import (
	"os"
	"strings"
	"testing"
)

func TestDocsDoNotClaimRemovedSSHIntegration(t *testing.T) {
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
	stale := []string{
		"both transports were validated locally with disposable loopback",
		"validated locally with disposable loopback `sshd`",
	}
	for _, needle := range stale {
		if strings.Contains(plan, needle) {
			t.Fatalf("PLAN.md contains stale transport validation claim %q", needle)
		}
	}
	if !strings.Contains(plan, "no integrated sshd/cloudflared") {
		t.Fatal("PLAN.md must explicitly state external transports are not integrated/tested")
	}
	if !strings.Contains(readme, "automated test for external `cloudflared` or `sshd`") ||
		!strings.Contains(readme, "Validate them manually") {
		t.Fatal("README.md must state external transport tests are manual")
	}
}
