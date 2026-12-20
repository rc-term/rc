package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCloudflareProviderUpdate(t *testing.T) {
	var puts, posts int
	var lastPutBody map[string]any
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/zones/z1/dns_records"):
			typ := r.URL.Query().Get("type")
			content := "2001:db8::1"
			if typ == "A" {
				content = "203.0.113.9"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []map[string]any{{"id": "rec1", "content": content}},
			})
		case r.Method == http.MethodPut:
			puts++
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &lastPutBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case r.Method == http.MethodPost:
			posts++
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p := &cloudflareProvider{base: srv.URL, token: "tok123", zoneID: "z1", client: srv.Client()}
	// Already-correct values: no writes.
	if err := p.update(context.Background(), "rc.example.com", "203.0.113.9", "2001:db8::1"); err != nil {
		t.Fatal(err)
	}
	if puts != 0 || posts != 0 {
		t.Fatalf("puts=%d posts=%d want 0 (already correct)", puts, posts)
	}
	// Changed values: PUT per family with proxied=false.
	if err := p.update(context.Background(), "rc.example.com", "203.0.113.10", "2001:db8::2"); err != nil {
		t.Fatal(err)
	}
	if puts != 2 {
		t.Fatalf("puts=%d want 2", puts)
	}
	if lastPutBody["proxied"] != false {
		t.Fatalf("proxied=%v want false (opaque DNS only)", lastPutBody["proxied"])
	}
	if gotAuth != "Bearer tok123" {
		t.Fatalf("auth header=%q", gotAuth)
	}
	// Create path: empty list -> POST.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
			return
		}
		posts++
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
	}))
	defer srv2.Close()
	p2 := &cloudflareProvider{base: srv2.URL, token: "t", zoneID: "z1", client: srv2.Client()}
	before := posts
	if err := p2.update(context.Background(), "rc.example.com", "", "2001:db8::9"); err != nil {
		t.Fatal(err)
	}
	if posts != before+1 {
		t.Fatalf("create posts delta=%d want 1", posts-before)
	}
}

func TestDesecProviderUpdate(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		w.WriteHeader(201)
	}))
	defer srv.Close()
	p := &desecProvider{base: srv.URL, token: "dtok", client: srv.Client()}
	if err := p.update(context.Background(), "rc.example.com", "", "2001:db8::5"); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/rrsets/example.com/rc/AAAA/" {
		t.Fatalf("path=%q", gotPath)
	}
	if gotAuth != "Token dtok" {
		t.Fatalf("auth=%q", gotAuth)
	}
	recs, _ := gotBody["records"].([]any)
	if len(recs) != 1 || recs[0] != "2001:db8::5 60" {
		t.Fatalf("records=%v", gotBody["records"])
	}
	if _, _, err := desecSplit("localhost"); err == nil {
		t.Fatal("single-label hostname accepted by desecSplit")
	}
}

func TestDuckDNSProviderPreservesA(t *testing.T) {
	var gotQuery url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		_, _ = io.WriteString(w, "OK")
	}))
	defer srv.Close()
	p := &duckdnsProvider{base: srv.URL, token: "dtok", client: srv.Client()}
	// Seed the A record explicitly (remembered by this provider instance).
	if err := p.update(context.Background(), "localhost", "203.0.113.3", ""); err != nil {
		t.Fatal(err)
	}
	if gotQuery.Get("ip") != "203.0.113.3" {
		t.Fatalf("explicit ip=%q", gotQuery.Get("ip"))
	}
	// v6-only update preserves the last published A instead of letting
	// DuckDNS auto-detect/clobber it.
	if err := p.update(context.Background(), "localhost", "", "2001:db8::7"); err != nil {
		t.Fatal(err)
	}
	if gotQuery.Get("ipv6") != "2001:db8::7" {
		t.Fatalf("ipv6 param=%q", gotQuery.Get("ipv6"))
	}
	if gotQuery.Get("ip") != "203.0.113.3" {
		t.Fatalf("ip preserve param=%q want seeded 203.0.113.3", gotQuery.Get("ip"))
	}
	if gotQuery.Get("token") != "dtok" {
		t.Fatal("token param missing")
	}
	// Fresh provider + v6-only + no global A in resolver (localhost is
	// loopback) must refuse rather than publish a private address.
	p2 := &duckdnsProvider{base: srv.URL, token: "dtok", client: srv.Client()}
	if err := p2.update(context.Background(), "localhost", "", "2001:db8::7"); err == nil {
		t.Fatal("v6-only update without seed/global-A succeeded, want refusal")
	}
}

func TestDuckDNSTokenNeverInError(t *testing.T) {
	p := &duckdnsProvider{base: "http://127.0.0.1:1", token: "SECRETZZZTOKEN", client: &http.Client{Timeout: 2 * time.Second}}
	err := p.update(context.Background(), "localhost", "203.0.113.9", "2001:db8::9")
	if err == nil {
		t.Fatal("expected transport error")
	}
	if strings.Contains(err.Error(), "SECRETZZZTOKEN") {
		t.Fatalf("token leaked into error: %v", err)
	}
}

func TestCloudflareProviderMultiRecord(t *testing.T) {
	var puts, deletes int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []map[string]any{
					{"id": "rec1", "content": "2001:db8::1"},
					{"id": "rec2", "content": "2001:db8::stale"},
				},
			})
		case http.MethodPut:
			puts++
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		case http.MethodDelete:
			deletes++
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p := &cloudflareProvider{base: srv.URL, token: "t", zoneID: "z1", client: srv.Client()}
	if err := p.update(context.Background(), "rc.example.com", "", "2001:db8::2"); err != nil {
		t.Fatal(err)
	}
	if puts != 1 || deletes != 1 {
		t.Fatalf("puts=%d deletes=%d want 1/1 (update first, delete stale extra)", puts, deletes)
	}
}

func TestWebhookProviderUpdate(t *testing.T) {
	var gotBody map[string]string
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		w.WriteHeader(204)
	}))
	defer srv.Close()
	p := &webhookProvider{url: srv.URL + "/hook", token: "wtok", client: srv.Client()}
	if err := p.update(context.Background(), "rc.example.com", "", "2001:db8::3"); err != nil {
		t.Fatal(err)
	}
	if gotBody["ipv6"] != "2001:db8::3" || gotBody["hostname"] != "rc.example.com" {
		t.Fatalf("body=%v", gotBody)
	}
	if _, has4 := gotBody["ipv4"]; has4 {
		t.Fatalf("ipv4 key present on v6-only update: %v", gotBody)
	}
	if gotAuth != "Bearer wtok" {
		t.Fatalf("auth=%q", gotAuth)
	}
}

type countingProvider struct{ calls atomic.Int32 }

func (c *countingProvider) name() string { return "fake" }
func (c *countingProvider) update(_ context.Context, _, _, _ string) error {
	c.calls.Add(1)
	return nil
}

func TestDDNSLoopUpdatesOnlyOnChange(t *testing.T) {
	prov := &countingProvider{}
	var cur atomic.Value
	cur.Store("2001:db8::1")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ddnsLoop(ctx, ddnsDeps{
			provider: prov,
			hostname: "rc.example.com",
			interval: 15 * time.Millisecond,
			addrs: func(context.Context) (string, string) {
				return "", cur.Load().(string)
			},
			logf: func(string, ...any) {},
		})
	}()
	waitFor := func(cond func() bool, what string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for %s (calls=%d)", what, prov.calls.Load())
	}
	waitFor(func() bool { return prov.calls.Load() >= 1 }, "initial publish")
	time.Sleep(80 * time.Millisecond) // unchanged: no further calls
	if n := prov.calls.Load(); n != 1 {
		t.Fatalf("calls after unchanged period=%d want 1", n)
	}
	cur.Store("2001:db8::2")
	waitFor(func() bool { return prov.calls.Load() >= 2 }, "publish after change")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ddnsLoop did not stop on cancel")
	}
}

func TestValidateConfigDDNS(t *testing.T) {
	mk := func(d *DDNSConfig) Config {
		c := DefaultConfig()
		c.PublicURL = "https://rc.example.com:8443"
		c.PublicHosts = []string{"rc.example.com"}
		c.TLSListen = "127.0.0.1:8788"
		c.TLSCert = "/tmp/rc-test-cert.pem"
		c.TLSKey = "/tmp/rc-test-key.pem"
		c.DDNS = d
		return c
	}
	good := &DDNSConfig{Provider: "cloudflare", Hostname: "rc.example.com", Token: "t", ZoneID: "z"}
	if err := ValidateConfig(mk(good)); err != nil {
		t.Fatalf("valid cloudflare ddns rejected: %v", err)
	}
	bads := []*DDNSConfig{
		{Provider: "nope", Hostname: "rc.example.com", Token: "t"},
		{Provider: "cloudflare", Hostname: "other.example.com", Token: "t", ZoneID: "z"},
		{Provider: "cloudflare", Hostname: "rc.example.com", ZoneID: "z"},
		{Provider: "cloudflare", Hostname: "rc.example.com", Token: "t"},
		{Provider: "desec", Hostname: "rc.example.com"},
		{Provider: "webhook", Hostname: "rc.example.com", WebhookURL: "http://hooks.example.com/x"},
		{Provider: "webhook", Hostname: "rc.example.com", WebhookURL: "https://user:pass@hooks.example.com/x"},
		{Provider: "duckdns", Hostname: "rc.example.com", Token: "t", PollInterval: "1s"},
		{Provider: "duckdns", Hostname: "rc.example.com", Token: "bad\ntoken"},
	}
	for i, b := range bads {
		if err := ValidateConfig(mk(b)); err == nil {
			t.Errorf("bad ddns #%d (%s) accepted", i, b.Provider)
		}
	}
	// Loopback webhook over http is allowed.
	okHook := &DDNSConfig{Provider: "webhook", Hostname: "rc.example.com", WebhookURL: "http://127.0.0.1:9000/hook"}
	if err := ValidateConfig(mk(okHook)); err != nil {
		t.Errorf("loopback webhook rejected: %v", err)
	}
}
