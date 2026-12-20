package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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
	// Real deSEC API shape: /domains/{domain}/rrsets/{subname}/{type}/
	if gotPath != "/domains/example.com/rrsets/rc/AAAA/" {
		t.Fatalf("path=%q", gotPath)
	}
	if gotAuth != "Token dtok" {
		t.Fatalf("auth=%q", gotAuth)
	}
	recs, _ := gotBody["records"].([]any)
	if len(recs) != 1 || recs[0] != "2001:db8::5" {
		t.Fatalf("records=%v want bare IP", gotBody["records"])
	}
	if gotBody["ttl"] != float64(3600) {
		t.Fatalf("ttl=%v want separate 3600 field", gotBody["ttl"])
	}
	if gotBody["subname"] != "rc" || gotBody["type"] != "AAAA" {
		t.Fatalf("body subname/type=%v/%v", gotBody["subname"], gotBody["type"])
	}
	// Apex: "@" in the URL path, empty subname in the JSON body.
	if err := p.update(context.Background(), "example.com", "", "2001:db8::6"); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/domains/example.com/rrsets/@/AAAA/" {
		t.Fatalf("apex path=%q", gotPath)
	}
	if gotBody["subname"] != "" {
		t.Fatalf("apex body subname=%v want empty", gotBody["subname"])
	}
	if _, _, err := desecSplit("localhost", ""); err == nil {
		t.Fatal("single-label hostname accepted by desecSplit")
	}
	if dom, sub, err := desecSplit("rc.host.dedyn.io", "host.dedyn.io"); err != nil || dom != "host.dedyn.io" || sub != "rc" {
		t.Fatalf("zone split=%q/%q err=%v", dom, sub, err)
	}
	if dom, sub, err := desecSplit("host.dedyn.io", "host.dedyn.io"); err != nil || dom != "host.dedyn.io" || sub != "" {
		t.Fatalf("zone apex split=%q/%q err=%v", dom, sub, err)
	}
	if _, _, err := desecSplit("other.example.com", "host.dedyn.io"); err == nil {
		t.Fatal("hostname outside configured zone accepted")
	}
}

func TestDesecBulkFallbackOn404(t *testing.T) {
	var bulkHits int
	var bulkBody []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/domains/example.com/rrsets/" {
			bulkHits++
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &bulkBody)
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(404) // single-RRset PUT refuses to create
	}))
	defer srv.Close()
	p := &desecProvider{base: srv.URL, token: "dtok", client: srv.Client()}
	if err := p.update(context.Background(), "rc.example.com", "", "2001:db8::7"); err != nil {
		t.Fatal(err)
	}
	if bulkHits != 1 {
		t.Fatalf("bulk endpoint hits=%d want 1", bulkHits)
	}
	if len(bulkBody) != 1 || bulkBody[0]["subname"] != "rc" || bulkBody[0]["type"] != "AAAA" || bulkBody[0]["ttl"] != float64(3600) {
		t.Fatalf("bulk payload=%v", bulkBody)
	}
	recs, _ := bulkBody[0]["records"].([]any)
	if len(recs) != 1 || recs[0] != "2001:db8::7" {
		t.Fatalf("bulk records=%v", bulkBody[0]["records"])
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

type recordingFullProvider struct {
	mu    sync.Mutex
	calls [][2]string
}

func (p *recordingFullProvider) name() string             { return "fakefull" }
func (p *recordingFullProvider) publishAllFamilies() bool { return true }
func (p *recordingFullProvider) update(_ context.Context, _, v4, v6 string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, [2]string{v4, v6})
	return nil
}
func (p *recordingFullProvider) snapshot() [][2]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][2]string(nil), p.calls...)
}

func TestDDNSLoopFullFamilyProvider(t *testing.T) {
	prov := &recordingFullProvider{}
	var v6 atomic.Value
	v6.Store("2001:db8::1")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ddnsLoop(ctx, ddnsDeps{
			provider: prov,
			hostname: "rc.example.com",
			interval: 15 * time.Millisecond,
			addrs: func(context.Context) (string, string) {
				return "203.0.113.9", v6.Load().(string)
			},
			logf: func(string, ...any) {},
		})
	}()
	waitCalls := func(n int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for len(prov.snapshot()) < n && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitCalls(1)
	v6.Store("2001:db8::2")
	waitCalls(2)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ddnsLoop did not stop on cancel")
	}
	calls := prov.snapshot()
	if len(calls) != 2 {
		t.Fatalf("calls=%v want 2", calls)
	}
	if calls[1] != [2]string{"203.0.113.9", "2001:db8::2"} {
		t.Fatalf("call1=%v want full pair (ipv4 must not be stripped for full-family providers)", calls[1])
	}
}

func TestWebhookRedirectRefusedAndScrubbed(t *testing.T) {
	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(200)
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/landed?k=SECRETZZZ", http.StatusFound)
	}))
	defer srv.Close()
	p, err := newDDNSProvider(DDNSConfig{Provider: "webhook", Hostname: "rc.example.com", WebhookURL: srv.URL + "/hook?k=SECRETZZZ"})
	if err != nil {
		t.Fatal(err)
	}
	err = p.update(context.Background(), "rc.example.com", "", "2001:db8::5")
	if err == nil {
		t.Fatal("redirected webhook update succeeded, want refusal")
	}
	if targetHit.Load() {
		t.Fatal("redirect target was contacted")
	}
	if strings.Contains(err.Error(), "SECRETZZZ") {
		t.Fatalf("webhook secret leaked into error: %v", err)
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
		c.RequirePoP = true
		c.DDNS = d
		return c
	}
	good := &DDNSConfig{Provider: "cloudflare", Hostname: "rc.example.com", Token: "t", ZoneID: "0123456789abcdef0123456789abcdef"}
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
		{Provider: "cloudflare", Hostname: "rc.example.com", Token: "t", ZoneID: ".."},
		{Provider: "cloudflare", Hostname: "rc.example.com", Token: "t", ZoneID: "zone..id"},
		{Provider: "duckdns", Hostname: "a..example.com", Token: "t"},
		{Provider: "desec", Hostname: "rc.example.com", Token: "t", Zone: ".."},
	}
	for i, b := range bads {
		if err := ValidateConfig(mk(b)); err == nil {
			t.Errorf("bad ddns #%d (%s) accepted", i, b.Provider)
		}
	}
	// Explicit deSEC zone within the hostname is allowed.
	okDesec := &DDNSConfig{Provider: "desec", Hostname: "rc.example.com", Token: "t", Zone: "example.com"}
	if err := ValidateConfig(mk(okDesec)); err != nil {
		t.Errorf("desec with explicit zone rejected: %v", err)
	}
	// Loopback webhook over http is allowed.
	okHook := &DDNSConfig{Provider: "webhook", Hostname: "rc.example.com", WebhookURL: "http://127.0.0.1:9000/hook"}
	if err := ValidateConfig(mk(okHook)); err != nil {
		t.Errorf("loopback webhook rejected: %v", err)
	}
}

func TestPublishableIPv4(t *testing.T) {
	cases := map[string]bool{
		"93.184.216.34":   true,
		"100.64.1.2":      false, // CGNAT shared space
		"100.127.9.9":     false, // CGNAT top of range
		"203.0.113.9":     false, // documentation
		"192.0.2.1":       false, // documentation
		"198.51.100.1":    false, // documentation
		"10.0.0.5":        false, // private
		"172.16.0.5":      false, // private
		"192.168.1.5":     false, // private
		"127.0.0.1":       false, // loopback
		"169.254.1.1":     false, // link-local
		"224.0.0.1":       false, // multicast
		"240.0.0.1":       false, // reserved
		"0.0.0.0":         false, // unspecified
		"2606:4700::1111": false, // IPv6 is not an A record
	}
	for in, want := range cases {
		if got := publishableIPv4(net.ParseIP(in)); got != want {
			t.Errorf("publishableIPv4(%s)=%v want %v", in, got, want)
		}
	}
	if publishableIPv4(nil) {
		t.Error("publishableIPv4(nil)=true want false")
	}
}

// The Cloudflare list response decode is body-capped: an oversized
// (hostile or broken) response fails instead of allocating freely.
func TestCloudflareListCapsResponseBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 2<<20))
	}))
	defer srv.Close()
	p := &cloudflareProvider{base: srv.URL, token: "test-token", zoneID: "z1", client: srv.Client()}
	err := p.upsert(context.Background(), "rc.example.com", "AAAA", "2606:4700:4700::1111")
	if err == nil || !strings.Contains(err.Error(), "decode response") {
		t.Fatalf("oversized list response err=%v want decode response failure", err)
	}
}
