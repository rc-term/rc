package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// Foreground DDNS updater (`rc ddns`): publishes this host's stable IPv6
// (and optionally egress IPv4) to A/AAAA records of the configured rc
// hostname. Runs only while the owner keeps it in the foreground; the
// daemon and direct-listener gate are unaffected. Tokens come from the
// 0600 config file and are never logged.

type ddnsProvider interface {
	name() string
	// update publishes the given families; empty string = leave untouched.
	update(ctx context.Context, hostname, ipv4, ipv6 string) error
}

// scrubURLError strips *url.Error wrapping (which embeds the full request
// URL — fatal for DuckDNS, whose API puts the token in the query string).
// publishableIPv4 reports whether ip may be published as a public
// A record: globally routable IPv4 only. CGNAT (100.64/10),
// documentation and reserved ranges are excluded via isGlobalIPv4;
// net.IP.IsPrivate alone does not cover CGNAT.
func publishableIPv4(ip net.IP) bool {
	return ip != nil && ip.To4() != nil && isGlobalIPv4(ip)
}

func scrubURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

func newDDNSProvider(d DDNSConfig) (ddnsProvider, error) {
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("ddns: redirects disabled")
	}}
	switch d.Provider {
	case "cloudflare":
		return &cloudflareProvider{base: "https://api.cloudflare.com/client/v4", token: d.Token, zoneID: d.ZoneID, client: client}, nil
	case "desec":
		zone := d.Zone
		if n, err := normalizeHostname(zone); err == nil {
			zone = n // hostname is normalized by cmdDDNS; match its case
		}
		return &desecProvider{base: "https://desec.io/api/v1", token: d.Token, zone: zone, client: client}, nil
	case "duckdns":
		return &duckdnsProvider{base: "https://www.duckdns.org", token: d.Token, client: client}, nil
	case "webhook":
		return &webhookProvider{url: d.WebhookURL, token: d.Token, client: client}, nil
	default:
		return nil, fmt.Errorf("unknown ddns provider %q", d.Provider)
	}
}

func ddnsHTTPError(op string, resp *http.Response) error {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("%s: HTTP %s", op, resp.Status)
}

// --- Cloudflare DNS API -------------------------------------------------

type cloudflareProvider struct {
	base, token, zoneID string
	client              *http.Client
}

func (p *cloudflareProvider) name() string { return "cloudflare" }

func (p *cloudflareProvider) update(ctx context.Context, hostname, ipv4, ipv6 string) error {
	if ipv6 != "" {
		if err := p.upsert(ctx, hostname, "AAAA", ipv6); err != nil {
			return err
		}
	}
	if ipv4 != "" {
		if err := p.upsert(ctx, hostname, "A", ipv4); err != nil {
			return err
		}
	}
	return nil
}

func (p *cloudflareProvider) upsert(ctx context.Context, hostname, rtype, content string) error {
	listURL := fmt.Sprintf("%s/zones/%s/dns_records?type=%s&name=%s", p.base, url.PathEscape(p.zoneID), rtype, url.QueryEscape(hostname))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return fmt.Errorf("cloudflare list records: %w", scrubURLError(err))
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare list records: %w", scrubURLError(err))
	}
	var env struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Result []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
	}
	derr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&env)
	resp.Body.Close()
	if derr != nil {
		return fmt.Errorf("cloudflare list records: decode response")
	}
	if resp.StatusCode != 200 || !env.Success {
		return fmt.Errorf("cloudflare list records failed (HTTP %d)", resp.StatusCode)
	}
	body := map[string]any{"type": rtype, "name": hostname, "content": content, "ttl": 60, "proxied": false}
	payload, _ := json.Marshal(body)
	if len(env.Result) > 0 {
		// Normalize duplicates: update the first record, delete extras so
		// no stale address lingers in resolver answers.
		if env.Result[0].Content != content {
			if err := p.write(ctx, http.MethodPut, p.base+"/zones/"+url.PathEscape(p.zoneID)+"/dns_records/"+url.PathEscape(env.Result[0].ID), payload); err != nil {
				return err
			}
		}
		for _, extra := range env.Result[1:] {
			if err := p.write(ctx, http.MethodDelete, p.base+"/zones/"+url.PathEscape(p.zoneID)+"/dns_records/"+url.PathEscape(extra.ID), nil); err != nil {
				return err
			}
		}
		return nil
	}
	return p.write(ctx, http.MethodPost, p.base+"/zones/"+url.PathEscape(p.zoneID)+"/dns_records", payload)
}

func (p *cloudflareProvider) write(ctx context.Context, method, u string, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("cloudflare update: %w", scrubURLError(err))
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare write record: %w", scrubURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return ddnsHTTPError("cloudflare write record", resp)
	}
	return nil
}

// --- deSEC ---------------------------------------------------------------

type desecProvider struct {
	base, token string
	zone        string // explicit zone domain; empty = last two hostname labels
	client      *http.Client
}

func (p *desecProvider) name() string { return "desec" }

// desecSplit maps a hostname to its deSEC zone domain and subname. The
// real API lives under /domains/{domain}/rrsets/{subname}/{type}/ with
// the TTL as a separate field (min 3600); the apex subname is empty in
// JSON and "@" in the URL path.
func desecSplit(hostname, zone string) (domain, subname string, err error) {
	if zone != "" {
		if hostname == zone {
			return zone, "", nil
		}
		if strings.HasSuffix(hostname, "."+zone) {
			return zone, strings.TrimSuffix(hostname, "."+zone), nil
		}
		return "", "", fmt.Errorf("desec hostname %q is not within zone %q", hostname, zone)
	}
	labels := strings.Split(hostname, ".")
	if len(labels) < 2 {
		return "", "", fmt.Errorf("desec requires a hostname with at least two labels")
	}
	domain = strings.Join(labels[len(labels)-2:], ".")
	if len(labels) == 2 {
		return domain, "", nil
	}
	return domain, strings.Join(labels[:len(labels)-2], "."), nil
}

func (p *desecProvider) update(ctx context.Context, hostname, ipv4, ipv6 string) error {
	domain, subname, err := desecSplit(hostname, p.zone)
	if err != nil {
		return err
	}
	pathSubname := subname
	if pathSubname == "" {
		pathSubname = "@"
	}
	put := func(rtype, ip string) error {
		if ip == "" {
			return nil
		}
		u := fmt.Sprintf("%s/domains/%s/rrsets/%s/%s/", p.base, url.PathEscape(domain), url.PathEscape(pathSubname), rtype)
		payload, _ := json.Marshal(map[string]any{"subname": subname, "type": rtype, "ttl": 3600, "records": []string{ip}})
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(payload))
		if err != nil {
			return fmt.Errorf("desec update %s: %w", rtype, scrubURLError(err))
		}
		req.Header.Set("Authorization", "Token "+p.token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := p.client.Do(req)
		if err != nil {
			return fmt.Errorf("desec update %s: %w", rtype, scrubURLError(err))
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			// The single-RRset endpoint may refuse to create a new
			// RRset; fall back to the bulk endpoint for this type.
			bulkURL := fmt.Sprintf("%s/domains/%s/rrsets/", p.base, url.PathEscape(domain))
			bulkPayload, _ := json.Marshal([]map[string]any{{"subname": subname, "type": rtype, "ttl": 3600, "records": []string{ip}}})
			breq, err := http.NewRequestWithContext(ctx, http.MethodPut, bulkURL, bytes.NewReader(bulkPayload))
			if err != nil {
				return fmt.Errorf("desec update %s: %w", rtype, scrubURLError(err))
			}
			breq.Header.Set("Authorization", "Token "+p.token)
			breq.Header.Set("Content-Type", "application/json")
			bresp, err := p.client.Do(breq)
			if err != nil {
				return fmt.Errorf("desec update %s: %w", rtype, scrubURLError(err))
			}
			defer bresp.Body.Close()
			if bresp.StatusCode < 200 || bresp.StatusCode > 299 {
				return ddnsHTTPError("desec update "+rtype, bresp)
			}
			return nil
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return ddnsHTTPError("desec update "+rtype, resp)
		}
		return nil
	}
	if err := put("AAAA", ipv6); err != nil {
		return err
	}
	return put("A", ipv4)
}

// --- DuckDNS -------------------------------------------------------------

type duckdnsProvider struct {
	base, token string
	client      *http.Client
	lastIPv4    string // last A value this updater published (in-memory)
}

func (p *duckdnsProvider) name() string { return "duckdns" }

// publishAllFamilies: DuckDNS overwrites the omitted family with its
// own detection, so the watcher loop always passes the full desired
// (ipv4, ipv6) pair instead of changed-only families.
func (p *duckdnsProvider) publishAllFamilies() bool { return true }

func (p *duckdnsProvider) update(ctx context.Context, hostname, ipv4, ipv6 string) error {
	sub := hostname
	if i := strings.Index(hostname, "."); i > 0 {
		sub = hostname[:i]
	}
	q := url.Values{}
	q.Set("domains", sub)
	q.Set("token", p.token)
	if ipv6 != "" {
		q.Set("ipv6", ipv6)
	}
	if ipv4 != "" {
		q.Set("ip", ipv4)
	} else if ipv6 != "" {
		// DuckDNS auto-detects and overwrites A when ip is omitted.
		// Preserve the last A this updater published; failing that, a
		// currently published *global* A from the resolver (never a
		// private/loopback split-DNS answer). A fresh name with neither
		// is refused rather than clobbered — enable publish_ipv4 once to
		// seed the A record.
		preserve := p.lastIPv4
		if preserve == "" {
			if ips, err := net.DefaultResolver.LookupIPAddr(ctx, hostname); err == nil {
				for _, ipa := range ips {
					if publishableIPv4(ipa.IP) {
						preserve = ipa.IP.String()
						break
					}
				}
			}
		}
		if preserve == "" {
			return errors.New("duckdns: ipv4 not published and no existing global A record to preserve; refusing update (enable publish_ipv4 once)")
		}
		q.Set("ip", preserve)
	}
	u := p.base + "/update?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("duckdns update: %w", scrubURLError(err))
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("duckdns update: %w", scrubURLError(err))
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	if resp.StatusCode != 200 || strings.TrimSpace(string(b)) != "OK" {
		return fmt.Errorf("duckdns update failed (HTTP %s)", resp.Status)
	}
	if q.Has("ip") {
		p.lastIPv4 = q.Get("ip")
	}
	return nil
}

// --- Generic webhook -----------------------------------------------------
//
// POST {"hostname": "...", "ipv4": "...", "ipv6": "..."} (families being
// published only) to the configured URL, HTTPS required except loopback.
// Optional Bearer token from ddns.token.

type webhookProvider struct {
	url, token string
	client     *http.Client
}

func (p *webhookProvider) name() string { return "webhook" }

func (p *webhookProvider) update(ctx context.Context, hostname, ipv4, ipv6 string) error {
	body := map[string]string{"hostname": hostname}
	if ipv4 != "" {
		body["ipv4"] = ipv4
	}
	if ipv6 != "" {
		body["ipv6"] = ipv6
	}
	payload, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("webhook update: %w", scrubURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	if p.token != "" {
		req.Header.Set("Authorization", "Bearer "+p.token)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook update: %w", scrubURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return ddnsHTTPError("webhook update", resp)
	}
	return nil
}

// --- Watcher loop --------------------------------------------------------

// fullFamilyProvider opts out of changed-only family stripping in
// ddnsLoop: the provider always receives the full desired pair.
type fullFamilyProvider interface {
	publishAllFamilies() bool
}

type ddnsDeps struct {
	provider ddnsProvider
	hostname string
	interval time.Duration
	addrs    func(ctx context.Context) (ipv4, ipv6 string)
	logf     func(format string, args ...any)
}

func ddnsLoop(ctx context.Context, d ddnsDeps) {
	var lastV4, lastV6 string
	haveLast := false
	fullFamily := false
	if fp, ok := d.provider.(fullFamilyProvider); ok && fp.publishAllFamilies() {
		fullFamily = true
	}
	backoff := 5 * time.Second
	delay := time.Duration(0)
	for {
		if delay == 0 {
			if ctx.Err() != nil {
				return
			}
		} else {
			t := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		v4, v6 := d.addrs(ctx)
		if v4 == "" && v6 == "" {
			delay = d.interval
			continue
		}
		if haveLast && v4 == lastV4 && v6 == lastV6 {
			delay = d.interval
			continue
		}
		// Only publish changed families (empty = untouched at provider),
		// unless the provider needs the full pair every update.
		pub4, pub6 := v4, v6
		if haveLast && !fullFamily {
			if pub4 == lastV4 {
				pub4 = ""
			}
			if pub6 == lastV6 {
				pub6 = ""
			}
		}
		if pub4 == "" && pub6 == "" {
			delay = d.interval
			continue
		}
		if err := d.provider.update(ctx, d.hostname, pub4, pub6); err != nil {
			d.logf("ddns: update of %s failed: %v; retrying in %s", d.hostname, err, backoff)
			delay = backoff
			backoff *= 2
			if backoff > 5*time.Minute {
				backoff = 5 * time.Minute
			}
			continue
		}
		lastV4, lastV6, haveLast = v4, v6, true
		backoff = 5 * time.Second
		delay = d.interval
		d.logf("ddns: published %s", d.hostname)
	}
}

func cmdDDNS(paths Paths, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintf(stderr, "rc: usage: rc ddns\n")
		return 2
	}
	cfg, err := loadOrCreateConfig(paths.Config)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	if cfg.DDNS == nil {
		fmt.Fprintf(stderr, "rc: ddns is not configured (add a \"ddns\" section to %s; see README)\n", paths.Config)
		return 1
	}
	provider, err := newDDNSProvider(*cfg.DDNS)
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	interval, err := cfg.DDNS.pollInterval()
	if err != nil {
		fmt.Fprintf(stderr, "rc: %v\n", err)
		return 1
	}
	hostname, err := normalizeHostname(cfg.DDNS.Hostname)
	if err != nil {
		fmt.Fprintf(stderr, "rc: invalid ddns.hostname: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	addrs := func(ctx context.Context) (string, string) {
		var v4, v6 string
		if stable := stableGlobalIPv6(enumerateAddrs(ctx)); len(stable) > 0 {
			v6 = stable[0].String()
		}
		if cfg.DDNS.PublishIPv4 {
			if s, err := discoverEgress(ctx, "https://api.ipify.org"); err == nil {
				if ip := net.ParseIP(s); publishableIPv4(ip) {
					v4 = s
				}
			}
		}
		return v4, v6
	}
	fmt.Fprintf(stdout, "rc ddns: publishing %s via %s every %s (Ctrl-C to stop)\n", hostname, provider.name(), interval)
	ddnsLoop(ctx, ddnsDeps{
		provider: provider,
		hostname: hostname,
		interval: interval,
		addrs:    addrs,
		logf:     func(format string, a ...any) { fmt.Fprintf(stdout, format+"\n", a...) },
	})
	fmt.Fprintln(stdout, "rc ddns: stopped")
	return 0
}
