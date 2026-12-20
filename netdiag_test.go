package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestClassifyIP(t *testing.T) {
	cases := []struct {
		ip   string
		want string
	}{
		{"127.0.0.1", "loopback"},
		{"::1", "loopback"},
		{"fe80::1", "link-local"},
		{"169.254.1.1", "link-local"},
		{"192.168.1.50", "private-IPv4"},
		{"10.0.0.5", "private-IPv4"},
		{"100.64.1.1", "shared-IPv4"},
		{"203.0.113.7", "global-IPv4"},
		{"fd12::1", "ULA-IPv6"},
		{"2001:db8::1", "documentation-IPv6"},
		{"2606:4700:4700::1111", "global-IPv6"},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if ip == nil {
			t.Fatalf("bad ip %s", c.ip)
		}
		if got := classifyIP(ip); got != c.want {
			t.Errorf("classifyIP(%s)=%q want %q", c.ip, got, c.want)
		}
	}
	// Documentation range must never be treated as publishable global.
	if isGlobalIPv6(net.ParseIP("2001:db8::1")) {
		t.Error("2001:db8::1 considered global")
	}
}

func TestStableGlobalIPv6Selection(t *testing.T) {
	mk := func(s string, up, temp, stable bool) ifaceAddr {
		return ifaceAddr{Iface: "en0", IP: net.ParseIP(s), Up: up, Temp: temp, Stable: stable}
	}
	addrs := []ifaceAddr{
		mk("fe80::1", true, false, false),
		mk("fd12::1", true, false, true),
		mk("2001:db8::aaaa:1", true, true, false), // temporary: excluded
		mk("2606:4700:4700::1111", true, false, true),
		mk("2606:4700:4700::2222", true, false, false),
		mk("2606:4700:4700::3333", false, false, true), // down interface: excluded
		{Iface: "en0", IP: net.ParseIP("192.168.1.2"), Up: true},
	}
	got := stableGlobalIPv6(addrs)
	if len(got) != 2 {
		t.Fatalf("stableGlobalIPv6=%v want 2 (stable+unknown-normal, no temp/ULA/v4/down)", got)
	}
	if got[0].String() != "2606:4700:4700::1111" {
		t.Fatalf("first (stable-preferred)=%v", got[0])
	}
}

func TestParseIfconfigOutput(t *testing.T) {
	out := "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n" +
		"\tinet 192.168.1.50 netmask 0xffffff00 broadcast 192.168.1.255\n" +
		"\tinet6 2606:4700:4700::1111 prefixlen 64 autoconf secured\n" +
		"\tinet6 2606:4700:4700::2222 prefixlen 64 autoconf temporary\n" +
		"\tinet6 2606:4700:4700::4444 prefixlen 64 autoconf secured deprecated\n" +
		"en3: flags=8823<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n" +
		"\tinet6 2606:4700:4700::3333 prefixlen 64 autoconf secured\n"
	addrs := parseIfconfigOutput(out)
	if len(addrs) != 5 {
		t.Fatalf("parsed=%d want 5: %+v", len(addrs), addrs)
	}
	byIP := map[string]ifaceAddr{}
	for _, a := range addrs {
		byIP[a.IP.String()] = a
	}
	if a := byIP["2606:4700:4700::1111"]; !a.Up || !a.Stable || a.Temp {
		t.Errorf("stable addr misclassified: %+v", a)
	}
	if a := byIP["2606:4700:4700::2222"]; !a.Up || a.Stable || !a.Temp {
		t.Errorf("temporary addr misclassified: %+v", a)
	}
	if a := byIP["2606:4700:4700::4444"]; !a.Bad {
		t.Errorf("deprecated addr not flagged Bad: %+v", a)
	}
	if a := byIP["2606:4700:4700::3333"]; a.Up {
		t.Errorf("down-interface addr marked up: %+v", a)
	}
	got := stableGlobalIPv6(addrs)
	if len(got) != 1 || got[0].String() != "2606:4700:4700::1111" {
		t.Fatalf("stableGlobalIPv6(parsed)=%v want only ::1111", got)
	}
}

func TestDNSReachability(t *testing.T) {
	orig := ipLookup
	defer func() { ipLookup = orig }()
	local6 := net.ParseIP("2606:4700:4700::1111")
	local4 := net.ParseIP("93.184.216.34")
	ipLookup = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: local6}, {IP: local4}}, nil
	}
	lines := dnsReachability(context.Background(), "rc.example.com", local6, local4)
	if len(lines) != 2 || !strings.Contains(lines[0], "matches this Mac") || !strings.Contains(lines[1], "matches this Mac") {
		t.Fatalf("matching lines=%v", lines)
	}
	ipLookup = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("2606:4700:4700::9999")}}, nil
	}
	lines = dnsReachability(context.Background(), "rc.example.com", local6, nil)
	if !strings.Contains(lines[0], "does not point at") {
		t.Fatalf("mismatch line=%q", lines[0])
	}
	if !strings.Contains(lines[1], "no IPv4 record") {
		t.Fatalf("absent A line=%q", lines[1])
	}
	ipLookup = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return nil, errors.New("nxdomain")
	}
	lines = dnsReachability(context.Background(), "rc.example.com", local6, local4)
	if len(lines) != 1 || !strings.Contains(lines[0], "resolution failed") {
		t.Fatalf("error lines=%v", lines)
	}
}
