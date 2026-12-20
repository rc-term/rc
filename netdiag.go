package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Local network diagnostics for direct/relay deployment decisions. Purely
// observational: no configuration is changed and, unless --egress is
// given, no external service is contacted.

type ifaceAddr struct {
	Iface   string
	IP      net.IP
	Up      bool // interface administratively up (darwin parser; fallback skips down ifaces)
	Temp    bool // temporary/privacy address (macOS flags, when known)
	Bad     bool // deprecated/tentative/duplicated/detached (macOS flags): never publish
	Stable  bool // known non-temporary
	Unknown bool // classification unavailable (non-darwin fallback)
}

func classifyIP(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		switch {
		case ip.IsLoopback():
			return "loopback"
		case ip.IsLinkLocalUnicast():
			return "link-local"
		case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127:
			return "shared-IPv4"
		case ip.IsPrivate():
			return "private-IPv4"
		default:
			return "global-IPv4"
		}
	}
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast():
		return "link-local"
	case inPrefix(ip, "2001:db8::/32"):
		return "documentation-IPv6"
	case ip.IsGlobalUnicast() && !ip.IsPrivate():
		return "global-IPv6"
	case ip.IsPrivate():
		return "ULA-IPv6"
	default:
		return "other"
	}
}

func inPrefix(ip net.IP, cidr string) bool {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	return n.Contains(ip)
}

// enumerateAddrs returns interface addresses with macOS temporary/stable
// classification when ifconfig is available (darwin), falling back to
// net.InterfaceAddrs (temporary flags unknown there).
func enumerateAddrs(ctx context.Context) []ifaceAddr {
	if addrs, ok := darwinIfconfigAddrs(ctx); ok {
		return addrs
	}
	if runtime.GOOS == "darwin" {
		// ifconfig is the address-classification source on macOS;
		// without it we cannot tell stable addresses from temporary
		// ones, so fail closed rather than risk publishing a
		// temporary privacy address via the Unknown fallback.
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []ifaceAddr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		raw, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range raw {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			out = append(out, ifaceAddr{Iface: iface.Name, IP: ip, Up: true, Unknown: true})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Iface != out[j].Iface {
			return out[i].Iface < out[j].Iface
		}
		return out[i].IP.String() < out[j].IP.String()
	})
	return out
}

// darwinIfconfigAddrs parses `ifconfig` output. macOS marks SLAAC privacy
// addresses with the "temporary" flag and stable ones with "secured".
func darwinIfconfigAddrs(ctx context.Context) ([]ifaceAddr, bool) {
	out, err := exec.CommandContext(ctx, "/sbin/ifconfig").Output()
	if err != nil {
		return nil, false
	}
	res := parseIfconfigOutput(string(out))
	if len(res) == 0 {
		return nil, false
	}
	return res, true
}

// parseIfconfigOutput parses darwin `ifconfig` text, recording interface
// UP state from the flags header so down interfaces can be excluded.
func parseIfconfigOutput(out string) []ifaceAddr {
	var res []ifaceAddr
	iface := ""
	ifaceUp := true
	for _, line := range strings.Split(out, "\n") {
		if line != "" && line[0] != '\t' && line[0] != ' ' {
			// "en0: flags=8863<UP,BROADCAST,...>"
			if i := strings.Index(line, ":"); i > 0 {
				iface = line[:i]
			}
			ifaceUp = strings.Contains(line, "<UP,") || strings.Contains(line, "<UP>") ||
				strings.Contains(line, ",UP,") || strings.Contains(line, "<UP")
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || (fields[0] != "inet" && fields[0] != "inet6") {
			continue
		}
		addrStr := fields[1]
		if i := strings.Index(addrStr, "%"); i >= 0 {
			addrStr = addrStr[:i]
		}
		ip := net.ParseIP(addrStr)
		if ip == nil {
			continue
		}
		a := ifaceAddr{Iface: iface, IP: ip, Up: ifaceUp}
		for _, f := range fields[2:] {
			switch f {
			case "temporary":
				a.Temp = true
			case "deprecated", "tentative", "duplicated", "detached":
				a.Bad = true
			case "secured", "static":
				a.Stable = true
			}
		}
		res = append(res, a)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Iface != res[j].Iface {
			return res[i].Iface < res[j].Iface
		}
		return res[i].IP.String() < res[j].IP.String()
	})
	return res
}

// stableGlobalIPv6 returns globally routable IPv6 addresses suitable as a
// published server identity: non-temporary when classification is known.
func stableGlobalIPv6(addrs []ifaceAddr) []net.IP {
	var out []net.IP
	for _, a := range addrs {
		if !a.Up || a.IP.To4() != nil || !isGlobalIPv6(a.IP) || a.Temp || a.Bad {
			continue
		}
		out = append(out, a.IP)
	}
	// Stable-classified first.
	sort.SliceStable(out, func(i, j int) bool {
		si, sj := addrStable(addrs, out[i]), addrStable(addrs, out[j])
		return si && !sj
	})
	return out
}

func addrStable(addrs []ifaceAddr, ip net.IP) bool {
	for _, a := range addrs {
		if a.IP.Equal(ip) {
			return a.Stable
		}
	}
	return false
}

func defaultRoute(ctx context.Context, family string) string {
	// family: "-inet6" or "-inet" (darwin route).
	out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", family, "default").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "gateway:" {
			return f[1]
		}
		if len(f) >= 2 && f[0] == "interface:" {
			return "via " + f[1] + " (on-link)"
		}
	}
	return ""
}

func discoverEgress(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", fmt.Errorf("egress probe HTTP %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if net.ParseIP(s) == nil {
		return "", fmt.Errorf("unexpected egress response")
	}
	return s, nil
}

// ipLookup is indirected for tests.
var ipLookup = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// dnsReachability resolves hostname A/AAAA and labels each family
// by evidence class. It never claims external reachability: the
// strongest statement available from inside the LAN is that the
// published record matches this Mac's stable address (inferred).
func dnsReachability(ctx context.Context, hostname string, localV6, localV4 net.IP) []string {
	addrs, err := ipLookup(ctx, hostname)
	if err != nil {
		return []string{fmt.Sprintf("dns %s: resolution failed (%v)", hostname, err)}
	}
	var v4s, v6s []net.IP
	for _, a := range addrs {
		if a.IP.To4() != nil {
			v4s = append(v4s, a.IP)
		} else {
			v6s = append(v6s, a.IP)
		}
	}
	line := func(fam string, ips []net.IP, local net.IP, famName string) string {
		if len(ips) == 0 {
			return fmt.Sprintf("dns %s: no %s record", hostname, famName)
		}
		for _, ip := range ips {
			if local != nil && ip.Equal(local) {
				return fmt.Sprintf("dns %s: %s -> %s (matches this Mac; inferred, not externally verified)", hostname, fam, ip)
			}
		}
		if local != nil {
			return fmt.Sprintf("dns %s: %s -> %s (does not point at this Mac's %s address)", hostname, fam, ips[0], famName)
		}
		return fmt.Sprintf("dns %s: %s -> %s (no local candidate to compare)", hostname, fam, ips[0])
	}
	return []string{
		line("AAAA", v6s, localV6, "stable IPv6"),
		line("A", v4s, localV4, "IPv4"),
	}
}

// loadConfigIfExists reads the config without creating defaults:
// rc net is a read-only diagnostic and must not create files.
func loadConfigIfExists(paths Paths) (*Config, error) {
	data, err := os.ReadFile(paths.Config)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func cmdNet(paths Paths, args []string, stdout, stderr io.Writer) int {
	egress := false
	probePCPFlag := false
	for _, a := range args {
		switch a {
		case "--egress":
			egress = true
		case "--pcp":
			probePCPFlag = true
		default:
			fmt.Fprintf(stderr, "rc: usage: rc net [--egress] [--pcp]\n")
			return 2
		}
	}
	_ = paths
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	addrs := enumerateAddrs(ctx)
	fmt.Fprintf(stdout, "interfaces:\n")
	seen := map[string]bool{}
	for _, a := range addrs {
		key := a.Iface + "|" + a.IP.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		kind := classifyIP(a.IP)
		if a.IP.To4() == nil && a.IP.IsGlobalUnicast() && !a.IP.IsPrivate() {
			switch {
			case a.Temp:
				kind = "global-IPv6 (temporary)"
			case a.Stable:
				kind = "global-IPv6 (stable)"
			case a.Unknown:
				kind = "global-IPv6 (stability unknown)"
			default:
				kind = "global-IPv6"
			}
		}
		fmt.Fprintf(stdout, "  %-8s %-40s %s\n", a.Iface, a.IP.String(), kind)
	}
	if v6 := stableGlobalIPv6(addrs); len(v6) > 0 {
		fmt.Fprintf(stdout, "preferred stable IPv6 (publish this in AAAA): %s\n", v6[0].String())
	} else {
		fmt.Fprintf(stdout, "preferred stable IPv6: none found (no global non-temporary IPv6 on any up interface)\n")
	}
	if gw := defaultRoute(ctx, "-inet6"); gw != "" {
		fmt.Fprintf(stdout, "default IPv6 route: %s\n", gw)
	} else {
		fmt.Fprintf(stdout, "default IPv6 route: none\n")
	}
	if gw := defaultRoute(ctx, "-inet"); gw != "" {
		fmt.Fprintf(stdout, "default IPv4 route: %s\n", gw)
	} else {
		fmt.Fprintf(stdout, "default IPv4 route: none\n")
	}
	var egressV4 net.IP
	if egress {
		if ip, err := discoverEgress(ctx, "https://api.ipify.org"); err == nil {
			fmt.Fprintf(stdout, "egress IPv4 (api.ipify.org): %s\n", ip)
			egressV4 = net.ParseIP(ip)
		} else {
			fmt.Fprintf(stdout, "egress IPv4: unavailable (%v)\n", err)
		}
		if ip, err := discoverEgress(ctx, "https://api64.ipify.org"); err == nil {
			fmt.Fprintf(stdout, "egress via api64.ipify.org (IPv6 if available): %s\n", ip)
		} else {
			fmt.Fprintf(stdout, "egress IPv6: unavailable (%v)\n", err)
		}
	}
	if probePCPFlag {
		for _, fam := range []int{6, 4} {
			gw, err := pcpGateway(fam)
			if err != nil {
				fmt.Fprintf(stdout, "pcp v%d: unavailable (%v)\n", fam, err)
				continue
			}
			epoch, err := probePCP(ctx, gw)
			switch {
			case errors.Is(err, errPCPUnsupportedVersion):
				fmt.Fprintf(stdout, "pcp v%d: gateway answers NAT-PMP-style only (PCP unavailable)\n", fam)
			case err != nil:
				fmt.Fprintf(stdout, "pcp v%d: no response in 3s (unsupported or UDP filtered)\n", fam)
			default:
				fmt.Fprintf(stdout, "pcp v%d: PCP supported (epoch %d)\n", fam, epoch)
			}
		}
	}
	if cfg, err := loadConfigIfExists(paths); err == nil {
		if u, perr := parsePublicURL(cfg.PublicURL); perr == nil {
			if host := hostFromURL(u); !isLoopbackHostname(host) {
				var localV6 net.IP
				if stable := stableGlobalIPv6(addrs); len(stable) > 0 {
					localV6 = stable[0]
				}
				for _, ln := range dnsReachability(ctx, host, localV6, egressV4) {
					fmt.Fprintln(stdout, ln)
				}
			}
		}
	}
	return 0
}
