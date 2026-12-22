package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

type doctorReport struct {
	w     io.Writer
	fails int
}

func (r *doctorReport) line(level, name, detail string) {
	if level == "FAIL" {
		r.fails++
	}
	if detail == "" {
		fmt.Fprintf(r.w, "%-4s %-18s\n", level, name)
		return
	}
	fmt.Fprintf(r.w, "%-4s %-18s %s\n", level, name, detail)
}

func runDoctor(paths Paths, stdout, stderr io.Writer) int {
	r := &doctorReport{w: stdout}
	r.line("OK", "platform", fmt.Sprintf("%s/%s (%s)", runtime.GOOS, runtime.GOARCH, runtime.Version()))
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		r.line("WARN", "platform", "unsupported OS; macOS is primary, Linux is best effort")
	}

	runInfo, runErr := os.Stat(paths.RunDir)
	if runErr != nil {
		if errors.Is(runErr, os.ErrNotExist) {
			r.line("WARN", "keeper runtime", paths.RunDir+" does not exist yet (created by rc run)")
		} else {
			r.line("FAIL", "keeper runtime", runErr.Error())
		}
	} else if !runInfo.IsDir() {
		r.line("FAIL", "keeper runtime", paths.RunDir+" is not a directory")
	} else if runInfo.Mode().Perm()&0o077 != 0 {
		r.line("FAIL", "keeper runtime", fmt.Sprintf("%s has permissions %o; require 0700 (chmod 700 %s)", paths.RunDir, runInfo.Mode().Perm(), paths.RunDir))
	} else {
		r.line("OK", "keeper runtime", fmt.Sprintf("%s (0700)", paths.RunDir))
	}

	dirInfo, dirErr := os.Stat(paths.DataDir)
	if dirErr != nil {
		if errors.Is(dirErr, os.ErrNotExist) {
			r.line("WARN", "data directory", paths.DataDir+" does not exist yet (created by rc install)")
		} else {
			r.line("FAIL", "data directory", dirErr.Error())
		}
	} else if !dirInfo.IsDir() {
		r.line("FAIL", "data directory", paths.DataDir+" is not a directory")
	} else if dirInfo.Mode().Perm()&0o077 != 0 {
		r.line("FAIL", "data directory", fmt.Sprintf("%s has permissions %o; require 0700 (chmod 700 %s)", paths.DataDir, dirInfo.Mode().Perm(), paths.DataDir))
	} else {
		r.line("OK", "data directory", fmt.Sprintf("%s (0700)", paths.DataDir))
	}

	var cfg Config
	cfgValid := false
	if _, err := os.Stat(paths.Config); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			r.line("WARN", "config", paths.Config+" does not exist yet (created by rc install)")
		} else {
			r.line("FAIL", "config", err.Error())
		}
	} else if c, err := loadOrCreateConfig(paths.Config); err != nil {
		r.line("FAIL", "config", err.Error())
	} else {
		cfg = c
		cfgValid = true
		r.line("OK", "config", fmt.Sprintf("%s (public_url=%s, listen=%s)", paths.Config, cfg.PublicURL, cfg.Listen))
		if cfg.DeviceTTLDays > 30 {
			r.line("WARN", "device ttl", fmt.Sprintf("%d days; long-lived bearer cookies increase revocation risk", cfg.DeviceTTLDays))
		}
	}

	if cfgValid && cfg.TunnelMode == "managed" {
		if bin, err := resolveCloudflaredBin(cfg.CloudflaredPath); err != nil {
			r.line("FAIL", "tunnel", err.Error())
		} else if err := validateTunnelConfigFile(cfg.TunnelConfig, cfg); err != nil {
			r.line("FAIL", "tunnel", fmt.Sprintf("cloudflared binary %s found but tunnel_config invalid: %v", bin, err))
		} else {
			r.line("OK", "tunnel", fmt.Sprintf("managed cloudflared %s with validated config %s", bin, cfg.TunnelConfig))
		}
	}
	if cfgValid && cfg.TunnelMode == "external" {
		r.line("OK", "tunnel", fmt.Sprintf("external tunnel mode (owner-run cloudflared should target %s)", cfg.E2EEListen))
	}
	if cfgValid && cfg.VerifierURL != "" {
		if vu, verr := parseVerifierURL(cfg.VerifierURL); verr == nil && strings.HasSuffix(vu.Hostname(), ".github.io") {
			r.line("WARN", "verifier origin", "verifier_url host is *.github.io: project sites share one browser origin across the account, so sibling Pages repos can access this origin's IndexedDB (verifier pins, device key). Keep the account single-purpose for rc or bind a dedicated custom domain.")
		}
	}

	if cfgValid && (cfg.TLSListen != "" || cfg.DirectListen != "" || cfg.DirectListenV4 != "") {
		tlsListenAddr := cfg.TLSListen
		if cfg.DirectListen != "" {
			tlsListenAddr = cfg.DirectListen
		} else if cfg.DirectListenV4 != "" {
			tlsListenAddr = cfg.DirectListenV4
		}
		if _, err := LoadTLS(cfg); err != nil {
			r.line("FAIL", "tls", err.Error())
		} else {
			r.line("OK", "tls", fmt.Sprintf("certificate valid and covers configured hosts (%s, %s)", cfg.TLSCert, tlsListenAddr))
		}
		if !cfg.RequirePoP {
			r.line("WARN", "proof-of-possession", "remote TLS is configured but require_pop is off: paired devices authenticate with the bearer cookie only; enable require_pop and re-pair devices for device-bound proof of possession")
		}
		if cfg.DirectListen != "" {
			r.line("WARN", "direct", fmt.Sprintf("direct_listen %s configured; exposure starts disabled at every daemon start — enable explicitly with rc expose on, disable with rc expose off", cfg.DirectListen))
		}
		if cfg.DirectListenV4 != "" {
			r.line("WARN", "direct", fmt.Sprintf("direct_listen_v4 %s configured (shares the exposure gate); exposure starts disabled at every daemon start", cfg.DirectListenV4))
		}
		if cfg.PCPEnabled {
			r.line("WARN", "direct", "pcp_enabled: while exposure is on the daemon requests temporary PCP mappings from the default gateway (UDP 5351, <=30m lifetimes, deleted on expose off; crash-orphaned mappings expire server-side)")
		}
	}

	if cfgValid && cfg.RequirePoP {
		r.line("OK", "proof-of-possession", "require_pop is on: paired devices must prove possession with their device key on every API request")
	}

	if dirErr == nil && dirInfo.IsDir() && dirInfo.Mode().Perm()&0o077 == 0 {
		if _, err := os.Stat(paths.State); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				r.line("WARN", "state", paths.State+" does not exist yet (written on first pair/share)")
			} else {
				r.line("FAIL", "state", err.Error())
			}
		} else {
			ttl := defaultDeviceTTL
			if cfgValid {
				ttl = time.Duration(cfg.DeviceTTLDays) * 24 * time.Hour
			}
			st, err := NewStore(paths.State, ttl)
			if err != nil {
				r.line("FAIL", "state", err.Error())
			} else {
				r.line("OK", "state", paths.State+" (0600)")
				legacy := 0
				for _, d := range st.ListDevices() {
					if !d.HasKey && !d.Expired {
						legacy++
					}
				}
				if legacy > 0 && cfgValid && cfg.RequirePoP {
					r.line("WARN", "proof-of-possession", fmt.Sprintf("%d paired device(s) have no device key and are locked out until re-paired with rc pair", legacy))
				} else if legacy > 0 {
					r.line("WARN", "proof-of-possession", fmt.Sprintf("%d paired device(s) have no device key (cookie-only: a stolen cookie alone grants access); re-pair with rc pair to bind device keys", legacy))
				}
			}
		}
	}

	if info, err := os.Lstat(paths.MacIdentity); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			r.line("WARN", "mac identity", paths.MacIdentity+" does not exist yet (created on first daemon start; losing it requires re-pairing devices)")
		} else {
			r.line("FAIL", "mac identity", err.Error())
		}
	} else if info.Mode()&os.ModeSymlink != 0 {
		r.line("FAIL", "mac identity", paths.MacIdentity+" is a symlink; require a regular file")
	} else if info.Mode().Perm()&0o077 != 0 {
		r.line("FAIL", "mac identity", fmt.Sprintf("%s has permissions %o; require 0600 (chmod 600 %s)", paths.MacIdentity, info.Mode().Perm(), paths.MacIdentity))
	} else if data, rerr := os.ReadFile(paths.MacIdentity); rerr != nil {
		r.line("FAIL", "mac identity", rerr.Error())
	} else if verr := validateMacIdentityBytes(data); verr != nil {
		r.line("FAIL", "mac identity", "corrupt: "+verr.Error())
	} else {
		r.line("OK", "mac identity", fmt.Sprintf("%s (0600, fingerprint %s)", paths.MacIdentity, macFingerprint(macPublicKeyB64u(ed25519.PrivateKey(data)))))
	}

	running := false
	client, err := newAdminClient(paths)
	if err != nil {
		r.line("WARN", "daemon", err.Error()+" (run: rc start or rc install)")
	} else {
		var st AdminStatus
		if err := client.do(http.MethodGet, "/admin/status", nil, &st); err != nil {
			r.line("WARN", "daemon", err.Error())
		} else {
			running = true
			r.line("OK", "daemon", fmt.Sprintf("pid=%d version=%s uptime=%s", st.PID, st.Version, time.Since(st.StartedAt).Round(time.Second)))
			if cfgValid && st.RequirePoP != cfg.RequirePoP {
				r.line("WARN", "config drift", fmt.Sprintf("running daemon require_pop=%v but config require_pop=%v; run rc restart to apply", st.RequirePoP, cfg.RequirePoP))
			}
			if cfgValid && st.DirectListen != cfg.DirectListen {
				r.line("WARN", "config drift", fmt.Sprintf("running daemon direct_listen=%q but config direct_listen=%q; run rc restart to apply", st.DirectListen, cfg.DirectListen))
			}
			if cfgValid && st.DirectListenV4 != cfg.DirectListenV4 {
				r.line("WARN", "config drift", fmt.Sprintf("running daemon direct_listen_v4=%q but config direct_listen_v4=%q; run rc restart to apply", st.DirectListenV4, cfg.DirectListenV4))
			}
			if cfgValid && st.E2EEListen != cfg.E2EEListen {
				r.line("WARN", "config drift", fmt.Sprintf("running daemon e2ee_listen=%q but config e2ee_listen=%q; run rc restart to apply", st.E2EEListen, cfg.E2EEListen))
			}
			if cfgValid && st.VerifierURL != cfg.VerifierURL {
				r.line("WARN", "config drift", fmt.Sprintf("running daemon verifier_url=%q but config verifier_url=%q; run rc restart to apply", st.VerifierURL, cfg.VerifierURL))
			}
			if cfgValid && st.TunnelMode != cfg.TunnelMode {
				r.line("WARN", "config drift", fmt.Sprintf("running daemon tunnel_mode=%q but config tunnel_mode=%q; run rc restart to apply", st.TunnelMode, cfg.TunnelMode))
			}
			if st.TunnelMode == "managed" && st.Exposed && !st.TunnelRunning {
				r.line("WARN", "tunnel", "daemon reports exposure enabled but the managed cloudflared process is not running (crashed or failed to start); rc off then rc on to recover")
			}
			if st.E2EEListen != "" {
				lvl := "OK"
				state := "disabled"
				if st.Exposed {
					lvl = "WARN"
					state = "ENABLED"
				}
				r.line(lvl, "e2ee", fmt.Sprintf("e2ee_listen %s exposure %s read_only=%v bundle v%d (toggle with rc on|off)", st.E2EEListen, state, st.ReadOnly, st.BundleVersion))
			}
			if st.DirectListen != "" || st.DirectListenV4 != "" {
				lvl := "OK"
				state := "disabled"
				if st.Exposed {
					lvl = "WARN"
					state = "ENABLED"
				}
				r.line(lvl, "direct", fmt.Sprintf("exposure %s (toggle with rc expose on|off)", state))
			}
			if st.PCPStatus != "" {
				r.line("OK", "pcp", "active mappings: "+st.PCPStatus)
			}
			if cfg.DirectListen != "" || cfg.DirectListenV4 != "" {
				if u, err := parsePublicURL(cfg.PublicURL); err == nil {
					if host := hostFromURL(u); !isLoopbackHostname(host) {
						ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
						var localV6 net.IP
						if stable := stableGlobalIPv6(enumerateAddrs(ctx2)); len(stable) > 0 {
							localV6 = stable[0]
						}
						for _, ln := range dnsReachability(ctx2, host, localV6, nil) {
							lvl := "WARN"
							if strings.Contains(ln, "matches this Mac") {
								lvl = "OK"
							}
							r.line(lvl, "dns", ln)
						}
						cancel2()
					}
				}
			}
		}
	}

	if info, err := os.Lstat(paths.Socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			r.line("FAIL", "socket", paths.Socket+" exists but is not a Unix socket")
		} else if info.Mode().Perm() != 0o600 {
			r.line("FAIL", "socket", fmt.Sprintf("%s has permissions %o; require 0600", paths.Socket, info.Mode().Perm()))
		} else if running {
			r.line("OK", "socket", paths.Socket+" (0600)")
		} else {
			r.line("WARN", "socket", paths.Socket+" exists but daemon is not reachable (stale or stopping)")
		}
	}

	if runtime.GOOS == "darwin" {
		plistInfo, plistErr := os.Stat(paths.Plist)
		if plistErr != nil {
			r.line("WARN", "launchd", paths.Plist+" not installed (run: rc install)")
		} else if plistInfo.Mode().Perm()&0o022 != 0 {
			r.line("FAIL", "launchd", fmt.Sprintf("%s is group/world writable (%o)", paths.Plist, plistInfo.Mode().Perm()))
		} else {
			data, err := os.ReadFile(paths.Plist)
			if err != nil {
				r.line("FAIL", "launchd", err.Error())
			} else if err := validateXML(data); err != nil {
				r.line("FAIL", "launchd", "plist is not well-formed XML: "+err.Error())
			} else if _, err := os.Stat(paths.Bin); err != nil {
				r.line("WARN", "launchd", fmt.Sprintf("%s present but installed binary %s is missing; run rc install", paths.Plist, paths.Bin))
			} else {
				r.line("OK", "launchd", paths.Plist+" -> "+paths.Bin+" daemon")
			}
		}
	} else {
		r.line("WARN", "launchd", "macOS launchd is unavailable; use rc daemon directly on this platform")
	}

	if !pathListContains(os.Getenv("PATH"), paths.BinDir) {
		r.line("WARN", "PATH", fmt.Sprintf("%s is not in PATH; add: export PATH=\"%s:$PATH\"", paths.BinDir, paths.BinDir))
	} else {
		r.line("OK", "PATH", paths.BinDir+" is in PATH")
	}

	if r.fails > 0 {
		fmt.Fprintf(stderr, "rc: doctor found %d problem(s)\n", r.fails)
		return 1
	}
	return 0
}

func validateXML(data []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		_, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
