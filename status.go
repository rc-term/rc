package main

import (
	"fmt"
	"strings"
	"time"
)

// Human-readable status model shared by `rc status` and the
// dashboard. Every state is derived from live daemon-reported
// facts (process liveness, probe results, handshake records),
// never from configuration alone: a configured-but-dead tunnel
// reads as stopped, and E2EE reads VERIFIED only after an actual
// authenticated handshake was observed.
type statusView struct {
	RemoteState    string // OFF | ON | DEGRADED
	TunnelState    string // Connected | Starting | Stopped | Not configured | External (owner-run)
	E2EEState      string // Verified <ago> | Not verified yet | —
	DeviceState    string // "<name> · n/1 paired" | "none paired"
	ClientState    string // Connected | —
	ExpiresIn      string // remaining exposure, "" when off
	ReadOnly       bool   // effective mode while exposed
	PolicyReadOnly bool   // retained read-only policy for the next enable
	RemoteCount    int    // sessions with a remote client attached
	RunningCount   int
}

// humanStatus derives the display model from one /admin/status
// snapshot taken at now.
func humanStatus(st AdminStatus, now time.Time) statusView {
	v := statusView{RunningCount: len(st.Sessions), ReadOnly: st.ReadOnly, PolicyReadOnly: st.ExposeReadOnly}
	for _, s := range st.Sessions {
		if s.Remote {
			v.RemoteCount++
		}
	}
	// Remote exposure.
	switch {
	case !st.Exposed:
		// Suspended (manual off or TTL expiry) retains the paired
		// device; distinguish it from never-paired/revoked OFF so
		// the next ON visibly reconnects without re-pairing.
		if st.Devices > 0 {
			v.RemoteState = "OFF (suspended)"
		} else {
			v.RemoteState = "OFF"
		}
	default:
		v.RemoteState = "ON"
		if st.TunnelMode == "managed" && !st.TunnelRunning {
			v.RemoteState = "DEGRADED"
		}
		if until := parseStatusTime(st.ExposedUntil); !until.IsZero() && !until.After(now) {
			v.RemoteState = "DEGRADED"
		}
	}
	if until := parseStatusTime(st.ExposedUntil); st.Exposed && !until.IsZero() && until.After(now) {
		v.ExpiresIn = formatRemaining(until, now)
	}
	// Tunnel (managed: process + local probe; external: not observable).
	switch {
	case st.TunnelMode == "managed":
		switch {
		case !st.TunnelRunning:
			v.TunnelState = "Stopped"
		case st.TunnelReady:
			v.TunnelState = "Running (local probe OK)"
		default:
			v.TunnelState = "Starting…"
		}
	case st.TunnelMode == "external":
		v.TunnelState = "External (owner-run, not monitored)"
	case st.E2EEListen != "":
		v.TunnelState = "Not configured"
	default:
		v.TunnelState = "—"
	}
	// E2EE + client.
	switch {
	case st.E2EEListen == "":
		v.E2EEState = "—"
	case st.LastE2EEHandshake != "":
		v.E2EEState = "Verified " + formatAgo(parseStatusTime(st.LastE2EEHandshake), now)
	default:
		v.E2EEState = "Not verified yet"
	}
	if st.E2EEClients > 0 {
		v.ClientState = "Connected"
	} else if st.E2EEListen != "" {
		v.ClientState = "Not connected"
	} else {
		v.ClientState = "—"
	}
	// Device (single-owner policy: max 1).
	switch {
	case st.Devices <= 0 && st.ExpiredDevices > 0:
		v.DeviceState = "expired — re-pair with: rc pair"
	case st.Devices <= 0:
		v.DeviceState = "none paired"
	case st.DeviceName != "":
		v.DeviceState = fmt.Sprintf("%s · %d/1 paired", st.DeviceName, st.Devices)
	default:
		v.DeviceState = fmt.Sprintf("%d/1 paired", st.Devices)
	}
	return v
}

func parseStatusTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// formatRemaining renders a positive remaining duration compactly
// ("2h13m", "45m", "<1m") or "expired".
func formatRemaining(until, now time.Time) string {
	d := until.Sub(now)
	if d <= 0 {
		return "expired"
	}
	if d < time.Minute {
		return "<1m"
	}
	d = d.Round(time.Minute)
	h := int(d / time.Hour)
	m := int(d % time.Hour / time.Minute)
	switch {
	case h > 0 && m > 0:
		return fmt.Sprintf("%dh%02dm", h, m)
	case h > 0:
		return fmt.Sprintf("%dh", h)
	default:
		return fmt.Sprintf("%dm", m)
	}
}

// formatAgo renders "just now", "2m ago", "3h ago", "2d ago".
func formatAgo(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d/time.Hour))
	default:
		return fmt.Sprintf("%dd ago", int(d/(24*time.Hour)))
	}
}

// summaryLine is the one-line human verdict printed first by
// `rc status` and drawn as the dashboard header.
func (v statusView) summaryLine() string {
	parts := []string{"rc ● daemon up"}
	switch v.RemoteState {
	case "ON":
		parts = append(parts, "remote ON")
		if v.ReadOnly {
			parts = append(parts, "read-only")
		}
		if v.ExpiresIn != "" {
			parts = append(parts, "expires in "+v.ExpiresIn)
		}
	case "DEGRADED":
		parts = append(parts, "remote DEGRADED (check tunnel)")
		if v.ReadOnly {
			parts = append(parts, "read-only")
		}
	default:
		parts = append(parts, "remote OFF")
	}
	switch v.TunnelState {
	case "Running (local probe OK)":
		parts = append(parts, "tunnel running")
	case "Starting…":
		parts = append(parts, "tunnel starting")
	case "Stopped":
		parts = append(parts, "tunnel stopped")
	case "Not configured":
		parts = append(parts, "tunnel not configured")
	case "External (owner-run, not monitored)":
		parts = append(parts, "tunnel external")
	default:
		parts = append(parts, "tunnel —")
	}
	if v.ClientState == "Connected" {
		parts = append(parts, "client connected")
	}
	parts = append(parts, fmt.Sprintf("%d session(s) running", v.RunningCount))
	return strings.Join(parts, " · ")
}

// sessionAttachLabel renders one session's attachment state.
func sessionAttachLabel(s AdminSessionStatus) string {
	switch {
	case s.Local && s.Remote:
		return "Local + iPhone"
	case s.Local:
		return "Local"
	case s.Remote:
		return "iPhone"
	default:
		return "Detached"
	}
}
