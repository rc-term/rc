package main

import (
	"strings"
	"testing"
	"time"
)

func TestHumanStatusDerivation(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	base := AdminStatus{
		E2EEListen:  "127.0.0.1:8787",
		VerifierURL: "https://verifier.example.com",
		PublicURL:   "https://rc.example.com",
	}

	// Everything off: states must read off/stopped/not-verified,
	// never healthy from configuration alone.
	st := base
	st.TunnelMode = "managed"
	v := humanStatus(st, now)
	if v.RemoteState != "OFF" || v.TunnelState != "Stopped" {
		t.Fatalf("off states: %+v", v)
	}
	if v.E2EEState != "Not verified yet" || v.ClientState != "Not connected" {
		t.Fatalf("e2ee states: %+v", v)
	}
	if v.DeviceState != "none paired" {
		t.Fatalf("device: %q", v.DeviceState)
	}
	if !strings.Contains(v.summaryLine(), "remote OFF") {
		t.Fatalf("summary: %q", v.summaryLine())
	}

	// On + tunnel running but probe not yet passed: STARTING.
	st.Exposed = true
	st.TunnelMode = "managed"
	st.TunnelRunning = true
	st.ExposedUntil = now.Add(2*time.Hour + 13*time.Minute).Format(time.RFC3339)
	v = humanStatus(st, now)
	if v.TunnelState != "Starting…" {
		t.Fatalf("tunnel starting: %q", v.TunnelState)
	}
	if v.ExpiresIn != "2h13m" {
		t.Fatalf("expires in: %q", v.ExpiresIn)
	}

	// Ready + handshake observed + client connected + device.
	st.TunnelReady = true
	st.LastE2EEHandshake = now.Add(-2 * time.Minute).Format(time.RFC3339)
	st.E2EEClients = 1
	st.Devices = 1
	st.DeviceName = "iPhone"
	st.Sessions = []AdminSessionStatus{
		{Name: "upb", Command: "muse", Local: true, Remote: true},
		{Name: "rc", Command: "codex"},
	}
	v = humanStatus(st, now)
	if v.RemoteState != "ON" || v.TunnelState != "Running (local probe OK)" {
		t.Fatalf("on states: %+v", v)
	}
	if v.E2EEState != "Verified 2m ago" || v.ClientState != "Connected" {
		t.Fatalf("e2ee verified: %+v", v)
	}
	if v.DeviceState != "iPhone · 1/1 paired" {
		t.Fatalf("device: %q", v.DeviceState)
	}
	if v.RemoteCount != 1 || v.RunningCount != 2 {
		t.Fatalf("counts: %+v", v)
	}
	if got := sessionAttachLabel(st.Sessions[0]); got != "Local + iPhone" {
		t.Fatalf("attach label: %q", got)
	}
	if got := sessionAttachLabel(st.Sessions[1]); got != "Detached" {
		t.Fatalf("attach label: %q", got)
	}

	// Tunnel died while exposure on: DEGRADED, not ON.
	st.TunnelRunning = false
	st.TunnelReady = false
	v = humanStatus(st, now)
	if v.RemoteState != "DEGRADED" {
		t.Fatalf("degraded on tunnel death: %+v", v)
	}

	// Expired window not yet torn down: DEGRADED + expired.
	st.TunnelRunning = true
	st.ExposedUntil = now.Add(-time.Minute).Format(time.RFC3339)
	v = humanStatus(st, now)
	if v.RemoteState != "DEGRADED" || v.ExpiresIn != "" {
		t.Fatalf("expired window must not render a remaining time: %+v", v)
	}
	if strings.Contains(v.summaryLine(), "tunnel not ") || strings.Contains(v.summaryLine(), "tunnel connected") {
		t.Fatalf("summary must not truncate or overclaim tunnel state: %q", v.summaryLine())
	}

	// Expired-only device reads as expired, not paired.
	st2 := base
	st2.ExpiredDevices = 1
	if got := humanStatus(st2, now).DeviceState; !strings.Contains(got, "expired") {
		t.Fatalf("expired device state: %q", got)
	}
}

func TestFormatRemainingAndAgo(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		until time.Time
		want  string
	}{
		{now.Add(-time.Second), "expired"},
		{now.Add(30 * time.Second), "<1m"},
		{now.Add(45 * time.Minute), "45m"},
		{now.Add(2 * time.Hour), "2h"},
		{now.Add(2*time.Hour + 13*time.Minute + 20*time.Second), "2h13m"},
	}
	for _, tc := range cases {
		if got := formatRemaining(tc.until, now); got != tc.want {
			t.Errorf("formatRemaining(%v) = %q, want %q", tc.until, got, tc.want)
		}
	}
	agoCases := []struct {
		at   time.Time
		want string
	}{
		{now.Add(-10 * time.Second), "just now"},
		{now.Add(-5 * time.Minute), "5m ago"},
		{now.Add(-3 * time.Hour), "3h ago"},
		{now.Add(-50 * time.Hour), "2d ago"},
	}
	for _, tc := range agoCases {
		if got := formatAgo(tc.at, now); got != tc.want {
			t.Errorf("formatAgo(%v) = %q, want %q", tc.at, got, tc.want)
		}
	}
}
