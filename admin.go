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
	"strconv"
	"strings"
	"time"
)

type AdminStatus struct {
	Version       string    `json:"version"`
	Commit        string    `json:"commit,omitempty"`
	BuiltAt       string    `json:"built_at,omitempty"`
	PID           int       `json:"pid"`
	StartedAt     time.Time `json:"started_at"`
	Listen        string    `json:"listen"`
	RequirePoP    bool      `json:"require_pop,omitempty"`
	E2EEListen    string    `json:"e2ee_listen,omitempty"`
	VerifierURL   string    `json:"verifier_url,omitempty"`
	BundleVersion uint32    `json:"bundle_version,omitempty"`
	Exposed       bool      `json:"exposed"`
	ExposedUntil  string    `json:"exposed_until,omitempty"`
	ReadOnly      bool      `json:"read_only,omitempty"`
	// ExposeReadOnly is the retained read-only policy for the next
	// enable (meaningful while OFF; ReadOnly above is the effective
	// mode while ON). A bare enable omitting read_only restores
	// this policy instead of silently becoming writable.
	ExposeReadOnly bool   `json:"expose_read_only,omitempty"`
	TunnelMode     string `json:"tunnel_mode,omitempty"`
	// Managed-tunnel connector identity (closure H13): setup
	// reconciliation must restart the daemon when these change,
	// not only on listener changes.
	CloudflaredPath string `json:"cloudflared_path,omitempty"`
	TunnelConfig    string `json:"tunnel_config,omitempty"`
	TunnelRunning   bool   `json:"tunnel_running,omitempty"`
	PublicURL       string `json:"public_url"`
	SharedSessions  int    `json:"shared_sessions"`
	Devices         int    `json:"devices"`
	DeviceName      string `json:"device_name,omitempty"`
	ExpiredDevices  int    `json:"expired_devices,omitempty"`
	// UX status model (additive): per-session attach state, live
	// E2EE client count/last handshake, managed-tunnel readiness.
	Sessions          []AdminSessionStatus `json:"sessions,omitempty"`
	E2EEClients       int                  `json:"e2ee_clients,omitempty"`
	LastE2EEHandshake string               `json:"last_e2ee_handshake,omitempty"`
	// Post-handshake authenticated E2EE frames summed across
	// live connections, and whether any single connection has
	// carried frames in both directions (rc verify Level C).
	E2EEFramesIn      int64 `json:"e2ee_frames_in,omitempty"`
	E2EEFramesOut     int64 `json:"e2ee_frames_out,omitempty"`
	E2EEBidirectional bool  `json:"e2ee_bidirectional,omitempty"`
	TunnelReady       bool  `json:"tunnel_ready,omitempty"`
}

// AdminSessionStatus is one discovered session's human state for
// status/dashboard rendering. ID is the stable session identity
// (dashboard attach-by-ID, M17); name/command are display-only.
type AdminSessionStatus struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Command string `json:"command"`
	Local   bool   `json:"local"`
	Remote  bool   `json:"remote"`
	Shared  bool   `json:"shared,omitempty"`
}

type AdminSession struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Created       int64  `json:"created"`
	KeeperPID     int    `json:"keeper_pid,omitempty"`
	KeeperStarted int64  `json:"keeper_started,omitempty"`
	Active        bool   `json:"active"`
	Attached      int    `json:"attached"`
	Windows       int    `json:"windows"`
	Width         int    `json:"width"`
	Height        int    `json:"height"`
}

type AdminPairResponse struct {
	URL            string    `json:"url"`
	ExpiresAt      time.Time `json:"expires_at"`
	MacPubkey      string    `json:"mac_pubkey,omitempty"`
	Fingerprint    string    `json:"fingerprint,omitempty"`
	ReplacedDevice string    `json:"replaced_device,omitempty"`
}

type AdminShareResponse struct {
	Share  Share `json:"share"`
	Added  bool  `json:"added"`
	Active bool  `json:"active"`
}

type AdminRevokeResponse struct {
	Device DeviceView `json:"device"`
}

type AdminOffResponse struct {
	Devices int `json:"devices"`
	Shares  int `json:"shares"`
}

func (d *Daemon) status() AdminStatus {
	d.mu.Lock()
	started := d.startedAt
	d.mu.Unlock()
	allDevices := d.store.ListDevices()
	devices := 0
	expiredDevices := 0
	deviceName := ""
	for _, dv := range allDevices {
		if dv.Expired {
			expiredDevices++
			continue
		}
		if deviceName == "" {
			deviceName = dv.Name
		}
		devices++
	}
	shares := len(d.store.ListShares())
	exposed := d.exposeGate != nil && d.exposeGate.Enabled()
	until := ""
	if u := d.exposedUntil(); !u.IsZero() {
		until = u.Format(time.RFC3339)
	}
	bundleVersion, _ := d.store.BundleVersions()
	// One E2EE live snapshot for every field below: clients,
	// handshake time, and frame counts must be mutually
	// consistent (no torn reads across connect/disconnect).
	snapClients := 0
	var snapLastHS time.Time
	var snapIn, snapOut int64
	var snapBidir bool
	if d.e2ee != nil {
		snapClients, snapLastHS, snapIn, snapOut, snapBidir = d.e2ee.liveSnapshot()
	}
	// Per-session human state from discovery metadata plus the web
	// hub's live subscriber set. Remote means an authenticated
	// E2EE client is subscribed right now (hub subs only exist
	// post-auth in E2EE mode; in local-only mode there is no E2EE
	// server and Remote stays false). No keeper Meta calls here:
	// probing meta over a cached "remote" IPC conn would count
	// this very probe as a remote attachment.
	sharedIDs := make(map[string]bool)
	for _, sh := range d.store.ListShares() {
		sharedIDs[sh.SessionID] = true
	}
	var sessions []AdminSessionStatus
	if d.backend != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if list, err := d.backend.List(ctx); err == nil {
			e2eeLive := snapClients > 0
			for _, s := range list {
				if len(sessions) >= 64 {
					break
				}
				row := AdminSessionStatus{ID: s.ID, Name: s.Name, Command: s.Command, Local: s.Attached > 0, Shared: sharedIDs[s.ID]}
				if e2eeLive && d.web != nil && d.web.hub != nil && d.web.hub.subscriberCount(s.ID) > 0 {
					row.Remote = true
				}
				sessions = append(sessions, row)
			}
		}
		cancel()
	}
	e2eeClients := snapClients
	lastHandshake := ""
	if !snapLastHS.IsZero() {
		lastHandshake = snapLastHS.Format(time.RFC3339)
	}
	framesIn, framesOut := snapIn, snapOut
	return AdminStatus{
		Version:           Version,
		Commit:            BuildCommit,
		BuiltAt:           BuildDate,
		PID:               os.Getpid(),
		StartedAt:         started,
		Listen:            d.cfg.Listen,
		RequirePoP:        d.cfg.RequirePoP,
		E2EEListen:        d.cfg.E2EEListen,
		VerifierURL:       d.cfg.VerifierURL,
		BundleVersion:     bundleVersion,
		Exposed:           exposed,
		ExposedUntil:      until,
		ReadOnly:          exposed && d.exposeGate != nil && d.exposeGate.state().readOnly.Load(),
		ExposeReadOnly:    d.exposeGate != nil && d.exposeGate.state().readOnly.Load(),
		TunnelMode:        d.cfg.TunnelMode,
		CloudflaredPath:   d.cfg.CloudflaredPath,
		TunnelConfig:      d.cfg.TunnelConfig,
		TunnelRunning:     d.tunnelRunning(),
		PublicURL:         d.cfg.PublicURL,
		SharedSessions:    shares,
		Devices:           devices,
		DeviceName:        deviceName,
		ExpiredDevices:    expiredDevices,
		Sessions:          sessions,
		E2EEClients:       e2eeClients,
		LastE2EEHandshake: lastHandshake,
		E2EEFramesIn:      framesIn,
		E2EEFramesOut:     framesOut,
		E2EEBidirectional: snapBidir,
		TunnelReady:       d.tunnelReady.Load() && d.tunnelRunning(),
	}
}

func (d *Daemon) adminSessions(ctx context.Context) ([]AdminSession, error) {
	shares := d.store.ListShares()
	raw, err := d.backend.List(ctx)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]backendSession, len(raw))
	for _, rs := range raw {
		byID[rs.ID] = rs
	}
	out := make([]AdminSession, 0, len(shares))
	for _, sh := range shares {
		row := AdminSession{ID: sh.SessionID, Name: sh.Name, Created: sh.Created, KeeperPID: sh.KeeperPID, KeeperStarted: sh.KeeperStarted}
		if rs, ok := byID[sh.SessionID]; ok && d.store.MatchShare(rs) {
			row.Active = true
			row.Attached = rs.Attached
			row.Windows = rs.Windows
			row.Width = rs.Width
			row.Height = rs.Height
		}
		out = append(out, row)
	}
	return out, nil
}

func (d *Daemon) adminShare(ctx context.Context, sessionName string, pid int, exact *backendSession) (AdminShareResponse, error) {
	modes := 0
	if sessionName != "" {
		modes++
	}
	if pid != 0 {
		modes++
	}
	if exact != nil {
		modes++
	}
	if modes != 1 {
		return AdminShareResponse{}, &adminError{http.StatusBadRequest, "provide exactly one of session, pid, or exact identity"}
	}
	var meta backendSession
	var err error
	switch {
	case sessionName != "":
		meta, err = d.backend.ResolveSelector(ctx, sessionName)
	case pid != 0:
		meta, err = d.backend.ResolvePID(ctx, pid)
	default:
		if !validBackendSessionID(exact.ID) || exact.Name == "" || exact.Created <= 0 || exact.KeeperPID <= 0 {
			return AdminShareResponse{}, &adminError{http.StatusBadRequest, "incomplete exact session identity"}
		}
		meta, err = d.backend.Meta(ctx, exact.ID)
		if err == nil && (meta.Name != exact.Name || meta.Created != exact.Created || meta.KeeperPID != exact.KeeperPID || meta.KeeperStarted != exact.KeeperStarted) {
			return AdminShareResponse{}, &adminError{http.StatusConflict, "session identity changed; refusing to share"}
		}
	}
	if err != nil {
		return AdminShareResponse{}, err
	}
	// Closure H14 (delta2): never commit after the handler
	// budget expired — the client may already have reported
	// failure, and a late commit would make its answer a lie.
	// The share is idempotent, so the client can simply retry.
	// Closure H14 delta3: the wording must be truthful — at
	// this point the commit was DEFINITELY refused (AddShare
	// not called), so say "not committed", not "uncertain";
	// distinguish caller cancellation from budget expiry.
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.Canceled) {
			return AdminShareResponse{}, &adminError{http.StatusGatewayTimeout, "share not committed: request cancelled before commit; retry"}
		}
		return AdminShareResponse{}, &adminError{http.StatusGatewayTimeout, "share not committed: handler deadline exceeded before commit; retry"}
	}
	share, added, err := d.store.AddShare(meta)
	if err != nil {
		return AdminShareResponse{}, err
	}
	return AdminShareResponse{Share: share, Added: added, Active: true}, nil
}

type adminError struct {
	status int
	msg    string
}

func (e *adminError) Error() string { return e.msg }

func writeAdminError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	msg := ""
	var ae *adminError
	switch {
	case errors.As(err, &ae):
		status, msg = ae.status, ae.msg
	case errors.Is(err, errNotFound):
		status, msg = http.StatusNotFound, "session not found"
	case errors.Is(err, errShareNotFound):
		status, msg = http.StatusNotFound, "shared session not found"
	case errors.Is(err, errDeviceNotFound):
		status, msg = http.StatusNotFound, "device not found"
	case errors.Is(err, errAmbiguousDevice):
		status, msg = http.StatusConflict, "device id is ambiguous; use a longer prefix"
	case errors.Is(err, context.DeadlineExceeded):
		status, msg = http.StatusGatewayTimeout, "backend timeout"
	}
	if msg == "" {
		// The admin API is a same-user Unix socket, so a sanitized detail
		// is safe here and prevents opaque operational failures. Public
		// HTTP responses never include it.
		msg = "internal error: " + sanitizeAdminError(err)
	}
	writeJSON(w, status, map[string]string{"error": msg})
}

func sanitizeAdminError(err error) string {
	s := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, err.Error())
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > 240 {
		s = string(r[:240])
	}
	if s == "" {
		s = "unknown error"
	}
	return s
}

func decodeAdminBody(r *http.Request, dst any) error {
	data, err := io.ReadAll(io.LimitReader(r.Body, 16<<10+1))
	if err != nil {
		return &adminError{http.StatusBadRequest, "invalid body"}
	}
	if len(data) > 16<<10 {
		return &adminError{http.StatusRequestEntityTooLarge, "request body too large"}
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return &adminError{http.StatusBadRequest, "invalid json"}
	}
	var extra struct{}
	if err := dec.Decode(&extra); err != io.EOF {
		return &adminError{http.StatusBadRequest, "invalid json"}
	}
	return nil
}

func (d *Daemon) adminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RC-Version", Version)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/admin/status":
			if r.Method != http.MethodGet {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			writeJSON(w, http.StatusOK, d.status())
		case "/admin/sessions":
			if r.Method != http.MethodGet {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			sessions, err := d.adminSessions(ctx)
			if err != nil {
				d.logger.Printf("admin sessions failed: %v", err)
				writeAdminError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
		case "/admin/share":
			if r.Method != http.MethodPost {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			var req struct {
				Session       string `json:"session"`
				PID           int    `json:"pid"`
				SessionID     string `json:"session_id"`
				Name          string `json:"name"`
				Created       int64  `json:"created"`
				KeeperPID     int    `json:"keeper_pid"`
				KeeperStarted int64  `json:"keeper_started"`
			}
			if err := decodeAdminBody(r, &req); err != nil {
				writeAdminError(w, err)
				return
			}
			var exact *backendSession
			if req.SessionID != "" || req.Name != "" || req.Created != 0 || req.KeeperPID != 0 || req.KeeperStarted != 0 {
				exact = &backendSession{ID: req.SessionID, Name: req.Name, Created: req.Created, KeeperPID: req.KeeperPID, KeeperStarted: req.KeeperStarted}
			}
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			resp, err := d.adminShare(ctx, req.Session, req.PID, exact)
			if err != nil {
				d.logger.Printf("admin share failed: %v", err)
				writeAdminError(w, err)
				return
			}
			d.logger.Printf("session shared: %s", resp.Share.SessionID)
			writeJSON(w, http.StatusOK, resp)
		case "/admin/unshare":
			if r.Method != http.MethodPost {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			var req struct {
				Session string `json:"session"`
			}
			if err := decodeAdminBody(r, &req); err != nil {
				writeAdminError(w, err)
				return
			}
			if req.Session == "" {
				writeAdminError(w, &adminError{http.StatusBadRequest, "session required"})
				return
			}
			// Serialize with authorized work: paste/keys/capture
			// hold authGate.RLock across their checks and backend
			// calls, so taking the write lock here means an
			// unshare return never precedes input/captures that
			// were authorized before it. (Hub/E2EE forward paths
			// additionally revalidate the share generation at
			// publish/use time.)
			if d.web != nil {
				d.web.authGate.Lock()
				defer d.web.authGate.Unlock()
			}
			n, err := d.store.RemoveShare(req.Session)
			if err != nil {
				writeAdminError(w, err)
				return
			}
			d.logger.Printf("session unshared: removed %d", n)
			writeJSON(w, http.StatusOK, map[string]int{"removed": n})
		case "/admin/off":
			if r.Method != http.MethodPost {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			var req struct{}
			if err := decodeAdminBody(r, &req); err != nil {
				writeAdminError(w, err)
				return
			}
			// The emergency stop must close the public side even
			// when persisting revocations fails: dropping the
			// exposure gate (live connections and the managed
			// tunnel included) needs no disk write, so do it
			// first and unconditionally, then report any
			// persistence error. emergencyOff holds d.mu across
			// both steps so a concurrent expose cannot slip in.
			devices, shares, err := d.emergencyOff()
			if err != nil {
				writeAdminError(w, err)
				return
			}
			d.logger.Printf("remote access off: revoked %d devices, cleared %d shares, direct exposure disabled", devices, shares)
			writeJSON(w, http.StatusOK, AdminOffResponse{Devices: devices, Shares: shares})
		case "/admin/shutdown":
			// Instance-specific graceful shutdown over the
			// private admin socket: the daemon stops ITSELF, so
			// isolated `rc stop`/`rc restart` never signal a PID
			// merely reported by a socket or record.
			if r.Method != http.MethodPost {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			var req struct{}
			if err := decodeAdminBody(r, &req); err != nil {
				writeAdminError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"stopping": true})
			go func() {
				time.Sleep(50 * time.Millisecond)
				_ = d.Stop(context.Background())
			}()
		case "/admin/pair":
			if r.Method != http.MethodPost {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			var req struct {
				Replace bool `json:"replace,omitempty"`
			}
			if err := decodeAdminBody(r, &req); err != nil {
				writeAdminError(w, err)
				return
			}
			atLimit := d.cfg.MaxDevices > 0 && d.store.ActiveDeviceCount() >= d.cfg.MaxDevices
			if atLimit && !req.Replace {
				writeAdminError(w, &adminError{http.StatusConflict, fmt.Sprintf("device limit reached (max_devices=%d); revoke a device first (rc revoke) or pair with --replace", d.cfg.MaxDevices)})
				return
			}
			// Create the enrollment first: a replace must never revoke a
			// device and then fail to issue a link. With --replace the
			// clear+create is ONE store-lock hold: the replacement
			// link is the only live one from that instant, and no
			// older pending link (refused at the cap without being
			// consumed) can slip between clear and create to seize
			// the freed slot.
			var capability, secret string
			var exp time.Time
			var err error
			if req.Replace {
				capability, secret, exp, err = d.store.CreateReplacementEnrollment()
			} else {
				capability, secret, exp, err = d.store.CreateEnrollment()
			}
			if err != nil {
				writeAdminError(w, &adminError{http.StatusConflict, err.Error()})
				return
			}
			replaced := ""
			if atLimit && req.Replace && d.web != nil {
				// Revoke until a slot is actually free: max_devices may
				// have been lowered since devices were enrolled, so one
				// revocation may not be enough.
				ids := []string{}
				for guard := 0; guard < 1000 && d.store.ActiveDeviceCount() >= d.cfg.MaxDevices; guard++ {
					oldest, ok := d.store.OldestActiveDevice()
					if !ok {
						break
					}
					if _, rerr := d.web.RevokeDevice(oldest.ID); rerr != nil {
						d.store.ClearPendingEnrollments()
						writeAdminError(w, rerr)
						return
					}
					ids = append(ids, oldest.ID)
					d.logger.Printf("device replaced for pairing: %s", oldest.ID)
				}
				replaced = strings.Join(ids, ",")
				if d.store.ActiveDeviceCount() >= d.cfg.MaxDevices {
					d.store.ClearPendingEnrollments()
					writeAdminError(w, &adminError{http.StatusConflict, "device limit reached; revoke devices explicitly (rc revoke)"})
					return
				}
			}
			base := strings.TrimRight(d.cfg.PublicURL, "/")
			// The Mac public identity key rides in the URL fragment next to
			// the secret (fragments never reach server/proxy logs) so the
			// phone can pin and verify the enrollment signature out-of-band.
			fragment := secret
			macPub := ""
			if d.web != nil {
				macPub = macPublicKeyB64u(d.web.macIdentity)
			}
			if macPub != "" {
				fragment += "." + macPub
			}
			pairURL := base + "/pair/" + capability + "#" + fragment
			if d.cfg.E2EEListen != "" {
				// E2EE enrollment: the QR opens the independent
				// verifier; capability+secret travel only in the
				// fragment and are redeemed inside the encrypted
				// channel (flight 3), never over the network.
				_, minVersion := d.store.BundleVersions()
				relay := base
				frag := "v=2&role=enroll" +
					"&cap=" + capability +
					"&secret=" + secret +
					"&mac=" + macPub +
					"&relay=" + url.QueryEscape(relay) +
					"&min=" + strconv.Itoa(int(minVersion))
				pairURL = strings.TrimRight(d.cfg.VerifierURL, "/") + "/#" + frag
			}
			writeJSON(w, http.StatusOK, AdminPairResponse{
				URL:            pairURL,
				ExpiresAt:      exp,
				MacPubkey:      macPub,
				Fingerprint:    macFingerprint(macPub),
				ReplacedDevice: replaced,
			})
		case "/admin/bundle":
			if d.publisher == nil {
				writeAdminError(w, &adminError{http.StatusConflict, "e2ee not configured (set e2ee_listen via rc setup e2ee)"})
				return
			}
			switch r.Method {
			case http.MethodGet:
				current, minimum := d.publisher.versions()
				writeJSON(w, http.StatusOK, map[string]any{
					"version": current, "minimum": minimum, "sha256": d.publisher.appSHA256Hex(),
				})
			case http.MethodPost:
				var req struct {
					Action  string `json:"action"`
					Version uint32 `json:"version"`
				}
				if err := decodeAdminBody(r, &req); err != nil {
					writeAdminError(w, err.(*adminError))
					return
				}
				switch req.Action {
				case "publish":
					v, err := d.publisher.publish()
					if err != nil {
						writeAdminError(w, &adminError{http.StatusInternalServerError, "publish failed"})
						return
					}
					writeJSON(w, http.StatusOK, map[string]any{"version": v})
				case "require-min":
					if err := d.store.SetMinBundleVersion(req.Version); err != nil {
						writeAdminError(w, &adminError{http.StatusBadRequest, err.Error()})
						return
					}
					writeJSON(w, http.StatusOK, map[string]any{"minimum": req.Version})
				default:
					writeAdminError(w, &adminError{http.StatusBadRequest, "unknown bundle action"})
				}
			default:
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
			}
		case "/admin/devices":
			if r.Method != http.MethodGet {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"devices": d.store.ListDevices()})
		case "/admin/expose":
			if r.Method != http.MethodPost {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			var req struct {
				Enabled    bool  `json:"enabled"`
				TTLSeconds int64 `json:"ttl_seconds,omitempty"`
				// ReadOnly is a pointer: absent retains the gate's
				// stored policy; an explicit value (CLI rc on /
				// rc on --read-only) sets it. This keeps a bare
				// dashboard enable from silently upgrading a
				// read-only window to writable.
				ReadOnly *bool `json:"read_only,omitempty"`
			}
			if err := decodeAdminBody(r, &req); err != nil {
				writeAdminError(w, err)
				return
			}
			if !req.Enabled && d.exposeGate == nil {
				// Plain loopback mode has no gated listener:
				// suspend is still a successful no-op besides
				// cancelling pending enrollments (below).
				if d.web != nil {
					d.web.authGate.Lock()
					d.store.CancelEnrollments()
					d.web.authGate.Unlock()
				} else {
					d.store.CancelEnrollments()
				}
				writeJSON(w, http.StatusOK, struct {
					Exposed bool `json:"exposed"`
				}{Exposed: false})
				return
			}
			if d.exposeGate == nil {
				writeAdminError(w, &adminError{http.StatusConflict, "no remote listener is configured (e2ee_listen)"})
				return
			}
			// Pass the pointer through untouched: nil (bare
			// enable) retains the gate policy resolved under
			// d.mu inside setExposure — a handler-side pre-read
			// here could stale-overwrite a concurrent explicit
			// read-only enable (closure H07).
			if req.TTLSeconds < 0 || req.TTLSeconds > int64(maxExposeTTL/time.Second) {
				writeAdminError(w, &adminError{http.StatusBadRequest, "ttl_seconds out of range"})
				return
			}
			if !req.Enabled {
				// Manual suspend (rc off / dashboard O): cancel
				// pending enrollments under authGate so no QR
				// issued before the suspend stays redeemable in
				// the next window. Devices/shares/read-only are
				// deliberately retained — revocation is the
				// separate /admin/off path. Released before
				// setExposure takes tunnelOpMu (no lock nesting).
				if d.web != nil {
					d.web.authGate.Lock()
					d.store.CancelEnrollments()
					d.web.authGate.Unlock()
				} else {
					d.store.CancelEnrollments()
				}
			}
			ttl := time.Duration(req.TTLSeconds) * time.Second
			if err := d.setExposure(req.Enabled, ttl, req.ReadOnly); err != nil {
				writeAdminError(w, &adminError{http.StatusBadRequest, err.Error()})
				return
			}
			if req.Enabled && ttl > 0 {
				d.logger.Printf("direct exposure enable requested (ttl %s)", ttl)
			}
			deviceName := ""
			activeDevices := 0
			for _, dv := range d.store.ListDevices() {
				if dv.Expired {
					continue
				}
				if deviceName == "" {
					deviceName = dv.Name
				}
				activeDevices++
			}
			resp := struct {
				Exposed      bool   `json:"exposed"`
				ExposedUntil string `json:"exposed_until,omitempty"`
				ReadOnly     bool   `json:"read_only,omitempty"`
				Tunnel       string `json:"tunnel,omitempty"`
				PublicURL    string `json:"public_url,omitempty"`
				VerifierURL  string `json:"verifier_url,omitempty"`
				Devices      int    `json:"devices"`
				DeviceName   string `json:"device_name,omitempty"`
			}{Tunnel: d.cfg.TunnelMode, PublicURL: d.cfg.PublicURL, Devices: activeDevices, DeviceName: deviceName}
			// Report live gate state, not the request echo: a
			// concurrent off/crash during tunnel readiness must
			// not produce a stale ENABLED response.
			liveExposed := d.exposeGate != nil && d.exposeGate.Enabled()
			resp.Exposed = liveExposed
			resp.ReadOnly = liveExposed && d.exposeGate.state().readOnly.Load()
			resp.VerifierURL = d.cfg.VerifierURL
			d.logger.Printf("direct exposure %s (live=%v)", map[bool]string{true: "enabled", false: "disabled"}[req.Enabled], liveExposed)
			if u := d.exposedUntil(); !u.IsZero() {
				resp.ExposedUntil = u.Format(time.RFC3339)
			}
			writeJSON(w, http.StatusOK, resp)
		case "/admin/revoke":
			if r.Method != http.MethodPost {
				writeAdminError(w, &adminError{http.StatusMethodNotAllowed, "method not allowed"})
				return
			}
			var req struct {
				Device string `json:"device"`
			}
			if err := decodeAdminBody(r, &req); err != nil {
				writeAdminError(w, err)
				return
			}
			if req.Device == "" {
				writeAdminError(w, &adminError{http.StatusBadRequest, "device required"})
				return
			}
			view, err := d.web.RevokeDevice(req.Device)
			if err != nil {
				writeAdminError(w, err)
				return
			}
			d.logger.Printf("device revoked: %s", view.ID)
			writeJSON(w, http.StatusOK, AdminRevokeResponse{Device: view})
		default:
			writeAdminError(w, &adminError{http.StatusNotFound, "not found"})
		}
	})
}

type adminClient struct {
	client *http.Client
}

// errDaemonNotRunning marks a missing admin socket (no daemon).
// Other client-construction errors are real failures and must
// never be treated as "already off".
var errDaemonNotRunning = errors.New("daemon is not running (socket not found)")

func newAdminClient(paths Paths) (*adminClient, error) {
	info, err := os.Lstat(paths.Socket)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errDaemonNotRunning
		}
		return nil, err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return nil, errors.New("socket path is not a Unix socket")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("unsafe socket permissions %o; require 0600", info.Mode().Perm())
	}
	if uid, ok := fileOwnerUID(info); ok && int(uid) != os.Getuid() {
		return nil, errors.New("socket is not owned by the current user")
	}
	socket := paths.Socket
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "unix", socket)
		},
	}
	c := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	return &adminClient{client: c}, nil
}

func (c *adminClient) do(method, path string, in, out any) error {
	return c.doContext(context.Background(), method, path, in, out)
}

func (c *adminClient) doContext(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://rc.local"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("daemon unreachable: %w", err)
	}
	defer resp.Body.Close()
	if hv := resp.Header.Get("X-RC-Version"); hv != Version {
		if hv == "" {
			return fmt.Errorf("daemon is running an older rc build that does not report its version (CLI is %s): run 'rc restart' (or 'make install') to update the daemon", Version)
		}
		return fmt.Errorf("rc version mismatch: daemon is %s, CLI is %s: run 'rc restart' (or 'make install')", hv, Version)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var msg struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &msg)
		if msg.Error == "" {
			msg.Error = fmt.Sprintf("daemon returned HTTP %d", resp.StatusCode)
		}
		return errors.New(msg.Error)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode daemon response: %w", err)
		}
	}
	return nil
}
