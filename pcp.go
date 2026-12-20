package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Minimal PCP (RFC 6887) MAP client: temporary TCP port mappings /
// IPv6 firewall pinholes requested from the default gateway while
// exposure is explicitly on, renewed while exposed, deleted
// best-effort on exposure end, and left to server-side lifetime
// expiry after any crash (requested lifetimes are capped at 30
// minutes). MAP only: PEER is for outbound flows to a known peer
// and cannot serve inbound phone connections (endpoint-dependent
// filtering would reject roaming cellular IPs). No options are
// sent (no THIRD_PARTY, no FILTER, no PREFER_FAILURE: when the
// gateway assigns a different port, status surfaces the assigned
// tuple and the owner aligns public_url). PCP replies are
// unauthenticated LAN UDP, so every response is sanity-checked
// (exact gateway source, nonce/protocol/port binding, globally
// routable assigned address) before it is trusted, and assigned
// addresses are never fed to DDNS.

const (
	pcpServerPort     = 5351
	pcpVersion        = 2
	pcpOpcodeAnnce    = 0
	pcpOpcodeMap      = 1
	pcpProtoTCP       = 6
	pcpMaxLifetime    = 1800 * time.Second
	pcpMinLifetime    = 60 * time.Second
	pcpMaxLifetimeCap = 3600 * time.Second
)

var errPCPUnsupportedVersion = errors.New("pcp unsupported version (NAT-PMP-only gateway?)")
var errPCPNoResponse = errors.New("pcp: no response from gateway")

type pcpMappingSpec struct {
	family                int // 4 or 6 (internal address family)
	internalIP            net.IP
	internalPort          uint16
	suggestedExternalIP   net.IP // nil = any (IPv4 requests use 0.0.0.0)
	suggestedExternalPort uint16 // 0 = any
}

type pcpResponse struct {
	resultCode   byte
	lifetime     uint32
	epoch        uint32
	nonce        [12]byte
	protocol     byte
	internalPort uint16
	assignedPort uint16
	assignedIP   net.IP
}

func pcpIP16(ip net.IP) [16]byte {
	var out [16]byte
	copy(out[:], ip.To16())
	return out
}

func buildPCPMapRequest(nonce [12]byte, lifetime uint32, clientIP net.IP, internalPort, suggPort uint16, suggIP net.IP) []byte {
	b := make([]byte, 60)
	b[0] = pcpVersion
	b[1] = pcpOpcodeMap
	binary.BigEndian.PutUint32(b[4:8], lifetime)
	c := pcpIP16(clientIP)
	copy(b[8:24], c[:])
	copy(b[24:36], nonce[:])
	b[36] = pcpProtoTCP
	binary.BigEndian.PutUint16(b[40:42], internalPort)
	binary.BigEndian.PutUint16(b[42:44], suggPort)
	if suggIP == nil && clientIP.To4() != nil {
		// RFC 6887: an IPv4 wildcard suggestion is ::ffff:0.0.0.0,
		// not the all-zero IPv6 unspecified address.
		suggIP = net.IPv4zero
	}
	if suggIP != nil {
		s := pcpIP16(suggIP)
		copy(b[44:60], s[:])
	}
	return b
}

func buildPCPAnnounce(clientIP net.IP) []byte {
	b := make([]byte, 24)
	b[0] = pcpVersion
	b[1] = pcpOpcodeAnnce
	c := pcpIP16(clientIP)
	copy(b[8:24], c[:])
	return b
}

func parsePCPResponse(pkt []byte) (*pcpResponse, error) {
	if len(pkt) < 24 {
		return nil, errors.New("pcp response too short")
	}
	if pkt[0] == 0 {
		return nil, errPCPUnsupportedVersion
	}
	if pkt[0] != pcpVersion || pkt[1] != 0x80|pcpOpcodeMap {
		return nil, fmt.Errorf("pcp response header mismatch (ver=%d op=%d)", pkt[0], pkt[1])
	}
	r := &pcpResponse{
		resultCode: pkt[3],
		lifetime:   binary.BigEndian.Uint32(pkt[4:8]),
		epoch:      binary.BigEndian.Uint32(pkt[8:12]),
	}
	if len(pkt) < 60 {
		if r.resultCode == 0 {
			return nil, errors.New("pcp success response without mapping body")
		}
		return r, nil // header-only error response
	}
	copy(r.nonce[:], pkt[24:36])
	r.protocol = pkt[36]
	r.internalPort = binary.BigEndian.Uint16(pkt[40:42])
	r.assignedPort = binary.BigEndian.Uint16(pkt[42:44])
	r.assignedIP = net.IP(append([]byte(nil), pkt[44:60]...)).To16()
	if ip4 := r.assignedIP.To4(); ip4 != nil {
		r.assignedIP = ip4
	}
	return r, nil
}

// pcpEpochInvalid implements the RFC 6887 section 8.5 divergence
// check in simplified form: a backwards jump beyond tolerance, or
// server/client delta skew beyond max(2s, clientDelta/16 + 2s),
// means the gateway lost state and mappings must be recreated.
func pcpEpochInvalid(prevEpoch uint32, prevTime time.Time, curEpoch uint32, now time.Time) bool {
	if prevEpoch >= 1 && curEpoch < prevEpoch-1 {
		return true
	}
	serverDelta := int64(curEpoch) - int64(prevEpoch)
	clientDelta := int64(now.Sub(prevTime) / time.Second)
	allow := clientDelta/16 + 2
	diff := serverDelta - clientDelta
	if diff < 0 {
		diff = -diff
	}
	return diff > allow
}

func isGlobalIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() || ip4.IsPrivate() || ip4.IsLinkLocalUnicast() ||
		ip4.IsMulticast() || ip4.IsUnspecified() {
		return false
	}
	for _, pfx := range []string{"100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if inPrefix(ip4, pfx) {
			return false
		}
	}
	return true
}

func validatePCPAssigned(spec pcpMappingSpec, resp *pcpResponse) error {
	if resp.assignedPort == 0 {
		return errors.New("pcp assigned port 0")
	}
	if spec.family == 6 {
		if !resp.assignedIP.Equal(spec.internalIP.To16()) {
			return fmt.Errorf("pcp assigned IPv6 %s != internal %s (address rewrite refused)", resp.assignedIP, spec.internalIP)
		}
		return nil
	}
	ip4 := resp.assignedIP.To4()
	if ip4 == nil {
		return fmt.Errorf("pcp assigned address %s is not IPv4", resp.assignedIP)
	}
	if !isGlobalIPv4(ip4) {
		return fmt.Errorf("pcp assigned IPv4 %s is not globally routable (CGNAT/double-NAT?)", ip4)
	}
	return nil
}

func pcpJitter(d time.Duration) time.Duration {
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return d
	}
	// +/-10% of d.
	delta := time.Duration(b[0]) * d / 2550
	return d - d/10 + delta
}

// pcpExchange sends one MAP request from a socket bound to localIP
// and waits for the matching response (exact gateway source
// IP:5351, nonce, protocol, internal port). Retransmits with
// doubling waits (3s, 6s, 12s windows per attempt). Mismatched
// packets are ignored until the attempt deadline.
func pcpExchange(ctx context.Context, localIP net.IP, gateway *net.UDPAddr, packet []byte, nonce [12]byte, internalPort uint16) (*pcpResponse, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	buf := make([]byte, 1104)
	waits := []time.Duration{3 * time.Second, 6 * time.Second, 12 * time.Second}
	for attempt, wait := range waits {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(pcpJitter(wait)):
			}
		}
		if _, err := conn.WriteToUDP(packet, gateway); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(wait)
		for {
			// Read in short slices so context cancellation (exposure
			// off / shutdown) is honored promptly even while the
			// gateway is silent.
			slice := deadline
			if d := time.Now().Add(200 * time.Millisecond); d.Before(slice) {
				slice = d
			}
			_ = conn.SetReadDeadline(slice)
			n, src, rerr := conn.ReadFromUDP(buf)
			if rerr != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if time.Now().After(deadline) {
					break // timeout -> next attempt
				}
				continue
			}
			if src.Port != pcpServerPort || !src.IP.Equal(gateway.IP) || src.Zone != gateway.Zone {
				continue
			}
			if n < 24 || n%4 != 0 {
				continue
			}
			if buf[0] == 0 {
				return nil, errPCPUnsupportedVersion
			}
			resp, perr := parsePCPResponse(buf[:n])
			if perr != nil {
				if errors.Is(perr, errPCPUnsupportedVersion) {
					return nil, perr
				}
				continue
			}
			// Binding checks apply to error responses too: an
			// unauthenticated LAN packet must not be able to kill
			// or steer the mapping with a forged result code.
			if len(buf[:n]) < 60 || resp.nonce != nonce || resp.protocol != pcpProtoTCP || resp.internalPort != internalPort {
				continue
			}
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errPCPNoResponse
}

// probePCP sends a unicast ANNOUNCE and reports the gateway epoch.
// The connection is dialed (kernel picks the source address for the
// route) so the Client IP field always equals the packet source.
func probePCP(ctx context.Context, gateway *net.UDPAddr) (uint32, error) {
	conn, err := net.DialUDP("udp", nil, gateway)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return 0, errors.New("pcp probe: no local address")
	}
	if _, err := conn.Write(buildPCPAnnounce(local.IP)); err != nil {
		return 0, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1104)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return 0, errPCPNoResponse
		}
		if n < 24 || buf[0] == 0 {
			return 0, errPCPUnsupportedVersion
		}
		if buf[0] != pcpVersion || buf[1] != 0x80|pcpOpcodeAnnce {
			continue
		}
		if buf[3] != 0 {
			return 0, fmt.Errorf("pcp ANNOUNCE result %d", buf[3])
		}
		return binary.BigEndian.Uint32(buf[8:12]), nil
	}
}

func pcpRequestLifetimeSeconds(deadline time.Time) uint32 {
	remaining := pcpMaxLifetime
	if !deadline.IsZero() {
		if r := time.Until(deadline); r < remaining {
			remaining = r
		}
	}
	if remaining < 30*time.Second {
		remaining = 30 * time.Second
	}
	if remaining > pcpMaxLifetime {
		remaining = pcpMaxLifetime
	}
	return uint32(remaining / time.Second)
}

func pcpClampGranted(granted uint32) time.Duration {
	d := time.Duration(granted) * time.Second
	if d < pcpMinLifetime {
		d = pcpMinLifetime
	}
	if d > pcpMaxLifetimeCap {
		d = pcpMaxLifetimeCap
	}
	return d
}

// pcpNonceFile persists one mapping nonce per family so a restarted
// daemon can renew/delete its own mappings. Malformed content
// regenerates: orphaned mappings expire server-side within their
// granted lifetime (<=30m by our own request cap).
func loadOrCreatePCPNonces(dataDir string) (map[int][12]byte, error) {
	path := filepath.Join(dataDir, "pcp-nonces")
	if info, serr := os.Lstat(path); serr == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("pcp-nonces is not a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("pcp-nonces has permissions %o; require 0600 (chmod 600 %s)", info.Mode().Perm(), path)
		}
		if uid, ok := fileOwnerUID(info); !ok || int(uid) != os.Geteuid() {
			return nil, fmt.Errorf("pcp-nonces owned by a different user")
		}
		if info.Size() > 4096 {
			return nil, fmt.Errorf("pcp-nonces too large (%d bytes)", info.Size())
		}
	} else if !errors.Is(serr, os.ErrNotExist) {
		return nil, fmt.Errorf("stat pcp-nonces: %w", serr)
	}
	if data, err := os.ReadFile(path); err == nil {
		out := map[int][12]byte{}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) != 2 {
				continue
			}
			var fam int
			if _, err := fmt.Sscanf(f[0], "%d", &fam); err != nil {
				continue
			}
			raw, err := hex.DecodeString(f[1])
			if err != nil || len(raw) != 12 {
				continue
			}
			var n [12]byte
			copy(n[:], raw)
			out[fam] = n
		}
		// NOTE: len() of a map-indexed [12]byte is a compile-time
		// constant, so presence and non-zero content are checked
		// explicitly; a corrupt file must fall through to
		// regeneration, never yield predictable all-zero nonces.
		n4, ok4 := out[4]
		n6, ok6 := out[6]
		if ok4 && ok6 && n4 != ([12]byte{}) && n6 != ([12]byte{}) {
			return out, nil
		}
	}
	out := map[int][12]byte{}
	for _, fam := range []int{4, 6} {
		var n [12]byte
		if _, err := rand.Read(n[:]); err != nil {
			return nil, err
		}
		out[fam] = n
	}
	n4, n6 := out[4], out[6]
	content := fmt.Sprintf("4 %s\n6 %s\n", hex.EncodeToString(n4[:]), hex.EncodeToString(n6[:]))
	if err := writeFileAtomic(path, []byte(content), 0o600); err != nil {
		return nil, err
	}
	return out, nil
}

type pcpMapping struct {
	nonce           [12]byte
	gateway         *net.UDPAddr
	localIP         net.IP
	internalIP      net.IP
	internalPort    uint16
	assignedIP      net.IP
	assignedPort    uint16
	grantedLifetime uint32
	grantedAt       time.Time
	lastEpoch       uint32
	lastClientTime  time.Time
}

// pcpManager owns the per-family mapping loops for one exposure
// window. Start/Stop are generation-guarded; loops exit (after a
// best-effort delete) when their context is cancelled or the
// exposure gate reports disabled.
type pcpManager struct {
	nonces     map[int][12]byte
	specs      func() []pcpMappingSpec
	gatewayFor func(family int) (*net.UDPAddr, error)
	enabled    func() bool
	logf       func(format string, args ...any)
	// renewWait overrides the renewal delay when set (tests only).
	renewWait func(granted uint32) time.Duration

	mu       sync.Mutex
	cancel   context.CancelFunc
	gen      uint64
	deadline atomic.Int64 // unix nano exposure deadline, 0 = none
	wg       sync.WaitGroup

	// famMu serializes mapping loops per address family across
	// exposure windows: a superseded loop's exit deletes must
	// complete before the next window creates its mapping (the
	// tuple, nonce included, is identical across windows).
	mu4 sync.Mutex
	mu6 sync.Mutex

	statusMu sync.Mutex
	status   map[int]pcpStatusEntry
}

type pcpStatusEntry struct {
	gen uint64
	mp  *pcpMapping
}

func (m *pcpManager) deadlineTime() time.Time {
	v := m.deadline.Load()
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(0, v)
}

func (m *pcpManager) logf2(format string, args ...any) {
	if m.logf != nil {
		m.logf(format, args...)
	}
}

func (m *pcpManager) Start(deadline time.Time) {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.gen++
	gen := m.gen
	// Publish the deadline before spawning loops, so a loop's
	// first request can never be built against the previous
	// window's deadline.
	if deadline.IsZero() {
		m.deadline.Store(0)
	} else {
		m.deadline.Store(deadline.UnixNano())
	}
	// One loop per family for the whole window, even if no spec
	// exists yet: loops sleep while their family has no desired
	// mapping and pick it up when an address appears.
	for _, fam := range []int{4, 6} {
		m.wg.Add(1)
		go func(fam int) {
			defer m.wg.Done()
			m.mappingLoop(ctx, fam, gen)
		}(fam)
	}
	m.mu.Unlock()
}

func (m *pcpManager) Stop() {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.mu.Unlock()
}

func (m *pcpManager) Wait(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func (m *pcpManager) setStatus(family int, gen uint64, mp *pcpMapping) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if m.status == nil {
		m.status = map[int]pcpStatusEntry{}
	}
	if mp == nil {
		if e, ok := m.status[family]; ok && e.gen == gen {
			delete(m.status, family)
		}
		return
	}
	cp := *mp
	m.status[family] = pcpStatusEntry{gen: gen, mp: &cp}
}

func (m *pcpManager) Status() string {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if len(m.status) == 0 {
		return ""
	}
	families := make([]int, 0, len(m.status))
	for f := range m.status {
		families = append(families, f)
	}
	sort.Ints(families)
	parts := []string{}
	for _, fam := range families {
		mp := m.status[fam].mp
		left := int64(pcpClampGranted(mp.grantedLifetime)/time.Second) -
			int64(time.Since(mp.grantedAt)/time.Second)
		if left < 0 {
			left = 0
		}
		parts = append(parts, fmt.Sprintf("v%d %s:%d (%ds left)", fam, mp.assignedIP, mp.assignedPort, left))
	}
	return strings.Join(parts, "; ")
}

// deleteMapping sends best-effort lifetime-0 deletes (3 sends,
// 300ms apart). Fire-and-forget: the server-side lifetime is the
// crash-safety mechanism, this is only hygiene.
func (m *pcpManager) deleteMapping(mp *pcpMapping) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: mp.localIP})
	if err != nil {
		return
	}
	defer conn.Close()
	pkt := buildPCPMapRequest(mp.nonce, 0, mp.localIP, mp.internalPort, 0, nil)
	for i := 0; i < 3; i++ {
		_, _ = conn.WriteToUDP(pkt, mp.gateway)
		time.Sleep(300 * time.Millisecond)
	}
}

func pcpFatalCode(code byte) bool {
	switch code {
	case 7, 8, 10, 11:
		return false // retryable after the error lifetime
	default:
		return true
	}
}

func (m *pcpManager) famMutex(family int) *sync.Mutex {
	if family == 6 {
		return &m.mu6
	}
	return &m.mu4
}

func (m *pcpManager) mappingLoop(ctx context.Context, family int, gen uint64) {
	famMu := m.famMutex(family)
	famMu.Lock()
	defer famMu.Unlock()
	var cur *pcpMapping
	var suggIP net.IP
	var suggPort uint16
	haveSugg := false
	backoff := 30 * time.Second
	sleep := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	defer func() {
		if cur != nil {
			m.deleteMapping(cur)
			m.setStatus(family, gen, nil)
		}
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		if m.enabled != nil && !m.enabled() {
			return
		}
		var spec *pcpMappingSpec
		for _, s := range m.specs() {
			if s.family == family {
				sp := s
				spec = &sp
				break
			}
		}
		if spec == nil {
			if cur != nil {
				m.deleteMapping(cur)
				cur = nil
				m.setStatus(family, gen, nil)
			}
			if !sleep(30 * time.Second) {
				return
			}
			continue
		}
		if cur != nil && !cur.internalIP.Equal(spec.internalIP) {
			m.deleteMapping(cur)
			cur = nil
			haveSugg = false
			m.setStatus(family, gen, nil)
		}
		gw, gerr := m.gatewayFor(family)
		if gerr != nil {
			m.logf2("pcp v%d: %v", family, gerr)
			if !sleep(backoff) {
				return
			}
			if backoff < 5*time.Minute {
				backoff *= 2
			}
			continue
		}
		nonce := m.nonces[family]
		if cur == nil {
			si, sp := spec.suggestedExternalIP, spec.suggestedExternalPort
			if haveSugg {
				si, sp = suggIP, suggPort
			}
			pkt := buildPCPMapRequest(nonce, pcpRequestLifetimeSeconds(m.deadlineTime()), spec.internalIP, spec.internalPort, sp, si)
			resp, err := pcpExchange(ctx, spec.internalIP, gw, pkt, nonce, spec.internalPort)
			if errors.Is(err, errPCPUnsupportedVersion) {
				m.logf2("pcp v%d: gateway does not speak PCP v2 (NAT-PMP-only?); automatic mapping unavailable, use a manual router forward", family)
				m.setStatus(family, gen, nil)
				return
			}
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				m.logf2("pcp v%d: mapping request failed: %v (retry in %s)", family, err, backoff)
				if !sleep(backoff) {
					return
				}
				if backoff < 5*time.Minute {
					backoff *= 2
				}
				continue
			}
			if resp.resultCode != 0 {
				if pcpFatalCode(resp.resultCode) {
					m.logf2("pcp v%d: mapping refused (result %d); automatic mapping stopped", family, resp.resultCode)
					m.setStatus(family, gen, nil)
					return
				}
				wait := time.Duration(resp.lifetime) * time.Second
				if wait < 30*time.Second {
					wait = 30 * time.Second
				}
				if wait > 5*time.Minute {
					wait = 5 * time.Minute
				}
				m.logf2("pcp v%d: mapping busy (result %d); retry in %s", family, resp.resultCode, wait)
				if !sleep(wait) {
					return
				}
				continue
			}
			if resp.lifetime == 0 {
				m.logf2("pcp v%d: gateway granted lifetime 0 on create; retrying", family)
				if !sleep(30 * time.Second) {
					return
				}
				continue
			}
			if verr := validatePCPAssigned(*spec, resp); verr != nil {
				m.logf2("pcp v%d: %v", family, verr)
				if !sleep(30 * time.Second) {
					return
				}
				continue
			}
			if sp != 0 && resp.assignedPort != sp {
				m.logf2("pcp v%d: gateway assigned port %d (requested %d); align public_url with the assigned port", family, resp.assignedPort, sp)
			}
			cur = &pcpMapping{
				nonce: nonce, gateway: gw, localIP: spec.internalIP,
				internalIP: spec.internalIP, internalPort: spec.internalPort,
				assignedIP: resp.assignedIP, assignedPort: resp.assignedPort,
				grantedLifetime: resp.lifetime, grantedAt: time.Now(),
				lastEpoch: resp.epoch, lastClientTime: time.Now(),
			}
			m.setStatus(family, gen, cur)
			backoff = 30 * time.Second
			continue
		}
		// Renewal window: wait 5/8 of the clamped granted lifetime.
		wait := time.Duration(float64(pcpClampGranted(cur.grantedLifetime)) * 5.0 / 8.0)
		if m.renewWait != nil {
			wait = m.renewWait(cur.grantedLifetime)
		}
		if !sleep(wait) {
			return
		}
		// Re-check liveness after the sleep (the gate may have
		// been disabled wall-clock-wise while we waited): never
		// send a renewal for a dead exposure window.
		if ctx.Err() != nil {
			return
		}
		if m.enabled != nil && !m.enabled() {
			return
		}
		// Re-read the spec: the internal address may have rotated.
		var spec2 *pcpMappingSpec
		for _, s := range m.specs() {
			if s.family == family {
				sp := s
				spec2 = &sp
				break
			}
		}
		if spec2 == nil || !spec2.internalIP.Equal(cur.internalIP) {
			continue // top of loop handles address change/delete
		}
		pkt := buildPCPMapRequest(nonce, pcpRequestLifetimeSeconds(m.deadlineTime()), spec.internalIP, spec.internalPort, cur.assignedPort, cur.assignedIP)
		resp, err := pcpExchange(ctx, spec.internalIP, gw, pkt, nonce, spec.internalPort)
		prevAssignedIP, prevAssignedPort := cur.assignedIP, cur.assignedPort
		if errors.Is(err, errPCPUnsupportedVersion) {
			m.logf2("pcp v%d: gateway stopped speaking PCP v2; mapping dropped", family)
			cur = nil
			m.setStatus(family, gen, nil)
			return
		}
		if err != nil || (resp != nil && resp.resultCode != 0) {
			if resp != nil && pcpFatalCode(resp.resultCode) {
				m.logf2("pcp v%d: renewal refused (result %d); mapping dropped", family, resp.resultCode)
				m.deleteMapping(cur)
				cur = nil
				m.setStatus(family, gen, nil)
				return
			}
			if ctx.Err() != nil {
				return
			}
			m.logf2("pcp v%d: renewal failed (%v); recreating mapping", family, err)
			cur = nil
			suggIP, suggPort, haveSugg = prevAssignedIP, prevAssignedPort, true
			m.setStatus(family, gen, nil)
			continue
		}
		if resp.lifetime == 0 {
			m.logf2("pcp v%d: renewal granted lifetime 0 (mapping gone); recreating", family)
			cur = nil
			suggIP, suggPort, haveSugg = prevAssignedIP, prevAssignedPort, true
			m.setStatus(family, gen, nil)
			continue
		}
		now := time.Now()
		if pcpEpochInvalid(cur.lastEpoch, cur.lastClientTime, resp.epoch, now) {
			m.logf2("pcp v%d: gateway epoch diverged (state lost); recreating mapping", family)
			cur = nil
			suggIP, suggPort, haveSugg = prevAssignedIP, prevAssignedPort, true
			m.setStatus(family, gen, nil)
			continue
		}
		if verr := validatePCPAssigned(*spec, resp); verr != nil {
			m.logf2("pcp v%d: %v", family, verr)
			continue
		}
		cur.gateway = gw
		cur.assignedIP = resp.assignedIP
		cur.assignedPort = resp.assignedPort
		cur.grantedLifetime = resp.lifetime
		cur.grantedAt = now
		cur.lastEpoch = resp.epoch
		cur.lastClientTime = now
		m.setStatus(family, gen, cur)
	}
}

// pcpGateway resolves the default-route gateway for a family as a
// PCP server UDP address (link-local IPv6 gateways keep their zone).
func pcpGateway(family int) (*net.UDPAddr, error) {
	arg := "-inet"
	if family == 6 {
		arg = "-inet6"
	}
	gw := defaultRoute(context.Background(), arg)
	if gw == "" {
		return nil, fmt.Errorf("no default %s route", arg)
	}
	if strings.HasPrefix(gw, "via ") {
		return nil, fmt.Errorf("default route is on-link (%s); no PCP gateway address", gw)
	}
	return net.ResolveUDPAddr("udp", net.JoinHostPort(gw, "5351"))
}

// pcpSpecs builds the desired mappings from the direct-listen
// configuration and current addresses. Desired external port comes
// from public_url when set, else the listen port. For a [::]
// listener the internal address is the first stable global IPv6;
// for an IPv4 listener it is the configured bind address.
func (d *Daemon) pcpSpecs() []pcpMappingSpec {
	cfg := d.cfg
	pubPort := uint16(0)
	if u, err := parsePublicURL(cfg.PublicURL); err == nil {
		if u.Port() != "" {
			if n, err := strconv.Atoi(u.Port()); err == nil && n >= 1 && n <= 65535 {
				pubPort = uint16(n)
			}
		} else if u.Scheme == "https" {
			// parsePublicURL strips an explicit :443.
			pubPort = 443
		}
	}
	specs := []pcpMappingSpec{}
	addV6 := func(listenAddr string) {
		host, portStr, _ := net.SplitHostPort(listenAddr)
		lp, _ := strconv.Atoi(portStr)
		if pubPort == 0 {
			pubPort = uint16(lp)
		}
		var ip net.IP
		if host == "::" {
			if stable := stableGlobalIPv6(enumerateAddrs(context.Background())); len(stable) > 0 {
				ip = stable[0]
			}
		} else {
			ip = net.ParseIP(host)
		}
		if ip == nil {
			return
		}
		specs = append(specs, pcpMappingSpec{family: 6, internalIP: ip, internalPort: uint16(lp), suggestedExternalIP: ip, suggestedExternalPort: pubPort})
	}
	addV4 := func(listenAddr string) {
		host, portStr, _ := net.SplitHostPort(listenAddr)
		lp, _ := strconv.Atoi(portStr)
		if pubPort == 0 {
			pubPort = uint16(lp)
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return
		}
		specs = append(specs, pcpMappingSpec{family: 4, internalIP: ip, internalPort: uint16(lp), suggestedExternalPort: pubPort})
	}
	if cfg.DirectListen != "" {
		host, _, _ := net.SplitHostPort(cfg.DirectListen)
		if host == "::" || (net.ParseIP(host) != nil && net.ParseIP(host).To4() == nil) {
			addV6(cfg.DirectListen)
		} else {
			addV4(cfg.DirectListen)
		}
	}
	if cfg.DirectListenV4 != "" {
		addV4(cfg.DirectListenV4)
	}
	return specs
}
