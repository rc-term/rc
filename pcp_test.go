package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakePCPRequest struct {
	lifetime     uint32
	nonce        [12]byte
	internalPort uint16
	suggPort     uint16
}

type fakePCPServer struct {
	conn         *net.UDPConn
	addr         *net.UDPAddr
	assignedIP   net.IP
	assignedPort uint16 // 0 = echo suggested
	version0     atomic.Bool
	wrongNonce   atomic.Bool // reply with a corrupted nonce
	resultCode   atomic.Uint32

	mu       sync.Mutex
	epoch    uint32
	requests []fakePCPRequest
}

func startFakePCP(t *testing.T) *fakePCPServer {
	t.Helper()
	// The client validates the exact gateway source port (5351), so
	// the fake must bind it; skip where that is unavailable.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: pcpServerPort})
	if err != nil {
		t.Skipf("cannot bind fake PCP server on 5351: %v", err)
	}
	s := &fakePCPServer{conn: conn, addr: conn.LocalAddr().(*net.UDPAddr), assignedIP: net.ParseIP("93.184.216.34")}
	t.Cleanup(func() { conn.Close() })
	go s.serve()
	return s
}

func (s *fakePCPServer) serve() {
	buf := make([]byte, 1104)
	for {
		n, src, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 24 {
			continue
		}
		opcode := buf[1] & 0x7f
		if opcode == pcpOpcodeAnnce {
			resp := make([]byte, 24)
			resp[0] = pcpVersion
			resp[1] = 0x80 | pcpOpcodeAnnce
			s.mu.Lock()
			s.epoch++
			binary.BigEndian.PutUint32(resp[8:12], s.epoch)
			s.mu.Unlock()
			_, _ = s.conn.WriteToUDP(resp, src)
			continue
		}
		if opcode != pcpOpcodeMap || n < 60 {
			continue
		}
		var req fakePCPRequest
		req.lifetime = binary.BigEndian.Uint32(buf[4:8])
		copy(req.nonce[:], buf[24:36])
		req.internalPort = binary.BigEndian.Uint16(buf[40:42])
		req.suggPort = binary.BigEndian.Uint16(buf[42:44])
		s.mu.Lock()
		s.requests = append(s.requests, req)
		s.epoch++
		epoch := s.epoch
		s.mu.Unlock()
		resp := make([]byte, 60)
		if s.version0.Load() {
			resp[0] = 0
		} else {
			resp[0] = pcpVersion
		}
		resp[1] = 0x80 | pcpOpcodeMap
		resp[3] = byte(s.resultCode.Load())
		granted := req.lifetime
		if granted == 0 {
			granted = 0
		}
		binary.BigEndian.PutUint32(resp[4:8], granted)
		binary.BigEndian.PutUint32(resp[8:12], epoch)
		copy(resp[24:36], req.nonce[:])
		if s.wrongNonce.Load() {
			for i := 24; i < 36; i++ {
				resp[i] ^= 0xff
			}
		}
		resp[36] = pcpProtoTCP
		binary.BigEndian.PutUint16(resp[40:42], req.internalPort)
		ap := s.assignedPort
		if ap == 0 {
			ap = req.suggPort
		}
		binary.BigEndian.PutUint16(resp[42:44], ap)
		ip16 := pcpIP16(s.assignedIP)
		copy(resp[44:60], ip16[:])
		_, _ = s.conn.WriteToUDP(resp, src)
	}
}

func (s *fakePCPServer) mapRequestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.requests {
		if r.lifetime > 0 { // creates+renewals; exclude exit deletes
			n++
		}
	}
	return n
}

func (s *fakePCPServer) seenLifetime0() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if r.lifetime == 0 {
			return true
		}
	}
	return false
}

func waitPCP(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestPCPExchangeFakeServer(t *testing.T) {
	srv := startFakePCP(t)
	var nonce [12]byte
	copy(nonce[:], "nonceNonce12")
	spec := pcpMappingSpec{family: 4, internalIP: net.ParseIP("127.0.0.1"), internalPort: 18888, suggestedExternalPort: 18888}
	pkt := buildPCPMapRequest(nonce, 120, spec.internalIP, spec.internalPort, spec.suggestedExternalPort, nil)
	resp, err := pcpExchange(context.Background(), spec.internalIP, srv.addr, pkt, nonce, spec.internalPort)
	if err != nil {
		t.Fatal(err)
	}
	if resp.resultCode != 0 || resp.assignedPort != 18888 || !resp.assignedIP.Equal(net.ParseIP("93.184.216.34")) {
		t.Fatalf("resp=%+v", resp)
	}
	if err := validatePCPAssigned(spec, resp); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestPCPValidateAssigned(t *testing.T) {
	v4 := pcpMappingSpec{family: 4, internalIP: net.ParseIP("192.168.1.10"), internalPort: 8443}
	v6 := pcpMappingSpec{family: 6, internalIP: net.ParseIP("2606:4700:4700::1111"), internalPort: 8443}
	cases := []struct {
		name string
		spec pcpMappingSpec
		resp *pcpResponse
		ok   bool
	}{
		{"v4 global", v4, &pcpResponse{assignedIP: net.ParseIP("93.184.216.34"), assignedPort: 8443}, true},
		{"v4 CGNAT", v4, &pcpResponse{assignedIP: net.ParseIP("100.64.1.2"), assignedPort: 8443}, false},
		{"v4 private", v4, &pcpResponse{assignedIP: net.ParseIP("192.168.1.1"), assignedPort: 8443}, false},
		{"v4 documentation", v4, &pcpResponse{assignedIP: net.ParseIP("203.0.113.9"), assignedPort: 8443}, false},
		{"zero port", v4, &pcpResponse{assignedIP: net.ParseIP("93.184.216.34"), assignedPort: 0}, false},
		{"v6 match", v6, &pcpResponse{assignedIP: net.ParseIP("2606:4700:4700::1111"), assignedPort: 8443}, true},
		{"v6 rewrite", v6, &pcpResponse{assignedIP: net.ParseIP("2606:4700:4700::2222"), assignedPort: 8443}, false},
	}
	for _, tc := range cases {
		err := validatePCPAssigned(tc.spec, tc.resp)
		if tc.ok && err != nil {
			t.Errorf("%s: rejected: %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: accepted, want rejection", tc.name)
		}
	}
}

func TestPCPEpochInvalid(t *testing.T) {
	t0 := time.Now()
	cases := []struct {
		name      string
		prevEpoch uint32
		prevTime  time.Time
		curEpoch  uint32
		now       time.Time
		wantBad   bool
	}{
		{"steady", 100, t0, 105, t0.Add(5 * time.Second), false},
		{"backwards jump", 100, t0, 50, t0.Add(5 * time.Second), true},
		{"one second backwards tolerated at zero elapsed", 100, t0, 99, t0, false},
		{"server ahead burst", 100, t0, 1000, t0.Add(5 * time.Second), true},
		{"long sleep steady", 100, t0, 3700, t0.Add(time.Hour), false},
	}
	for _, tc := range cases {
		if got := pcpEpochInvalid(tc.prevEpoch, tc.prevTime, tc.curEpoch, tc.now); got != tc.wantBad {
			t.Errorf("%s: invalid=%v want %v", tc.name, got, tc.wantBad)
		}
	}
}

func TestPCPNoncesPersist(t *testing.T) {
	dir := t.TempDir()
	a, err := loadOrCreatePCPNonces(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadOrCreatePCPNonces(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a[4] != b[4] || a[6] != b[6] {
		t.Fatal("nonces changed across loads")
	}
	info, err := os.Stat(dir + "/pcp-nonces")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("nonce file perms=%o want 0600", info.Mode().Perm())
	}
	if err := os.WriteFile(dir+"/pcp-nonces", []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadOrCreatePCPNonces(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(c[4]) != 12 || len(c[6]) != 12 {
		t.Fatal("regenerated nonces incomplete")
	}
}

func TestPCPManagerLifecycle(t *testing.T) {
	srv := startFakePCP(t)
	var nonce [12]byte
	copy(nonce[:], "managerNonce")
	var enabled atomic.Bool
	enabled.Store(true)
	m := &pcpManager{
		nonces: map[int][12]byte{4: nonce},
		specs: func() []pcpMappingSpec {
			return []pcpMappingSpec{{family: 4, internalIP: net.ParseIP("127.0.0.1"), internalPort: 18888, suggestedExternalPort: 18888}}
		},
		gatewayFor: func(int) (*net.UDPAddr, error) { return srv.addr, nil },
		enabled:    func() bool { return enabled.Load() },
	}
	m.Start(time.Time{})
	defer m.Stop()
	waitPCP(t, "mapping status", func() bool { return strings.Contains(m.Status(), "93.184.216.34:18888") })
	m.Stop()
	waitPCP(t, "delete packet", srv.seenLifetime0)
	m.Wait(2 * time.Second)
	if st := m.Status(); st != "" {
		t.Fatalf("status after stop=%q want empty", st)
	}
}

func TestPCPManagerUnsupportedVersion(t *testing.T) {
	srv := startFakePCP(t)
	srv.version0.Store(true)
	var nonce [12]byte
	copy(nonce[:], "managerNonce")
	var logMu sync.Mutex
	var logText strings.Builder
	m := &pcpManager{
		nonces: map[int][12]byte{4: nonce},
		specs: func() []pcpMappingSpec {
			return []pcpMappingSpec{{family: 4, internalIP: net.ParseIP("127.0.0.1"), internalPort: 18888}}
		},
		gatewayFor: func(int) (*net.UDPAddr, error) { return srv.addr, nil },
		logf: func(f string, a ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			logText.WriteString(f)
			logText.WriteString("\n")
		},
	}
	m.Start(time.Time{})
	defer m.Stop()
	waitPCP(t, "unsupported log", func() bool {
		logMu.Lock()
		defer logMu.Unlock()
		return strings.Contains(logText.String(), "does not speak PCP v2")
	})
}

func TestPCPSpecsFromConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DirectListen = "[2606:4700:4700::1111]:8443"
	cfg.PublicURL = "https://rc.example.com:8443"
	d := &Daemon{cfg: cfg}
	specs := d.pcpSpecs()
	if len(specs) != 1 || specs[0].family != 6 || specs[0].suggestedExternalPort != 8443 ||
		!specs[0].internalIP.Equal(net.ParseIP("2606:4700:4700::1111")) {
		t.Fatalf("v6 specs=%+v", specs)
	}
	cfg.DirectListen = ""
	cfg.DirectListenV4 = "192.168.1.50:8443"
	d.cfg = cfg
	specs = d.pcpSpecs()
	if len(specs) != 1 || specs[0].family != 4 || specs[0].suggestedExternalPort != 8443 {
		t.Fatalf("v4 specs=%+v", specs)
	}
}

func TestValidateConfigPCPRequiresDirect(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PCPEnabled = true
	if err := ValidateConfig(cfg); err == nil || !strings.Contains(err.Error(), "pcp_enabled") {
		t.Fatalf("pcp without direct: err=%v want pcp_enabled error", err)
	}
}

func FuzzParsePCPResponse(f *testing.F) {
	f.Add(make([]byte, 60))
	f.Add([]byte{2, 0x81, 0, 0})
	f.Add([]byte{0, 129, 0, 0})
	good := make([]byte, 60)
	good[0] = 2
	good[1] = 0x81
	f.Add(good)
	f.Fuzz(func(t *testing.T, data []byte) {
		resp, err := parsePCPResponse(data)
		if err != nil {
			if errors.Is(err, errPCPUnsupportedVersion) {
				return
			}
			return
		}
		if resp.resultCode == 0 && len(data) >= 60 && resp.assignedIP == nil {
			t.Fatal("success response with nil assigned IP")
		}
	})
}

// An error-code response with a mismatched nonce must not satisfy
// the exchange (binding checks apply to every result code, so a
// spoofed NOT_AUTHORIZED cannot kill a healthy mapping).
func TestPCPExchangeRejectsWrongNonceError(t *testing.T) {
	srv := startFakePCP(t)
	srv.wrongNonce.Store(true)
	srv.resultCode.Store(9) // NOT_AUTHORIZED
	var nonce [12]byte
	copy(nonce[:], "nonceNonce12")
	spec := pcpMappingSpec{family: 4, internalIP: net.ParseIP("127.0.0.1"), internalPort: 18888, suggestedExternalPort: 18888}
	pkt := buildPCPMapRequest(nonce, 120, spec.internalIP, spec.internalPort, spec.suggestedExternalPort, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	resp, err := pcpExchange(ctx, spec.internalIP, srv.addr, pkt, nonce, spec.internalPort)
	if resp != nil {
		t.Fatalf("wrong-nonce error response accepted: %+v", resp)
	}
	if err == nil {
		t.Fatal("expected timeout error for wrong-nonce response")
	}
}

// Renewals follow the granted lifetime, and once the exposure
// gate reports disabled the manager sends no further renewal.
func TestPCPManagerRenewalStopsWhenDisabled(t *testing.T) {
	srv := startFakePCP(t)
	var nonce [12]byte
	copy(nonce[:], "managerNonce")
	var enabled atomic.Bool
	enabled.Store(true)
	m := &pcpManager{
		nonces: map[int][12]byte{4: nonce},
		specs: func() []pcpMappingSpec {
			return []pcpMappingSpec{{family: 4, internalIP: net.ParseIP("127.0.0.1"), internalPort: 18888, suggestedExternalPort: 18888}}
		},
		gatewayFor: func(int) (*net.UDPAddr, error) { return srv.addr, nil },
		enabled:    func() bool { return enabled.Load() },
		renewWait:  func(uint32) time.Duration { return 40 * time.Millisecond },
	}
	m.Start(time.Time{})
	defer m.Stop()
	waitPCP(t, "create+renewals", func() bool { return srv.mapRequestCount() >= 3 })
	enabled.Store(false)
	// Let any in-flight renewal settle, then verify silence.
	time.Sleep(150 * time.Millisecond)
	settled := srv.mapRequestCount()
	time.Sleep(250 * time.Millisecond)
	if n := srv.mapRequestCount(); n != settled {
		t.Fatalf("renewals continued after disable: %d -> %d requests", settled, n)
	}
}
