package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyedMutexSerializesAndCleans(t *testing.T) {
	k := newKeyedMutex()
	var active, maxActive atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock := k.lock("$0")
			n := active.Add(1)
			if n > maxActive.Load() {
				maxActive.Store(n)
			}
			time.Sleep(2 * time.Millisecond)
			active.Add(-1)
			unlock()
		}()
	}
	wg.Wait()
	if maxActive.Load() != 1 {
		t.Fatalf("max concurrency = %d", maxActive.Load())
	}
	k.mu.Lock()
	lenLocks := len(k.locks)
	k.mu.Unlock()
	if lenLocks != 0 {
		t.Fatalf("leaked keyed mutex entries: %d", lenLocks)
	}
}

func TestRateLimiter(t *testing.T) {
	l := newRateLimiter(4)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if !l.Allow("k", 3, time.Minute) {
			t.Fatalf("attempt %d rejected", i)
		}
	}
	if l.Allow("k", 3, time.Minute) {
		t.Fatal("attempt over limit allowed")
	}
	now = now.Add(time.Minute + time.Second)
	if !l.Allow("k", 3, time.Minute) {
		t.Fatal("window did not reset")
	}
	// Bounded map: fill beyond max, pruning of expired entries.
	l2 := newRateLimiter(2)
	l2.now = func() time.Time { return now }
	if !l2.Allow("a", 1, time.Minute) || !l2.Allow("b", 1, time.Minute) {
		t.Fatal("initial keys rejected")
	}
	if l2.Allow("c", 1, time.Minute) {
		t.Fatal("over-capacity key allowed before expiry")
	}
	now = now.Add(2 * time.Minute)
	if !l2.Allow("c", 1, time.Minute) {
		t.Fatal("expired keys not pruned")
	}
}

func TestRequestDeduper(t *testing.T) {
	d := newRequestDeduper()
	finish, dup, err := d.WaitOrReserve(context.Background(), "k1", "fp")
	if err != nil || dup || finish == nil {
		t.Fatalf("reserve: finishNil=%v dup=%v err=%v", finish == nil, dup, err)
	}
	// Concurrent duplicate waits until first completes.
	waitDone := make(chan bool, 1)
	go func() {
		_, dup, err := d.WaitOrReserve(context.Background(), "k1", "fp")
		waitDone <- err == nil && dup
	}()
	select {
	case <-waitDone:
		t.Fatal("duplicate returned before first completed")
	case <-time.After(40 * time.Millisecond):
	}
	finish(true)
	select {
	case ok := <-waitDone:
		if !ok {
			t.Fatal("duplicate did not report duplicate")
		}
	case <-time.After(time.Second):
		t.Fatal("duplicate did not unblock")
	}
	_, dup, err = d.WaitOrReserve(context.Background(), "k1", "fp")
	if err != nil || !dup {
		t.Fatalf("completed key dup=%v err=%v", dup, err)
	}
	// Failed reservation is removed and can be retried.
	finish2, _, _ := d.WaitOrReserve(context.Background(), "k2", "fp")
	finish2(false)
	finish3, dup3, err := d.WaitOrReserve(context.Background(), "k2", "fp")
	if err != nil || dup3 || finish3 == nil {
		t.Fatalf("failed key not retryable: dup=%v err=%v", dup3, err)
	}
	finish3(true)
	// Same key with a different fingerprint is a conflict, not a duplicate.
	if _, _, err := d.WaitOrReserve(context.Background(), "k2", "different-fingerprint"); !errors.Is(err, errDedupeConflict) {
		t.Fatalf("fingerprint conflict err=%v", err)
	}
	// Context cancellation while waiting.
	block, _, _ := d.WaitOrReserve(context.Background(), "k3", "fp")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := d.WaitOrReserve(ctx, "k3", "fp"); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait cancel err=%v", err)
	}
	block(false)
	// TTL expiry.
	d.now = func() time.Time { return time.Now().Add(d.ttl + time.Second) }
	if _, dup, err := d.WaitOrReserve(context.Background(), "k1", "fp"); err != nil || dup {
		t.Fatalf("expired key not pruned: dup=%v err=%v", dup, err)
	}
	// Capacity bound.
	d2 := newRequestDeduper()
	d2.max = 1
	f, _, _ := d2.WaitOrReserve(context.Background(), "a", "fp")
	if _, _, err := d2.WaitOrReserve(context.Background(), "b", "fp"); !errors.Is(err, errDedupeBusy) {
		t.Fatalf("capacity err=%v", err)
	}
	f(false)
}

func TestRevocationHub(t *testing.T) {
	h := newRevocationHub()
	id1, ch1 := h.register("dev-1")
	id2, ch2 := h.register("dev-2")
	h.revokeDevice("dev-1")
	select {
	case <-ch1:
	case <-time.After(time.Second):
		t.Fatal("dev-1 channel not closed")
	}
	select {
	case <-ch2:
		t.Fatal("dev-2 channel closed unexpectedly")
	default:
	}
	h.revokeAll()
	select {
	case <-ch2:
	case <-time.After(time.Second):
		t.Fatal("dev-2 channel not closed by revokeAll")
	}
	h.unregister(id1)
	h.unregister(id2)
	// New registration still works after revokeAll.
	_, ch3 := h.register("dev-3")
	select {
	case <-ch3:
		t.Fatal("new registration closed unexpectedly")
	default:
	}
	h.revokeDevice("dev-3")
	<-ch3
}

func TestLimitListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sem := make(chan struct{}, 1)
	limited := newLimitListener(ln, sem)
	defer limited.Close()
	go func() {
		for {
			c, err := limited.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				time.Sleep(150 * time.Millisecond)
				c.Close()
			}(c)
		}
	}()
	first, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	time.Sleep(30 * time.Millisecond)
	// Second connection should be closed promptly by limitListener.
	second, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial second: %v", err)
	}
	second.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := second.Read(buf); err == nil {
		t.Fatal("second connection should have been rejected")
	}
	second.Close()
}
