package main

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHubNoPollingWithoutSubscribers(t *testing.T) {
	var calls atomic.Int64
	h := newHub(40*time.Millisecond, time.Second, func(ctx context.Context, id string) (Snapshot, error) {
		calls.Add(1)
		return Snapshot{SessionID: id, Text: "same"}, nil
	})
	defer func() { _ = h.closeContext(context.Background()) }()

	time.Sleep(150 * time.Millisecond)
	if got := calls.Load(); got != 0 {
		t.Fatalf("polled %d times without subscribers", got)
	}

	ch, unsub := h.subscribe("$0")
	select {
	case ev := <-ch:
		if ev.Unavailable || ev.Snapshot.Text != "same" {
			t.Fatalf("unexpected first event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("no initial snapshot")
	}
	unsub()
	time.Sleep(120 * time.Millisecond)
	before := calls.Load()
	time.Sleep(200 * time.Millisecond)
	if after := calls.Load(); after != before {
		t.Fatalf("polling continued after unsubscribe: %d -> %d", before, after)
	}
}

func TestHubDedupesAndSharesSubscriptions(t *testing.T) {
	var calls atomic.Int64
	h := newHub(30*time.Millisecond, time.Second, func(ctx context.Context, id string) (Snapshot, error) {
		calls.Add(1)
		return Snapshot{SessionID: id, Text: "constant"}, nil
	})
	defer func() { _ = h.closeContext(context.Background()) }()
	ch1, unsub1 := h.subscribe("$0")
	defer unsub1()
	ch2, unsub2 := h.subscribe("$0")
	defer unsub2()
	for i, ch := range []<-chan snapshotEvent{ch1, ch2} {
		select {
		case ev := <-ch:
			if ev.Snapshot.Text != "constant" {
				t.Fatalf("sub %d bad snapshot %+v", i, ev)
			}
		case <-time.After(time.Second):
			t.Fatalf("sub %d no initial snapshot", i)
		}
	}
	time.Sleep(150 * time.Millisecond)
	select {
	case ev := <-ch1:
		t.Fatalf("unexpected duplicate event: %+v", ev)
	default:
	}
	select {
	case ev := <-ch2:
		t.Fatalf("unexpected duplicate event: %+v", ev)
	default:
	}
	if calls.Load() < 2 {
		t.Fatalf("expected shared poll loop, calls=%d", calls.Load())
	}
}

func TestHubLatestWinsAndConcurrentSubscribers(t *testing.T) {
	var n atomic.Int64
	h := newHub(20*time.Millisecond, time.Second, func(ctx context.Context, id string) (Snapshot, error) {
		n.Add(1)
		return Snapshot{SessionID: id, Text: "x"}, nil
	})
	defer func() { _ = h.closeContext(context.Background()) }()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch, unsub := h.subscribe("$0")
			select {
			case <-ch:
			case <-time.After(time.Second):
				t.Error("no event")
			}
			unsub()
		}()
	}
	wg.Wait()
	// Concurrent subscribe/unsubscribe must settle into idle without polling.
	time.Sleep(120 * time.Millisecond)
	before := n.Load()
	time.Sleep(150 * time.Millisecond)
	if after := n.Load(); after != before {
		t.Fatalf("polling did not stop: %d -> %d", before, after)
	}
}

func TestHubUnavailableStopsPollErrors(t *testing.T) {
	var calls atomic.Int64
	h := newHub(20*time.Millisecond, time.Second, func(ctx context.Context, id string) (Snapshot, error) {
		calls.Add(1)
		return Snapshot{}, errForbidden
	})
	defer func() { _ = h.closeContext(context.Background()) }()
	ch, unsub := h.subscribe("$0")
	defer unsub()
	select {
	case ev := <-ch:
		if !ev.Unavailable {
			t.Fatalf("expected unavailable, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("no unavailable event")
	}
}
