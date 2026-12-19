package qumulo

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyedMutexSerializesPerKey(t *testing.T) {
	k := NewKeyedMutex()
	var inside, maxInside atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := k.Lock(context.Background(), "same")
			if err != nil {
				t.Error(err)
				return
			}
			n := inside.Add(1)
			for {
				m := maxInside.Load()
				if n <= m || maxInside.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(time.Millisecond)
			inside.Add(-1)
			unlock()
		}()
	}
	wg.Wait()
	if maxInside.Load() != 1 {
		t.Fatalf("critical section overlapped: %d", maxInside.Load())
	}
	if k.size() != 0 {
		t.Fatalf("idle keys leaked: %d", k.size())
	}
}

func TestKeyedMutexIndependentKeysAndCancellation(t *testing.T) {
	k := NewKeyedMutex()
	unlockA, err := k.Lock(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	unlockB, err := k.Lock(context.Background(), "b")
	if err != nil {
		t.Fatalf("independent key blocked: %v", err)
	}
	unlockB()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := k.Lock(ctx, "a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("held key must honor ctx: %v", err)
	}
	unlockA()
	unlockA() // idempotent
	if k.size() != 0 {
		t.Fatalf("keys leaked after cancellation: %d", k.size())
	}
	unlock, err := k.Lock(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

func TestClusterKeyAndLockPathCanonicalization(t *testing.T) {
	a, err := NewConnection(DialConfig{Endpoint: "https://Q.Example.:8000", Credentials: Credentials{Token: "x"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewConnection(DialConfig{Endpoint: "q.example", RESTPort: "8000", Credentials: Credentials{Token: "y"}})
	if err != nil {
		t.Fatal(err)
	}
	if a.ClusterKey() != b.ClusterKey() || a.ClusterKey() != "q.example:8000" {
		t.Fatalf("cluster keys differ: %q vs %q", a.ClusterKey(), b.ClusterKey())
	}
	for in, want := range map[string]string{"": "/", "x/y/": "/x/y", "/x//y/../z": "/x/z"} {
		if got := canonicalLockPath(in); got != want {
			t.Fatalf("canonicalLockPath(%q)=%q want %q", in, got, want)
		}
	}
}
