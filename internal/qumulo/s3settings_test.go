package qumulo

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeVersionBypassesCacheAndSeesFailures(t *testing.T) {
	var mode atomic.Int32 // 0 = old healthy, 1 = auth failure, 2 = new healthy
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/version" {
			http.NotFound(w, r)
			return
		}
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 1:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error_class":"auth_not_authorized_error","description":"core offline"}`))
		case 2:
			_ = json.NewEncoder(w).Encode(VersionInfo{RevisionID: "Qumulo Core 7.11.0"})
		default:
			_ = json.NewEncoder(w).Encode(VersionInfo{RevisionID: "Qumulo Core 7.9.2.1"})
		}
	}))
	defer srv.Close()
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cached, err := conn.EnsureVersion(ctx, "")
	if err != nil || cached != "Qumulo Core 7.9.2.1" {
		t.Fatalf("initial EnsureVersion=%q err=%v", cached, err)
	}
	before := requests.Load()
	mode.Store(1)
	stale, err := conn.EnsureVersion(ctx, "")
	if err != nil || stale != cached {
		t.Fatalf("cached EnsureVersion=%q err=%v", stale, err)
	}
	if requests.Load() != before {
		t.Fatal("cached EnsureVersion unexpectedly reached Core")
	}
	if _, err := conn.ProbeVersion(ctx); err == nil {
		t.Fatal("ProbeVersion returned the stale cached value while Core was failing")
	}
	if requests.Load() != before+1 {
		t.Fatalf("ProbeVersion requests=%d, want %d", requests.Load(), before+1)
	}
	mode.Store(2)
	fresh, err := conn.ProbeVersion(ctx)
	if err != nil || fresh != "Qumulo Core 7.11.0" {
		t.Fatalf("fresh ProbeVersion=%q err=%v", fresh, err)
	}
	mode.Store(0)
	if got, err := conn.ProbeVersion(ctx); err != nil || got != "Qumulo Core 7.9.2.1" {
		t.Fatalf("live version reverted=%q err=%v", got, err)
	}
}

func TestProbeVersionRejectsEmptyRevision(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(VersionInfo{})
	}))
	defer srv.Close()
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ProbeVersion(context.Background()); err == nil {
		t.Fatal("empty revision accepted as a healthy Core")
	}
}

func TestProbeVersionIsBounded(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(VersionInfo{RevisionID: "Qumulo Core 7.9.2"})
		}
	}))
	defer srv.Close()
	defer close(release)
	conn, err := NewConnection(DialConfig{Endpoint: srv.URL, Credentials: Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := conn.ProbeVersion(ctx); err == nil {
		t.Fatal("stalled Core probe reported healthy")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ProbeVersion was not bounded by its context: %v", elapsed)
	}
}
