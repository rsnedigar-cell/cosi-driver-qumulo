package csidriver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReflectionRequiresDebugFlag(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		d := New(Config{Mode: "controller", DebugReflection: enabled}, nil)
		s := newGRPCServer(d)
		_, found := s.GetServiceInfo()["grpc.reflection.v1.ServerReflection"]
		s.Stop()
		if found != enabled {
			t.Fatalf("debug=%t reflection registered=%t", enabled, found)
		}
	}
}

func TestListenRejectsUnsafeNodeSocketDirectoryBeforeServing(t *testing.T) {
	root := secureTempDir(t)
	if err := os.Chmod(root, 0o770); err != nil {
		t.Fatal(err)
	}
	d := New(Config{Name: DefaultDriverName, Mode: "node", NodeID: "node", Address: "unix://" + filepath.Join(root, "csi.sock"), Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000", BasePath: "/volumes", KubeletRoot: "/var/lib/kubelet", StateDir: filepath.Join(root, "state"), HandleKey: testHandleKey}, nil)
	if err := ListenAndServe(context.Background(), d); err == nil {
		t.Fatal("unsafe socket directory accepted")
	}
	if _, err := os.Lstat(filepath.Join(root, "csi.sock")); !os.IsNotExist(err) {
		t.Fatalf("server created socket: %v", err)
	}
}

func TestControllerServesInWritableSocketDirectory(t *testing.T) {
	for _, mode := range []os.FileMode{0o777, 0o777 | os.ModeSetgid} {
		t.Run(mode.String(), func(t *testing.T) {
			root := secureTempDir(t)
			if err := os.Chmod(root, mode); err != nil {
				t.Fatal(err)
			}
			socket := filepath.Join(root, "csi.sock")
			d := New(Config{Name: DefaultDriverName, Mode: "controller", Address: "unix://" + socket, Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000", BasePath: "/volumes", HandleKey: testHandleKey}, nil)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- ListenAndServe(ctx, d) }()
			deadline := time.After(3 * time.Second)
			for {
				if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
					break
				}
				select {
				case err := <-done:
					cancel()
					t.Fatalf("server exited: %v", err)
				case <-deadline:
					cancel()
					t.Fatal("server did not start")
				case <-time.After(time.Millisecond):
				}
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNodeStartsWithTmpfsStateDirectory(t *testing.T) {
	root := secureTempDir(t)
	state := filepath.Join(root, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "csi.sock")
	d := New(Config{Name: DefaultDriverName, Mode: "node", NodeID: "node", Address: "unix://" + socket, Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000", KubeletRoot: "/var/lib/kubelet", StateDir: state, HandleKey: testHandleKey}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ListenAndServe(ctx, d) }()
	deadline := time.After(3 * time.Second)
	for {
		if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		select {
		case err := <-done:
			cancel()
			t.Fatalf("node exited: %v", err)
		case <-deadline:
			cancel()
			t.Fatal("node did not start")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(state); err != nil || info.Mode()&(os.ModePerm|os.ModeSticky) != 0o700 {
		t.Fatalf("state mode: %v %v", info, err)
	}
}

func probeRequest(handler http.Handler) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	return rec
}

func TestReadyzHealthyAndUnhealthy(t *testing.T) {
	var checkErr error
	probe := newReadinessProbe(func(context.Context) error { return checkErr })
	probe.ttl = 0 // always run the check in this test

	rec := probeRequest(probe)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("healthy: code=%d body=%q", rec.Code, rec.Body.String())
	}

	checkErr = errors.New("Qumulo Core is unreachable")
	rec = probeRequest(probe)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "unreachable") {
		t.Fatalf("unhealthy: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestReadyzCachesChecksForTTL(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	checks := 0
	var checkErr error
	probe := newReadinessProbe(func(context.Context) error {
		checks++
		return checkErr
	})
	probe.now = func() time.Time { return now }

	code := func() int { return probeRequest(probe).Code }

	if code() != http.StatusOK || checks != 1 {
		t.Fatalf("first check: code=%d checks=%d", code(), checks)
	}
	if code() != http.StatusOK || checks != 1 {
		t.Fatalf("cached check: code=%d checks=%d", code(), checks)
	}
	now = now.Add(readyzCacheTTL - time.Millisecond)
	if code() != http.StatusOK || checks != 1 {
		t.Fatalf("within TTL: code=%d checks=%d", code(), checks)
	}

	checkErr = errors.New("core unavailable")
	now = now.Add(2 * time.Millisecond)
	if code() != http.StatusServiceUnavailable || checks != 2 {
		t.Fatalf("expired failure: code=%d checks=%d", code(), checks)
	}
	if code() != http.StatusServiceUnavailable || checks != 2 {
		t.Fatalf("cached failure: code=%d checks=%d", code(), checks)
	}

	checkErr = nil
	now = now.Add(readyzCacheTTL)
	if code() != http.StatusOK || checks != 3 {
		t.Fatalf("recovered: code=%d checks=%d", code(), checks)
	}
}

func TestReadyzShuttingDown(t *testing.T) {
	checks := 0
	probe := newReadinessProbe(func(context.Context) error { checks++; return nil })
	probe.shutdown()

	rec := probeRequest(probe)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "shutting down") {
		t.Fatalf("shutdown: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if checks != 0 {
		t.Fatalf("health check ran while shutting down (%d times)", checks)
	}
}

func TestReadyzShutdownDoesNotWaitForInFlightCheck(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	probe := newReadinessProbe(func(context.Context) error {
		close(started)
		<-release
		return nil
	})
	code := make(chan int, 1)
	go func() { code <- probeRequest(probe).Code }()
	<-started
	probe.shutdown() // must not block on the running check
	close(release)
	if got := <-code; got != http.StatusServiceUnavailable {
		t.Fatalf("in-flight check during shutdown: code=%d", got)
	}
}

func TestReadyzWithoutChecker(t *testing.T) {
	probe := newReadinessProbe(nil)
	if rec := probeRequest(probe); rec.Code != http.StatusOK {
		t.Fatalf("no checker: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

type readinessProbeBackend struct {
	*fakeBackend
	mu      sync.Mutex
	version string
	err     error
}

func (b *readinessProbeBackend) ProbeVersion(context.Context) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return "", b.err
	}
	return b.version, nil
}

func (b *readinessProbeBackend) setVersion(version string, err error) {
	b.mu.Lock()
	b.version, b.err = version, err
	b.mu.Unlock()
}

func TestReadyzUsesFreshCoreProbeAfterCacheTTL(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	backend := &readinessProbeBackend{version: "Qumulo Core 7.9.2.1"}
	d := New(Config{
		Name: DefaultDriverName, Version: "test", Mode: "controller",
		Address: "unix:///tmp/csi.sock", Endpoint: "q.example", DataServer: "q.example",
		RESTPort: "8000", HandleKey: testHandleKey,
	}, nil)
	d.connector = storageBackendConnector{backend: backend}
	probe := newReadinessProbe(d.readinessCheck)
	probe.now = func() time.Time { return now }

	rec := probeRequest(probe)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("core up: code=%d body=%q", rec.Code, rec.Body.String())
	}

	backend.setVersion("", errors.New("Qumulo Core is offline"))
	now = now.Add(readyzCacheTTL - time.Millisecond)
	rec = probeRequest(probe)
	if rec.Code != http.StatusOK {
		t.Fatalf("within TTL: code=%d body=%q", rec.Code, rec.Body.String())
	}
	now = now.Add(2 * time.Millisecond)
	rec = probeRequest(probe)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "offline") {
		t.Fatalf("expired failure: code=%d body=%q", rec.Code, rec.Body.String())
	}

	backend.setVersion("Qumulo Core 7.11.0", nil)
	now = now.Add(readyzCacheTTL)
	rec = probeRequest(probe)
	if rec.Code != http.StatusOK {
		t.Fatalf("recovered: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestReadyzFailsWhenFreshVersionIsBelowFloor(t *testing.T) {
	backend := &readinessProbeBackend{version: "Qumulo Core 5.3.3"}
	d := New(Config{
		Name: DefaultDriverName, Version: "test", Mode: "controller",
		Address: "unix:///tmp/csi.sock", Endpoint: "q.example", DataServer: "q.example",
		RESTPort: "8000", HandleKey: testHandleKey, VersionFloor: "7.2.0",
	}, nil)
	d.connector = storageBackendConnector{backend: backend}
	probe := newReadinessProbe(d.readinessCheck)
	rec := probeRequest(probe)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("below floor: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestHTTPMuxServesHealthzAndReadyz(t *testing.T) {
	d := New(Config{Mode: "controller"}, nil)
	probe := newReadinessProbe(nil)
	mux := newHTTPMux(d, probe)
	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: code=%d body=%q", path, rec.Code, rec.Body.String())
		}
	}
	probe.shutdown()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz during shutdown: code=%d body=%q", rec.Code, rec.Body.String())
	}
}
