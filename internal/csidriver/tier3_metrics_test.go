package csidriver

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestNodeAndAllModesServeMetricsAndHealthz(t *testing.T) {
	for _, mode := range []string{"node", "all"} {
		t.Run(mode, func(t *testing.T) {
			root := secureTempDir(t)
			addr := freeLoopbackAddr(t)
			state := filepath.Join(root, "state")
			cfg := Config{
				Name: DefaultDriverName, Version: "test", Mode: mode, NodeID: "node-a",
				Address:  "unix://" + filepath.Join(root, "csi.sock"),
				Endpoint: "q.example", DataServer: "q-data.example", RESTPort: "8000",
				KubeletRoot: root, StateDir: state, BasePath: "/k8s",
				HandleKey: testHandleKey, MetricsAddress: addr,
			}
			d := New(cfg, nil)
			mux := newHTTPMux(d, newReadinessProbe(nil))
			for _, path := range []string{"/healthz", "/metrics", "/readyz"} {
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
				if rec.Code != http.StatusOK {
					t.Fatalf("%s code=%d", path, rec.Code)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- ListenAndServe(ctx, d) }()
			client := &http.Client{Timeout: 500 * time.Millisecond}
			base := "http://" + addr
			deadline := time.Now().Add(3 * time.Second)
			var lastErr error
			for {
				resp, err := client.Get(base + "/healthz")
				if err == nil {
					body, _ := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == "ok" {
						break
					}
					lastErr = fmt.Errorf("healthz status=%d body=%q", resp.StatusCode, body)
				} else {
					lastErr = err
				}
				if time.Now().After(deadline) {
					cancel()
					<-done
					t.Fatalf("metrics listener did not become ready: %v", lastErr)
				}
				time.Sleep(10 * time.Millisecond)
			}
			d.metrics.operations.WithLabelValues("test", "OK").Inc()
			resp, err := client.Get(base + "/metrics")
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "qumulo_csi_operations_total") {
				t.Fatalf("metrics status=%d body=%s", resp.StatusCode, body)
			}
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("ListenAndServe returned %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("ListenAndServe did not stop")
			}
			// The listener is closed with the server.
			conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				t.Fatal("metrics listener still open after shutdown")
			}
		})
	}
}

func TestNodeMetricsAddressEnvDefaultDisabled(t *testing.T) {
	t.Setenv("QUMULO_CSI_MODE", "node")
	t.Setenv("QUMULO_ENDPOINT", "q.example")
	t.Setenv("NODE_ID", "node-a")
	t.Setenv("QUMULO_CSI_METRICS_ADDRESS", "")
	cfg := ConfigFromEnv("test")
	if cfg.MetricsAddress != "" {
		t.Fatalf("metrics address default = %q, want disabled", cfg.MetricsAddress)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("node default config Validate: %v", err)
	}
	t.Setenv("QUMULO_CSI_METRICS_ADDRESS", "127.0.0.1:19092")
	cfg = ConfigFromEnv("test")
	if cfg.MetricsAddress != "127.0.0.1:19092" {
		t.Fatalf("node metrics address env = %q", cfg.MetricsAddress)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("node metrics config Validate: %v", err)
	}
	if cfg.MetricsAddress != "127.0.0.1:19092" {
		t.Fatalf("Validate cleared node metrics address: %q", cfg.MetricsAddress)
	}
}
