package csidriver

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// testTrustedArraysJSON is the registry document the chart mounts from its
// ConfigMap: one array per entry, REST ports as strings, no credentials.
const testTrustedArraysJSON = `[
  {"arrayID":"array-a","endpoint":"https://array-a.example.com","dataServers":["data-a1.example.com","data-a2.example.com"],"tenants":["team-a"]},
  {"arrayID":"array-b","endpoint":"https://array-b.example.com","restPort":"9443","dataServers":["192.0.2.20"],"tenants":["*"]}
]`

// multiArrayConfig configures one pod through the environment the chart
// renders. The process endpoint is always the first array: the chart passes
// --endpoint unconditionally.
func multiArrayConfig(t *testing.T, mode, registry string) Config {
	t.Helper()
	state := secureTempDir(t)
	file := filepath.Join(state, "trusted-arrays.json")
	if err := os.WriteFile(file, []byte(registry), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QUMULO_CSI_MODE", mode)
	t.Setenv("QUMULO_ENDPOINT", "https://array-a.example.com")
	t.Setenv("QUMULO_CSI_ENABLE_MULTI_ARRAY", "true")
	t.Setenv("QUMULO_CSI_TRUSTED_ARRAYS_FILE", file)
	t.Setenv("QUMULO_CSI_STATE_DIR", state)
	t.Setenv("KUBELET_ROOT_DIR", state)
	t.Setenv("CSI_ENDPOINT", "unix://"+filepath.Join(state, "csi.sock"))
	t.Setenv("NODE_ID", "node-a")
	cfg := ConfigFromEnv("test")
	cfg.HandleKey = testHandleKey
	return cfg
}

func multiArrayDriver(t *testing.T, mode string) *Driver {
	t.Helper()
	cfg := multiArrayConfig(t, mode, testTrustedArraysJSON)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("%s config from the trusted array file: %v", mode, err)
	}
	d, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatalf("%s driver: %v", mode, err)
	}
	return d
}

func TestAuthorizeNodeArray(t *testing.T) {
	cfg := multiArrayConfig(t, "node", testTrustedArraysJSON)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	arrayA := volumeHandle{ArrayID: "array-a", TenantID: "team-a", Endpoint: "https://array-a.example.com", RESTPort: "8000", Server: "data-a1.example.com"}
	arrayB := volumeHandle{ArrayID: "array-b", TenantID: "team-b", Endpoint: "https://array-b.example.com", RESTPort: "9443", Server: "192.0.2.20"}
	for _, tc := range []struct {
		name    string
		base    volumeHandle
		change  func(*volumeHandle)
		wantErr string
	}{
		{name: "registered array and tenant", base: arrayA},
		{name: "second data server", base: arrayA, change: func(h *volumeHandle) { h.Server = "data-a2.example.com" }},
		{name: "host names are case-insensitive", base: arrayA, change: func(h *volumeHandle) {
			h.Endpoint, h.Server = "https://ARRAY-A.example.com", "DATA-A1.example.com"
		}},
		{name: "second array through a wildcard tenant", base: arrayB},

		{name: "volume from before multi-array mode", base: arrayA, change: func(h *volumeHandle) { h.ArrayID, h.TenantID = "", "" }, wantErr: "array or tenant is not authorized"},
		{name: "unregistered array", base: arrayA, change: func(h *volumeHandle) { h.ArrayID = "array-c" }, wantErr: "array or tenant is not authorized"},
		{name: "array ID differs only in case", base: arrayA, change: func(h *volumeHandle) { h.ArrayID = "ARRAY-A" }, wantErr: "array or tenant is not authorized"},
		{name: "tenant is not authorized for the array", base: arrayA, change: func(h *volumeHandle) { h.TenantID = "team-b" }, wantErr: "array or tenant is not authorized"},
		{name: "tenant missing", base: arrayA, change: func(h *volumeHandle) { h.TenantID = "" }, wantErr: "array or tenant is not authorized"},
		{name: "tenant missing under a wildcard", base: arrayB, change: func(h *volumeHandle) { h.TenantID = "" }, wantErr: "array or tenant is not authorized"},
		{name: "endpoint of another registered array", base: arrayA, change: func(h *volumeHandle) { h.Endpoint = arrayB.Endpoint }, wantErr: "endpoint or REST port does not match"},
		{name: "unregistered endpoint", base: arrayA, change: func(h *volumeHandle) { h.Endpoint = "https://evil.example.com" }, wantErr: "endpoint or REST port does not match"},
		{name: "wrong REST port", base: arrayB, change: func(h *volumeHandle) { h.RESTPort = "8000" }, wantErr: "endpoint or REST port does not match"},
		{name: "data server of another registered array", base: arrayA, change: func(h *volumeHandle) { h.Server = arrayB.Server }, wantErr: "data server is not authorized"},
		{name: "unregistered data server", base: arrayA, change: func(h *volumeHandle) { h.Server = "evil.example.com" }, wantErr: "data server is not authorized"},
		{name: "data server missing", base: arrayA, change: func(h *volumeHandle) { h.Server = "" }, wantErr: "data server is not authorized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.base
			if tc.change != nil {
				tc.change(&h)
			}
			err := cfg.authorizeNodeArray(h)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("authorizeNodeArray rejected a trusted volume: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("authorizeNodeArray error = %v, want %q", err, tc.wantErr)
			}
		})
	}

	// The policy applies only in multi-array mode; single-array handles carry
	// no array identity and are bound to the process endpoint instead.
	if err := (Config{}).authorizeNodeArray(volumeHandle{}); err != nil {
		t.Fatalf("single-array mode applied the array registry: %v", err)
	}
}

// Every registered array has to work, not only the one named by --endpoint.
// Volumes on the others must not become unpublishable or undeletable.
func TestMultiArrayVolumeLifecycleOnEveryTrustedArray(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, tenant, wantArray, wantPort, wantMount string
	}{
		{name: "array named by the process endpoint", endpoint: "https://array-a.example.com", tenant: "team-a", wantArray: "array-a", wantPort: "8000", wantMount: "data-a1.example.com:/"},
		{name: "second registered array", endpoint: "https://array-b.example.com", tenant: "team-b", wantArray: "array-b", wantPort: "9443", wantMount: "192.0.2.20:/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			controller := multiArrayDriver(t, "controller")
			backend := &fakeBackend{attrs: &qumulo.FileAttributes{ID: "dir-1", Path: "/k8s-volumes/nfs/vol"}}
			controller.connector = fakeConnector{backend: backend}
			resp, err := controller.CreateVolume(ctx, &csi.CreateVolumeRequest{
				Name:               "pvc-1",
				CapacityRange:      &csi.CapacityRange{RequiredBytes: 1 << 30},
				VolumeCapabilities: []*csi.VolumeCapability{mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)},
				Parameters: map[string]string{
					"protocol": "nfs", "allowedNetworks": "192.0.2.0/24", "endpoint": tc.endpoint,
					"csi.storage.k8s.io/pvc/namespace": tc.tenant,
				},
			})
			if err != nil {
				t.Fatalf("CreateVolume: %v", err)
			}
			volumeID := resp.GetVolume().GetVolumeId()

			node := multiArrayDriver(t, "node")
			mounter := &fakeMounter{}
			node.mounter = mounter
			if _, err := node.NodePublishVolume(ctx, publishRequest(node, volumeID)); err != nil {
				t.Fatalf("NodePublishVolume: %v", err)
			}
			if !strings.HasPrefix(mounter.mountSource, tc.wantMount) {
				t.Fatalf("mounted %q, want prefix %q", mounter.mountSource, tc.wantMount)
			}
			h, err := decodeVolumeHandle(volumeID, controller.cfg)
			if err != nil {
				t.Fatalf("controller cannot decode its own volume: %v", err)
			}
			if h.ArrayID != tc.wantArray || h.TenantID != tc.tenant || h.RESTPort != tc.wantPort || !sameEndpoint(h.Endpoint, tc.endpoint) {
				t.Fatalf("volume lost its array identity: %+v", h)
			}
			if _, err := controller.ControllerExpandVolume(ctx, &csi.ControllerExpandVolumeRequest{
				VolumeId: volumeID, CapacityRange: &csi.CapacityRange{RequiredBytes: 2 << 30},
			}); err != nil {
				t.Fatalf("ControllerExpandVolume: %v", err)
			}
			if _, err := controller.DeleteVolume(ctx, &csi.DeleteVolumeRequest{VolumeId: volumeID}); err != nil {
				t.Fatalf("DeleteVolume: %v", err)
			}
			if backend.treeDelete != h.DirectoryID {
				t.Fatalf("tree delete = %q, want %q", backend.treeDelete, h.DirectoryID)
			}
		})
	}
}

// A valid signature is not enough: the handle has to match one registry entry
// as a whole before a node mounts anything.
func TestMultiArrayNodeRejectsSignedHandleOutsideRegistry(t *testing.T) {
	base := volumeHandle{
		Protocol: protocolNFS, Endpoint: "https://array-b.example.com", RESTPort: "9443", Server: "192.0.2.20",
		FSPath: "/vol/nfs/a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
		SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1", ArrayID: "array-b", TenantID: "team-b",
	}
	for name, change := range map[string]func(*volumeHandle){
		"single-array volume":             func(h *volumeHandle) { h.ArrayID, h.TenantID = "", "" },
		"unregistered array":              func(h *volumeHandle) { h.ArrayID = "array-c" },
		"other array's identity":          func(h *volumeHandle) { h.ArrayID, h.TenantID = "array-a", "team-a" },
		"process endpoint, other array":   func(h *volumeHandle) { h.Endpoint, h.RESTPort = "https://array-a.example.com", "8000" },
		"unregistered endpoint":           func(h *volumeHandle) { h.Endpoint = "https://evil.example.com" },
		"other array's data server":       func(h *volumeHandle) { h.Server = "data-a1.example.com" },
		"unregistered data server":        func(h *volumeHandle) { h.Server = "evil.example.com" },
		"unregistered REST port":          func(h *volumeHandle) { h.RESTPort = "8000" },
		"tenant outside the array's list": func(h *volumeHandle) { *h = arrayAHandle(*h); h.TenantID = "team-b" },
	} {
		t.Run(name, func(t *testing.T) {
			h := base
			change(&h)
			volumeID, err := h.encode(testHandleKey)
			if err != nil {
				t.Fatal(err)
			}
			node := multiArrayDriver(t, "node")
			mounter := &fakeMounter{}
			node.mounter = mounter
			if _, err := node.NodePublishVolume(context.Background(), publishRequest(node, volumeID)); status.Code(err) != codes.InvalidArgument {
				t.Fatalf("NodePublishVolume code=%s err=%v, want InvalidArgument", status.Code(err), err)
			}
			if mounter.mountSource != "" {
				t.Fatalf("untrusted volume was mounted: %q", mounter.mountSource)
			}
		})
	}
}

func arrayAHandle(h volumeHandle) volumeHandle {
	h.ArrayID, h.TenantID = "array-a", "team-a"
	h.Endpoint, h.RESTPort, h.Server = "https://array-a.example.com", "8000", "data-a1.example.com"
	return h
}

// The opt-out from handle verification would let an unsigned volume context
// choose the array, so the two settings are mutually exclusive in every mode.
func TestConfigValidateRejectsMultiArrayWithUnverifiedNodeHandles(t *testing.T) {
	for _, mode := range []string{"controller", "node", "all"} {
		t.Run(mode, func(t *testing.T) {
			cfg := multiArrayConfig(t, mode, testTrustedArraysJSON)
			allowed := cfg
			if err := allowed.Validate(); err != nil {
				t.Fatalf("multi-array configuration with verified handles was rejected: %v", err)
			}
			cfg.AllowUnverifiedNodeHandles = true
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "QUMULO_CSI_ENABLE_MULTI_ARRAY cannot be combined with QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES") {
				t.Fatalf("Validate error = %v, want the forbidden combination rejected", err)
			}
		})
	}
	// The same rejection has to hold when both arrive through the environment.
	t.Run("environment", func(t *testing.T) {
		t.Setenv("QUMULO_CSI_ALLOW_UNVERIFIED_NODE_HANDLES", "true")
		cfg := multiArrayConfig(t, "node", testTrustedArraysJSON)
		if !cfg.AllowUnverifiedNodeHandles {
			t.Fatal("environment did not enable unverified node handles")
		}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
			t.Fatalf("Validate error = %v, want the forbidden combination rejected", err)
		}
	})
}

func TestConfigValidateMultiArrayRegistry(t *testing.T) {
	const oneArray = `[{"arrayID":"array-a","endpoint":"array-a.example.com","dataServers":["data-a.example.com"],"tenants":["*"]}]`
	for _, tc := range []struct {
		name     string
		registry string
		change   func(*Config)
		want     string
	}{
		{name: "missing registry", registry: oneArray, change: func(c *Config) { c.TrustedArrays = nil }, want: "requires a non-empty trusted array registry"},
		{name: "empty registry document", registry: `[]`, want: "trusted array registry is empty"},
		{name: "malformed registry document", registry: `{"arrayID":`, want: "decode trusted array registry"},
		{name: "unknown registry field", registry: `[{"arrayID":"array-a","username":"unused"}]`, want: "unknown field"},
		{name: "registry without the opt-in", registry: oneArray, change: func(c *Config) { c.MultiArrayEnabled = false }, want: "requires QUMULO_CSI_ENABLE_MULTI_ARRAY=true"},
		{name: "array without data servers", registry: `[{"arrayID":"array-a","endpoint":"array-a.example.com","dataServers":[],"tenants":["*"]}]`, want: "must name at least one data server"},
		{name: "array without tenants", registry: `[{"arrayID":"array-a","endpoint":"array-a.example.com","dataServers":["data-a.example.com"],"tenants":[]}]`, want: "must authorize at least one tenant"},
		{name: "floating IPs", registry: oneArray, change: func(c *Config) { c.FloatingIPs = []string{"192.0.2.10"} }, want: "requires single-array mode"},
		{name: "snapshots with a wildcard tenant", registry: oneArray, change: func(c *Config) { c.SnapshotsEnabled = true }, want: "require explicit tenant namespaces"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []string{"controller", "node"} {
				cfg := multiArrayConfig(t, mode, tc.registry)
				if tc.change != nil {
					tc.change(&cfg)
				}
				if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("%s Validate error = %v, want %q", mode, err, tc.want)
				}
			}
		})
	}
	t.Run("unreadable registry file", func(t *testing.T) {
		cfg := multiArrayConfig(t, "node", oneArray)
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("QUMULO_CSI_TRUSTED_ARRAYS_FILE", filepath.Join(t.TempDir(), "absent.json"))
		cfg = ConfigFromEnv("test")
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "read QUMULO_CSI_TRUSTED_ARRAYS_FILE") {
			t.Fatalf("Validate error = %v, want the unreadable file reported", err)
		}
	})
}
