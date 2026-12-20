package csidriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func (f *fakeBackend) ProbeVersion(context.Context) (string, error) {
	return f.EnsureVersion(context.Background(), "")
}

func TestCheckVolumeRejectsRenamedManagedSMBShare(t *testing.T) {
	opts := volumeOptions{
		RequestName: "claim", Protocol: protocolSMB, Endpoint: "q.example", Server: "q.example", RESTPort: "8000",
		FSPath: "/volumes/smb/claim", ResourceName: "claim", DirectoryMode: "0777",
		AllowedNetworks: []string{"10.0.0.0/8"}, QuotaEnabled: true, DeleteData: true,
		SMBRequireEncryption: true, SMBAccessBasedEnum: true, SMBTrustee: qumulo.Identity{Domain: "LOCAL", Name: "k8s-smb"},
		RequestedCapacity: 1 << 30,
	}
	description, err := managedDescription(opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/nfs/exports/":
			_ = json.NewEncoder(w).Encode([]qumulo.NFSExport{})
		case "/v2/smb/shares/":
			_ = json.NewEncoder(w).Encode([]qumulo.SMBShare{{
				ID: "share-1", ShareName: "renamed-by-operator", FSPath: opts.FSPath, Description: description,
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	err = (&qumuloBackend{conn: conn}).CheckVolume(context.Background(), &opts)
	if !errors.Is(err, errVolumeConflict) {
		t.Fatalf("renamed managed share was not rejected: %v", err)
	}
}

func TestPrepareVolumeDeletionConditionallyTombstonesResource(t *testing.T) {
	tests := []struct {
		name string
		h    volumeHandle
		path string
	}{
		{
			name: "nfs",
			h: volumeHandle{
				Protocol: protocolNFS, ResourceID: "export-1", ResourceName: "/k8s/claim",
				FSPath: "/volumes/nfs/claim", DirectoryID: "file-1", SpecFingerprint: testSpecFingerprint,
			},
			path: "/v2/nfs/exports/export-1",
		},
		{
			name: "smb",
			h: volumeHandle{
				Protocol: protocolSMB, ResourceID: "share-1", ResourceName: "claim",
				FSPath: "/volumes/smb/claim", DirectoryID: "file-1", SpecFingerprint: testSpecFingerprint,
			},
			path: "/v2/smb/shares/share-1",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			description := managedDescriptionForHandle(test.h)
			etag := `"v1"`
			patches := 0
			deletes := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != test.path {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.Method {
				case http.MethodGet:
					w.Header().Set("ETag", etag)
				case http.MethodPatch:
					if r.Header.Get("If-Match") != etag {
						t.Errorf("If-Match=%q, want %q", r.Header.Get("If-Match"), etag)
					}
					var patch struct {
						Description *string `json:"description"`
					}
					if err := json.NewDecoder(r.Body).Decode(&patch); err != nil || patch.Description == nil {
						t.Errorf("invalid deletion patch: %#v err=%v", patch, err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					description = *patch.Description
					patches++
					etag = `"v2"`
					w.Header().Set("ETag", etag)
				case http.MethodDelete:
					if r.Header.Get("If-Match") != etag {
						t.Errorf("delete If-Match=%q, want %q", r.Header.Get("If-Match"), etag)
					}
					if description != volumeDeletionDescription(test.h) {
						t.Errorf("resource was deleted without the exact per-handle tombstone: %q", description)
					}
					deletes++
					w.WriteHeader(http.StatusNoContent)
					return
				default:
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				if test.h.Protocol == protocolNFS {
					_ = json.NewEncoder(w).Encode(qumulo.NFSExport{
						ID: test.h.ResourceID, ExportPath: test.h.ResourceName, FSPath: test.h.FSPath, Description: description,
					})
				} else {
					_ = json.NewEncoder(w).Encode(qumulo.SMBShare{
						ID: test.h.ResourceID, ShareName: test.h.ResourceName, FSPath: test.h.FSPath, Description: description,
					})
				}
			}))
			t.Cleanup(srv.Close)
			conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
			if err != nil {
				t.Fatal(err)
			}
			backend := &qumuloBackend{conn: conn}
			if err := backend.PrepareVolumeDeletion(context.Background(), test.h); err != nil {
				t.Fatal(err)
			}
			if description != volumeDeletionDescription(test.h) || patches != 1 {
				t.Fatalf("description=%q patches=%d", description, patches)
			}
			if err := backend.PrepareVolumeDeletion(context.Background(), test.h); err != nil {
				t.Fatal(err)
			}
			if patches != 1 {
				t.Fatalf("idempotent retry patched resource %d times", patches)
			}
			if err := backend.DeleteVolumeResource(context.Background(), test.h, true); err != nil {
				t.Fatal(err)
			}
			if deletes != 1 {
				t.Fatalf("tombstoned resource received %d delete requests", deletes)
			}
		})
	}
}

func TestVolumeOperationsRefuseRepurposedProtocolResource(t *testing.T) {
	tests := []struct {
		name string
		h    volumeHandle
		path string
	}{
		{
			name: "nfs",
			h: volumeHandle{
				Protocol: protocolNFS, ResourceID: "export-1", ResourceName: "/k8s/claim",
				FSPath: "/volumes/nfs/claim", DirectoryID: "file-1", SpecFingerprint: testSpecFingerprint,
			},
			path: "/v2/nfs/exports/export-1",
		},
		{
			name: "smb",
			h: volumeHandle{
				Protocol: protocolSMB, ResourceID: "share-1", ResourceName: "claim",
				FSPath: "/volumes/smb/claim", DirectoryID: "file-1", SpecFingerprint: testSpecFingerprint,
			},
			path: "/v2/smb/shares/share-1",
		},
	}
	for _, test := range tests {
		for _, operation := range []string{"validate", "prepare", "delete"} {
			t.Run(test.name+"/"+operation, func(t *testing.T) {
				mutations := 0
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					if r.Method != http.MethodGet {
						mutations++
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
					if strings.HasPrefix(r.URL.Path, "/v1/files/") && strings.HasSuffix(r.URL.Path, "/info/attributes") {
						_ = json.NewEncoder(w).Encode(qumulo.FileAttributes{ID: test.h.DirectoryID, Path: test.h.FSPath})
						return
					}
					if r.URL.Path != test.path {
						http.NotFound(w, r)
						return
					}
					w.Header().Set("ETag", `"operator-v2"`)
					if test.h.Protocol == protocolNFS {
						_ = json.NewEncoder(w).Encode(qumulo.NFSExport{
							ID: test.h.ResourceID, ExportPath: test.h.ResourceName, FSPath: test.h.FSPath,
							Description: "repurposed by an operator",
						})
					} else {
						_ = json.NewEncoder(w).Encode(qumulo.SMBShare{
							ID: test.h.ResourceID, ShareName: test.h.ResourceName, FSPath: test.h.FSPath,
							Description: "repurposed by an operator",
						})
					}
				}))
				t.Cleanup(srv.Close)
				conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
				if err != nil {
					t.Fatal(err)
				}
				backend := &qumuloBackend{conn: conn}
				switch operation {
				case "validate":
					err = backend.ValidateVolume(context.Background(), test.h)
					if !errors.Is(err, errVolumeNotFound) {
						t.Fatalf("ValidateVolume error=%v, want volume not found", err)
					}
				case "prepare":
					err = backend.PrepareVolumeDeletion(context.Background(), test.h)
					if !errors.Is(err, errVolumeIdentityChanged) {
						t.Fatalf("PrepareVolumeDeletion error=%v, want identity changed", err)
					}
				case "delete":
					err = backend.DeleteVolumeResource(context.Background(), test.h, false)
					if !errors.Is(err, errVolumeIdentityChanged) {
						t.Fatalf("DeleteVolumeResource error=%v, want identity changed", err)
					}
				}
				if mutations != 0 {
					t.Fatalf("repurposed resource received %d mutation requests", mutations)
				}
			})
		}
	}
}

func TestCheckVolumeRejectsDeletionClaim(t *testing.T) {
	opts := volumeOptions{
		RequestName: "claim", Protocol: protocolNFS, Endpoint: "q.example", Server: "q.example", RESTPort: "8000",
		FSPath: "/volumes/nfs/claim", ResourceName: "claim", NFSExportPath: "/k8s/claim", DirectoryMode: "0777",
		AllowedNetworks: []string{"10.0.0.0/8"}, QuotaEnabled: true, DeleteData: true, NFSVersion: "4.1",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/nfs/exports/":
			_ = json.NewEncoder(w).Encode([]qumulo.NFSExport{{
				ID: "export-1", ExportPath: opts.NFSExportPath, FSPath: opts.FSPath,
				Description: volumeDeletionDescription(volumeHandle{Protocol: protocolNFS, ResourceID: "export-1", DirectoryID: "file-1", FSPath: opts.FSPath, SpecFingerprint: testSpecFingerprint}),
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	err = (&qumuloBackend{conn: conn}).CheckVolume(context.Background(), &opts)
	if !errors.Is(err, errVolumeConflict) {
		t.Fatalf("deletion claim did not block CreateVolume: %v", err)
	}
}

func TestCheckVolumeRejectsReplacementDirectory(t *testing.T) {
	opts := volumeOptions{RequestName: "claim", Protocol: protocolNFS, Endpoint: "q.example", Server: "q.example", RESTPort: "8000", FSPath: "/volumes/claim", ResourceName: "claim", NFSExportPath: "/k8s/claim", NFSVersion: "4.1"}
	bound := opts
	bound.OriginalDirectoryID = "original"
	description, err := managedDescription(bound)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v2/nfs/exports/":
			_ = json.NewEncoder(w).Encode([]qumulo.NFSExport{{ID: "1", ExportPath: opts.NFSExportPath, FSPath: opts.FSPath, Description: description}})
		case r.URL.Path == "/v2/smb/shares/":
			_ = json.NewEncoder(w).Encode([]qumulo.SMBShare{})
		case strings.HasSuffix(r.URL.Path, "/info/attributes"):
			_ = json.NewEncoder(w).Encode(qumulo.FileAttributes{ID: "replacement", Path: opts.FSPath})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&qumuloBackend{conn: conn}).CheckVolume(context.Background(), &opts); !errors.Is(err, errVolumeConflict) {
		t.Fatalf("replacement directory accepted: %v", err)
	}
}

func TestEnsureOwnedDirectoryRejectsExistingUnclaimedPath(t *testing.T) {
	var createCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/entries/") {
			createCalls++
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error_class":"fs_file_exists","description":"already exists"}`))
			return
		}
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/info/attributes") {
			_ = json.NewEncoder(w).Encode(qumulo.FileAttributes{ID: "parent", Type: "FS_FILE_TYPE_DIRECTORY"})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&qumuloBackend{conn: conn}).EnsureOwnedDirectory(context.Background(), "/volumes/claim", ""); !errors.Is(err, errVolumeConflict) {
		t.Fatalf("existing unclaimed directory accepted: %v", err)
	}
	if createCalls != 1 {
		t.Fatalf("expected exclusive create, got %d calls", createCalls)
	}
}

func TestDeletionRejectsUnusableETags(t *testing.T) {
	for _, proto := range []protocol{protocolNFS, protocolSMB} {
		for _, operation := range []string{"claim", "delete"} {
			for _, tag := range []string{"", "W/\"weak\""} {
				t.Run(string(proto)+"/"+operation+"/"+tag, func(t *testing.T) {
					h := volumeHandle{Protocol: proto, ResourceID: "1", ResourceName: "claim", FSPath: "/volumes/claim", DirectoryID: "dir", SpecFingerprint: testSpecFingerprint}
					mutations := 0
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Method != http.MethodGet {
							mutations++
							t.Errorf("unexpected mutation %s", r.Method)
							return
						}
						if tag != "" {
							w.Header().Set("ETag", tag)
						}
						if proto == protocolNFS {
							json.NewEncoder(w).Encode(qumulo.NFSExport{ID: h.ResourceID, ExportPath: h.ResourceName, FSPath: h.FSPath, Description: managedDescriptionForHandle(h)})
						} else {
							json.NewEncoder(w).Encode(qumulo.SMBShare{ID: h.ResourceID, ShareName: h.ResourceName, FSPath: h.FSPath, Description: managedDescriptionForHandle(h)})
						}
					}))
					defer srv.Close()
					conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
					if err != nil {
						t.Fatal(err)
					}
					b := &qumuloBackend{conn: conn}
					if operation == "claim" {
						err = b.PrepareVolumeDeletion(context.Background(), h)
					} else {
						err = b.DeleteVolumeResource(context.Background(), h, false)
					}
					if !errors.Is(err, qumulo.ErrConditionalWriteUnavailable) || mutations != 0 {
						t.Fatalf("error=%v mutations=%d", err, mutations)
					}
				})
			}
		}
	}
}

func TestPendingDirectoryCleanupAndIdentity(t *testing.T) {
	var id = "original"
	var deletes int
	var claimed bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v2/nfs/exports/":
			if claimed {
				json.NewEncoder(w).Encode([]qumulo.NFSExport{{FSPath: "/volumes/claim", ExportPath: "/unrelated"}})
			} else {
				json.NewEncoder(w).Encode([]qumulo.NFSExport{})
			}
		case r.URL.Path == "/v2/smb/shares/":
			json.NewEncoder(w).Encode([]qumulo.SMBShare{})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/.csi-restore-"):
			http.NotFound(w, r) // no private restore reservation
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/info/attributes"):
			json.NewEncoder(w).Encode(qumulo.FileAttributes{ID: id})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/files/original":
			deletes++
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	b := &qumuloBackend{conn: conn}
	opts := volumeOptions{Protocol: protocolNFS, RequestName: "claim", ResourceName: "claim", FSPath: "/volumes/claim", NFSExportPath: "/exports/claim"}
	if _, err := b.EnsurePendingDirectory(context.Background(), opts.FSPath, "original"); err != nil {
		t.Fatal(err)
	}
	id = "replacement"
	if _, err := b.EnsurePendingDirectory(context.Background(), opts.FSPath, "original"); !errors.Is(err, errVolumeConflict) {
		t.Fatalf("replacement accepted: %v", err)
	}
	claimed = true
	if removed, err := b.CleanupUnclaimedDirectory(context.Background(), opts, "original"); err == nil || removed || deletes != 0 {
		t.Fatalf("claimed directory cleanup: removed=%v err=%v deletes=%d", removed, err, deletes)
	}
	claimed = false
	if removed, err := b.CleanupUnclaimedDirectory(context.Background(), opts, "original"); err != nil || !removed || deletes != 1 {
		t.Fatalf("cleanup: removed=%v err=%v deletes=%d", removed, err, deletes)
	}
}

type lifecycleBackend struct{ *qumuloBackend }

func (b lifecycleBackend) EnsureVersion(context.Context, string) (string, error) {
	return "7.11.0", nil
}
func (b lifecycleBackend) SetDirectoryMode(_ context.Context, p, id, mode string) (*qumulo.FileAttributes, error) {
	return &qumulo.FileAttributes{ID: id, Path: p, Mode: mode}, nil
}
func (b lifecycleBackend) ValidateVolume(context.Context, volumeHandle) error { return nil }

func TestQumuloBackendProbeVersionIsFresh(t *testing.T) {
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
			_ = json.NewEncoder(w).Encode(qumulo.VersionInfo{RevisionID: "Qumulo Core 7.11.0"})
		default:
			_ = json.NewEncoder(w).Encode(qumulo.VersionInfo{RevisionID: "Qumulo Core 7.9.2.1"})
		}
	}))
	defer srv.Close()
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
	if err != nil {
		t.Fatal(err)
	}
	backend := &qumuloBackend{conn: conn}
	ctx := context.Background()
	v, err := backend.EnsureVersion(ctx, "")
	if err != nil || v != "Qumulo Core 7.9.2.1" {
		t.Fatalf("initial version=%q err=%v", v, err)
	}
	before := requests.Load()
	mode.Store(1)
	if _, err := backend.ProbeVersion(ctx); err == nil {
		t.Fatal("ProbeVersion returned the cached version while Core rejected the live request")
	}
	if requests.Load() != before+1 {
		t.Fatalf("ProbeVersion requests=%d, want %d", requests.Load(), before+1)
	}
	mode.Store(2)
	fresh, err := backend.ProbeVersion(ctx)
	if err != nil || fresh != "Qumulo Core 7.11.0" {
		t.Fatalf("fresh version=%q err=%v", fresh, err)
	}
}

func TestCreateClaimFailureRetryWithQumuloBackend(t *testing.T) {
	for _, proto := range []string{"nfs", "smb"} {
		for _, failDelete := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/deleteFails=%v", proto, failDelete), func(t *testing.T) {
				directoryID := ""
				creates := 0
				claims := 0
				deletes := 0
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/v2/nfs/exports/":
						json.NewEncoder(w).Encode([]qumulo.NFSExport{})
					case r.Method == http.MethodGet && r.URL.Path == "/v2/smb/shares/":
						json.NewEncoder(w).Encode([]qumulo.SMBShare{})
					case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v2/nfs/exports/"):
						http.NotFound(w, r)
					case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v2/smb/shares/"):
						http.NotFound(w, r)
					case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/.csi-restore-"):
						http.NotFound(w, r) // no private restore reservation
					case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/info/attributes"):
						if strings.Contains(r.URL.Path, "/claim-") {
							if directoryID == "" {
								http.NotFound(w, r)
								return
							}
							json.NewEncoder(w).Encode(qumulo.FileAttributes{ID: directoryID, Type: "FS_FILE_TYPE_DIRECTORY"})
							return
						}
						json.NewEncoder(w).Encode(qumulo.FileAttributes{ID: "parent", Type: "FS_FILE_TYPE_DIRECTORY"})
					case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/entries/"):
						if directoryID != "" {
							w.WriteHeader(http.StatusConflict)
							return
						}
						creates++
						directoryID = fmt.Sprintf("dir-%d", creates)
						json.NewEncoder(w).Encode(qumulo.FileAttributes{ID: directoryID})
					case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/files/dir-"):
						deletes++
						if failDelete {
							http.Error(w, "busy", http.StatusInternalServerError)
							return
						}
						directoryID = ""
					case r.Method == http.MethodPost && (r.URL.Path == "/v2/nfs/exports/" || r.URL.Path == "/v2/smb/shares/"):
						claims++
						if claims == 1 {
							http.Error(w, "transient", http.StatusInternalServerError)
							return
						}
						if proto == "nfs" {
							var req qumulo.NFSExportRequest
							json.NewDecoder(r.Body).Decode(&req)
							json.NewEncoder(w).Encode(qumulo.NFSExport{ID: "export", ExportPath: req.ExportPath, FSPath: req.FSPath})
						} else {
							var req qumulo.SMBShareRequest
							json.NewDecoder(r.Body).Decode(&req)
							json.NewEncoder(w).Encode(qumulo.SMBShare{ID: "share", ShareName: req.ShareName, FSPath: req.FSPath})
						}
					default:
						t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()
				conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: "test"}})
				if err != nil {
					t.Fatal(err)
				}
				cfg := Config{Name: DefaultDriverName, Mode: "controller", Endpoint: "q.example", DataServer: "q.example", RESTPort: "8000", BasePath: "/volumes", HandleKey: testHandleKey}
				d := New(cfg, nil)
				d.connector = storageBackendConnector{backend: lifecycleBackend{&qumuloBackend{conn: conn}}}
				params := map[string]string{"protocol": proto, "allowedNetworks": "10.0.0.0/8", "quotaEnabled": "false"}
				if proto == "smb" {
					params["smbTrusteeAuthID"] = "42"
				}
				req := &csi.CreateVolumeRequest{Name: "claim", Parameters: params, VolumeCapabilities: []*csi.VolumeCapability{mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)}}
				if _, err := d.CreateVolume(context.Background(), req); err == nil {
					t.Fatal("expected failed claim")
				}
				if deletes != 1 {
					t.Fatalf("deletes=%d", deletes)
				}
				if _, err := d.CreateVolume(context.Background(), req); err != nil {
					t.Fatalf("retry: %v", err)
				}
				want := 2
				if failDelete {
					want = 1
				}
				if creates != want || claims != 2 {
					t.Fatalf("creates=%d claims=%d", creates, claims)
				}
			})
		}
	}
}
