//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// TestLiveSnapshots qualifies the same CSI controller restore used in production.
// It creates exports and deletes its uniquely named volumes and snapshot.
func TestLiveSnapshots(t *testing.T) {
	if os.Getenv("QUMULO_LIVE_SNAPSHOTS") != "true" {
		t.Skip("set QUMULO_LIVE_SNAPSHOTS=true to enable destructive snapshot testing")
	}
	host, mount, allowed := os.Getenv("QUMULO_HOST"), os.Getenv("QUMULO_LIVE_SNAPSHOT_MOUNT"), os.Getenv("QUMULO_LIVE_ALLOWED_NETWORK")
	if host == "" || mount == "" || allowed == "" {
		t.Fatal("QUMULO_HOST, QUMULO_LIVE_SNAPSHOT_MOUNT (filesystem root), and QUMULO_LIVE_ALLOWED_NETWORK are required")
	}
	u, err := url.Parse(host)
	if err != nil || u.Hostname() == "" {
		t.Fatalf("invalid QUMULO_HOST: %v", err)
	}
	suffix := safeLiveSuffix(t)
	base := "/csi-live-snap-" + suffix
	cfg := csidriver.Config{Name: csidriver.DefaultDriverName, Version: "live-test", Mode: "controller", Endpoint: host, DataServer: u.Hostname(), RESTPort: u.Port(), BasePath: base, HandleKey: []byte("live-test-only-handle-key-32-bytes!"), SnapshotsEnabled: true, InsecureSkipTLSVerify: os.Getenv("QUMULO_INSECURE_SKIP_TLS_VERIFY") == "true", RestoreTimeout: 30 * time.Minute}
	driver := csidriver.New(cfg, nil)
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: host, Credentials: qumulo.Credentials{Token: os.Getenv("QUMULO_TOKEN"), Username: os.Getenv("QUMULO_USERNAME"), Password: os.Getenv("QUMULO_PASSWORD")}, TLS: qumulo.TLSConfig{InsecureSkipVerify: cfg.InsecureSkipTLSVerify}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	cap := &csi.VolumeCapability{AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}}, AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER}}
	create := func(name, snapshot string) *csi.Volume {
		req := &csi.CreateVolumeRequest{Name: name, CapacityRange: &csi.CapacityRange{RequiredBytes: 1 << 30}, VolumeCapabilities: []*csi.VolumeCapability{cap}, Parameters: map[string]string{"protocol": "nfs", "allowedNetworks": allowed}}
		if snapshot != "" {
			req.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: snapshot}}}
		}
		resp, err := driver.CreateVolume(ctx, req)
		if err != nil {
			t.Fatalf("CreateVolume %s: %v", name, err)
		}
		v := resp.GetVolume()
		t.Cleanup(func() {
			_, err := driver.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: v.GetVolumeId()})
			if err != nil {
				t.Errorf("cleanup volume %s: %v", name, err)
			}
		})
		return v
	}
	fsPath := func(v *csi.Volume) string {
		return path.Join(base, "nfs", path.Base(v.GetVolumeContext()["exportPath"]))
	}
	source := create("snap-source-"+suffix, "")
	src := fsPath(source)
	sub, err := conn.CreateDirectory(ctx, src, "nested")
	if err != nil {
		t.Fatal(err)
	}
	deep, err := conn.CreateDirectory(ctx, sub.Path, "deep")
	if err != nil {
		t.Fatal(err)
	}
	// The production limit is 1000: 1001 children force a second listing page.
	for i := 0; i < 1001; i++ {
		if _, err := conn.CreateFile(ctx, deep.Path, fmt.Sprintf("entry-%04d", i)); err != nil {
			t.Fatalf("create paged fixture %d: %v", i, err)
		}
	}
	if _, err := conn.CreateFile(ctx, sub.Path, "data.bin"); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("snapshot multi-chunk fixture\n"), 1<<20)
	sourceFile := filepath.Join(mount, strings.TrimPrefix(sub.Path, "/"), "data.bin")
	if err := os.WriteFile(sourceFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	snap, err := driver.CreateSnapshot(ctx, &csi.CreateSnapshotRequest{Name: "snapshot-" + suffix, SourceVolumeId: source.GetVolumeId()})
	if err != nil {
		t.Fatal(err)
	}
	snapID := snap.GetSnapshot().GetSnapshotId()
	t.Cleanup(func() {
		deadline, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		for {
			_, err := driver.DeleteSnapshot(deadline, &csi.DeleteSnapshotRequest{SnapshotId: snapID})
			if err == nil {
				return
			}
			if status.Code(err) != codes.Aborted || deadline.Err() != nil {
				t.Errorf("cleanup snapshot: %v", err)
				return
			}
			time.Sleep(time.Second)
		}
	})
	attrs, err := conn.FileAttributes(ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := conn.ListSnapshots(ctx, attrs.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range snaps {
		if len(s.NameSuffix()) == 36 && strings.HasPrefix(s.NameSuffix(), qumulo.SnapshotNamePrefix) {
			found = true
		}
	}
	if !found {
		t.Fatal("CSI snapshot with production-length suffix not found")
	}
	if err := os.WriteFile(sourceFile, []byte("changed after snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	restored := create("snap-restored-"+suffix, snapID)
	dest := fsPath(restored)
	entries, err := conn.ListDirectory(ctx, path.Join(dest, "nested", "deep"), "")
	if err != nil || len(entries.Files) != 1001 {
		t.Fatalf("restored paged directory: %v, entries=%v", err, entries)
	}
	got, err := os.ReadFile(filepath.Join(mount, strings.TrimPrefix(dest, "/"), "nested", "data.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatal("restored content hash differs from snapshot source")
	}
	t.Log("CSI restore verified paged nested listing and content hash; confirm copy-chunk continuation count from Core logs")
}
