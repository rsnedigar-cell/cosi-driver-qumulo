package fakequmulo

import (
	"bytes"
	"context"
	"net/url"
	"path"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func TestCSIControllerRestoreWithQuotaAndPagedFake(t *testing.T) {
	s := New711()
	defer s.Close()
	s.DirectoryPageSize = 1
	u, _ := url.Parse(s.URL)
	cfg := csidriver.Config{Name: csidriver.DefaultDriverName, Version: "test", Mode: "controller", Endpoint: s.URL, DataServer: u.Hostname(), RESTPort: u.Port(), BasePath: "/csi-test", HandleKey: []byte("a long enough test key for handles"), SnapshotsEnabled: true, InsecureSkipTLSVerify: true, RestoreTimeout: time.Minute}
	d := csidriver.New(cfg, nil)
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: s.URL, Credentials: qumulo.Credentials{Token: s.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	secrets := map[string]string{"qumuloToken": s.Token}
	capability := &csi.VolumeCapability{AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}}, AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER}}
	create := func(name, snapshot string) *csi.Volume {
		req := &csi.CreateVolumeRequest{Name: name, CapacityRange: &csi.CapacityRange{RequiredBytes: 1 << 30}, VolumeCapabilities: []*csi.VolumeCapability{capability}, Parameters: map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8"}, Secrets: secrets}
		if snapshot != "" {
			req.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: snapshot}}}
		}
		result, err := d.CreateVolume(ctx, req)
		if err != nil {
			t.Fatalf("CreateVolume %s: %v", name, err)
		}
		return result.GetVolume()
	}
	fsPath := func(v *csi.Volume) string {
		return path.Join(cfg.BasePath, "nfs", path.Base(v.GetVolumeContext()["exportPath"]))
	}
	source := create("source", "")
	src := fsPath(source)
	sub, err := conn.CreateDirectory(ctx, src, "nested")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		f, err := conn.CreateFile(ctx, sub.Path, name)
		if err != nil {
			t.Fatal(err)
		}
		s.SeedFile(f.Path, qumulo.FileTypeFile, []byte("snapshot-"+name))
	}
	snap, err := d.CreateSnapshot(ctx, &csi.CreateSnapshotRequest{Name: "snapshot", SourceVolumeId: source.GetVolumeId(), Secrets: secrets})
	if err != nil {
		t.Fatal(err)
	}
	s.SeedFile(path.Join(sub.Path, "a"), qumulo.FileTypeFile, []byte("live mutation"))
	dest := fsPath(create("restore", snap.GetSnapshot().GetSnapshotId()))
	s.mu.Lock()
	got := append([]byte(nil), s.FileBodies[path.Join(dest, "nested", "a")]...)
	s.mu.Unlock()
	if !bytes.Equal(got, []byte("snapshot-a")) {
		t.Fatalf("restored %q", got)
	}
}
