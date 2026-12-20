//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/csidriver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// TestLiveSnapshotRestoreREST qualifies CSI snapshot and restore on a live
// cluster, writing and reading fixture data through the REST API.
func TestLiveSnapshotRestoreREST(t *testing.T) {
	if os.Getenv("QUMULO_LIVE_SNAPSHOTS") != "true" {
		t.Skip("set QUMULO_LIVE_SNAPSHOTS=true to enable snapshot testing")
	}
	host, allowed := os.Getenv("QUMULO_HOST"), os.Getenv("QUMULO_LIVE_ALLOWED_NETWORK")
	if host == "" || allowed == "" {
		t.Fatal("QUMULO_HOST and QUMULO_LIVE_ALLOWED_NETWORK are required")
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

	httpc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	loginBody, _ := json.Marshal(map[string]string{"username": os.Getenv("QUMULO_USERNAME"), "password": os.Getenv("QUMULO_PASSWORD")})
	resp, err := httpc.Post(strings.TrimRight(host, "/")+"/v1/session/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	var login struct {
		Bearer string `json:"bearer_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&login)
	resp.Body.Close()
	if login.Bearer == "" {
		t.Fatal("REST login failed")
	}
	writeFile := func(p string, data []byte) {
		req, _ := http.NewRequest(http.MethodPut, strings.TrimRight(host, "/")+"/v1/files/"+url.PathEscape(p)+"/data", bytes.NewReader(data))
		req.Header.Set("Authorization", "Bearer "+login.Bearer)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Accept", "application/json")
		r, err := httpc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		if r.StatusCode/100 != 2 {
			b, _ := io.ReadAll(r.Body)
			t.Fatalf("write %s: HTTP %d %s", p, r.StatusCode, b)
		}
	}
	readAll := func(id string) []byte {
		var out []byte
		for off := int64(0); ; {
			chunk, err := conn.ReadFileRange(ctx, id, "", off, 256<<10)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, chunk...)
			off += int64(len(chunk))
			if len(chunk) < 256<<10 {
				return out
			}
		}
	}
	aclOf := func(p string) string {
		acl, err := conn.GetACL(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(acl.ACES)
		return string(b)
	}

	cap := &csi.VolumeCapability{AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}}, AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER}}
	create := func(name, snapshot string) (*csi.Volume, error) {
		req := &csi.CreateVolumeRequest{Name: name, CapacityRange: &csi.CapacityRange{RequiredBytes: 1 << 30}, VolumeCapabilities: []*csi.VolumeCapability{cap}, Parameters: map[string]string{"protocol": "nfs", "allowedNetworks": allowed}}
		if snapshot != "" {
			req.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: snapshot}}}
		}
		resp, err := driver.CreateVolume(ctx, req)
		if err != nil {
			return nil, err
		}
		return resp.GetVolume(), nil
	}
	fsPath := func(v *csi.Volume) string {
		return path.Join(base, "nfs", path.Base(v.GetVolumeContext()["exportPath"]))
	}
	deleteVolume := func(v *csi.Volume) {
		if v == nil {
			return
		}
		if _, err := driver.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: v.GetVolumeId()}); err != nil {
			t.Errorf("delete volume: %v", err)
		}
	}

	source, err := create("snap-source-"+suffix, "")
	if err != nil {
		t.Fatalf("CreateVolume source: %v", err)
	}
	defer deleteVolume(source)
	src := fsPath(source)
	sub, err := conn.CreateDirectory(ctx, src, "nested")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.CreateFile(ctx, sub.Path, "data.bin"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.CreateFile(ctx, src, "small.txt"); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("snapshot multi-chunk fixture\n"), 120000) // ~3.4 MiB
	writeFile(path.Join(sub.Path, "data.bin"), data)
	writeFile(path.Join(src, "small.txt"), []byte("small file before snapshot\n"))
	if err := conn.PatchFileMode(ctx, path.Join(src, "small.txt"), "0640"); err != nil {
		t.Fatal(err)
	}
	before := map[string]*qumulo.FileAttributes{}
	beforeACL := map[string]string{}
	for _, rel := range []string{"", "nested", "nested/data.bin", "small.txt"} {
		a, err := conn.FileAttributes(ctx, path.Join(src, rel))
		if err != nil {
			t.Fatal(err)
		}
		before[rel] = a
		beforeACL[rel] = aclOf(path.Join(src, rel))
	}

	snap, err := driver.CreateSnapshot(ctx, &csi.CreateSnapshotRequest{Name: "snapshot-" + suffix, SourceVolumeId: source.GetVolumeId()})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	snapID := snap.GetSnapshot().GetSnapshotId()
	defer func() {
		if snapID == "" {
			return
		}
		if _, err := driver.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapID}); err != nil {
			t.Errorf("delete snapshot: %v", err)
		}
	}()
	snapAgain, err := driver.CreateSnapshot(ctx, &csi.CreateSnapshotRequest{Name: "snapshot-" + suffix, SourceVolumeId: source.GetVolumeId()})
	if err != nil || snapAgain.GetSnapshot().GetSnapshotId() != snapID {
		t.Fatalf("CreateSnapshot idempotent retry: %v %v", snapAgain, err)
	}
	t.Logf("snapshot %s created and idempotent retry verified", snapID)

	writeFile(path.Join(sub.Path, "data.bin"), []byte("changed after snapshot"))
	writeFile(path.Join(src, "small.txt"), []byte("changed"))

	restored, err := create("snap-restored-"+suffix, snapID)
	if err != nil {
		t.Fatalf("CreateVolume from snapshot: %v", err)
	}
	defer deleteVolume(restored)
	dest := fsPath(restored)
	for _, rel := range []string{"", "nested", "nested/data.bin", "small.txt"} {
		a, err := conn.FileAttributes(ctx, path.Join(dest, rel))
		if err != nil {
			t.Fatalf("restored %q: %v", rel, err)
		}
		if a.Mode != before[rel].Mode || a.Owner != before[rel].Owner || a.Group != before[rel].Group {
			t.Fatalf("restored %q metadata mode/owner/group %s/%s/%s, snapshot %s/%s/%s", rel, a.Mode, a.Owner, a.Group, before[rel].Mode, before[rel].Owner, before[rel].Group)
		}
		if got := aclOf(path.Join(dest, rel)); got != beforeACL[rel] {
			t.Fatalf("restored %q ACL differs from snapshot", rel)
		}
	}
	big, _ := conn.FileAttributes(ctx, path.Join(dest, "nested", "data.bin"))
	if got := readAll(big.ID); !bytes.Equal(got, data) {
		t.Fatalf("restored data.bin differs from snapshot content: %d bytes", len(got))
	}
	small, _ := conn.FileAttributes(ctx, path.Join(dest, "small.txt"))
	if got := readAll(small.ID); string(got) != "small file before snapshot\n" {
		t.Fatalf("restored small.txt differs: %q", got)
	}
	live, _ := conn.FileAttributes(ctx, path.Join(sub.Path, "data.bin"))
	if got := readAll(live.ID); string(got) != "changed after snapshot" {
		t.Fatalf("source overwrite missing: %q", got)
	}
	t.Log("restore matched snapshot bytes, mode, owner, group and ACL")

	if os.Getenv("QUMULO_LIVE_NEGATIVE_ACL") == "true" {
		acl, err := conn.GetACL(ctx, path.Join(src, "small.txt"))
		if err != nil {
			t.Fatal(err)
		}
		acl.ACES = append(acl.ACES, qumulo.ACE{Type: "ALLOWED", Flags: []string{}, Trustee: "501", Rights: []string{"READ"}})
		if err := conn.PutACL(ctx, path.Join(src, "small.txt"), acl); err != nil {
			t.Fatalf("set custom ACL: %v", err)
		}
		custom, err := driver.CreateSnapshot(ctx, &csi.CreateSnapshotRequest{Name: "custom-" + suffix, SourceVolumeId: source.GetVolumeId()})
		if err != nil {
			t.Fatalf("CreateSnapshot custom: %v", err)
		}
		customID := custom.GetSnapshot().GetSnapshotId()
		bad, err := create("snap-custom-"+suffix, customID)
		if err == nil {
			deleteVolume(bad)
			t.Fatal("restore of a snapshot with an explicit custom ACL succeeded")
		}
		if !strings.Contains(err.Error(), "explicit ACL") {
			t.Fatalf("custom ACL restore failed for another reason: %v", err)
		}
		t.Logf("custom ACL restore refused: %v", err)
		if _, err := driver.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: customID}); err != nil {
			t.Fatalf("DeleteSnapshot custom: %v", err)
		}
	}

	deleteVolume(restored)
	restored = nil
	if _, err := driver.DeleteSnapshot(ctx, &csi.DeleteSnapshotRequest{SnapshotId: snapID}); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}
	snapID = ""
	time.Sleep(1500 * time.Millisecond)
	t.Log("live snapshot restore flow complete")
}
