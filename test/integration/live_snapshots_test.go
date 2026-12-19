//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// TestLiveSnapshots is a destructive control-plane test of directory
// snapshots and restore-copy. It is skipped unless explicitly enabled.
func TestLiveSnapshots(t *testing.T) {
	if os.Getenv("QUMULO_LIVE_SNAPSHOTS") != "true" {
		t.Skip("set QUMULO_LIVE_SNAPSHOTS=true to enable destructive snapshot testing")
	}
	host := os.Getenv("QUMULO_HOST")
	if host == "" {
		t.Skip("QUMULO_HOST not set")
	}
	suffix := safeLiveSuffix(t)
	srcPath := "/csi-live-snap-src-" + suffix
	dstPath := "/csi-live-snap-dst-" + suffix
	conn, err := qumulo.NewConnection(qumulo.DialConfig{
		Endpoint: host,
		Credentials: qumulo.Credentials{
			Token:    os.Getenv("QUMULO_TOKEN"),
			Username: os.Getenv("QUMULO_USERNAME"),
			Password: os.Getenv("QUMULO_PASSWORD"),
		},
		TLS: qumulo.TLSConfig{InsecureSkipVerify: os.Getenv("QUMULO_INSECURE_SKIP_TLS_VERIFY") == "true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	src, err := conn.EnsureDirectory(ctx, srcPath, "0777")
	if err != nil {
		t.Fatalf("source directory: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.TreeDelete(context.Background(), src.ID); err != nil {
			t.Logf("cleanup source: %v", err)
		}
	})
	if _, err := conn.CreateFile(ctx, srcPath, "marker.txt"); err != nil {
		t.Fatalf("create marker: %v", err)
	}
	// If an NFS/SMB mount of the cluster filesystem root is provided, write
	// real data and verify the restored bytes after changing the live source.
	mount := os.Getenv("QUMULO_LIVE_SNAPSHOT_MOUNT")
	marker := []byte("snapshot content " + suffix + "\n")
	if mount != "" {
		sourceMarker := filepath.Join(mount, strings.TrimPrefix(srcPath, "/"), "marker.txt")
		if err := os.WriteFile(sourceMarker, marker, 0600); err != nil {
			t.Fatalf("write mounted marker: %v", err)
		}
	} else {
		t.Log("QUMULO_LIVE_SNAPSHOT_MOUNT unset: content hash verification is a live-only gate")
	}
	nameSuffix := "csi-" + suffix
	if len(nameSuffix) > 20 {
		nameSuffix = nameSuffix[:20]
	}
	snap, err := conn.CreateSnapshot(ctx, src.ID, nameSuffix)
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.DeleteSnapshot(context.Background(), snap.IDString()); err != nil {
			t.Logf("cleanup snapshot: %v", err)
		}
	})
	if !strings.HasSuffix(snap.Name, nameSuffix) {
		t.Fatalf("snapshot name %q does not end in requested suffix %q", snap.Name, nameSuffix)
	}
	if mount != "" {
		if err := os.WriteFile(filepath.Join(mount, strings.TrimPrefix(srcPath, "/"), "marker.txt"), []byte("changed after snapshot\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dst, err := conn.EnsureDirectory(ctx, dstPath, "0777")
	if err != nil {
		t.Fatalf("dest directory: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.TreeDelete(context.Background(), dst.ID); err != nil {
			t.Logf("cleanup dest: %v", err)
		}
	})
	if err := conn.CopySnapshotTree(ctx, srcPath, src.ID, snap.IDString(), dstPath); err != nil {
		t.Fatalf("restore copy: %v", err)
	}
	entries, err := conn.ListDirectoryEntries(ctx, dstPath, "")
	if err != nil {
		t.Fatalf("list restored: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.Name == "marker.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("restored directory missing marker.txt: %#v", entries)
	}
	if mount != "" {
		got, err := os.ReadFile(filepath.Join(mount, strings.TrimPrefix(dstPath, "/"), "marker.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if sha256.Sum256(got) != sha256.Sum256(marker) {
			t.Fatalf("restored marker hash differs from snapshot source")
		}
	}
	has, err := conn.HasDriverSnapshots(ctx, src.ID)
	if err != nil || !has {
		t.Fatalf("HasDriverSnapshots=%v err=%v", has, err)
	}
	deleteCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for {
		err := conn.DeleteSnapshot(deleteCtx, snap.IDString())
		if err == nil {
			break
		}
		if !errors.Is(err, qumulo.ErrSnapshotDeletionInProgress) || deleteCtx.Err() != nil {
			t.Fatal(err)
		}
	}
	has, err = conn.HasDriverSnapshots(ctx, src.ID)
	if err != nil || has {
		t.Fatalf("after delete HasDriverSnapshots=%v err=%v", has, err)
	}
}
