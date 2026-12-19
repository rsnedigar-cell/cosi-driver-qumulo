package qumulo_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

func TestSnapshotCRUDAndRestoreCopy(t *testing.T) {
	srv := fakequmulo.New()
	t.Cleanup(srv.Close)
	srv.SeedFile("/", qumulo.FileTypeDirectory, nil)
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: srv.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dir, err := conn.EnsureDirectory(ctx, "/vol/src", "0755")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.CreateFile(ctx, "/vol/src", "hello.txt"); err != nil {
		t.Fatal(err)
	}
	srv.SeedFile("/vol/src/hello.txt", qumulo.FileTypeFile, []byte("marker\n"))

	snap, err := conn.CreateSnapshot(ctx, dir.ID, "csi-deadbeefdeadbeef")
	if err != nil {
		t.Fatalf("create snapshot: %v", err)
	}
	if snap.IDString() == "" || snap.NameSuffix()[:4] != "csi-" {
		t.Fatalf("unexpected snapshot: %#v", snap)
	}
	found, err := conn.FindSnapshotBySuffix(ctx, dir.ID, snap.NameSuffix())
	if err != nil || found == nil || found.IDString() != snap.IDString() {
		t.Fatalf("find snapshot: found=%#v err=%v", found, err)
	}

	if _, err := conn.EnsureDirectory(ctx, "/vol/dst", "0755"); err != nil {
		t.Fatal(err)
	}
	if err := conn.CopySnapshotTree(ctx, "/vol/src", dir.ID, snap.IDString(), "/vol/dst"); err != nil {
		t.Fatalf("copy tree: %v", err)
	}
	if string(srv.FileBodies["/vol/dst/hello.txt"]) != "marker\n" {
		t.Fatalf("copied body=%q", srv.FileBodies["/vol/dst/hello.txt"])
	}

	if err := conn.DeleteSnapshot(ctx, snap.IDString()); err != nil {
		t.Fatal(err)
	}
	if err := conn.DeleteSnapshot(ctx, snap.IDString()); err != nil {
		t.Fatalf("idempotent delete: %v", err)
	}
}

func TestSnapshotCopyFailureInjected(t *testing.T) {
	srv := fakequmulo.New()
	t.Cleanup(srv.Close)
	srv.SeedFile("/", qumulo.FileTypeDirectory, nil)
	srv.FailCopy = true
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: srv.URL, Credentials: qumulo.Credentials{Token: srv.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dir, err := conn.EnsureDirectory(ctx, "/vol/src", "0755")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.CreateFile(ctx, "/vol/src", "hello.txt"); err != nil {
		t.Fatal(err)
	}
	srv.SeedFile("/vol/src/hello.txt", qumulo.FileTypeFile, []byte("x"))
	snap, err := conn.CreateSnapshot(ctx, dir.ID, "csi-abcdabcdabcdabcd")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.EnsureDirectory(ctx, "/vol/dst", "0755"); err != nil {
		t.Fatal(err)
	}
	if err := conn.CopySnapshotTree(ctx, "/vol/src", dir.ID, snap.IDString(), "/vol/dst"); err == nil {
		t.Fatal("expected injected copy failure")
	}
}

func snapshotFixture(t *testing.T) (*fakequmulo.Server, *qumulo.Connection, *qumulo.Snapshot) {
	t.Helper()
	s := fakequmulo.New()
	t.Cleanup(s.Close)
	s.SeedFile("/", qumulo.FileTypeDirectory, nil)
	c, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: s.URL, Credentials: qumulo.Credentials{Token: s.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	dir, err := c.EnsureDirectory(context.Background(), "/src", "0755")
	if err != nil {
		t.Fatal(err)
	}
	s.SeedFile("/src/a", qumulo.FileTypeFile, []byte("snapshot contents"))
	s.SeedFile("/src/b", qumulo.FileTypeFile, []byte("second"))
	snap, err := c.CreateSnapshot(context.Background(), dir.ID, "csi-example")
	if err != nil {
		t.Fatal(err)
	}
	return s, c, snap
}

func TestSnapshotPagedRestoreFrozenAndOwnedFiles(t *testing.T) {
	s, c, snap := snapshotFixture(t)
	s.DirectoryPageSize = 1
	s.CopyChunkSize = 3
	s.SeedFile("/src/a", qumulo.FileTypeFile, []byte("changed later"))
	ctx := context.Background()
	listing, err := c.ListDirectory(ctx, "/src", snap.IDString())
	if err != nil {
		t.Fatal(err)
	}
	if listing.ChildCount != 2 || len(listing.Files) != 2 || listing.Files[0].Size != "17" {
		t.Fatalf("listing: %#v", listing)
	}
	if _, err := c.EnsureDirectory(ctx, "/dst", "0755"); err != nil {
		t.Fatal(err)
	}
	if err := c.CopySnapshotTree(ctx, "/src", snap.SourceFileID, snap.IDString(), "/dst"); err != nil {
		t.Fatal(err)
	}
	if got := string(s.FileBodies["/dst/a"]); got != "snapshot contents" {
		t.Fatalf("snapshot contents = %q", got)
	}
	if err := c.CopySnapshotTree(ctx, "/src", snap.SourceFileID, snap.IDString(), "/dst"); err == nil {
		t.Fatal("reused an existing file")
	}
	if got := string(s.FileBodies["/dst/a"]); got != "snapshot contents" {
		t.Fatalf("existing file changed: %q", got)
	}
}

func TestSnapshotIncompleteListings(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*fakequmulo.Server)
	}{
		{"missing paging", func(s *fakequmulo.Server) { s.DirectoryPageSize = 1; s.DirectoryMissingPaging = true }},
		{"short reply", func(s *fakequmulo.Server) { s.DirectoryShortReply = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, snap := snapshotFixture(t)
			tc.setup(s)
			_, err := c.ListDirectoryEntries(context.Background(), "/src", snap.IDString())
			if !errors.Is(err, qumulo.ErrIncompleteDirectory) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestSnapshotCopyRejectsIncompleteResponses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*fakequmulo.Server)
	}{
		{"stalled", func(s *fakequmulo.Server) { s.CopyStall = true }},
		{"empty", func(s *fakequmulo.Server) { s.CopyEmptyReply = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c, snap := snapshotFixture(t)
			tc.setup(s)
			ctx := context.Background()
			if _, err := c.EnsureDirectory(ctx, "/dst", "0755"); err != nil {
				t.Fatal(err)
			}
			f, err := c.CreateFile(ctx, "/dst", "a")
			if err != nil {
				t.Fatal(err)
			}
			if err := c.CopyFileFromSnapshot(ctx, f.ID, "/src/a", snap.IDString()); err == nil {
				t.Fatal("accepted incomplete copy")
			}
		})
	}
}

func TestSnapshotDeletionPollAndListErrors(t *testing.T) {
	s, c, snap := snapshotFixture(t)
	s.SnapshotDeletePolls = 3
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := c.DeleteSnapshot(ctx, snap.IDString()); !errors.Is(err, qumulo.ErrSnapshotDeletionInProgress) {
		t.Fatalf("delete: %v", err)
	}
	has, err := c.HasDriverSnapshots(context.Background(), snap.SourceFileID)
	if err != nil || !has {
		t.Fatalf("deleting snapshot hidden: %v %v", has, err)
	}
	if err := c.DeleteSnapshot(context.Background(), snap.IDString()); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSnapshot(context.Background(), snap.IDString()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"0", "-1", "abc", "1/2", "+1"} {
		if _, err := c.GetSnapshot(context.Background(), id); err == nil {
			t.Errorf("accepted id %q", id)
		}
		if err := c.DeleteSnapshot(context.Background(), id); err == nil {
			t.Errorf("deleted id %q", id)
		}
	}
	s.FailSnapshotList = true
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if _, err := c.HasDriverSnapshots(ctx2, snap.SourceFileID); !errors.Is(err, qumulo.ErrSnapshotList) {
		t.Fatalf("list error = %v", err)
	}
}

func TestCreateFileVerifierAndIdentity(t *testing.T) {
	_, c, _ := snapshotFixture(t)
	ctx := context.Background()
	a, err := c.CreateFileWithVerifier(ctx, "/src", "owned", "1234")
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.CreateFileWithVerifier(ctx, "/src", "owned", "1234")
	if err != nil || a.ID != b.ID {
		t.Fatalf("replay: %#v %v", b, err)
	}
	if _, err := c.CreateFileWithVerifier(ctx, "/src", "owned", "5678"); err == nil {
		t.Fatal("different verifier accepted")
	}
	if _, err := c.CreateFileWithVerifier(ctx, "/src", "x", "0"); err == nil {
		t.Fatal("zero verifier accepted")
	}
	if _, err := c.FileAttributesByID(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FileAttributesByID(ctx, "/src/owned"); err == nil {
		t.Fatal("path accepted as ID")
	}
}

func TestSnapshotRestoreEmptyAndUnsupportedEntries(t *testing.T) {
	t.Run("empty file", func(t *testing.T) {
		s, c, snap := snapshotFixture(t)
		ctx := context.Background()
		if _, err := c.EnsureDirectory(ctx, "/dst", "0755"); err != nil {
			t.Fatal(err)
		}
		src, err := c.CreateFile(ctx, "/src", "empty")
		if err != nil {
			t.Fatal(err)
		}
		// The already-created snapshot must not acquire a file created afterward.
		entries, err := c.ListDirectory(ctx, "/src", snap.IDString())
		if err != nil {
			t.Fatal(err)
		}
		if entries.ChildCount != 2 {
			t.Fatalf("snapshot tree changed: %#v", entries)
		}
		fresh, err := c.CreateSnapshot(ctx, snap.SourceFileID, "csi-empty")
		if err != nil {
			t.Fatal(err)
		}
		dest, err := c.CreateFile(ctx, "/dst", "empty")
		if err != nil {
			t.Fatal(err)
		}
		if err := c.CopyFileFromSnapshot(ctx, dest.ID, src.ID, fresh.IDString()); err != nil {
			t.Fatal(err)
		}
		if len(s.FileBodies["/dst/empty"]) != 0 {
			t.Fatal("empty file gained content")
		}
	})
	t.Run("unsupported type", func(t *testing.T) {
		s, c, snap := snapshotFixture(t)
		ctx := context.Background()
		s.SeedFile("/src/link", qumulo.FileTypeSymlink, nil)
		fresh, err := c.CreateSnapshot(ctx, snap.SourceFileID, "csi-link")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.EnsureDirectory(ctx, "/dst", "0755"); err != nil {
			t.Fatal(err)
		}
		if err := c.CopySnapshotTree(ctx, "/src", snap.SourceFileID, fresh.IDString(), "/dst"); err == nil {
			t.Fatal("unsupported symlink reported as successful restore")
		}
	})
}
