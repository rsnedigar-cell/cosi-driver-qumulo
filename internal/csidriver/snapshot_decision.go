package csidriver

import (
	"context"
	"fmt"
	"path"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// The decision lives outside the source tree and survives a controller
// restart. CREATE_FILE (publish) and CREATE_DIRECTORY (discard) contend for
// the SAME entry. The entry type commits the decision in one operation,
// without a window between creation and writing a record. Only publication
// can be replayed. Never unlink a decision on a retry or ambiguous delete.
func (b *qumuloBackend) DecideSnapshot(ctx context.Context, h volumeHandle, id string, discard bool) error {
	if !validSnapshotNumber(id) || !validFileIDToken(h.DirectoryID) {
		return errSnapshotIdentity
	}
	parent := path.Dir(h.FSPath)
	name := ".csi-snapshot-" + h.DirectoryID + "-" + id
	var a *qumulo.FileAttributes
	var err error
	expected := qumulo.FileTypeFile
	if discard {
		expected = qumulo.FileTypeDirectory
		a, err = b.conn.CreateDirectory(ctx, parent, name)
	} else {
		a, err = b.conn.CreateFile(ctx, parent, name)
		if isAlreadyExists(err) {
			a, err = b.conn.FileAttributes(ctx, path.Join(parent, name))
		}
	}
	if err != nil {
		return err
	}
	if a == nil || !validFileIDToken(a.ID) || a.Type != expected || a.Path != path.Join(parent, name) {
		return fmt.Errorf("%w: snapshot publication decision unavailable", errSnapshotIdentity)
	}
	return nil
}
