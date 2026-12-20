package driver

import (
	"context"
	"crypto/sha256"
	"fmt"
	"path"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// These empty directories live outside the bucket, under an administrator-
// controlled base path. Their names bind a specific completed operation to
// immutable backend identities. A legacy, spec-only intent proves nothing.
const createIntentDirName = ".qumulo-cosi-create-intents"

func createIntentPath(spec bucketSpec) string {
	return path.Join(path.Dir(spec.Path), createIntentDirName, spec.Name+"."+spec.Fingerprint())
}

// A successful exclusive mkdir proves only ownership of the root. It never
// proves ownership of a registration, even one pointing at this very root.
func rootReceipt(spec bucketSpec, id string) string {
	return fmt.Sprintf("%s.%x", createIntentPath(spec), sha256.Sum256([]byte(id)))
}

// Written only after an acknowledged bucket POST, never on conflict or
// transport failure. Bind to the registration too, in case it is replaced
// while the same directory survives.
func registrationReceipt(spec bucketSpec, id, created string) string {
	digest := sha256.Sum256([]byte(rootReceipt(spec, id) + "\x00" + created))
	return path.Join(path.Dir(createIntentPath(spec)), fmt.Sprintf("registered-%x", digest))
}

func purgeReceipt(id naming.BucketID) string {
	return path.Join(path.Dir(id.RootPath), ".qumulo-cosi-purges", fmt.Sprintf("%x", sha256.Sum256([]byte(id.String()))))
}

func receiptID(ctx context.Context, conn *qumulo.Connection, p string) (string, error) {
	a, err := conn.FileAttributes(ctx, p)
	if notFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if a == nil || a.ID == "" || a.Type != "FS_FILE_TYPE_DIRECTORY" || !pathsMatch(a.Path, p) {
		return "", fmt.Errorf("%w: invalid lifecycle record at %q", errOwnershipUnproven, p)
	}
	return a.ID, nil
}

func recordReceipt(ctx context.Context, conn *qumulo.Connection, p string) error {
	if _, err := conn.EnsureDirectory(ctx, path.Dir(p), ""); err != nil {
		return err
	}
	_, createErr := conn.CreateDirectory(ctx, path.Dir(p), path.Base(p))
	id, err := receiptID(ctx, conn, p)
	if err != nil {
		return err
	}
	if id == "" {
		if createErr != nil {
			return createErr
		}
		return fmt.Errorf("lifecycle record at %q was not persisted", p)
	}
	return nil
}

func removeReceipt(ctx context.Context, conn *qumulo.Connection, p string) error {
	id, err := receiptID(ctx, conn, p)
	if err != nil || id == "" {
		return err
	}
	if err := conn.DeleteEmptyDirectory(ctx, id); err != nil && !notFound(err) {
		return err
	}
	return nil
}

func (d *Driver) clearReceipts(ctx context.Context, conn *qumulo.Connection, paths ...string) {
	cctx, cancel := accessKeyCleanupContext(ctx)
	defer cancel()
	for _, p := range paths {
		if err := removeReceipt(cctx, conn, p); err != nil {
			d.log.Warn("could not remove lifecycle record", "path", p, "err", err)
		}
	}
}
