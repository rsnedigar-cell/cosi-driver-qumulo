package qumulo

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
)

type createDirectoryRequest struct {
	Name     string `json:"name"`
	Action   string `json:"action"`
	Verifier string `json:"verifier,omitempty"`
}

// CreateDirectory creates one directory directly below parent. Callers that
// need parent creation should use EnsureDirectory.
func (c *Connection) CreateDirectory(ctx context.Context, parent, name string) (*FileAttributes, error) {
	if err := validateDirectoryName(name); err != nil {
		return nil, err
	}
	requestPath, err := filePath(parent, "/entries/")
	if err != nil {
		return nil, err
	}
	var out FileAttributes
	_, err = c.DoJSON(ctx, http.MethodPost, requestPath, nil, nil, createDirectoryRequest{
		Name:   name,
		Action: "CREATE_DIRECTORY",
	}, &out)
	if err != nil {
		return nil, err
	}
	if out.Path == "" {
		out.Path = joinFSPath(parent, name)
	}
	if out.Name == "" {
		out.Name = name
	}
	return &out, nil
}

// CreateFile creates an empty file under parent.
func (c *Connection) CreateFile(ctx context.Context, parent, name string) (*FileAttributes, error) {
	return c.createFile(ctx, parent, name, "")
}

// CreateFileWithVerifier opts into Core's creation verifier for versions where
// support has been confirmed. Reusing a verifier proves only the same create
// request, so callers must also retain and check the resulting file identity.
func (c *Connection) CreateFileWithVerifier(ctx context.Context, parent, name, verifier string) (*FileAttributes, error) {
	if strings.TrimSpace(verifier) == "" || strings.Trim(verifier, "0") == "" {
		return nil, fmt.Errorf("file verifier must be nonzero")
	}
	return c.createFile(ctx, parent, name, verifier)
}

func (c *Connection) createFile(ctx context.Context, parent, name, verifier string) (*FileAttributes, error) {
	if err := validateDirectoryName(name); err != nil {
		return nil, err
	}
	requestPath, err := filePath(parent, "/entries/")
	if err != nil {
		return nil, err
	}
	var out FileAttributes
	_, err = c.DoJSON(ctx, http.MethodPost, requestPath, nil, nil, createDirectoryRequest{
		Name:     name,
		Action:   "CREATE_FILE",
		Verifier: verifier,
	}, &out)
	if err != nil {
		return nil, err
	}
	if out.Path == "" {
		out.Path = joinFSPath(parent, name)
	}
	if out.Name == "" {
		out.Name = name
	}
	return &out, nil
}

// EnsureDirectory creates every missing component of an absolute filesystem
// path. It reconciles an ambiguous create by reading the component again, so
// callers can safely retry even though the underlying create API is a POST.
// When mode is non-empty, the final directory is reconciled to that mode.
func (c *Connection) EnsureDirectory(ctx context.Context, fsPath, mode string) (*FileAttributes, error) {
	clean, err := cleanFSPath(fsPath)
	if err != nil {
		return nil, err
	}
	if clean == "/" {
		attrs, err := c.FileAttributes(ctx, clean)
		if err != nil {
			return nil, err
		}
		return attrs, nil
	}

	current := "/"
	var attrs *FileAttributes
	for _, component := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		next := joinFSPath(current, component)
		attrs, err = c.FileAttributes(ctx, next)
		if err == nil {
			if err := requireDirectory(attrs, next); err != nil {
				return nil, err
			}
			current = next
			continue
		}
		api, ok := AsAPIError(err)
		if !ok || !api.IsNotFound() {
			return nil, fmt.Errorf("inspect directory %s: %w", next, err)
		}

		attrs, err = c.CreateDirectory(ctx, current, component)
		if err != nil {
			// A concurrent creator, or a committed request whose response was
			// lost, is reconciled by an authoritative read.
			created, getErr := c.FileAttributes(ctx, next)
			if getErr != nil {
				return nil, fmt.Errorf("create directory %s: %w", next, err)
			}
			attrs = created
		}
		if err := requireDirectory(attrs, next); err != nil {
			return nil, err
		}
		current = next
	}

	if attrs == nil {
		return nil, fmt.Errorf("ensure directory %s returned no attributes", clean)
	}
	if mode != "" && attrs.Mode != mode {
		if err := c.PatchFileMode(ctx, clean, mode); err != nil {
			return nil, fmt.Errorf("set directory mode on %s: %w", clean, err)
		}
		attrs.Mode = mode
	}
	return attrs, nil
}

// fileTypeDirectory is Core's attributes type for a directory.
const fileTypeDirectory = "FS_FILE_TYPE_DIRECTORY"

// fileIDRef returns the /v1/files/{ref} path for an immutable file ID. A
// value that could be read as a path reference (a slash, or an escape that
// decodes to one) is rejected, so a destructive call can never be redirected
// from an object identity to whatever currently lives at a path.
func fileIDRef(fileID string) (string, error) {
	id := strings.TrimSpace(fileID)
	if id == "" || id != fileID || strings.ContainsAny(id, "/\\%\x00\r\n") {
		return "", fmt.Errorf("invalid file ID %q", fileID)
	}
	return "/v1/files/" + url.PathEscape(id), nil
}

// DeleteEmptyDirectory removes the directory with the given immutable file
// ID only if it is empty. It is a single non-recursive unlink addressed by
// ID, never by path: Core refuses to unlink a directory that still has
// entries (the returned *APIError then reports IsNotEmpty), and a
// replacement created at the same path is never touched. The object is
// re-read by ID first so a non-directory is never unlinked. A missing object
// is returned as Core's not-found error for the caller to treat as done.
func (c *Connection) DeleteEmptyDirectory(ctx context.Context, fileID string) error {
	ref, err := fileIDRef(fileID)
	if err != nil {
		return err
	}
	var attrs FileAttributes
	if _, err := c.DoJSON(ctx, http.MethodGet, ref+"/info/attributes", nil, nil, nil, &attrs); err != nil {
		return err
	}
	if attrs.ID != "" && attrs.ID != fileID {
		return fmt.Errorf("file ID %q resolved to a different object %q; refusing to delete it", fileID, attrs.ID)
	}
	if attrs.Type != "" && attrs.Type != fileTypeDirectory {
		return fmt.Errorf("file ID %q is %s, not a directory; refusing to delete it", fileID, attrs.Type)
	}
	_, err = c.DoJSON(ctx, http.MethodDelete, ref, nil, nil, nil, nil)
	return err
}

func requireDirectory(attrs *FileAttributes, fsPath string) error {
	if attrs == nil || attrs.ID == "" {
		return fmt.Errorf("filesystem path %s returned no stable identity", fsPath)
	}
	if attrs.Type != "" && attrs.Type != fileTypeDirectory {
		return fmt.Errorf("filesystem path %s is not a directory", fsPath)
	}
	return nil
}

func cleanFSPath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" || !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("filesystem path %q must be absolute", raw)
	}
	if strings.ContainsAny(raw, "\x00\r\n") {
		return "", fmt.Errorf("filesystem path contains a control character")
	}
	clean := path.Clean(raw)
	if clean == "." || !strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("invalid filesystem path %q", raw)
	}
	return clean, nil
}

func validateDirectoryName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00\r\n") {
		return fmt.Errorf("invalid directory name %q", name)
	}
	return nil
}

func joinFSPath(parent, name string) string {
	if parent == "/" {
		return "/" + name
	}
	return strings.TrimRight(parent, "/") + "/" + name
}
