package qumulo

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// probeVersionTimeout bounds one fresh Core version probe even when the
// caller supplies a context without a deadline.
const probeVersionTimeout = 5 * time.Second

type S3Settings struct {
	Enabled  bool   `json:"enabled"`
	BasePath string `json:"base_path"`
	HTTPS    bool   `json:"https,omitempty"`
	Port     int    `json:"port,omitempty"`
}

type VersionInfo struct {
	RevisionID string `json:"revision_id"`
}

func (c *Connection) Version(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.version != "" {
		v := c.version
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()
	var out VersionInfo
	_, err := c.DoJSON(ctx, http.MethodGet, "/v1/version", nil, nil, nil, &out)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.version = out.RevisionID
	c.mu.Unlock()
	return out.RevisionID, nil
}

// ProbeVersion performs a bounded live GET /v1/version and never returns the
// cached Version value. It is intended for readiness probes, which must stop
// reporting ready when Core becomes unavailable or changes version.
func (c *Connection) ProbeVersion(ctx context.Context) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, probeVersionTimeout)
	defer cancel()
	var out VersionInfo
	if _, err := c.DoJSON(probeCtx, http.MethodGet, "/v1/version", nil, nil, nil, &out); err != nil {
		return "", err
	}
	if strings.TrimSpace(out.RevisionID) == "" {
		return "", fmt.Errorf("Qumulo returned an empty Core version")
	}
	return out.RevisionID, nil
}

// WriteFileData writes raw bytes to an immutable file ID through Core's file
// data endpoint. It is used for small driver-owned durable records.
func (c *Connection) WriteFileData(ctx context.Context, id string, data []byte) error {
	ref, err := fileIDRef(id)
	if err != nil {
		return err
	}
	if data == nil {
		data = []byte{}
	}
	_, err = c.doRequest(ctx, http.MethodPut, ref+"/data", nil, nil, data, "application/octet-stream", nil)
	return err
}

func (c *Connection) S3Settings(ctx context.Context) (*S3Settings, error) {
	c.mu.Lock()
	if c.s3settings != nil {
		s := *c.s3settings
		c.mu.Unlock()
		return &s, nil
	}
	c.mu.Unlock()
	var out S3Settings
	_, err := c.DoJSON(ctx, http.MethodGet, "/v1/s3/settings", nil, nil, nil, &out)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.s3settings = &out
	c.mu.Unlock()
	return &out, nil
}

func (c *Connection) RequireS3Enabled(ctx context.Context) (*S3Settings, error) {
	s, err := c.S3Settings(ctx)
	if err != nil {
		return nil, err
	}
	if !s.Enabled {
		return s, fmt.Errorf("%w; enable it with `qq s3_modify_settings --enable` before using the COSI driver", ErrS3Disabled)
	}
	return s, nil
}

func (c *Connection) EnsureVersion(ctx context.Context, floor string) (string, error) {
	rev, err := c.Version(ctx)
	if err != nil {
		return "", err
	}
	if err := CheckFloor(rev, floor); err != nil {
		return rev, err
	}
	return rev, nil
}
