package driver_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func createGrantTestBucket(t *testing.T, d *driver.Driver, fq *fakequmulo.Server, name string) (string, map[string]string) {
	t.Helper()
	params := baseParams(fq)
	created, err := d.DriverCreateBucket(context.Background(), &cosi.DriverCreateBucketRequest{Name: name, Parameters: params})
	if err != nil {
		t.Fatalf("create bucket: %v", err)
	}
	return created.BucketId, params
}

func TestGrantRequiresDedicatedKeyInStrictMode(t *testing.T) {
	ctx := context.Background()
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	cfg := testDriverConfig(t, fq)
	cfg.RequireDedicatedGrantKey = true

	noKey := driver.New(cfg, staticSecrets{"token": []byte(fq.Token)}, testLogger(), driver.NewTestMetrics())
	bucketID, params := createGrantTestBucket(t, noKey, fq, "bc-strict-grant")
	req := &cosi.DriverGrantBucketAccessRequest{
		BucketId: bucketID, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
	}
	_, err := noKey.DriverGrantBucketAccess(ctx, req)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("strict grant without grant.key code=%s err=%v, want FailedPrecondition", status.Code(err), err)
	}
	if !strings.Contains(err.Error(), "grant.key") {
		t.Fatalf("strict grant error does not mention grant.key: %v", err)
	}
	if len(fq.Users) != 0 {
		t.Fatalf("strict grant created user before rejecting missing grant.key: %d users", len(fq.Users))
	}

	withKey := driver.New(cfg, staticSecrets{
		"token":     []byte(fq.Token),
		"grant.key": []byte("0123456789abcdef0123456789abcdef"),
	}, testLogger(), driver.NewTestMetrics())
	if _, err := withKey.DriverGrantBucketAccess(ctx, req); err != nil {
		t.Fatalf("strict grant with dedicated grant.key failed: %v", err)
	}
}

func TestGrantPermissiveMissingKeyLogsWarning(t *testing.T) {
	ctx := context.Background()
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	cfg := testDriverConfig(t, fq) // strict mode is off for 0.2.0 upgrade compatibility
	var logs lockedLogBuffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	d := driver.New(cfg, staticSecrets{"token": []byte(fq.Token)}, logger, driver.NewTestMetrics())
	bucketID, params := createGrantTestBucket(t, d, fq, "bc-permissive-grant")
	if _, err := d.DriverGrantBucketAccess(ctx, &cosi.DriverGrantBucketAccessRequest{
		BucketId: bucketID, Name: "access", AuthenticationType: cosi.AuthenticationType_Key, Parameters: params,
	}); err != nil {
		t.Fatalf("permissive grant without grant.key failed: %v", err)
	}
	if !strings.Contains(logs.String(), "grant.key is not configured") {
		t.Fatalf("missing loud warning for derived grant key; logs=%q", logs.String())
	}
}
