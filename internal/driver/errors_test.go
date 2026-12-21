package driver

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func TestToStatusPreservesContextCode(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
	}{
		{name: "canceled", err: context.Canceled, code: codes.Canceled},
		{name: "deadline", err: context.DeadlineExceeded, code: codes.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := status.Code(toStatus(fmt.Errorf("wrapped: %w", tc.err))); got != tc.code {
				t.Fatalf("code=%s, want %s", got, tc.code)
			}
		})
	}
}

func apiErr(code int, class string) error {
	return fmt.Errorf("wrapped: %w", &qumulo.APIError{StatusCode: code, ErrorClass: class, Description: "d"})
}

func TestToStatusMapsTypedErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"401", apiErr(401, ""), codes.Unauthenticated},
		{"401 invalid creds", apiErr(401, qumulo.ErrClassAuthInvalidCreds), codes.Unauthenticated},
		{"403", apiErr(403, ""), codes.PermissionDenied},
		{"403 not authorized", apiErr(403, qumulo.ErrClassAuthNotAuthorized), codes.PermissionDenied},
		{"404", apiErr(404, qumulo.ErrClassRESTNotFound), codes.NotFound},
		{"404 bucket", apiErr(404, qumulo.ErrClassS3BucketNotFound), codes.NotFound},
		{"412", apiErr(412, qumulo.ErrClassRESTPrecondition), codes.Aborted},
		{"409 exists", apiErr(409, qumulo.ErrClassS3BucketExists), codes.AlreadyExists},
		{"409 not empty", apiErr(409, qumulo.ErrClassFSNotEmpty), codes.FailedPrecondition},
		{"500", apiErr(500, ""), codes.Unavailable},
		{"503", apiErr(503, ""), codes.Unavailable},
		{"429", apiErr(429, ""), codes.Unavailable},
		{"400", apiErr(400, qumulo.ErrClassRESTInvalidRequest), codes.InvalidArgument},
		{"418", apiErr(418, ""), codes.Internal},
		{"invalid parameter", fmt.Errorf("x: %w", config.ErrInvalidParameter), codes.InvalidArgument},
		{"credentials", fmt.Errorf("x: %w", config.ErrCredentials), codes.Unauthenticated},
		{"trust", fmt.Errorf("x: %w", config.ErrTrust), codes.FailedPrecondition},
		{"s3 disabled", fmt.Errorf("x: %w", qumulo.ErrS3Disabled), codes.FailedPrecondition},
		{"version floor", fmt.Errorf("x: %w", qumulo.ErrVersionBelowFloor), codes.FailedPrecondition},
		{"feature", fmt.Errorf("x: %w", qumulo.ErrFeatureUnsupported), codes.InvalidArgument},
		{"policy malformed", fmt.Errorf("x: %w", qumulo.ErrPolicyMalformed), codes.FailedPrecondition},
		{"no conditional write", fmt.Errorf("x: %w", qumulo.ErrConditionalWriteUnavailable), codes.FailedPrecondition},
		{"concurrent", fmt.Errorf("x: %w", qumulo.ErrConcurrentModification), codes.Aborted},
		{"deletion unverified", fmt.Errorf("x: %w", qumulo.ErrDeletionUnverified), codes.FailedPrecondition},
		{"acl malformed", fmt.Errorf("x: %w", qumulo.ErrACLMalformed), codes.FailedPrecondition},
		{"claim conflict", fmt.Errorf("x: %w", qumulo.ErrResourceClaimConflict), codes.AlreadyExists},
		{"ownership", fmt.Errorf("x: %w", errOwnershipUnproven), codes.AlreadyExists},
		{"transport", fmt.Errorf("qumulo request: %w", &url.Error{Op: "Get", URL: "https://q", Err: errors.New("connection refused")}), codes.Unavailable},
		{"net op", &net.OpError{Op: "dial", Err: errors.New("refused")}, codes.Unavailable},
		{"tls unknown authority", fmt.Errorf("qumulo request: %w", &url.Error{Op: "Get", URL: "https://q", Err: x509.UnknownAuthorityError{}}), codes.FailedPrecondition},
		{"tls hostname", fmt.Errorf("x: %w", x509.HostnameError{Host: "q", Certificate: &x509.Certificate{}}), codes.FailedPrecondition},
		{"untyped", errors.New("S3 server is disabled, timeout, quotaLimit"), codes.Internal},
		{"status passthrough", status.Error(codes.ResourceExhausted, "x"), codes.ResourceExhausted},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := status.Code(toStatus(tc.err)); got != tc.want {
				t.Fatalf("toStatus(%v) = %s, want %s", tc.err, got, tc.want)
			}
		})
	}
	if toStatus(nil) != nil {
		t.Fatal("nil must stay nil")
	}
}

func TestToStatusRedactsPreconstructedStatusMessages(t *testing.T) {
	const secret = "synthetic-status-secret"
	err := toStatus(status.Error(codes.InvalidArgument, "backend rejected Authorization: Bearer "+secret))
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("status code changed during redaction: %v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(status.Convert(err).Message(), secret) {
		t.Fatalf("preconstructed status leaked credential: %v", err)
	}
	if !strings.Contains(status.Convert(err).Message(), "[REDACTED]") {
		t.Fatalf("redacted status gives no safe explanation: %v", err)
	}
}

// Idempotent deletion relies on 404 being recognized as absence before any
// mapping happens; the typed NotFound code must not leak into success paths.
func TestNotFoundHelperRecognizesAbsence(t *testing.T) {
	if !notFound(apiErr(404, qumulo.ErrClassS3BucketNotFound)) || notFound(apiErr(403, "")) || notFound(errors.New("404")) {
		t.Fatal("notFound must be typed")
	}
}
