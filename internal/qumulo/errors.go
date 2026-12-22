package qumulo

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Known error_class values. Integration tests against a live cluster should
// lock these; the unit fake uses the same constants.
const (
	ErrClassFSEntryExists = "fs_entry_exists_error"
	ErrClassFSNoSuchEntry = "fs_no_such_entry_error"
	ErrClassFSNotEmpty    = "fs_not_empty_error"
	// ErrClassFSDirNotEmpty is Core's class for unlinking a directory that
	// still has entries (DELETE /v1/files/{ref}).
	ErrClassFSDirNotEmpty       = "fs_directory_not_empty_error"
	ErrClassFSInvalidName       = "fs_invalid_name_error"
	ErrClassS3BucketExists      = "s3_bucket_already_exists_error"
	ErrClassS3BucketNotFound    = "s3_bucket_not_found_error"
	ErrClassS3UploadsInProgress = "s3_uploads_in_progress_error"
	ErrClassS3KeyLimit          = "s3_access_key_limit_reached_error"
	ErrClassAuthNoSuchUser      = "auth_no_such_user_error"
	ErrClassAuthUserExists      = "auth_user_already_exists_error"
	ErrClassAuthInvalidCreds    = "auth_invalid_credentials_error"
	ErrClassAuthNotAuthorized   = "auth_not_authorized_error"
	ErrClassRESTNotFound        = "rest_not_found_error"
	ErrClassRESTInvalidRequest  = "rest_invalid_request_error"
	ErrClassRESTPrecondition    = "rest_precondition_failed_error"
	ErrClassQuotaExists         = "fs_quota_already_exists_error"
)

// ErrResourceClaimConflict means an idempotent create found a same-name
// protocol resource owned by a different immutable specification. Callers
// must not patch that resource into the new request's shape.
var ErrResourceClaimConflict = errors.New("protocol resource is claimed by a different specification")

// Typed client-side failures. Callers map these with errors.Is instead of
// matching message text, which keeps gRPC status codes stable when wording
// changes.
var (
	// ErrSnapshotList means snapshot absence could not be established.
	ErrSnapshotList = errors.New("snapshot listing failed")
	// ErrSnapshotDeletionInProgress means accepted deletion has not been confirmed absent.
	ErrSnapshotDeletionInProgress = errors.New("snapshot deletion in progress")
	// ErrIncompleteDirectory means a directory listing could not be proven complete.
	ErrIncompleteDirectory = errors.New("directory listing incomplete")
	// ErrS3Disabled means the cluster's S3 server is turned off.
	ErrS3Disabled = errors.New("S3 server is disabled on this Qumulo cluster")
	// ErrVersionBelowFloor means the cluster is older than the configured
	// minimum Core version.
	ErrVersionBelowFloor = errors.New("Qumulo Core version is below the driver floor")
	// ErrFeatureUnsupported means a requested feature needs a newer Core.
	ErrFeatureUnsupported = errors.New("requested feature is not supported by this Qumulo Core version")
	// ErrPolicyMalformed means a bucket policy (or its response envelope) has a
	// shape the client does not understand. Mutations fail closed rather than
	// risk dropping operator-managed content.
	ErrPolicyMalformed = errors.New("bucket policy has an unrecognized or malformed structure")
	// ErrConditionalWriteUnavailable means the server did not supply a usable
	// validator (ETag) or ignores conditional writes, and the caller has not
	// opted in to unconditional single-writer mutation.
	ErrConditionalWriteUnavailable = errors.New("conditional write is unavailable")
	// ErrConcurrentModification means optimistic-concurrency retries were
	// exhausted, or a verified write was overwritten by another writer.
	ErrConcurrentModification = errors.New("concurrent modification did not settle")
	// ErrDeletionUnverified means a delete job finished (or vanished) but the
	// target object is still present.
	ErrDeletionUnverified = errors.New("deletion could not be verified")
	// ErrACLMalformed means an ACL response had an unrecognized shape.
	ErrACLMalformed = errors.New("ACL response has an unrecognized structure")
)

// APIError is a parsed Qumulo REST error envelope.
type APIError struct {
	StatusCode  int    `json:"-"`
	Description string `json:"description"`
	Module      string `json:"module"`
	ErrorClass  string `json:"error_class"`
	UserVisible bool   `json:"user_visible"`
	Stack       any    `json:"stack,omitempty"`
}

func (e *APIError) Error() string {
	if e == nil {
		return "qumulo: <nil>"
	}
	cls := e.ErrorClass
	if cls == "" {
		cls = "unknown"
	}
	if e.Description != "" {
		return fmt.Sprintf("qumulo %s (%d): %s", cls, e.StatusCode, RedactSensitiveText(e.Description))
	}
	return fmt.Sprintf("qumulo %s (%d)", cls, e.StatusCode)
}

func (e *APIError) IsClass(class string) bool {
	return e != nil && e.ErrorClass == class
}

func (e *APIError) IsNotFound() bool {
	if e == nil {
		return false
	}
	if e.StatusCode == http.StatusNotFound {
		return true
	}
	switch e.ErrorClass {
	case ErrClassFSNoSuchEntry, ErrClassS3BucketNotFound, ErrClassAuthNoSuchUser, ErrClassRESTNotFound:
		return true
	default:
		return false
	}
}

func (e *APIError) IsAlreadyExists() bool {
	if e == nil || e.IsNotEmpty() {
		return false
	}
	switch e.ErrorClass {
	case ErrClassFSEntryExists, ErrClassS3BucketExists, ErrClassAuthUserExists, ErrClassQuotaExists:
		return true
	default:
		return e.StatusCode == http.StatusConflict
	}
}

// IsUnauthenticated reports a rejected or missing credential (HTTP 401).
func (e *APIError) IsUnauthenticated() bool {
	if e == nil {
		return false
	}
	if e.StatusCode == http.StatusUnauthorized {
		return true
	}
	return e.StatusCode != http.StatusForbidden && e.ErrorClass == ErrClassAuthInvalidCreds
}

// IsPermissionDenied reports an authenticated caller lacking a privilege
// (HTTP 403). It is distinct from IsUnauthenticated so operators can tell a
// bad Secret from an under-privileged role.
func (e *APIError) IsPermissionDenied() bool {
	if e == nil {
		return false
	}
	if e.StatusCode == http.StatusForbidden {
		return true
	}
	return e.StatusCode != http.StatusUnauthorized && e.ErrorClass == ErrClassAuthNotAuthorized
}

// IsPreconditionFailed reports an If-Match/ETag mismatch (HTTP 412).
func (e *APIError) IsPreconditionFailed() bool {
	if e == nil {
		return false
	}
	return e.StatusCode == http.StatusPreconditionFailed || e.ErrorClass == ErrClassRESTPrecondition
}

// IsRetryableServer reports throttling or a server-side failure.
func (e *APIError) IsRetryableServer() bool {
	if e == nil {
		return false
	}
	return e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= http.StatusInternalServerError
}

func (e *APIError) IsAuth() bool {
	if e == nil {
		return false
	}
	if e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden {
		return true
	}
	switch e.ErrorClass {
	case ErrClassAuthInvalidCreds, ErrClassAuthNotAuthorized:
		return true
	default:
		return false
	}
}

func (e *APIError) IsNotEmpty() bool {
	if e == nil {
		return false
	}
	if e.ErrorClass == ErrClassFSNotEmpty || e.ErrorClass == ErrClassFSDirNotEmpty || e.ErrorClass == ErrClassS3UploadsInProgress {
		return true
	}
	d := strings.ToLower(e.Description)
	return strings.Contains(d, "bucketnotempty") || strings.Contains(d, "not empty")
}

// AsAPIError unwraps an error into *APIError.
func AsAPIError(err error) (*APIError, bool) {
	var api *APIError
	if errors.As(err, &api) {
		return api, true
	}
	return nil, false
}

func parseAPIError(status int, body []byte) *APIError {
	api := &APIError{StatusCode: status}
	if len(body) > 0 {
		if err := json.Unmarshal(body, api); err != nil {
			api.Description = strings.TrimSpace(string(body))
		}
	}
	api.Description = RedactSensitiveText(api.Description)
	if api.ErrorClass == "" {
		switch status {
		case http.StatusNotFound:
			api.ErrorClass = ErrClassRESTNotFound
		case http.StatusUnauthorized:
			api.ErrorClass = ErrClassAuthInvalidCreds
		case http.StatusForbidden:
			api.ErrorClass = ErrClassAuthNotAuthorized
		case http.StatusConflict:
			api.ErrorClass = ErrClassFSEntryExists
		case http.StatusPreconditionFailed:
			api.ErrorClass = ErrClassRESTPrecondition
		case http.StatusBadRequest:
			api.ErrorClass = ErrClassRESTInvalidRequest
		}
	}
	return api
}

// Response body limits. Error envelopes stay small; successful JSON
// responses (and opaque file data) may be large on clusters with many
// users, buckets, exports or shares, so they get a much higher cap.
const (
	maxErrorBodyBytes   = 1 << 20  // 1 MiB
	maxSuccessBodyBytes = 64 << 20 // 64 MiB
)

// ErrResponseTooLarge means a successful response exceeded the body cap.
// The body is never returned truncated.
var ErrResponseTooLarge = errors.New("Qumulo response body exceeds the driver size limit")

// readBody reads the response body. Error responses (>= 400) are capped at
// 1 MiB as before. Successful responses are read up to 64 MiB; a larger
// body or a read failure is an explicit error so callers never decode
// silently truncated data.
func readBody(resp *http.Response) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, nil
	}
	if resp.StatusCode >= 400 {
		// A partial error body still yields a usable status-based error.
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return b, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxSuccessBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	if len(b) > maxSuccessBodyBytes {
		return nil, fmt.Errorf("%w (%d bytes)", ErrResponseTooLarge, maxSuccessBodyBytes)
	}
	return b, nil
}
