package qumulo

import (
	"net/http"
	"testing"
)

func TestAPIErrorClassification(t *testing.T) {
	tests := []struct {
		name                                              string
		err                                               *APIError
		unauth, denied, notFound, precondition, retryable bool
	}{
		{name: "401", err: parseAPIError(http.StatusUnauthorized, nil), unauth: true},
		{name: "401 body class", err: parseAPIError(http.StatusUnauthorized, []byte(`{"error_class":"auth_invalid_credentials_error"}`)), unauth: true},
		{name: "403", err: parseAPIError(http.StatusForbidden, nil), denied: true},
		{name: "403 body class", err: parseAPIError(http.StatusForbidden, []byte(`{"error_class":"auth_not_authorized_error"}`)), denied: true},
		{name: "class only not authorized", err: &APIError{StatusCode: 400, ErrorClass: ErrClassAuthNotAuthorized}, denied: true},
		{name: "404", err: parseAPIError(http.StatusNotFound, nil), notFound: true},
		{name: "412", err: parseAPIError(http.StatusPreconditionFailed, nil), precondition: true},
		{name: "412 class", err: &APIError{StatusCode: 409, ErrorClass: ErrClassRESTPrecondition}, precondition: true},
		{name: "429", err: parseAPIError(http.StatusTooManyRequests, nil), retryable: true},
		{name: "503", err: parseAPIError(http.StatusServiceUnavailable, nil), retryable: true},
		{name: "400", err: parseAPIError(http.StatusBadRequest, nil)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := tc.err
			if e.IsUnauthenticated() != tc.unauth || e.IsPermissionDenied() != tc.denied || e.IsNotFound() != tc.notFound ||
				e.IsPreconditionFailed() != tc.precondition || e.IsRetryableServer() != tc.retryable {
				t.Fatalf("%+v: unauth=%v denied=%v notFound=%v precondition=%v retryable=%v", e,
					e.IsUnauthenticated(), e.IsPermissionDenied(), e.IsNotFound(), e.IsPreconditionFailed(), e.IsRetryableServer())
			}
			if (tc.unauth || tc.denied) != e.IsAuth() {
				t.Fatalf("IsAuth must stay the union of 401/403: %+v", e)
			}
		})
	}
	var nilErr *APIError
	if nilErr.IsUnauthenticated() || nilErr.IsPermissionDenied() || nilErr.IsPreconditionFailed() || nilErr.IsRetryableServer() {
		t.Fatal("nil APIError must classify as nothing")
	}
}
