package driver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// errOwnershipUnproven means a bucket exists at the requested name but the
// driver cannot prove it created it, or it was created with different
// parameters. Adopting it could hand a foreign bucket (and on delete, its
// data) to a claim.
var errOwnershipUnproven = errors.New("bucket exists but is not owned by this request")

// toStatus maps an error to a gRPC status using types only: gRPC statuses
// pass through, context errors keep their code, Qumulo REST errors map by
// HTTP status / error_class, and the driver's typed sentinels map by
// errors.Is. Message text is never inspected, so wording changes cannot move
// an error into a different retry class.
func toStatus(err error) error {
	if err == nil {
		return nil
	}
	if st, ok := status.FromError(err); ok {
		msg := qumulo.RedactSensitiveText(st.Message())
		if msg == st.Message() {
			return err
		}
		// Preserve both the wire code and the original error chain while
		// ensuring a status constructed by a lower layer cannot bypass the same
		// credential scrubbing applied to every other RPC error.
		return &grpcStatusError{status: status.New(st.Code(), msg), cause: err}
	}
	msg := qumulo.RedactSensitiveText(err.Error())
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, msg)
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, msg)
	}

	if api, ok := qumulo.AsAPIError(err); ok {
		// Preserve the original *qumulo.APIError in the chain. Handlers
		// return this error to gRPC (which reads the code/message via
		// GRPCStatus), but the unary interceptor — and any errors.As
		// caller — can still recover the typed API error. That is what
		// makes qumulo_cosi_api_errors_total countable exactly once, at
		// the RPC boundary, instead of every internal not-found probe.
		return &grpcStatusError{
			status: status.New(apiErrorCode(api), apiErrorMessage(api, msg)),
			cause:  err,
		}
	}

	switch {
	case errors.Is(err, config.ErrInvalidParameter),
		errors.Is(err, qumulo.ErrFeatureUnsupported):
		return status.Error(codes.InvalidArgument, msg)
	case errors.Is(err, config.ErrCredentials):
		return status.Error(codes.Unauthenticated, msg)
	case errors.Is(err, config.ErrTrust),
		errors.Is(err, qumulo.ErrS3Disabled),
		errors.Is(err, qumulo.ErrVersionBelowFloor),
		errors.Is(err, qumulo.ErrPolicyMalformed),
		errors.Is(err, qumulo.ErrGrantRecord),
		errors.Is(err, qumulo.ErrConditionalWriteUnavailable),
		errors.Is(err, qumulo.ErrDeletionUnverified),
		errors.Is(err, qumulo.ErrACLMalformed):
		return status.Error(codes.FailedPrecondition, msg)
	case errors.Is(err, qumulo.ErrConcurrentModification):
		return status.Error(codes.Aborted, msg)
	case errors.Is(err, qumulo.ErrResourceClaimConflict),
		errors.Is(err, errOwnershipUnproven):
		return status.Error(codes.AlreadyExists, msg)
	case isTLSVerificationError(err):
		// A trust failure is configuration, not transient transport.
		return status.Error(codes.FailedPrecondition, msg)
	case isTransportError(err):
		return status.Error(codes.Unavailable, msg)
	default:
		return status.Error(codes.Internal, msg)
	}
}

// grpcStatusError is a gRPC status that also unwraps to the original error.
// gRPC's status.FromError/Code honour GRPCStatus, so the wire code and
// message are exactly the status constructed here, while errors.As/Is still
// traverse to the underlying *qumulo.APIError (or sentinel).
type grpcStatusError struct {
	status *status.Status
	cause  error
}

func (e *grpcStatusError) Error() string {
	if e != nil && e.status != nil {
		if msg := e.status.Message(); msg != "" {
			return qumulo.RedactSensitiveText(msg)
		}
		return e.status.Code().String()
	}
	if e != nil && e.cause != nil {
		return qumulo.RedactSensitiveText(e.cause.Error())
	}
	return "unknown error"
}

func (e *grpcStatusError) GRPCStatus() *status.Status {
	if e == nil {
		return nil
	}
	return e.status
}

func (e *grpcStatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

func apiErrorCode(api *qumulo.APIError) codes.Code {
	switch {
	case api.IsUnauthenticated():
		return codes.Unauthenticated
	case api.IsPermissionDenied():
		return codes.PermissionDenied
	case api.IsNotFound():
		return codes.NotFound
	case api.IsPreconditionFailed():
		return codes.Aborted
	case api.IsAlreadyExists():
		return codes.AlreadyExists
	case api.IsNotEmpty():
		return codes.FailedPrecondition
	case api.IsRetryableServer():
		return codes.Unavailable
	case api.StatusCode == http.StatusBadRequest:
		return codes.InvalidArgument
	default:
		return codes.Internal
	}
}

func apiErrorMessage(api *qumulo.APIError, msg string) string {
	switch {
	case api.IsUnauthenticated():
		return "Qumulo authentication failed; check the driver credentials Secret: " + msg
	case api.IsPermissionDenied():
		return "Qumulo denied the operation; check the service account's RBAC role: " + msg
	default:
		return msg
	}
}

func isTLSVerificationError(err error) bool {
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	return errors.As(err, &unknownAuthority) ||
		errors.As(err, &hostname) ||
		errors.As(err, &invalid) ||
		errors.As(err, &verify)
}

func isTransportError(err error) bool {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr)
}
