package driver

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

type Metrics struct {
	// gatherer is the registry these collectors were registered on (the
	// default registry in production, an isolated one in tests), so
	// /metrics serves exactly this Driver's counters instead of whatever
	// happens to be registered globally.
	gatherer prometheus.Gatherer
	// registerer is retained for completeness/debugging gathers.
	registerer  prometheus.Registerer
	rpcCount    *prometheus.CounterVec
	rpcLatency  *prometheus.HistogramVec
	qumuloClass *prometheus.CounterVec
	// deleteIntent records how each managed delete resolved its data
	// retention decision, so rollouts can see retained-for-ambiguity
	// deletes without reading logs.
	deleteIntent *prometheus.CounterVec
}

func NewMetrics() *Metrics {
	return newMetrics(prometheus.DefaultRegisterer)
}

// NewTestMetrics registers on an isolated registry so tests can construct
// many Driver instances without colliding on the default registerer.
func NewTestMetrics() *Metrics {
	return newMetrics(prometheus.NewRegistry())
}

func newMetrics(reg prometheus.Registerer) *Metrics {
	f := promauto.With(reg)
	m := &Metrics{registerer: reg}
	if g, ok := reg.(prometheus.Gatherer); ok {
		m.gatherer = g
	}
	m.rpcCount = f.NewCounterVec(prometheus.CounterOpts{
		Name: "qumulo_cosi_rpc_total",
		Help: "COSI RPCs by method and gRPC code",
	}, []string{"method", "code"})
	m.rpcLatency = f.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "qumulo_cosi_rpc_duration_seconds",
		Help:    "COSI RPC latency",
		Buckets: prometheus.DefBuckets,
	}, []string{"method"})
	// Labels are strictly bounded: method is a registered gRPC
	// FullMethod (finite set), error_class is whitelisted to the
	// classes Core is known to return (anything else is "unknown"),
	// and status_code is a real HTTP status or "0".
	m.qumuloClass = f.NewCounterVec(prometheus.CounterOpts{
		Name: "qumulo_cosi_api_errors_total",
		Help: "Qumulo REST errors by RPC method, error_class and HTTP status code",
	}, []string{"method", "error_class", "status_code"})
	m.deleteIntent = f.NewCounterVec(prometheus.CounterOpts{
		Name: "qumulo_cosi_delete_intent_total",
		Help: "Managed bucket deletes by resolved data-retention intent and the source of that decision",
	}, []string{"intent", "source"})
	return m
}

// Gatherer returns the registry this Metrics was registered on, or nil when
// the registerer does not support gathering.
func (m *Metrics) Gatherer() prometheus.Gatherer {
	if m == nil {
		return nil
	}
	return m.gatherer
}

// Handler serves this Metrics' registry in Prometheus text format. It falls
// back to the default registry handler for a zero-value Metrics.
func (m *Metrics) Handler() http.Handler {
	if m != nil && m.gatherer != nil {
		return promhttp.HandlerFor(m.gatherer, promhttp.HandlerOpts{})
	}
	return promhttp.Handler()
}

// Metrics returns the Driver's metrics. It lets callers that only hold a
// Driver (for example the HTTP server in cmd) serve the same registry the
// RPC interceptor increments.
func (d *Driver) Metrics() *Metrics {
	if d == nil {
		return nil
	}
	return d.metrics
}

// ObserveDeleteIntent counts one resolved delete decision.
func (m *Metrics) ObserveDeleteIntent(intent, source string) {
	if m == nil || m.deleteIntent == nil {
		return
	}
	m.deleteIntent.WithLabelValues(intent, source).Inc()
}

// knownAPIErrorClasses is the whitelist of error_class values emitted as a
// metric label. Core could return any string; anything outside this set is
// collapsed to "unknown" so a hostile or buggy cluster cannot explode label
// cardinality (or smuggle unbounded strings into Prometheus).
var knownAPIErrorClasses = map[string]struct{}{
	qumulo.ErrClassFSEntryExists:       {},
	qumulo.ErrClassFSNoSuchEntry:       {},
	qumulo.ErrClassFSNotEmpty:          {},
	qumulo.ErrClassFSDirNotEmpty:       {},
	qumulo.ErrClassFSInvalidName:       {},
	qumulo.ErrClassS3BucketExists:      {},
	qumulo.ErrClassS3BucketNotFound:    {},
	qumulo.ErrClassS3UploadsInProgress: {},
	qumulo.ErrClassS3KeyLimit:          {},
	qumulo.ErrClassAuthNoSuchUser:      {},
	qumulo.ErrClassAuthUserExists:      {},
	qumulo.ErrClassAuthInvalidCreds:    {},
	qumulo.ErrClassAuthNotAuthorized:   {},
	qumulo.ErrClassRESTNotFound:        {},
	qumulo.ErrClassRESTInvalidRequest:  {},
	qumulo.ErrClassRESTPrecondition:    {},
	qumulo.ErrClassQuotaExists:         {},
}

// boundedErrorClass maps an API error to a whitelisted error_class label. An
// empty class is derived from the HTTP status exactly as the Qumulo client
// does when parsing an error envelope, so operators still see a useful class.
func boundedErrorClass(api *qumulo.APIError) string {
	if api == nil {
		return "unknown"
	}
	if api.ErrorClass != "" {
		if _, ok := knownAPIErrorClasses[api.ErrorClass]; ok {
			return api.ErrorClass
		}
		return "unknown"
	}
	switch api.StatusCode {
	case http.StatusNotFound:
		return qumulo.ErrClassRESTNotFound
	case http.StatusUnauthorized:
		return qumulo.ErrClassAuthInvalidCreds
	case http.StatusForbidden:
		return qumulo.ErrClassAuthNotAuthorized
	case http.StatusConflict:
		return qumulo.ErrClassFSEntryExists
	case http.StatusPreconditionFailed:
		return qumulo.ErrClassRESTPrecondition
	case http.StatusBadRequest:
		return qumulo.ErrClassRESTInvalidRequest
	default:
		return "unknown"
	}
}

// boundedStatusCode is the HTTP status as a label, or "0" for a value that
// cannot be a real HTTP response status.
func boundedStatusCode(api *qumulo.APIError) string {
	if api == nil || api.StatusCode < 100 || api.StatusCode > 599 {
		return "0"
	}
	return strconv.Itoa(api.StatusCode)
}

// boundedMethod keeps the operation label finite: gRPC only dispatches
// registered methods, so a FullMethod is already from a finite set. Anything
// empty or absurdly long (only possible from a synthetic caller) collapses.
func boundedMethod(method string) string {
	method = strings.TrimSpace(method)
	if method == "" || len(method) > 256 {
		return "unknown"
	}
	return method
}

// ObserveAPIError increments qumulo_cosi_api_errors_total when err carries a
// *qumulo.APIError anywhere in its chain. It is a no-op for other errors, so
// callers may invoke it unconditionally on a terminal RPC error. Counting
// happens once, at the RPC boundary (UnaryInterceptor): internal not-found
// probes that are handled as control flow never reach it.
func (m *Metrics) ObserveAPIError(err error, method string) {
	if m == nil || m.qumuloClass == nil || err == nil {
		return
	}
	api, ok := qumulo.AsAPIError(err)
	if !ok {
		return
	}
	m.qumuloClass.WithLabelValues(boundedMethod(method), boundedErrorClass(api), boundedStatusCode(api)).Inc()
}

// RecordAPIError is an alias for ObserveAPIError.
func (m *Metrics) RecordAPIError(err error, method string) {
	m.ObserveAPIError(err, method)
}

func (m *Metrics) UnaryInterceptor(log *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := handler(ctx, req)
		code := status.Code(err)
		if m != nil {
			if m.rpcCount != nil {
				m.rpcCount.WithLabelValues(info.FullMethod, code.String()).Inc()
			}
			if m.rpcLatency != nil {
				m.rpcLatency.WithLabelValues(info.FullMethod).Observe(time.Since(start).Seconds())
			}
			// toStatus preserves the *qumulo.APIError in the returned
			// error chain (see errors.go), so terminal Qumulo failures
			// are still visible here after conversion to a gRPC status.
			m.ObserveAPIError(err, info.FullMethod)
		}
		if log != nil {
			if err != nil {
				log.Warn("rpc failed", "method", info.FullMethod, "code", code.String(), "err", err)
			} else {
				log.Debug("rpc ok", "method", info.FullMethod, "dur", time.Since(start))
			}
		}
		return resp, err
	}
}
