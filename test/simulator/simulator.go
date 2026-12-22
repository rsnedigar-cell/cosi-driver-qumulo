package simulator

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

// FaultPoint selects where in a request lifecycle an injected fault applies.
type FaultPoint string

const (
	// FaultBeforeCommit returns the injected status/body before mutating state.
	FaultBeforeCommit FaultPoint = "before_commit"
	// FaultAfterCommit mutates state through the normal handler first, then
	// loses the response (injected status/body or a dropped connection).
	FaultAfterCommit FaultPoint = "after_commit"
	// FaultLatency delays the response before running the handler.
	FaultLatency FaultPoint = "latency"
)

// FaultRule describes a deterministic injected fault. Rules are matched in
// insertion order. A rule with Remaining left at its zero value triggers once;
// a negative Remaining is unlimited. NthOccurrence (or Nth) selects a 1-based
// matching request for one-shot rules.
type FaultRule struct {
	Name          string
	Method        string
	PathPrefix    string
	PathExact     string
	OperationName string
	FaultPoint    FaultPoint
	NthOccurrence int
	Nth           int
	Remaining     int

	StatusCode     int
	Body           string
	Headers        map[string]string
	ErrorClass     string
	Latency        time.Duration
	DropConnection bool

	matches int
}

// RequestRecord is one entry in the simulator audit trace.
type RequestRecord struct {
	Method       string
	Path         string
	StatusCode   int
	Committed    bool
	FaultApplied bool
	// FaultNotApplied marks a matched FaultAfterCommit rule whose handler did
	// not commit; the rule did not fire and must not degrade silently.
	FaultNotApplied bool
	FaultName       string
	Timestamp       time.Time
}

// ArraySimulatorOptions configures a new ArraySimulator.
type ArraySimulatorOptions struct {
	Profile               CoreVersionProfile
	ETagIfMatchMode       ETagIfMatchMode
	PolicyETagIfMatchMode ETagIfMatchMode
	PlainHTTP             bool
	RequireAuth           *bool
	Token                 string
	DirectoryPageSize     int
	SnapshotDeletePolls   int
	TreeDeletePolls       int
	TreeDeleteError       string
}

// ArraySimulator is a stateful, concurrency-safe in-process Qumulo REST array.
type ArraySimulator struct {
	*httptest.Server
	mu sync.Mutex

	profile             CoreVersionProfile
	etagMode            ETagIfMatchMode
	policyEtagMode      ETagIfMatchMode
	requireAuth         bool
	token               string
	mux                 *http.ServeMux
	faults              []*FaultRule
	trace               []RequestRecord
	unappliedFaults     uint64
	fileSeq             uint64
	exportSeq           int64
	shareSeq            int64
	snapshotSeq         int64
	userSeq             int64
	bucketSeq           int64
	files               map[string]*fileNode
	quotas              map[string]*quotaRecord
	buckets             map[string]*bucketRecord
	users               map[string]*userRecord
	accessKeys          map[string]*accessKeyRecord
	nfsExports          map[string]*nfsRecord
	smbShares           map[string]*smbRecord
	snapshots           map[int64]*snapshotRecord
	treeJobs            map[string]*treeDeleteRecord
	directoryPageSize   int
	snapshotDeletePolls int
	treeDeletePolls     int
	treeDeleteError     string
}

type fileNode struct {
	ID               string
	Path             string
	Type             string
	Mode             string
	Owner            string
	Group            string
	Body             []byte
	ACL              *qumulo.ACL
	ExplicitACL      bool
	ACLVersion       int
	Verifier         string
	AccessTime       string
	ModificationTime string
	CreationTime     string
}

type quotaRecord struct {
	ID      string
	Limit   int64
	Version int
}

type bucketRecord struct {
	Bucket        qumulo.Bucket
	Policy        *qumulo.Policy
	PolicyVersion int
	Uploads       map[string]qumulo.MultipartUpload
	NotEmpty      bool
	HasUploads    bool
}

type userRecord struct {
	ID           string
	Name         string
	Password     string
	PrimaryGroup string
}

type accessKeyRecord struct {
	AccessKeyID     string
	SecretAccessKey string
	Owner           qumulo.Identity
	CreationTime    string
}

type nfsRecord struct {
	Export  qumulo.NFSExport
	Version int
}

type smbRecord struct {
	Share   qumulo.SMBShare
	Version int
}

type snapshotRecord struct {
	Snap                 qumulo.Snapshot
	Tree                 map[string]*fileNode
	DeletePollsRemaining int
}

type treeDeleteRecord struct {
	ID               string
	Status           string
	RemainingPolls   int
	LastErrorMessage *string
}

// SimulatorState is a deep-copied view of the simulator's durable state.
type SimulatorState struct {
	Version        string
	Files          []FileState
	Quotas         []QuotaState
	Buckets        []BucketState
	AccessKeys     []AccessKeyState
	NFSExports     []NFSExportState
	SMBShares      []SMBShareState
	Snapshots      []SnapshotRecord
	TreeDeleteJobs []TreeDeleteJobState
}

type FileState struct {
	ID    string
	Path  string
	Type  string
	Mode  string
	Owner string
	Group string
	Size  int64
	Body  []byte
}

type QuotaState struct {
	ID    string
	Limit int64
	ETag  string
}

type BucketState struct {
	qumulo.Bucket
	Policy  *qumulo.Policy
	ETag    string
	Uploads []qumulo.MultipartUpload
}

type AccessKeyState struct {
	AccessKeyID     string
	SecretAccessKey string
	Owner           qumulo.Identity
	CreationTime    string
}

type NFSExportState struct {
	qumulo.NFSExport
	ETag string
}

type SMBShareState struct {
	qumulo.SMBShare
	ETag string
}

type SnapshotRecord struct {
	qumulo.Snapshot
}

type TreeDeleteJobState struct {
	ID               string
	Status           string
	RemainingPolls   int
	LastErrorMessage *string
}

// NewArraySimulator creates a TLS httptest-backed simulator for profile.
func NewArraySimulator(profile CoreVersionProfile) *ArraySimulator {
	return NewArraySimulatorWithOptions(ArraySimulatorOptions{Profile: profile})
}

// NewPlainArraySimulator creates a plain-HTTP httptest-backed simulator.
func NewPlainArraySimulator(profile CoreVersionProfile) *ArraySimulator {
	return NewArraySimulatorWithOptions(ArraySimulatorOptions{Profile: profile, PlainHTTP: true})
}

// NewPlainArraySimulatorWithOptions creates a plain-HTTP simulator with
// explicit options.
func NewPlainArraySimulatorWithOptions(opts ArraySimulatorOptions) *ArraySimulator {
	opts.PlainHTTP = true
	return NewArraySimulatorWithOptions(opts)
}

// NewArraySimulatorWithOptions creates a simulator with explicit options.
func NewArraySimulatorWithOptions(opts ArraySimulatorOptions) *ArraySimulator {
	profile := cloneProfile(opts.Profile)
	if profile.Version == "" {
		profile = MustRecordedProfile("7.11.0")
	}
	mode := opts.ETagIfMatchMode
	if mode == "" {
		mode = profile.ETagIfMatchMode
	}
	if mode == "" {
		mode = ETagIfMatchEnforced
	}
	policyMode := opts.PolicyETagIfMatchMode
	if policyMode == "" {
		if opts.ETagIfMatchMode != "" {
			policyMode = opts.ETagIfMatchMode
		} else if profile.PolicyETagIfMatchMode != "" {
			policyMode = profile.PolicyETagIfMatchMode
		} else {
			policyMode = mode
		}
	}
	token := strings.TrimSpace(opts.Token)
	if token == "" {
		token = "test-token"
	}
	requireAuth := true
	if opts.RequireAuth != nil {
		requireAuth = *opts.RequireAuth
	}
	s := &ArraySimulator{
		profile:             profile,
		etagMode:            mode,
		policyEtagMode:      policyMode,
		requireAuth:         requireAuth,
		token:               token,
		mux:                 http.NewServeMux(),
		directoryPageSize:   opts.DirectoryPageSize,
		snapshotDeletePolls: opts.SnapshotDeletePolls,
		treeDeletePolls:     opts.TreeDeletePolls,
		treeDeleteError:     opts.TreeDeleteError,
	}
	s.resetLocked()
	s.registerRoutes()
	handler := http.HandlerFunc(s.serveHTTP)
	if opts.PlainHTTP {
		s.Server = httptest.NewServer(handler)
	} else {
		s.Server = httptest.NewTLSServer(handler)
	}
	return s
}

// Profile returns a copy of the simulator's recorded Core version profile.
func (s *ArraySimulator) Profile() CoreVersionProfile {
	return cloneProfile(s.profile)
}

// ETagIfMatchMode returns the configured conditional-write validator mode.
func (s *ArraySimulator) ETagIfMatchMode() ETagIfMatchMode {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.etagMode
}

// PolicyETagIfMatchMode returns the configured bucket-policy validator mode.
func (s *ArraySimulator) PolicyETagIfMatchMode() ETagIfMatchMode {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policyEtagMode
}

// SetDirectoryPageSize updates the directory listing page size under the
// simulator mutex.
func (s *ArraySimulator) SetDirectoryPageSize(n int) {
	s.mu.Lock()
	s.directoryPageSize = n
	s.mu.Unlock()
}

// SetSnapshotDeletePolls updates how many snapshot GET polls a deletion
// remains visible with in_delete=true before disappearing.
func (s *ArraySimulator) SetSnapshotDeletePolls(n int) {
	s.mu.Lock()
	s.snapshotDeletePolls = n
	s.mu.Unlock()
}

// SetTreeDeletePolls updates how many RUNNING responses new tree-delete jobs
// return before reporting completion.
func (s *ArraySimulator) SetTreeDeletePolls(n int) {
	s.mu.Lock()
	s.treeDeletePolls = n
	s.mu.Unlock()
}

// SetTreeDeleteError configures the error message that makes new tree-delete
// jobs abort instead of completing.
func (s *ArraySimulator) SetTreeDeleteError(message string) {
	s.mu.Lock()
	s.treeDeleteError = message
	s.mu.Unlock()
}

// Token returns the bearer token accepted by the simulator.
func (s *ArraySimulator) Token() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token
}

func (s *ArraySimulator) registerRoutes() {
	s.mux.HandleFunc("/v1/session/login", s.handleLogin)
	s.mux.HandleFunc("/v1/version", s.handleVersion)
	s.mux.HandleFunc("/v1/file-system", s.handleFileSystem)
	s.mux.HandleFunc("/v1/s3/settings", s.handleS3Settings)
	s.mux.HandleFunc("/v1/s3/buckets/", s.handleBuckets)
	s.mux.HandleFunc("/v1/s3/buckets", s.handleBuckets)
	s.mux.HandleFunc("/v1/s3/access-keys/", s.handleAccessKeys)
	s.mux.HandleFunc("/v1/s3/access-keys", s.handleAccessKeys)
	s.mux.HandleFunc("/v1/users/", s.handleUsers)
	s.mux.HandleFunc("/v1/users", s.handleUsers)
	s.mux.HandleFunc("/v1/groups/", s.handleGroups)
	s.mux.HandleFunc("/v1/groups", s.handleGroups)
	s.mux.HandleFunc("/v1/files/quotas/", s.handleQuotas)
	s.mux.HandleFunc("/v1/files/quotas", s.handleQuotas)
	s.mux.HandleFunc("/v1/tree-delete/jobs/", s.handleTreeDelete)
	s.mux.HandleFunc("/v1/tree-delete/jobs", s.handleTreeDelete)
	s.mux.HandleFunc("/v1/files/", s.handleFiles)
	s.mux.HandleFunc("/v2/nfs/exports/", s.handleNFS)
	s.mux.HandleFunc("/v2/nfs/exports", s.handleNFS)
	s.mux.HandleFunc("/v3/nfs/exports/", s.handleNFS)
	s.mux.HandleFunc("/v3/nfs/exports", s.handleNFS)
	s.mux.HandleFunc("/v2/smb/shares/", s.handleSMB)
	s.mux.HandleFunc("/v2/smb/shares", s.handleSMB)
	s.mux.HandleFunc("/v3/smb/shares/", s.handleSMB)
	s.mux.HandleFunc("/v3/smb/shares", s.handleSMB)
	s.mux.HandleFunc("/v3/snapshots/", s.handleSnapshots)
	s.mux.HandleFunc("/v3/snapshots", s.handleSnapshots)
	s.mux.HandleFunc("/v2/snapshots/", s.handleSnapshots)
	s.mux.HandleFunc("/v2/snapshots", s.handleSnapshots)
}

// AddFault registers a fault rule.
func (s *ArraySimulator) AddFault(rule FaultRule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := rule
	if cp.NthOccurrence == 0 {
		cp.NthOccurrence = cp.Nth
	}
	if cp.Remaining == 0 {
		cp.Remaining = 1
	}
	if cp.Headers != nil {
		cp.Headers = cloneHeaders(cp.Headers)
	}
	cp.matches = 0
	s.faults = append(s.faults, &cp)
}

// AddFaults registers several rules in order.
func (s *ArraySimulator) AddFaults(rules ...FaultRule) {
	for _, rule := range rules {
		s.AddFault(rule)
	}
}

// ClearFaults removes all pending fault rules.
func (s *ArraySimulator) ClearFaults() {
	s.mu.Lock()
	s.faults = nil
	s.mu.Unlock()
}

// Faults returns copies of the remaining fault rules.
func (s *ArraySimulator) Faults() []FaultRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FaultRule, 0, len(s.faults))
	for _, rule := range s.faults {
		cp := *rule
		cp.Headers = cloneHeaders(rule.Headers)
		out = append(out, cp)
	}
	return out
}

func cloneHeaders(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Trace returns the audit trace recorded so far.
func (s *ArraySimulator) Trace() []RequestRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]RequestRecord(nil), s.trace...)
}

// ResetTrace clears the audit trace.
func (s *ArraySimulator) ResetTrace() {
	s.mu.Lock()
	s.trace = nil
	s.mu.Unlock()
}

func (s *ArraySimulator) record(rec RequestRecord) {
	s.mu.Lock()
	s.trace = append(s.trace, rec)
	if rec.FaultNotApplied {
		s.unappliedFaults++
	}
	s.mu.Unlock()
}

// UnappliedFaults returns the number of matched after-commit rules whose
// handler did not commit and therefore did not apply the fault.
func (s *ArraySimulator) UnappliedFaults() uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unappliedFaults
}

type simResponseWriter struct {
	underlying  http.ResponseWriter
	header      http.Header
	status      int
	wroteHeader bool
	committed   bool
	body        bytes.Buffer
}

func newSimResponseWriter(underlying http.ResponseWriter) *simResponseWriter {
	if underlying != nil {
		return &simResponseWriter{underlying: underlying, header: underlying.Header(), status: http.StatusOK}
	}
	return &simResponseWriter{header: make(http.Header), status: http.StatusOK}
}

func (w *simResponseWriter) Header() http.Header { return w.header }

func (w *simResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.status = code
	if w.underlying != nil {
		w.underlying.WriteHeader(code)
	}
}

func (w *simResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.underlying != nil {
		return w.underlying.Write(p)
	}
	return w.body.Write(p)
}

func markCommitted(w http.ResponseWriter) {
	if sw, ok := w.(*simResponseWriter); ok {
		sw.committed = true
	}
}

func writeCaptured(w http.ResponseWriter, status int, header http.Header, body []byte) {
	dst := w.Header()
	for key, values := range header {
		if strings.EqualFold(key, "Content-Length") {
			continue
		}
		for _, value := range values {
			dst.Add(key, value)
		}
	}
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}

func (s *ArraySimulator) serveHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now().UTC()
	if s.requireAuth && r.URL.Path != "/v1/session/login" {
		got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		s.mu.Lock()
		want := s.token
		s.mu.Unlock()
		if got != want {
			sw := newSimResponseWriter(w)
			writeErr(sw, http.StatusUnauthorized, qumulo.ErrClassAuthInvalidCreds, "invalid token")
			s.record(RequestRecord{Method: r.Method, Path: r.URL.Path, StatusCode: sw.status, Committed: false, FaultApplied: false, Timestamp: start})
			return
		}
	}

	rule := s.takeFault(r)
	faultApplied := false
	if rule != nil {
		switch rule.FaultPoint {
		case FaultBeforeCommit:
			if rule.DropConnection && dropConnection(w, func() {
				s.record(RequestRecord{Method: r.Method, Path: r.URL.Path, StatusCode: 0, Committed: false, FaultApplied: true, Timestamp: start})
			}) {
				return
			}
			sw := newSimResponseWriter(w)
			writeFault(sw, *rule)
			s.record(RequestRecord{Method: r.Method, Path: r.URL.Path, StatusCode: sw.status, Committed: false, FaultApplied: true, Timestamp: start})
			return
		case FaultAfterCommit:
			capture := newSimResponseWriter(nil)
			s.mux.ServeHTTP(capture, r)
			status := capture.status
			if !capture.wroteHeader {
				status = http.StatusOK
			}
			committed := capture.committed
			if committed {
				if rule.DropConnection && dropConnection(w, func() {
					s.record(RequestRecord{Method: r.Method, Path: r.URL.Path, StatusCode: 0, Committed: true, FaultApplied: true, Timestamp: start})
				}) {
					return
				}
				faultWriter := newSimResponseWriter(w)
				writeFault(faultWriter, *rule)
				s.record(RequestRecord{Method: r.Method, Path: r.URL.Path, StatusCode: faultWriter.status, Committed: true, FaultApplied: true, Timestamp: start})
				return
			}
			writeCaptured(w, status, capture.header, capture.body.Bytes())
			s.record(RequestRecord{
				Method: r.Method, Path: r.URL.Path, StatusCode: status,
				Committed: capture.committed, FaultApplied: false,
				FaultNotApplied: true, FaultName: rule.Name, Timestamp: start,
			})
			return
		case FaultLatency:
			if rule.Latency > 0 {
				timer := time.NewTimer(rule.Latency)
				select {
				case <-r.Context().Done():
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					s.record(RequestRecord{Method: r.Method, Path: r.URL.Path, StatusCode: 0, Committed: false, FaultApplied: true, Timestamp: start})
					return
				case <-timer.C:
				}
			}
			faultApplied = true
		}
	}

	sw := newSimResponseWriter(w)
	s.mux.ServeHTTP(sw, r)
	status := sw.status
	if !sw.wroteHeader {
		status = http.StatusOK
	}
	s.record(RequestRecord{Method: r.Method, Path: r.URL.Path, StatusCode: status, Committed: sw.committed, FaultApplied: faultApplied, Timestamp: start})
}

func (s *ArraySimulator) takeFault(r *http.Request) *FaultRule {
	op := OperationName(r.Method, r.URL.Path)
	requestPath := r.URL.Path
	escaped := r.URL.EscapedPath()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < len(s.faults); i++ {
		rule := s.faults[i]
		if rule.Method != "" && !strings.EqualFold(rule.Method, r.Method) {
			continue
		}
		if rule.OperationName != "" && rule.OperationName != op {
			continue
		}
		if rule.PathExact != "" && rule.PathExact != requestPath && rule.PathExact != escaped {
			continue
		}
		if rule.PathPrefix != "" && !strings.HasPrefix(requestPath, rule.PathPrefix) && !strings.HasPrefix(escaped, rule.PathPrefix) {
			continue
		}
		rule.matches++
		if rule.NthOccurrence > 0 && rule.matches != rule.NthOccurrence {
			continue
		}
		triggered := *rule
		if rule.NthOccurrence > 0 {
			s.faults = append(s.faults[:i], s.faults[i+1:]...)
		} else if rule.Remaining > 0 {
			rule.Remaining--
			if rule.Remaining == 0 {
				s.faults = append(s.faults[:i], s.faults[i+1:]...)
			}
		} else if rule.Remaining == 0 {
			s.faults = append(s.faults[:i], s.faults[i+1:]...)
		}
		if triggered.Headers != nil {
			triggered.Headers = cloneHeaders(triggered.Headers)
		}
		return &triggered
	}
	return nil
}

func writeFault(w http.ResponseWriter, rule FaultRule) {
	status := rule.StatusCode
	if status == 0 {
		status = http.StatusInternalServerError
	}
	for key, value := range rule.Headers {
		w.Header().Set(key, value)
	}
	if rule.Body != "" {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, rule.Body)
		return
	}
	class := rule.ErrorClass
	if class == "" {
		class = defaultFaultClass(status)
	}
	writeErr(w, status, class, fmt.Sprintf("injected %s fault", rule.FaultPoint))
}

func defaultFaultClass(status int) string {
	switch status {
	case http.StatusPreconditionFailed:
		return qumulo.ErrClassRESTPrecondition
	case http.StatusTooManyRequests:
		return "rate_limit_exceeded"
	case http.StatusBadRequest:
		return qumulo.ErrClassRESTInvalidRequest
	default:
		return "internal_error"
	}
}

// dropConnection hijacks the client connection, runs beforeClose while the
// client can still not observe EOF, then closes the socket. Recording the
// audit entry inside beforeClose guarantees the record is visible to a test
// as soon as the client observes the dropped connection.
func dropConnection(w http.ResponseWriter, beforeClose func()) bool {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return false
	}
	conn, _, err := hijacker.Hijack()
	if err != nil {
		return false
	}
	if beforeClose != nil {
		beforeClose()
	}
	_ = conn.Close()
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeErr(w http.ResponseWriter, status int, class, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(qumulo.APIError{
		ErrorClass:  class,
		Description: description,
		UserVisible: true,
	})
}

// OperationName maps a method and path to the stable operation identifier
// used by FaultRule.OperationName.
func OperationName(method, rawPath string) string {
	m := strings.ToUpper(method)
	p := rawPath
	if p == "" {
		p = "/"
	}
	switch {
	case p == "/v1/session/login":
		return "session.login"
	case p == "/v1/version":
		return "version.get"
	case p == "/v1/file-system":
		return "file_system.get"
	case p == "/v1/s3/settings":
		return "s3.settings.get"
	case p == "/v1/groups" || p == "/v1/groups/":
		return "group.list"
	case p == "/v1/users" || p == "/v1/users/":
		if m == http.MethodPost {
			return "user.create"
		}
		return "user.list"
	case strings.HasPrefix(p, "/v1/users/"):
		if m == http.MethodDelete {
			return "user.delete"
		}
		return "user.get"
	case p == "/v1/s3/access-keys" || p == "/v1/s3/access-keys/":
		if m == http.MethodPost {
			return "access_key.create"
		}
		return "access_key.list"
	case strings.HasPrefix(p, "/v1/s3/access-keys/"):
		return "access_key.delete"
	case p == "/v1/s3/buckets" || p == "/v1/s3/buckets/":
		if m == http.MethodPost {
			return "bucket.create"
		}
		return "bucket.list"
	case strings.HasPrefix(p, "/v1/s3/buckets/"):
		rest := strings.Trim(strings.TrimPrefix(p, "/v1/s3/buckets/"), "/")
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && parts[1] == "policy" {
			if m == http.MethodPut {
				return "bucket.policy.put"
			}
			return "bucket.policy.get"
		}
		if len(parts) >= 2 && parts[1] == "uploads" {
			if m == http.MethodDelete {
				return "upload.abort"
			}
			return "upload.list"
		}
		switch m {
		case http.MethodPost:
			return "bucket.create"
		case http.MethodPatch:
			return "bucket.patch"
		case http.MethodDelete:
			return "bucket.delete"
		case http.MethodGet:
			return "bucket.get"
		}
		return "bucket.other"
	case p == "/v1/files/quotas" || p == "/v1/files/quotas/":
		if m == http.MethodPost {
			return "quota.create"
		}
		return "quota.list"
	case strings.HasPrefix(p, "/v1/files/quotas/"):
		switch m {
		case http.MethodPost:
			return "quota.create"
		case http.MethodPut:
			return "quota.update"
		case http.MethodDelete:
			return "quota.delete"
		default:
			return "quota.get"
		}
	case strings.HasPrefix(p, "/v1/files/"):
		switch {
		case strings.HasSuffix(p, "/info/attributes"):
			if m == http.MethodPatch {
				return "file.attributes.patch"
			}
			return "file.attributes.get"
		case strings.HasSuffix(p, "/info/acl"):
			if m == http.MethodPut {
				return "file.acl.put"
			}
			return "file.acl.get"
		case strings.HasSuffix(p, "/copy-chunk"):
			return "file.copy_chunk"
		case strings.HasSuffix(p, "/aggregates/"):
			return "file.aggregates.get"
		case strings.HasSuffix(p, "/entries/") || strings.HasSuffix(p, "/entries"):
			if m == http.MethodPost {
				return "file.entries.post"
			}
			return "file.entries.list"
		case strings.HasSuffix(p, "/streams/"):
			return "file.streams.list"
		case strings.HasSuffix(p, "/user-metadata/"):
			return "file.user_metadata.list"
		case strings.HasSuffix(p, "/data"):
			if m == http.MethodPut {
				return "file.data.put"
			}
			return "file.data.get"
		default:
			if m == http.MethodDelete {
				return "file.delete"
			}
			return "file.get"
		}
	case strings.HasPrefix(p, "/v1/tree-delete/jobs"):
		if m == http.MethodPost {
			return "tree_delete.create"
		}
		return "tree_delete.get"
	case strings.HasPrefix(p, "/v2/nfs/exports"):
		return protocolOperationName("nfs", m, strings.TrimPrefix(p, "/v2/nfs/exports"))
	case strings.HasPrefix(p, "/v3/nfs/exports"):
		return protocolOperationName("nfs.v3", m, strings.TrimPrefix(p, "/v3/nfs/exports"))
	case strings.HasPrefix(p, "/v2/smb/shares"):
		return protocolOperationName("smb", m, strings.TrimPrefix(p, "/v2/smb/shares"))
	case strings.HasPrefix(p, "/v3/smb/shares"):
		return protocolOperationName("smb.v3", m, strings.TrimPrefix(p, "/v3/smb/shares"))
	case strings.HasPrefix(p, "/v3/snapshots"):
		rest := strings.Trim(strings.TrimPrefix(p, "/v3/snapshots"), "/")
		if rest == "" {
			if m == http.MethodPost {
				return "snapshot.create"
			}
			return "snapshot.list"
		}
		if m == http.MethodDelete {
			return "snapshot.delete"
		}
		return "snapshot.get"
	case strings.HasPrefix(p, "/v2/snapshots"):
		rest := strings.Trim(strings.TrimPrefix(p, "/v2/snapshots"), "/")
		if rest == "" {
			if m == http.MethodPost {
				return "snapshot.create"
			}
			return "snapshot.list"
		}
		if m == http.MethodDelete {
			return "snapshot.delete"
		}
		return "snapshot.get"
	}
	return strings.ToLower(m) + "." + strings.Trim(p, "/")
}

func protocolOperationName(kind, method, rest string) string {
	if strings.Trim(rest, "/") == "" {
		if method == http.MethodPost {
			return kind + ".create"
		}
		return kind + ".list"
	}
	switch method {
	case http.MethodGet:
		return kind + ".get"
	case http.MethodPut:
		return kind + ".replace"
	case http.MethodPatch:
		return kind + ".patch"
	case http.MethodDelete:
		return kind + ".delete"
	default:
		return kind + ".other"
	}
}

func (s *ArraySimulator) resetLocked() {
	s.faults = nil
	s.trace = nil
	s.unappliedFaults = 0
	s.fileSeq = 1
	s.exportSeq = 0
	s.shareSeq = 0
	s.snapshotSeq = 0
	s.userSeq = 499
	s.bucketSeq = 0
	s.files = map[string]*fileNode{}
	s.quotas = map[string]*quotaRecord{}
	s.buckets = map[string]*bucketRecord{}
	s.users = map[string]*userRecord{}
	s.accessKeys = map[string]*accessKeyRecord{}
	s.nfsExports = map[string]*nfsRecord{}
	s.smbShares = map[string]*smbRecord{}
	s.snapshots = map[int64]*snapshotRecord{}
	s.treeJobs = map[string]*treeDeleteRecord{}
	now := "2026-08-17T00:00:00Z"
	s.files["/"] = &fileNode{
		ID: "1", Path: "/", Type: qumulo.FileTypeDirectory, Mode: "0755",
		Owner: "500", Group: "513", ACLVersion: 1,
		AccessTime: now, ModificationTime: now, CreationTime: now,
	}
}

// Reset clears all mutable state, faults and the audit trace while preserving
// the configured profile, ETag mode, auth token and options.
func (s *ArraySimulator) Reset() {
	s.mu.Lock()
	s.resetLocked()
	s.mu.Unlock()
}

// SnapshotState returns a deep copy of the simulator's current state.
func (s *ArraySimulator) SnapshotState() SimulatorState {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := SimulatorState{Version: s.profile.RevisionID}
	paths := make([]string, 0, len(s.files))
	for p := range s.files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		n := s.files[p]
		state.Files = append(state.Files, FileState{
			ID: n.ID, Path: n.Path, Type: n.Type, Mode: n.Mode, Owner: n.Owner, Group: n.Group,
			Size: int64(len(n.Body)), Body: append([]byte(nil), n.Body...),
		})
	}
	quotaIDs := make([]string, 0, len(s.quotas))
	for id := range s.quotas {
		quotaIDs = append(quotaIDs, id)
	}
	sort.Strings(quotaIDs)
	for _, id := range quotaIDs {
		q := s.quotas[id]
		state.Quotas = append(state.Quotas, QuotaState{ID: q.ID, Limit: q.Limit, ETag: formatETag(q.Version, s.etagMode)})
	}
	bucketNames := make([]string, 0, len(s.buckets))
	for name := range s.buckets {
		bucketNames = append(bucketNames, name)
	}
	sort.Strings(bucketNames)
	for _, name := range bucketNames {
		b := s.buckets[name]
		var uploads []qumulo.MultipartUpload
		for _, u := range b.Uploads {
			uploads = append(uploads, u)
		}
		sort.Slice(uploads, func(i, j int) bool { return uploads[i].UploadID < uploads[j].UploadID })
		state.Buckets = append(state.Buckets, BucketState{
			Bucket: cloneBucket(b.Bucket), Policy: b.Policy.Clone(), ETag: formatETag(b.PolicyVersion, s.policyEtagMode), Uploads: uploads,
		})
	}
	keyIDs := make([]string, 0, len(s.accessKeys))
	for id := range s.accessKeys {
		keyIDs = append(keyIDs, id)
	}
	sort.Strings(keyIDs)
	for _, id := range keyIDs {
		k := s.accessKeys[id]
		state.AccessKeys = append(state.AccessKeys, AccessKeyState{
			AccessKeyID: k.AccessKeyID, SecretAccessKey: k.SecretAccessKey, Owner: cloneIdentity(k.Owner), CreationTime: k.CreationTime,
		})
	}
	exportIDs := make([]string, 0, len(s.nfsExports))
	for id := range s.nfsExports {
		exportIDs = append(exportIDs, id)
	}
	sort.Strings(exportIDs)
	for _, id := range exportIDs {
		e := s.nfsExports[id]
		state.NFSExports = append(state.NFSExports, NFSExportState{NFSExport: cloneNFSExport(e.Export), ETag: formatETag(e.Version, s.etagMode)})
	}
	shareIDs := make([]string, 0, len(s.smbShares))
	for id := range s.smbShares {
		shareIDs = append(shareIDs, id)
	}
	sort.Strings(shareIDs)
	for _, id := range shareIDs {
		sh := s.smbShares[id]
		state.SMBShares = append(state.SMBShares, SMBShareState{SMBShare: cloneSMBShare(sh.Share), ETag: formatETag(sh.Version, s.etagMode)})
	}
	snapIDs := make([]int64, 0, len(s.snapshots))
	for id := range s.snapshots {
		snapIDs = append(snapIDs, id)
	}
	sort.Slice(snapIDs, func(i, j int) bool { return snapIDs[i] < snapIDs[j] })
	for _, id := range snapIDs {
		state.Snapshots = append(state.Snapshots, SnapshotRecord{Snapshot: cloneSnapshot(s.snapshots[id].Snap)})
	}
	jobIDs := make([]string, 0, len(s.treeJobs))
	for id := range s.treeJobs {
		jobIDs = append(jobIDs, id)
	}
	sort.Strings(jobIDs)
	for _, id := range jobIDs {
		j := s.treeJobs[id]
		var msg *string
		if j.LastErrorMessage != nil {
			v := *j.LastErrorMessage
			msg = &v
		}
		state.TreeDeleteJobs = append(state.TreeDeleteJobs, TreeDeleteJobState{
			ID: j.ID, Status: j.Status, RemainingPolls: j.RemainingPolls, LastErrorMessage: msg,
		})
	}
	return state
}

// SeedFile installs or replaces a file/directory for tests and returns its ID.
func (s *ArraySimulator) SeedFile(fsPath, fileType string, body []byte) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean := cleanPath(fsPath)
	s.ensureParentsLocked(clean)
	if fileType == "" {
		fileType = qumulo.FileTypeFile
	}
	node := s.files[clean]
	if node == nil {
		node = s.newNodeLocked(clean, fileType, defaultModeForType(fileType))
	}
	node.Type = fileType
	node.Body = append([]byte(nil), body...)
	if fileType == qumulo.FileTypeDirectory {
		node.Body = nil
	}
	return node.ID
}

func cloneSnapshot(snap qumulo.Snapshot) qumulo.Snapshot {
	cp := snap
	if snap.PolicyID != nil {
		v := *snap.PolicyID
		cp.PolicyID = &v
	}
	if snap.Expiration != nil {
		v := *snap.Expiration
		cp.Expiration = &v
	}
	return cp
}

func cloneIdentity(identity qumulo.Identity) qumulo.Identity {
	cp := identity
	if identity.UID != nil {
		v := *identity.UID
		cp.UID = &v
	}
	if identity.GID != nil {
		v := *identity.GID
		cp.GID = &v
	}
	return cp
}

func cloneBucket(bucket qumulo.Bucket) qumulo.Bucket {
	cp := bucket
	if bucket.LockConfig.DefaultRetention != nil {
		v := *bucket.LockConfig.DefaultRetention
		cp.LockConfig.DefaultRetention = &v
	}
	return cp
}

func cloneACL(acl *qumulo.ACL) *qumulo.ACL {
	if acl == nil {
		return nil
	}
	raw, err := json.Marshal(acl)
	if err != nil {
		cp := *acl
		return &cp
	}
	var out qumulo.ACL
	if err := json.Unmarshal(raw, &out); err != nil {
		cp := *acl
		return &cp
	}
	return &out
}

func cloneNode(n *fileNode) *fileNode {
	if n == nil {
		return nil
	}
	cp := *n
	cp.Body = append([]byte(nil), n.Body...)
	cp.ACL = cloneACL(n.ACL)
	return &cp
}

func versionAtLeast(version string, wantMajor, wantMinor, wantPatch int) bool {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return true
	}
	nums := make([]int, 3)
	for i := 0; i < 3 && i < len(parts); i++ {
		digits := parts[i]
		for j, r := range digits {
			if r < '0' || r > '9' {
				digits = digits[:j]
				break
			}
		}
		if digits == "" {
			return true
		}
		nums[i], _ = strconv.Atoi(digits)
	}
	want := []int{wantMajor, wantMinor, wantPatch}
	for i := 0; i < 3; i++ {
		if nums[i] != want[i] {
			return nums[i] > want[i]
		}
	}
	return true
}

func (s *ArraySimulator) nfsSupportsRequireTLS() bool {
	return versionAtLeast(s.profile.Version, 7, 11, 0)
}

func (s *ArraySimulator) normalizeNFSRestrictions(in []qumulo.NFSRestriction) []qumulo.NFSRestriction {
	out := make([]qumulo.NFSRestriction, len(in))
	for i, r := range in {
		cp := r
		cp.HostRestrictions = append([]string(nil), r.HostRestrictions...)
		if r.MapToUser != nil {
			v := *r.MapToUser
			cp.MapToUser = &v
		}
		if r.MapToGroup != nil {
			v := *r.MapToGroup
			cp.MapToGroup = &v
		}
		if r.RequireTLS != nil {
			v := *r.RequireTLS
			cp.RequireTLS = &v
		}
		if !s.nfsSupportsRequireTLS() {
			// require_tls did not exist before Core 7.11.0.
			cp.RequireTLS = nil
		}
		out[i] = cp
	}
	return out
}

func cloneNFSExport(e qumulo.NFSExport) qumulo.NFSExport {
	cp := e
	cp.Restrictions = make([]qumulo.NFSRestriction, len(e.Restrictions))
	for i, r := range e.Restrictions {
		cp.Restrictions[i] = r
		cp.Restrictions[i].HostRestrictions = append([]string(nil), r.HostRestrictions...)
		if r.MapToUser != nil {
			v := *r.MapToUser
			cp.Restrictions[i].MapToUser = &v
		}
		if r.MapToGroup != nil {
			v := *r.MapToGroup
			cp.Restrictions[i].MapToGroup = &v
		}
		if r.RequireTLS != nil {
			v := *r.RequireTLS
			cp.Restrictions[i].RequireTLS = &v
		}
	}
	cp.FieldsToPresentAs32Bit = append([]qumulo.NFS32BitField(nil), e.FieldsToPresentAs32Bit...)
	return cp
}

func cloneSMBShare(sh qumulo.SMBShare) qumulo.SMBShare {
	cp := sh
	cp.Permissions = make([]qumulo.SMBSharePermission, len(sh.Permissions))
	for i, p := range sh.Permissions {
		cp.Permissions[i] = p
		cp.Permissions[i].Trustee = cloneIdentity(p.Trustee)
		cp.Permissions[i].Rights = append([]qumulo.SMBRight(nil), p.Rights...)
	}
	cp.NetworkPermissions = make([]qumulo.SMBNetworkPermission, len(sh.NetworkPermissions))
	for i, p := range sh.NetworkPermissions {
		cp.NetworkPermissions[i] = p
		cp.NetworkPermissions[i].AddressRanges = append([]string(nil), p.AddressRanges...)
		cp.NetworkPermissions[i].Rights = append([]qumulo.SMBRight(nil), p.Rights...)
	}
	return cp
}

func formatETag(version int, mode ETagIfMatchMode) string {
	if mode == ETagIfMatchAbsent {
		return ""
	}
	base := `"` + strconv.Itoa(version) + `"`
	if mode == ETagIfMatchWeak {
		return "W/" + base
	}
	return base
}

func normalizeETag(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "W/")
	return strings.Trim(s, `"`)
}

func ifMatchAllows(r *http.Request, version int, mode ETagIfMatchMode) bool {
	if mode == ETagIfMatchIgnored || mode == ETagIfMatchAbsent {
		return true
	}
	header := strings.TrimSpace(r.Header.Get("If-Match"))
	if header == "" || header == "*" {
		return true
	}
	if strings.Contains(header, ",") {
		// Multiple validators: any matching one permits the write.
		for _, candidate := range strings.Split(header, ",") {
			if normalizeETag(candidate) == strconv.Itoa(version) {
				return true
			}
		}
		return false
	}
	if mode == ETagIfMatchWeak && strings.HasPrefix(header, "W/") {
		return normalizeETag(header) == strconv.Itoa(version)
	}
	return normalizeETag(header) == strconv.Itoa(version)
}

func bumpVersion(version int, mode ETagIfMatchMode) int {
	if mode == ETagIfMatchIgnored || mode == ETagIfMatchAbsent {
		return version
	}
	return version + 1
}

func defaultModeForType(fileType string) string {
	if fileType == qumulo.FileTypeDirectory {
		return "0755"
	}
	return "0644"
}

func cleanPath(raw string) string {
	if raw == "" {
		return "/"
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	clean := path.Clean(raw)
	if clean == "." {
		return "/"
	}
	return clean
}

func pathParent(p string) string {
	p = strings.TrimRight(p, "/")
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

func (s *ArraySimulator) ensureParentsLocked(p string) {
	if p == "/" {
		return
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	current := "/"
	for i := 0; i < len(parts)-1; i++ {
		next := "/" + parts[i]
		if current != "/" {
			next = current + "/" + parts[i]
		}
		if _, ok := s.files[next]; !ok {
			s.newNodeLocked(next, qumulo.FileTypeDirectory, "0755")
		}
		current = next
	}
}

func (s *ArraySimulator) newNodeLocked(p, fileType, mode string) *fileNode {
	s.fileSeq++
	id := strconv.FormatUint(s.fileSeq, 10)
	for s.findByIdLocked(id) != nil {
		s.fileSeq++
		id = strconv.FormatUint(s.fileSeq, 10)
	}
	now := "2026-08-17T00:00:00Z"
	node := &fileNode{
		ID: id, Path: p, Type: fileType, Mode: mode, Owner: "500", Group: "513", ACLVersion: 1,
		AccessTime: now, ModificationTime: now, CreationTime: now,
	}
	s.files[p] = node
	return node
}

func (s *ArraySimulator) findByIdLocked(id string) *fileNode {
	for _, node := range s.files {
		if node.ID == id {
			return node
		}
	}
	return nil
}

func (s *ArraySimulator) deleteNodeLocked(node *fileNode) {
	delete(s.files, node.Path)
	delete(s.quotas, node.ID)
}

func (s *ArraySimulator) dropSubtreeLocked(node *fileNode) {
	if node == nil {
		return
	}
	prefix := strings.TrimRight(node.Path, "/") + "/"
	if node.Path == "/" {
		return
	}
	for p, n := range s.files {
		if p == node.Path || strings.HasPrefix(p, prefix) {
			delete(s.files, p)
			delete(s.quotas, n.ID)
		}
	}
}

func (s *ArraySimulator) cloneSubtreeLocked(root *fileNode) map[string]*fileNode {
	out := map[string]*fileNode{}
	if root == nil {
		return out
	}
	prefix := strings.TrimRight(root.Path, "/") + "/"
	for p, n := range s.files {
		if p == root.Path || strings.HasPrefix(p, prefix) {
			out[p] = cloneNode(n)
		}
	}
	return out
}

func (s *ArraySimulator) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	if strings.TrimSpace(in.Username) == "" || in.Password == "" {
		writeErr(w, http.StatusUnauthorized, qumulo.ErrClassAuthInvalidCreds, "bad login")
		return
	}
	s.mu.Lock()
	token := s.token
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"bearer_token": token})
}

func (s *ArraySimulator) handleVersion(w http.ResponseWriter, _ *http.Request) {
	if raw, ok := s.profile.Fixture(FixtureVersion); ok {
		var info qumulo.VersionInfo
		if err := json.Unmarshal(raw, &info); err == nil && info.RevisionID != "" {
			writeJSON(w, http.StatusOK, info)
			return
		}
	}
	writeJSON(w, http.StatusOK, qumulo.VersionInfo{RevisionID: s.profile.RevisionID})
}

// handleFileSystem serves Core's filesystem statistics. Only the documented
// path is routed; a trailing slash is a different, unregistered path.
func (s *ArraySimulator) handleFileSystem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	raw, ok := s.profile.Fixture(FixtureFileSystem)
	if !ok {
		writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "file system statistics are not recorded for this profile")
		return
	}
	writeJSON(w, http.StatusOK, raw)
}

func (s *ArraySimulator) handleS3Settings(w http.ResponseWriter, _ *http.Request) {
	if raw, ok := s.profile.Fixture(FixtureS3Settings); ok {
		var settings qumulo.S3Settings
		if err := json.Unmarshal(raw, &settings); err == nil {
			writeJSON(w, http.StatusOK, settings)
			return
		}
	}
	writeJSON(w, http.StatusOK, qumulo.S3Settings{Enabled: true, BasePath: "/", HTTPS: true, Port: 9000})
}

func (s *ArraySimulator) handleGroups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, []qumulo.LocalGroup{
		{ID: "513", Name: "Users"},
		{ID: "514", Name: "Guests"},
	})
}

func (s *ArraySimulator) handleUsers(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/users"), "/")
	switch {
	case id == "" && r.Method == http.MethodGet:
		names := make([]string, 0, len(s.users))
		for name := range s.users {
			names = append(names, name)
		}
		sort.Strings(names)
		list := make([]qumulo.LocalUser, 0, len(names))
		for _, name := range names {
			u := s.users[name]
			list = append(list, qumulo.LocalUser{ID: u.ID, Name: u.Name, PrimaryGroup: u.PrimaryGroup})
		}
		writeJSON(w, http.StatusOK, list)
	case id == "" && r.Method == http.MethodPost:
		var in struct {
			Name         string `json:"name"`
			Password     string `json:"password"`
			PrimaryGroup string `json:"primary_group"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Name) == "" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "user name is required")
			return
		}
		if _, exists := s.users[in.Name]; exists {
			writeErr(w, http.StatusConflict, qumulo.ErrClassAuthUserExists, "user exists")
			return
		}
		s.userSeq++
		u := &userRecord{ID: strconv.FormatInt(s.userSeq, 10), Name: in.Name, Password: in.Password, PrimaryGroup: in.PrimaryGroup}
		s.users[u.Name] = u
		markCommitted(w)
		writeJSON(w, http.StatusOK, qumulo.LocalUser{ID: u.ID, Name: u.Name, PrimaryGroup: u.PrimaryGroup})
	case id != "" && r.Method == http.MethodDelete:
		for name, u := range s.users {
			if u.ID == id || name == id {
				delete(s.users, name)
				markCommitted(w)
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		writeErr(w, http.StatusNotFound, qumulo.ErrClassAuthNoSuchUser, "no user")
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) lookupUserLocked(identity qumulo.Identity) *userRecord {
	if identity.AuthID != "" {
		for _, u := range s.users {
			if u.ID == identity.AuthID {
				return u
			}
		}
	}
	if identity.Name != "" {
		return s.users[identity.Name]
	}
	return nil
}

func (s *ArraySimulator) handleAccessKeys(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/s3/access-keys"), "/")
	switch {
	case rest == "" && r.Method == http.MethodGet:
		user := strings.TrimSpace(r.URL.Query().Get("user"))
		if user != "" && s.profile.AccessKeyUserCannotCombineWithPaging &&
			(r.URL.Query().Get("limit") != "" || r.URL.Query().Get("after") != "") {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "user cannot be combined with limit or after")
			return
		}
		var filterID, filterName string
		if user != "" {
			if strings.HasPrefix(user, "auth_id:") {
				filterID = strings.TrimPrefix(user, "auth_id:")
				filterName = ""
			} else if s.profile.AuthIDUserReference {
				if u := s.users[user]; u != nil {
					filterID = u.ID
				} else {
					writeErr(w, http.StatusNotFound, qumulo.ErrClassAuthNoSuchUser, "no such user")
					return
				}
			} else {
				filterID, filterName = user, user
			}
		}
		ids := make([]string, 0, len(s.accessKeys))
		for id := range s.accessKeys {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		entries := make([]qumulo.AccessKey, 0, len(ids))
		for _, id := range ids {
			k := s.accessKeys[id]
			if user != "" {
				if filterID != "" && k.Owner.AuthID == filterID {
					// matched by immutable identity
				} else if filterName != "" && k.Owner.Name == filterName {
					// legacy name fallback
				} else {
					continue
				}
			}
			entries = append(entries, qumulo.AccessKey{
				AccessKeyID:  k.AccessKeyID,
				Owner:        cloneIdentity(k.Owner),
				CreationTime: k.CreationTime,
			})
		}
		limit := 0
		if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
			parsed, err := strconv.Atoi(rawLimit)
			if err != nil || parsed <= 0 {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid limit")
				return
			}
			limit = parsed
		}
		start := 0
		if after := strings.TrimSpace(r.URL.Query().Get("after")); after != "" {
			found := false
			for i := range entries {
				if entries[i].AccessKeyID == after {
					start = i + 1
					found = true
					break
				}
			}
			if !found {
				// Accept an opaque numeric position cursor as well so clients
				// following paging.next from older recordings make progress.
				if offset, err := strconv.Atoi(after); err == nil && offset >= 0 && offset <= len(entries) {
					start = offset
				} else {
					writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid cursor")
					return
				}
			}
		}
		end := len(entries)
		if limit > 0 && end > start+limit {
			end = start + limit
		}
		var next any
		if end < len(entries) {
			query := url.Values{}
			query.Set("after", entries[end-1].AccessKeyID)
			if limit > 0 {
				query.Set("limit", strconv.Itoa(limit))
			}
			if user != "" {
				query.Set("user", user)
			}
			next = "?" + query.Encode()
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": entries[start:end], "paging": map[string]any{"next": next}})
	case rest == "" && r.Method == http.MethodPost:
		var in struct {
			User qumulo.Identity `json:"user"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid access key request")
			return
		}
		u := s.lookupUserLocked(in.User)
		if u == nil {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassAuthNoSuchUser, "no user")
			return
		}
		count := 0
		for _, k := range s.accessKeys {
			if k.Owner.AuthID == u.ID {
				count++
			}
		}
		if count >= 2 {
			writeErr(w, http.StatusConflict, qumulo.ErrClassS3KeyLimit, "access key limit reached")
			return
		}
		kid := "AKIA" + randHex(8)
		for s.accessKeys[kid] != nil {
			kid = "AKIA" + randHex(8)
		}
		k := &accessKeyRecord{
			AccessKeyID:     kid,
			SecretAccessKey: "secret-" + randHex(16),
			Owner:           qumulo.Identity{Name: u.Name, AuthID: u.ID, Domain: "LOCAL"},
			CreationTime:    "2026-08-17T00:00:00Z",
		}
		s.accessKeys[kid] = k
		markCommitted(w)
		writeJSON(w, http.StatusOK, qumulo.AccessKey{
			AccessKeyID: k.AccessKeyID, SecretAccessKey: k.SecretAccessKey, Owner: k.Owner, CreationTime: k.CreationTime,
		})
	case rest != "" && r.Method == http.MethodDelete:
		if _, ok := s.accessKeys[rest]; !ok {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "no key")
			return
		}
		delete(s.accessKeys, rest)
		markCommitted(w)
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) handleBuckets(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/s3/buckets"), "/")
	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			names := make([]string, 0, len(s.buckets))
			for name := range s.buckets {
				names = append(names, name)
			}
			sort.Strings(names)
			list := make([]qumulo.Bucket, 0, len(names))
			for _, name := range names {
				list = append(list, s.buckets[name].Bucket)
			}
			writeJSON(w, http.StatusOK, map[string]any{"buckets": list})
		case http.MethodPost:
			var in qumulo.CreateBucketRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Name) == "" {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "bucket name is required")
				return
			}
			if _, exists := s.buckets[in.Name]; exists {
				writeErr(w, http.StatusConflict, qumulo.ErrClassS3BucketExists, "bucket exists")
				return
			}
			fsPath := in.Path
			if fsPath == "" {
				fsPath = "/" + in.Name
			}
			fsPath = cleanPath(fsPath)
			if node := s.files[fsPath]; node != nil {
				_ = node
			} else {
				if in.CreateFSPath != nil && !*in.CreateFSPath {
					writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "missing bucket root")
					return
				}
				s.ensureParentsLocked(fsPath)
				s.newNodeLocked(fsPath, qumulo.FileTypeDirectory, "0755")
			}
			s.bucketSeq++
			b := &bucketRecord{
				Bucket: qumulo.Bucket{
					Name:         in.Name,
					CreationTime: time.Unix(1700000000+s.bucketSeq, 0).UTC().Format(time.RFC3339Nano),
					Path:         fsPath,
					Versioning:   "Unversioned",
				},
				Policy:        qumulo.EmptyPolicy(),
				PolicyVersion: 1,
				Uploads:       map[string]qumulo.MultipartUpload{},
			}
			if in.ObjectLockEnabled != nil && *in.ObjectLockEnabled {
				b.Bucket.LockConfig.Enabled = true
			}
			s.buckets[in.Name] = b
			markCommitted(w)
			writeJSON(w, http.StatusOK, b.Bucket)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}
	parts := strings.Split(rest, "/")
	name := parts[0]
	// Core 7.9.2.2 exposes no GET-by-name: clients list and filter.
	if len(parts) == 1 && r.Method == http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	b, ok := s.buckets[name]
	if !ok {
		writeErr(w, http.StatusNotFound, qumulo.ErrClassS3BucketNotFound, "no such bucket")
		return
	}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodPatch:
			var in qumulo.PatchBucketRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, err.Error())
				return
			}
			if in.Versioning != nil {
				b.Bucket.Versioning = *in.Versioning
			}
			if in.LockConfig != nil {
				b.Bucket.LockConfig = *in.LockConfig
			}
			if in.AnonymousAccessEnabled != nil {
				b.Bucket.AnonymousAccessEnabled = *in.AnonymousAccessEnabled
			}
			markCommitted(w)
			writeJSON(w, http.StatusOK, b.Bucket)
		case http.MethodDelete:
			delRoot := r.URL.Query().Get("delete-root-dir") == "true"
			if delRoot && b.HasUploads {
				writeErr(w, http.StatusConflict, qumulo.ErrClassS3UploadsInProgress, "uploads in progress")
				return
			}
			if delRoot && b.NotEmpty {
				writeErr(w, http.StatusConflict, qumulo.ErrClassFSNotEmpty, "root dir not empty")
				return
			}
			delete(s.buckets, name)
			if delRoot {
				if node := s.files[b.Bucket.Path]; node != nil {
					s.dropSubtreeLocked(node)
				}
			}
			markCommitted(w)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}
	switch parts[1] {
	case "policy":
		s.handleBucketPolicy(w, r, b)
	case "uploads":
		s.handleUploads(w, r, b, parts[2:])
	default:
		writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "unknown bucket subresource")
	}
}

func (s *ArraySimulator) handleBucketPolicy(w http.ResponseWriter, r *http.Request, b *bucketRecord) {
	switch r.Method {
	case http.MethodGet:
		if etag := formatETag(b.PolicyVersion, s.policyEtagMode); etag != "" {
			w.Header().Set("ETag", etag)
		}
		writeJSON(w, http.StatusOK, b.Policy)
	case http.MethodPut:
		if !ifMatchAllows(r, b.PolicyVersion, s.policyEtagMode) {
			writeErr(w, http.StatusPreconditionFailed, qumulo.ErrClassRESTPrecondition, "etag mismatch")
			return
		}
		var p qumulo.Policy
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, err.Error())
			return
		}
		b.Policy = p.Clone()
		b.PolicyVersion = bumpVersion(b.PolicyVersion, s.policyEtagMode)
		if etag := formatETag(b.PolicyVersion, s.policyEtagMode); etag != "" {
			w.Header().Set("ETag", etag)
		}
		markCommitted(w)
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) handleUploads(w http.ResponseWriter, r *http.Request, b *bucketRecord, rest []string) {
	if len(rest) == 0 || strings.Trim(rest[0], "/") == "" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		uploads := make([]qumulo.MultipartUpload, 0, len(b.Uploads))
		for _, u := range b.Uploads {
			uploads = append(uploads, u)
		}
		sort.Slice(uploads, func(i, j int) bool { return uploads[i].UploadID < uploads[j].UploadID })
		writeJSON(w, http.StatusOK, map[string]any{"uploads": uploads, "paging": map[string]any{"next": nil}})
		return
	}
	id := strings.Trim(rest[len(rest)-1], "/")
	if r.Method == http.MethodDelete {
		delete(b.Uploads, id)
		if len(b.Uploads) == 0 {
			b.HasUploads = false
		}
		markCommitted(w)
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (s *ArraySimulator) handleQuotas(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/files/quotas"), "/")
	switch r.Method {
	case http.MethodGet:
		q, ok := s.quotas[id]
		if !ok {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "quota not found")
			return
		}
		w.Header().Set("ETag", formatETag(q.Version, s.etagMode))
		writeJSON(w, http.StatusOK, qumulo.Quota{ID: q.ID, Limit: q.Limit})
	case http.MethodPost:
		var q qumulo.Quota
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.ID == "" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid quota")
			return
		}
		if _, exists := s.quotas[q.ID]; exists {
			writeErr(w, http.StatusConflict, qumulo.ErrClassQuotaExists, "quota exists")
			return
		}
		s.quotas[q.ID] = &quotaRecord{ID: q.ID, Limit: q.Limit, Version: 1}
		w.Header().Set("ETag", formatETag(1, s.etagMode))
		markCommitted(w)
		writeJSON(w, http.StatusOK, qumulo.Quota{ID: q.ID, Limit: q.Limit})
	case http.MethodPut:
		q, exists := s.quotas[id]
		if !exists {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "quota not found")
			return
		}
		if !ifMatchAllows(r, q.Version, s.etagMode) {
			writeErr(w, http.StatusPreconditionFailed, qumulo.ErrClassRESTPrecondition, "etag mismatch")
			return
		}
		var in qumulo.Quota
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid quota")
			return
		}
		q.Limit = in.Limit
		q.Version = bumpVersion(q.Version, s.etagMode)
		w.Header().Set("ETag", formatETag(q.Version, s.etagMode))
		markCommitted(w)
		writeJSON(w, http.StatusOK, qumulo.Quota{ID: q.ID, Limit: q.Limit})
	case http.MethodDelete:
		delete(s.quotas, id)
		markCommitted(w)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) handleNFS(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v3 := strings.HasPrefix(r.URL.Path, "/v3/")
	prefix := "/v2/nfs/exports/"
	if v3 {
		prefix = "/v3/nfs/exports/"
	}
	ref := strings.TrimPrefix(r.URL.Path, prefix)
	if ref == r.URL.Path {
		// Path without trailing slash (/v2/nfs/exports).
		ref = ""
	}
	if ref == "" && r.Method == http.MethodGet {
		ids := make([]string, 0, len(s.nfsExports))
		for id := range s.nfsExports {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		list := make([]qumulo.NFSExport, 0, len(ids))
		for _, id := range ids {
			export := cloneNFSExport(s.nfsExports[id].Export)
			if !s.nfsSupportsRequireTLS() {
				for i := range export.Restrictions {
					export.Restrictions[i].RequireTLS = nil
				}
			}
			list = append(list, export)
		}
		if v3 {
			writeJSON(w, http.StatusOK, map[string]any{"entries": list})
		} else {
			writeJSON(w, http.StatusOK, list)
		}
		return
	}
	if ref == "" && r.Method == http.MethodPost {
		var req qumulo.NFSExportRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ExportPath) == "" || strings.TrimSpace(req.FSPath) == "" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "export_path and fs_path are required")
			return
		}
		for _, existing := range s.nfsExports {
			if existing.Export.ExportPath == req.ExportPath {
				writeErr(w, http.StatusConflict, qumulo.ErrClassFSEntryExists, "export already exists")
				return
			}
		}
		if s.files[cleanPath(req.FSPath)] == nil && r.URL.Query().Get("allow-fs-path-create") != "true" {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "filesystem path does not exist")
			return
		}
		s.exportSeq++
		id := strconv.FormatInt(s.exportSeq, 10)
		e := qumulo.NFSExport{
			ID: id, ExportPath: req.ExportPath, FSPath: req.FSPath, Description: req.Description,
			Restrictions:           s.normalizeNFSRestrictions(req.Restrictions),
			FieldsToPresentAs32Bit: append([]qumulo.NFS32BitField(nil), req.FieldsToPresentAs32Bit...),
			TenantID:               req.TenantID,
		}
		s.nfsExports[id] = &nfsRecord{Export: e, Version: 1}
		w.Header().Set("ETag", formatETag(1, s.etagMode))
		markCommitted(w)
		writeJSON(w, http.StatusOK, cloneNFSExport(e))
		return
	}
	record := s.resolveNFSLocked(ref)
	if record == nil {
		writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "export not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("ETag", formatETag(record.Version, s.etagMode))
		export := cloneNFSExport(record.Export)
		if !s.nfsSupportsRequireTLS() {
			for i := range export.Restrictions {
				export.Restrictions[i].RequireTLS = nil
			}
		}
		writeJSON(w, http.StatusOK, export)
	case http.MethodPatch, http.MethodPut:
		if !ifMatchAllows(r, record.Version, s.etagMode) {
			writeErr(w, http.StatusPreconditionFailed, qumulo.ErrClassRESTPrecondition, "etag mismatch")
			return
		}
		if r.Method == http.MethodPut {
			var req qumulo.NFSExportRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid export")
				return
			}
			record.Export.ExportPath = req.ExportPath
			record.Export.FSPath = req.FSPath
			record.Export.Description = req.Description
			record.Export.Restrictions = s.normalizeNFSRestrictions(req.Restrictions)
			record.Export.FieldsToPresentAs32Bit = append([]qumulo.NFS32BitField(nil), req.FieldsToPresentAs32Bit...)
			record.Export.TenantID = req.TenantID
		} else {
			var req qumulo.PatchNFSExportRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid export patch")
				return
			}
			if req.ExportPath != nil {
				record.Export.ExportPath = *req.ExportPath
			}
			if req.TenantID != nil {
				record.Export.TenantID = *req.TenantID
			}
			if req.FSPath != nil {
				record.Export.FSPath = *req.FSPath
			}
			if req.Description != nil {
				record.Export.Description = *req.Description
			}
			if req.Restrictions != nil {
				record.Export.Restrictions = s.normalizeNFSRestrictions(*req.Restrictions)
			}
			if req.FieldsToPresentAs32Bit != nil {
				record.Export.FieldsToPresentAs32Bit = append([]qumulo.NFS32BitField(nil), (*req.FieldsToPresentAs32Bit)...)
			}
		}
		record.Version = bumpVersion(record.Version, s.etagMode)
		w.Header().Set("ETag", formatETag(record.Version, s.etagMode))
		markCommitted(w)
		writeJSON(w, http.StatusOK, cloneNFSExport(record.Export))
	case http.MethodDelete:
		if !ifMatchAllows(r, record.Version, s.etagMode) {
			writeErr(w, http.StatusPreconditionFailed, qumulo.ErrClassRESTPrecondition, "etag mismatch")
			return
		}
		delete(s.nfsExports, record.Export.ID)
		markCommitted(w)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) resolveNFSLocked(ref string) *nfsRecord {
	ref = strings.TrimSpace(ref)
	if record, ok := s.nfsExports[ref]; ok {
		return record
	}
	decoded := ref
	if unescaped, err := url.PathUnescape(ref); err == nil {
		decoded = unescaped
	}
	for _, record := range s.nfsExports {
		if record.Export.ExportPath == ref || record.Export.ExportPath == decoded {
			return record
		}
	}
	return nil
}

func (s *ArraySimulator) handleSMB(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v3 := strings.HasPrefix(r.URL.Path, "/v3/")
	prefix := "/v2/smb/shares/"
	if v3 {
		prefix = "/v3/smb/shares/"
	}
	ref := strings.TrimPrefix(r.URL.Path, prefix)
	if ref == r.URL.Path {
		ref = ""
	}
	if ref == "" && r.Method == http.MethodGet {
		ids := make([]string, 0, len(s.smbShares))
		for id := range s.smbShares {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		list := make([]qumulo.SMBShare, 0, len(ids))
		for _, id := range ids {
			list = append(list, cloneSMBShare(s.smbShares[id].Share))
		}
		if v3 {
			writeJSON(w, http.StatusOK, map[string]any{"entries": list})
		} else {
			writeJSON(w, http.StatusOK, list)
		}
		return
	}
	if ref == "" && r.Method == http.MethodPost {
		var req qumulo.SMBShareRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ShareName) == "" || strings.TrimSpace(req.FSPath) == "" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "share_name and fs_path are required")
			return
		}
		for _, existing := range s.smbShares {
			if existing.Share.ShareName == req.ShareName {
				writeErr(w, http.StatusConflict, qumulo.ErrClassFSEntryExists, "share already exists")
				return
			}
		}
		if s.files[cleanPath(req.FSPath)] == nil && r.URL.Query().Get("allow-fs-path-create") != "true" {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "filesystem path does not exist")
			return
		}
		s.shareSeq++
		id := strconv.FormatInt(s.shareSeq, 10)
		share := qumulo.SMBShare{
			ID: id, ShareName: req.ShareName, TenantID: req.TenantID, FSPath: req.FSPath,
			Description: req.Description, Permissions: append([]qumulo.SMBSharePermission(nil), req.Permissions...),
			NetworkPermissions:            append([]qumulo.SMBNetworkPermission(nil), req.NetworkPermissions...),
			AccessBasedEnumerationEnabled: req.AccessBasedEnumerationEnabled,
			DefaultFileCreateMode:         req.DefaultFileCreateMode,
			DefaultDirectoryCreateMode:    req.DefaultDirectoryCreateMode,
			BytesPerSector:                req.BytesPerSector,
			RequireEncryption:             req.RequireEncryption,
			ExpandFSPathVariables:         req.ExpandFSPathVariables,
			OfflineFilesCachingMode:       req.OfflineFilesCachingMode,
		}
		s.smbShares[id] = &smbRecord{Share: share, Version: 1}
		w.Header().Set("ETag", formatETag(1, s.etagMode))
		markCommitted(w)
		writeJSON(w, http.StatusOK, cloneSMBShare(share))
		return
	}
	record := s.resolveSMBLocked(ref)
	if record == nil {
		writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "share not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("ETag", formatETag(record.Version, s.etagMode))
		writeJSON(w, http.StatusOK, cloneSMBShare(record.Share))
	case http.MethodPatch, http.MethodPut:
		if !ifMatchAllows(r, record.Version, s.etagMode) {
			writeErr(w, http.StatusPreconditionFailed, qumulo.ErrClassRESTPrecondition, "etag mismatch")
			return
		}
		if r.Method == http.MethodPut {
			var req qumulo.SMBShareRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid share")
				return
			}
			record.Share.ShareName = req.ShareName
			record.Share.TenantID = req.TenantID
			record.Share.FSPath = req.FSPath
			record.Share.Description = req.Description
			record.Share.Permissions = append([]qumulo.SMBSharePermission(nil), req.Permissions...)
			record.Share.NetworkPermissions = append([]qumulo.SMBNetworkPermission(nil), req.NetworkPermissions...)
			record.Share.AccessBasedEnumerationEnabled = req.AccessBasedEnumerationEnabled
			record.Share.DefaultFileCreateMode = req.DefaultFileCreateMode
			record.Share.DefaultDirectoryCreateMode = req.DefaultDirectoryCreateMode
			record.Share.BytesPerSector = req.BytesPerSector
			record.Share.RequireEncryption = req.RequireEncryption
			record.Share.ExpandFSPathVariables = req.ExpandFSPathVariables
			record.Share.OfflineFilesCachingMode = req.OfflineFilesCachingMode
		} else {
			var req qumulo.PatchSMBShareRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid share patch")
				return
			}
			if req.ShareName != nil {
				record.Share.ShareName = *req.ShareName
			}
			if req.TenantID != nil {
				record.Share.TenantID = *req.TenantID
			}
			if req.FSPath != nil {
				record.Share.FSPath = *req.FSPath
			}
			if req.Description != nil {
				record.Share.Description = *req.Description
			}
			if req.Permissions != nil {
				record.Share.Permissions = append([]qumulo.SMBSharePermission(nil), (*req.Permissions)...)
			}
			if req.NetworkPermissions != nil {
				record.Share.NetworkPermissions = append([]qumulo.SMBNetworkPermission(nil), (*req.NetworkPermissions)...)
			}
			if req.AccessBasedEnumerationEnabled != nil {
				record.Share.AccessBasedEnumerationEnabled = *req.AccessBasedEnumerationEnabled
			}
			if req.DefaultFileCreateMode != nil {
				record.Share.DefaultFileCreateMode = *req.DefaultFileCreateMode
			}
			if req.DefaultDirectoryCreateMode != nil {
				record.Share.DefaultDirectoryCreateMode = *req.DefaultDirectoryCreateMode
			}
			if req.BytesPerSector != nil {
				record.Share.BytesPerSector = *req.BytesPerSector
			}
			if req.RequireEncryption != nil {
				record.Share.RequireEncryption = *req.RequireEncryption
			}
			if req.AllowFSPathCreate != nil {
				record.Share.AllowFSPathCreate = *req.AllowFSPathCreate
			}
			if req.ExpandFSPathVariables != nil {
				record.Share.ExpandFSPathVariables = *req.ExpandFSPathVariables
			}
			if req.OfflineFilesCachingMode != nil {
				record.Share.OfflineFilesCachingMode = *req.OfflineFilesCachingMode
			}
		}
		record.Version = bumpVersion(record.Version, s.etagMode)
		w.Header().Set("ETag", formatETag(record.Version, s.etagMode))
		markCommitted(w)
		writeJSON(w, http.StatusOK, cloneSMBShare(record.Share))
	case http.MethodDelete:
		if !ifMatchAllows(r, record.Version, s.etagMode) {
			writeErr(w, http.StatusPreconditionFailed, qumulo.ErrClassRESTPrecondition, "etag mismatch")
			return
		}
		delete(s.smbShares, record.Share.ID)
		markCommitted(w)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) resolveSMBLocked(ref string) *smbRecord {
	ref = strings.TrimSpace(ref)
	if record, ok := s.smbShares[ref]; ok {
		return record
	}
	decoded := ref
	if unescaped, err := url.PathUnescape(ref); err == nil {
		decoded = unescaped
	}
	for _, record := range s.smbShares {
		if record.Share.ShareName == ref || record.Share.ShareName == decoded {
			return record
		}
	}
	return nil
}

func (s *ArraySimulator) handleSnapshots(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var rest string
	if strings.HasPrefix(r.URL.Path, "/v3/snapshots") {
		rest = strings.TrimPrefix(r.URL.Path, "/v3/snapshots")
	} else {
		rest = strings.TrimPrefix(r.URL.Path, "/v2/snapshots")
	}
	rest = strings.Trim(rest, "/")
	switch {
	case rest == "" && r.Method == http.MethodGet:
		filter := r.URL.Query().Get("filter")
		if filter != "all" && filter != "exclude_in_delete" && filter != "only_in_delete" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "filter is required")
			return
		}
		ids := make([]int64, 0, len(s.snapshots))
		for id := range s.snapshots {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		entries := make([]qumulo.Snapshot, 0, len(ids))
		for _, id := range ids {
			snap := s.snapshots[id].Snap
			if filter == "exclude_in_delete" && snap.InDelete {
				continue
			}
			if filter == "only_in_delete" && !snap.InDelete {
				continue
			}
			entries = append(entries, cloneSnapshot(snap))
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "paging": map[string]any{"next": nil}})
	case rest == "" && r.Method == http.MethodPost:
		var in struct {
			NameSuffix   string  `json:"name_suffix"`
			SourceFileID string  `json:"source_file_id"`
			Expiration   *string `json:"expiration"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.NameSuffix) == "" || strings.TrimSpace(in.SourceFileID) == "" || in.Expiration == nil || *in.Expiration != "" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid snapshot create")
			return
		}
		source := s.findByIdLocked(in.SourceFileID)
		if source == nil {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "snapshot source directory not found")
			return
		}
		s.snapshotSeq++
		id := s.snapshotSeq
		expiration := ""
		var snap qumulo.Snapshot
		_ = json.Unmarshal([]byte(fmt.Sprintf(
			`{"id":%d,"name":%q,"timestamp":"2026-08-17T00:00:00Z","source_file_id":%q,"policy_id":null,"expiration":"","in_delete":false}`,
			id, strconv.FormatInt(id, 10)+"_"+in.NameSuffix, in.SourceFileID,
		)), &snap)
		snap.Expiration = &expiration
		s.snapshots[id] = &snapshotRecord{Snap: snap, Tree: s.cloneSubtreeLocked(source)}
		markCommitted(w)
		writeJSON(w, http.StatusOK, cloneSnapshot(snap))
	case rest != "" && r.Method == http.MethodGet:
		id, err := strconv.ParseInt(rest, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid snapshot id")
			return
		}
		record, ok := s.snapshots[id]
		if !ok {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "snapshot not found")
			return
		}
		if record.Snap.InDelete {
			if record.DeletePollsRemaining <= 0 {
				delete(s.snapshots, id)
				writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "snapshot not found")
				return
			}
			record.DeletePollsRemaining--
		}
		writeJSON(w, http.StatusOK, cloneSnapshot(record.Snap))
	case rest != "" && r.Method == http.MethodDelete:
		id, err := strconv.ParseInt(rest, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid snapshot id")
			return
		}
		record, ok := s.snapshots[id]
		if !ok {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "snapshot not found")
			return
		}
		if !record.Snap.InDelete {
			record.Snap.InDelete = true
			record.DeletePollsRemaining = s.snapshotDeletePolls
		}
		markCommitted(w)
		writeJSON(w, http.StatusAccepted, cloneSnapshot(record.Snap))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) handleTreeDelete(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/tree-delete/jobs"), "/")
	switch {
	case r.Method == http.MethodPost && rest == "":
		var in struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.ID) == "" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid tree-delete job")
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, exists := s.treeJobs[in.ID]; exists {
			writeErr(w, http.StatusConflict, qumulo.ErrClassFSEntryExists, "tree-delete job already exists")
			return
		}
		if s.findByIdLocked(in.ID) == nil {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "tree-delete target not found")
			return
		}
		state := &treeDeleteRecord{ID: in.ID, Status: "RUNNING", RemainingPolls: s.treeDeletePolls}
		if s.treeDeleteError != "" {
			message := s.treeDeleteError
			state.LastErrorMessage = &message
			state.Status = "ABORTED"
		}
		s.treeJobs[in.ID] = state
		markCommitted(w)
		w.WriteHeader(http.StatusAccepted)
	case r.Method == http.MethodGet && rest != "":
		id, err := url.PathUnescape(rest)
		if err != nil || id == "" {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid tree-delete job ID")
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		state, ok := s.treeJobs[id]
		if !ok {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "tree-delete job not found")
			return
		}
		if state.LastErrorMessage != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"id": id, "status": "ABORTED", "aborted": true, "last_error_message": *state.LastErrorMessage,
			})
			return
		}
		if state.RemainingPolls > 0 {
			state.RemainingPolls--
			writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "RUNNING", "last_error_message": nil})
			return
		}
		delete(s.treeJobs, id)
		if target := s.findByIdLocked(id); target != nil {
			s.dropSubtreeLocked(target)
		}
		markCommitted(w)
		writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "tree-delete job finished")
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) handleFiles(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rawRef, p, suffix := parseFileRequest(r)
	restPath := strings.TrimPrefix(r.URL.Path, "/v1/files/")
	isPathRef := strings.HasPrefix(restPath, "/")
	snapshotID := strings.TrimSpace(r.URL.Query().Get("snapshot"))
	node, ok := s.resolveFileLocked(rawRef, p, isPathRef, snapshotID)
	if !ok {
		// Deletes of an already-missing object still return a normal 404.
		writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "no file")
		return
	}
	switch suffix {
	case "/entries/", "/entries":
		s.handleFileEntries(w, r, node, snapshotID)
	case "/aggregates/":
		s.handleFileAggregates(w, r, node, snapshotID)
	case "/copy-chunk":
		s.handleCopyChunk(w, r, node, snapshotID)
	case "/streams/":
		writeJSON(w, http.StatusOK, []any{})
	case "/user-metadata/":
		writeJSON(w, http.StatusOK, map[string]any{"entries": []any{}})
	case "/data":
		s.handleFileData(w, r, node, snapshotID)
	case "/info/attributes":
		s.handleFileAttributes(w, r, node, snapshotID)
	case "/info/acl":
		s.handleFileACL(w, r, node, snapshotID)
	case "":
		switch r.Method {
		case http.MethodDelete:
			if snapshotID != "" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if node.Path == "/" {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "cannot delete root")
				return
			}
			prefix := strings.TrimRight(node.Path, "/") + "/"
			for candidate := range s.files {
				if strings.HasPrefix(candidate, prefix) {
					writeErr(w, http.StatusConflict, qumulo.ErrClassFSDirNotEmpty, "directory not empty")
					return
				}
			}
			s.deleteNodeLocked(node)
			markCommitted(w)
			w.WriteHeader(http.StatusOK)
		default:
			writeJSON(w, http.StatusOK, fileAttrsPayload(node))
		}
	default:
		writeJSON(w, http.StatusOK, fileAttrsPayload(node))
	}
}

func parseFileRequest(r *http.Request) (rawRef, fsPath, suffix string) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/files/")
	for _, candidate := range []string{
		"/info/attributes", "/info/acl", "/copy-chunk", "/aggregates/",
		"/entries/", "/entries", "/data", "/streams/", "/user-metadata/",
	} {
		if i := strings.LastIndex(rest, candidate); i >= 0 && i+len(candidate) == len(rest) {
			raw := rest[:i]
			if dec, err := url.PathUnescape(raw); err == nil {
				raw = dec
			}
			return raw, "/" + strings.Trim(raw, "/"), candidate
		}
	}
	return rest, "/" + strings.Trim(rest, "/"), ""
}

func (s *ArraySimulator) resolveFileLocked(rawRef, fsPath string, isPathRef bool, snapshotID string) (*fileNode, bool) {
	if snapshotID != "" {
		id, err := strconv.ParseInt(snapshotID, 10, 64)
		if err != nil {
			return nil, false
		}
		record, ok := s.snapshots[id]
		if !ok {
			return nil, false
		}
		if isPathRef {
			n, ok := record.Tree[cleanPath(fsPath)]
			return n, ok
		}
		for _, n := range record.Tree {
			if n.ID == rawRef {
				return n, true
			}
		}
		return nil, false
	}
	if isPathRef {
		n, ok := s.files[cleanPath(fsPath)]
		return n, ok
	}
	for _, n := range s.files {
		if n.ID == rawRef {
			return n, true
		}
	}
	return nil, false
}

type fileAttrsResponse struct {
	qumulo.FileAttributes
	Lock               map[string]bool `json:"lock,omitempty"`
	AccessTime         string          `json:"access_time,omitempty"`
	ModificationTime   string          `json:"modification_time,omitempty"`
	CreationTime       string          `json:"creation_time,omitempty"`
	NumLinks           int             `json:"num_links"`
	ExtendedAttributes map[string]bool `json:"extended_attributes,omitempty"`
}

func fileAttrsPayload(node *fileNode) fileAttrsResponse {
	mode := node.Mode
	if mode == "" {
		mode = defaultModeForType(node.Type)
	}
	owner := node.Owner
	if owner == "" {
		owner = "500"
	}
	group := node.Group
	if group == "" {
		group = "513"
	}
	fileType := node.Type
	if fileType == "" {
		fileType = qumulo.FileTypeDirectory
	}
	size := len(node.Body)
	if fileType == qumulo.FileTypeDirectory {
		size = 0
	}
	name := path.Base(node.Path)
	return fileAttrsResponse{
		FileAttributes: qumulo.FileAttributes{
			ID: node.ID, Path: node.Path, Name: name, Mode: mode, Owner: owner, Group: group,
			Type: fileType, Size: strconv.Itoa(size),
		},
		AccessTime: node.AccessTime, ModificationTime: node.ModificationTime, CreationTime: node.CreationTime,
		NumLinks:           2,
		ExtendedAttributes: map[string]bool{"hidden": false},
	}
}

func (s *ArraySimulator) handleFileAttributes(w http.ResponseWriter, r *http.Request, node *fileNode, snapshotID string) {
	switch r.Method {
	case http.MethodGet:
		payload := fileAttrsPayload(node)
		if r.URL.Query().Get("retrieve-file-lock") == "true" {
			payload.Lock = map[string]bool{"legal_hold": false}
		}
		writeJSON(w, http.StatusOK, payload)
	case http.MethodPatch:
		if snapshotID != "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var in map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid attributes")
			return
		}
		if raw, ok := in["mode"]; ok {
			var mode string
			if err := json.Unmarshal(raw, &mode); err == nil && mode != "" {
				node.Mode = mode
			}
		}
		if raw, ok := in["owner"]; ok {
			var owner string
			if err := json.Unmarshal(raw, &owner); err == nil && owner != "" {
				node.Owner = owner
			}
		}
		if raw, ok := in["group"]; ok {
			var group string
			if err := json.Unmarshal(raw, &group); err == nil && group != "" {
				node.Group = group
			}
		}
		markCommitted(w)
		writeJSON(w, http.StatusOK, fileAttrsPayload(node))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) handleFileACL(w http.ResponseWriter, r *http.Request, node *fileNode, snapshotID string) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("ETag", formatETag(node.ACLVersion, s.etagMode))
		if node.ExplicitACL && node.ACL != nil {
			writeJSON(w, http.StatusOK, map[string]any{"generated": false, "acl": node.ACL})
		} else {
			writeJSON(w, http.StatusOK, map[string]any{
				"generated": true,
				"acl":       qumulo.ACL{Control: []string{"PRESENT"}, PosixSpecialPermissions: []any{}, ACES: []qumulo.ACE{}},
			})
		}
	case http.MethodPut:
		if snapshotID != "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !ifMatchAllows(r, node.ACLVersion, s.etagMode) {
			writeErr(w, http.StatusPreconditionFailed, qumulo.ErrClassRESTPrecondition, "etag mismatch")
			return
		}
		var acl qumulo.ACL
		if err := json.NewDecoder(r.Body).Decode(&acl); err != nil {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, err.Error())
			return
		}
		if acl.ACES == nil {
			acl.ACES = []qumulo.ACE{}
		}
		node.ACL = cloneACL(&acl)
		node.ExplicitACL = true
		node.ACLVersion = bumpVersion(node.ACLVersion, s.etagMode)
		w.Header().Set("ETag", formatETag(node.ACLVersion, s.etagMode))
		markCommitted(w)
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) handleFileData(w http.ResponseWriter, r *http.Request, node *fileNode, snapshotID string) {
	if node.Type != qumulo.FileTypeFile {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if r.Header.Get("Accept") != "application/octet-stream" {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		body := append([]byte(nil), node.Body...)
		if r.URL.Query().Has("offset") || r.URL.Query().Has("length") {
			offset, err1 := strconv.Atoi(r.URL.Query().Get("offset"))
			length, err2 := strconv.Atoi(r.URL.Query().Get("length"))
			if err1 != nil || err2 != nil || offset < 0 || length < 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if offset > len(body) {
				offset = len(body)
			}
			body = body[offset:]
			if length < len(body) {
				body = body[:length]
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	case http.MethodPut:
		if snapshotID != "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Accept") != "application/json" {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		if r.Header.Get("Content-Type") != "application/octet-stream" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "read file data")
			return
		}
		node.Body = append([]byte(nil), data...)
		markCommitted(w)
		writeJSON(w, http.StatusOK, fileAttrsPayload(node).FileAttributes)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) handleFileEntries(w http.ResponseWriter, r *http.Request, node *fileNode, snapshotID string) {
	switch r.Method {
	case http.MethodGet:
		var nodes map[string]*fileNode
		if snapshotID != "" {
			id, err := strconv.ParseInt(snapshotID, 10, 64)
			if err != nil || s.snapshots[id] == nil {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid snapshot")
				return
			}
			nodes = s.snapshots[id].Tree
		} else {
			nodes = s.files
		}
		children := make([]*fileNode, 0)
		for p, n := range nodes {
			if p == node.Path || pathParent(p) != node.Path {
				continue
			}
			children = append(children, n)
		}
		sort.Slice(children, func(i, j int) bool { return path.Base(children[i].Path) < path.Base(children[j].Path) })
		total := len(children)
		start := 0
		if cursor := r.URL.Query().Get("after"); cursor != "" {
			value, err := strconv.Atoi(cursor)
			if err != nil || value < 0 || value > total {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid cursor")
				return
			}
			start = value
		}
		end := total
		if s.directoryPageSize > 0 && end > start+s.directoryPageSize {
			end = start + s.directoryPageSize
		}
		if limit, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && limit > 0 && end > start+limit {
			end = start + limit
		}
		entries := make([]qumulo.DirectoryEntry, 0, end-start)
		for _, child := range children[start:end] {
			size := len(child.Body)
			if child.Type == qumulo.FileTypeDirectory {
				size = 0
			}
			mode := child.Mode
			if mode == "" {
				mode = defaultModeForType(child.Type)
			}
			entries = append(entries, qumulo.DirectoryEntry{
				Path: child.Path, Name: path.Base(child.Path), Type: child.Type, ID: child.ID,
				Mode: mode, Size: strconv.Itoa(size),
			})
		}
		response := map[string]any{
			"path": node.Path, "id": node.ID, "child_count": total,
			"files": entries, "file_acls": nil,
		}
		if end < total {
			next := fmt.Sprintf("?after=%d&limit=%d", end, max(1, end-start))
			if snapshotID != "" {
				next += "&snapshot=" + url.QueryEscape(snapshotID)
			}
			response["paging"] = map[string]any{"next": next}
		}
		writeJSON(w, http.StatusOK, response)
	case http.MethodPost:
		if snapshotID != "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var in struct {
			Name     string `json:"name"`
			Action   string `json:"action"`
			Verifier string `json:"verifier"`
			OldPath  string `json:"old_path"`
			Clobber  *bool  `json:"clobber"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.Name) == "" ||
			(in.Action != "CREATE_DIRECTORY" && in.Action != "CREATE_FILE" && in.Action != "RENAME") ||
			in.Name == "." || in.Name == ".." || strings.ContainsAny(in.Name, "/\\\x00\r\n\t") {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid entry request")
			return
		}
		if node.Type != qumulo.FileTypeDirectory {
			writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "parent is not a directory")
			return
		}
		childPath := "/" + in.Name
		if node.Path != "/" {
			childPath = node.Path + "/" + in.Name
		}
		if existing := s.files[childPath]; existing != nil {
			if in.Action == "CREATE_FILE" && in.Verifier != "" && in.Verifier != "0" && existing.Verifier == in.Verifier {
				writeJSON(w, http.StatusOK, fileAttrsPayload(existing).FileAttributes)
				return
			}
			writeErr(w, http.StatusConflict, qumulo.ErrClassFSEntryExists, "entry exists")
			return
		}
		if in.Action == "RENAME" {
			if in.Clobber == nil || *in.Clobber || !path.IsAbs(in.OldPath) || path.Clean(in.OldPath) != in.OldPath ||
				strings.HasPrefix(childPath+"/", in.OldPath+"/") || childPath == in.OldPath {
				writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid exclusive rename")
				return
			}
			old := s.files[in.OldPath]
			if old == nil {
				writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "source gone")
				return
			}
			originalRoot := old.Path
			oldPrefix := strings.TrimRight(originalRoot, "/") + "/"
			type renameMove struct {
				node *fileNode
				from string
				to   string
			}
			toMove := make([]renameMove, 0)
			for p, n := range s.files {
				if p == originalRoot || strings.HasPrefix(p, oldPrefix) {
					// Compute every destination from the original path before
					// mutating any node; map order must not affect the result.
					suffix := strings.TrimPrefix(p, originalRoot)
					toMove = append(toMove, renameMove{node: n, from: p, to: childPath + suffix})
				}
			}
			for _, move := range toMove {
				delete(s.files, move.from)
			}
			for _, move := range toMove {
				move.node.Path = move.to
				s.files[move.to] = move.node
			}
			markCommitted(w)
			writeJSON(w, http.StatusOK, fileAttrsPayload(old).FileAttributes)
			return
		}
		fileType := qumulo.FileTypeDirectory
		if in.Action == "CREATE_FILE" {
			fileType = qumulo.FileTypeFile
		}
		created := s.newNodeLocked(childPath, fileType, defaultModeForType(fileType))
		if in.Action == "CREATE_FILE" && in.Verifier != "" && in.Verifier != "0" {
			created.Verifier = in.Verifier
		}
		markCommitted(w)
		writeJSON(w, http.StatusOK, fileAttrsPayload(created).FileAttributes)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *ArraySimulator) handleFileAggregates(w http.ResponseWriter, r *http.Request, node *fileNode, snapshotID string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var nodes map[string]*fileNode
	if snapshotID != "" {
		id, err := strconv.ParseInt(snapshotID, 10, 64)
		if err != nil || s.snapshots[id] == nil {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassRESTNotFound, "snapshot missing")
			return
		}
		nodes = s.snapshots[id].Tree
	} else {
		nodes = s.files
	}
	var bytesTotal, files, directories, symlinks, other int64
	prefix := strings.TrimRight(node.Path, "/") + "/"
	for p, n := range nodes {
		if p != node.Path && !strings.HasPrefix(p, prefix) {
			continue
		}
		switch n.Type {
		case qumulo.FileTypeFile:
			files++
			bytesTotal += int64(len(n.Body))
		case qumulo.FileTypeDirectory:
			directories++
		case qumulo.FileTypeSymlink:
			symlinks++
		default:
			other++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path": node.Path, "id": node.ID, "files": []any{},
		"total_capacity":          strconv.FormatInt(bytesTotal, 10),
		"total_data":              strconv.FormatInt(bytesTotal, 10),
		"total_meta":              "0",
		"total_files":             strconv.FormatInt(files, 10),
		"total_directories":       strconv.FormatInt(directories, 10),
		"total_symlinks":          strconv.FormatInt(symlinks, 10),
		"total_other_objects":     strconv.FormatInt(other, 10),
		"total_named_stream_data": "0", "total_named_streams": "0",
	})
}

func (s *ArraySimulator) handleCopyChunk(w http.ResponseWriter, r *http.Request, dest *fileNode, snapshotID string) {
	if snapshotID != "" {
		// Snapshot trees are frozen; never let copy-chunk mutate them.
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		SourceID       string `json:"source_id"`
		SourcePath     string `json:"source_path"`
		SourceSnapshot int64  `json:"source_snapshot"`
		SourceOffset   string `json:"source_offset"`
		TargetOffset   string `json:"target_offset"`
		Length         string `json:"length"`
		SourceStreamID string `json:"source_stream_id"`
		SourceETag     string `json:"source_etag"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || (in.SourceID == "") == (in.SourcePath == "") {
		writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid source")
		return
	}
	var src *fileNode
	if in.SourceSnapshot != 0 {
		record, ok := s.snapshots[in.SourceSnapshot]
		if !ok {
			writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "snapshot source missing")
			return
		}
		if in.SourceID != "" {
			for _, n := range record.Tree {
				if n.ID == in.SourceID {
					src = n
					break
				}
			}
		} else {
			src = record.Tree[cleanPath(in.SourcePath)]
		}
	} else {
		if in.SourceID != "" {
			src = s.findByIdLocked(in.SourceID)
		} else {
			src = s.files[cleanPath(in.SourcePath)]
		}
	}
	if src == nil {
		writeErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry, "copy source missing")
		return
	}
	parse := func(v string, def int) (int, error) {
		if v == "" {
			return def, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid offset")
		}
		return n, nil
	}
	from, e1 := parse(in.SourceOffset, 0)
	to, e2 := parse(in.TargetOffset, 0)
	length, e3 := parse(in.Length, len(src.Body)-from)
	if e1 != nil || e2 != nil || e3 != nil || from > len(src.Body) || to > len(dest.Body) {
		writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "invalid range")
		return
	}
	if from > 0 && (in.SourceStreamID != "default" || in.SourceETag != "frozen") {
		writeErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest, "missing continuation validators")
		return
	}
	count := length
	if count > len(src.Body)-from {
		count = len(src.Body) - from
	}
	if len(dest.Body) < to+count {
		dest.Body = append(dest.Body, make([]byte, to+count-len(dest.Body))...)
	}
	copy(dest.Body[to:to+count], src.Body[from:from+count])
	markCommitted(w)
	response := map[string]any{
		"source_snapshot":  in.SourceSnapshot,
		"source_offset":    strconv.Itoa(from + count),
		"target_offset":    strconv.Itoa(to + count),
		"length":           strconv.Itoa(length - count),
		"source_stream_id": "default",
		"source_etag":      "frozen",
	}
	if in.SourceID != "" {
		response["source_id"] = in.SourceID
	} else {
		response["source_path"] = in.SourcePath
	}
	writeJSON(w, http.StatusOK, response)
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failures are unreachable in tests; fall back deterministically.
		for i := range b {
			b[i] = byte(i + n)
		}
	}
	return hex.EncodeToString(b)[:n]
}
