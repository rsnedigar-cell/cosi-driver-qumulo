package driver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	cosi "sigs.k8s.io/container-object-storage-interface/proto"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/config"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/driver"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/naming"
	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

const intentDir = "/k8s-buckets/.qumulo-cosi-create-intents"

// fsProxy fronts the shared fake with the filesystem behaviour create
// rollback and restart recovery depend on, which the fake does not model:
// directory creation (POST /entries/), non-recursive unlink by file ID
// (DELETE /v1/files/{id}) that Core refuses for a non-empty directory, and
// file-ID attribute reads. It can also strip the policy ETag (Core 7.11
// "missing-etag") and fail bucket unregistration, both switchable between
// requests without touching the fake's unsynchronized fields.
type fsProxy struct {
	*httptest.Server
	inner http.Handler

	stripPolicyETag  atomic.Bool
	failBucketDelete atomic.Bool

	mu            sync.Mutex
	dirs          map[string]qumulo.FileAttributes // directories created through the proxy, by path
	ids           map[string]string                // file ID → path (proxy dirs and learned fake roots)
	gone          map[string]bool                  // fake paths unlinked by ID
	nonEmpty      map[string]bool                  // paths whose unlink Core refuses
	fileDeletes   []string                         // file IDs Core unlinked
	refusedDelete []string                         // file IDs whose unlink was refused
	bucketDeletes []string                         // bucket DELETE attempts
	seq           int
}

func newFSProxy(t *testing.T, fq *fakequmulo.Server) *fsProxy {
	t.Helper()
	p := &fsProxy{
		inner:    fq.Config.Handler,
		dirs:     map[string]qumulo.FileAttributes{"/": {ID: "dir-root", Path: "/", Type: "FS_FILE_TYPE_DIRECTORY"}},
		ids:      map[string]string{"dir-root": "/"},
		gone:     map[string]bool{},
		nonEmpty: map[string]bool{},
	}
	p.Server = httptest.NewTLSServer(p)
	t.Cleanup(p.Close)
	return p
}

func writeProxyErr(w http.ResponseWriter, code int, class string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(qumulo.APIError{ErrorClass: class, Description: class})
}

func writeProxyJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *fsProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if strings.HasPrefix(path, "/v1/files/") && !strings.HasPrefix(path, "/v1/files/quotas/") {
		p.serveFiles(w, r)
		return
	}
	if strings.HasPrefix(path, "/v1/s3/buckets/") {
		rest := strings.Trim(strings.TrimPrefix(path, "/v1/s3/buckets/"), "/")
		if r.Method == http.MethodDelete && rest != "" && !strings.Contains(rest, "/") {
			p.mu.Lock()
			p.bucketDeletes = append(p.bucketDeletes, rest)
			p.mu.Unlock()
			if p.failBucketDelete.Load() {
				writeProxyErr(w, http.StatusServiceUnavailable, "internal_error")
				return
			}
		}
		if r.Method == http.MethodPost && rest == "" {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			rec := p.forward(r)
			if rec.Code == http.StatusOK {
				var in qumulo.CreateBucketRequest
				_ = json.Unmarshal(body, &in)
				p.mu.Lock()
				delete(p.gone, strings.TrimRight(in.Path, "/"))
				p.mu.Unlock()
			}
			p.copy(w, rec, false)
			return
		}
		strip := r.Method == http.MethodGet && strings.HasSuffix(rest, "/policy") && p.stripPolicyETag.Load()
		p.copy(w, p.forward(r), strip)
		return
	}
	p.copy(w, p.forward(r), false)
}

func (p *fsProxy) forward(r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	p.inner.ServeHTTP(rec, r)
	return rec
}

func (p *fsProxy) copy(w http.ResponseWriter, rec *httptest.ResponseRecorder, stripETag bool) {
	for k, vs := range rec.Header() {
		if stripETag && strings.EqualFold(k, "ETag") {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

func (p *fsProxy) serveFiles(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/v1/files/")
	rawRef, suffix, _ := strings.Cut(rest, "/")
	ref, err := url.PathUnescape(rawRef)
	if err != nil {
		writeProxyErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest)
		return
	}
	if strings.HasPrefix(ref, "/") {
		p.servePathRef(w, r, strings.TrimRight(ref, "/"), suffix)
		return
	}
	p.serveIDRef(w, r, ref, suffix)
}

func (p *fsProxy) servePathRef(w http.ResponseWriter, r *http.Request, fsPath, suffix string) {
	if fsPath == "" {
		fsPath = "/"
	}
	p.mu.Lock()
	own, isOwn := p.dirs[fsPath]
	isGone := p.gone[fsPath]
	p.mu.Unlock()

	switch {
	case r.Method == http.MethodPost && suffix == "entries/":
		var in struct {
			Name   string `json:"name"`
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Action != "CREATE_DIRECTORY" || in.Name == "" {
			writeProxyErr(w, http.StatusBadRequest, qumulo.ErrClassRESTInvalidRequest)
			return
		}
		if !isOwn && (isGone || p.fakeAttrs(r, fsPath) == nil) {
			writeProxyErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry)
			return
		}
		child := strings.TrimRight(fsPath, "/") + "/" + in.Name
		p.mu.Lock()
		_, exists := p.dirs[child]
		p.mu.Unlock()
		if exists || (!p.isGone(child) && p.fakeAttrs(r, child) != nil) {
			writeProxyErr(w, http.StatusConflict, qumulo.ErrClassFSEntryExists)
			return
		}
		p.mu.Lock()
		p.seq++
		attrs := qumulo.FileAttributes{ID: fmt.Sprintf("dir-%d", p.seq), Path: child, Name: in.Name, Type: "FS_FILE_TYPE_DIRECTORY"}
		p.dirs[child] = attrs
		p.ids[attrs.ID] = child
		p.mu.Unlock()
		writeProxyJSON(w, attrs)
	case isOwn && r.Method == http.MethodGet && suffix == "info/attributes":
		writeProxyJSON(w, own)
	case isGone:
		writeProxyErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry)
	case r.Method == http.MethodGet && suffix == "info/attributes":
		rec := p.forward(r)
		if rec.Code == http.StatusOK {
			var attrs qumulo.FileAttributes
			if json.Unmarshal(rec.Body.Bytes(), &attrs) == nil && attrs.ID != "" {
				p.mu.Lock()
				p.ids[attrs.ID] = fsPath
				p.mu.Unlock()
			}
		}
		p.copy(w, rec, false)
	default:
		p.copy(w, p.forward(r), false)
	}
}

func (p *fsProxy) serveIDRef(w http.ResponseWriter, r *http.Request, id, suffix string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fsPath, known := p.ids[id]
	_, isOwn := p.dirs[fsPath]
	if !known || p.gone[fsPath] || (!isOwn && strings.HasPrefix(id, "dir-")) {
		writeProxyErr(w, http.StatusNotFound, qumulo.ErrClassFSNoSuchEntry)
		return
	}
	switch {
	case r.Method == http.MethodGet && suffix == "info/attributes":
		writeProxyJSON(w, qumulo.FileAttributes{ID: id, Path: fsPath, Type: "FS_FILE_TYPE_DIRECTORY"})
	case r.Method == http.MethodDelete && suffix == "":
		hasChild := false
		for other := range p.dirs {
			if strings.HasPrefix(other, fsPath+"/") {
				hasChild = true
			}
		}
		if p.nonEmpty[fsPath] || hasChild {
			p.refusedDelete = append(p.refusedDelete, id)
			writeProxyErr(w, http.StatusConflict, qumulo.ErrClassFSDirNotEmpty)
			return
		}
		p.fileDeletes = append(p.fileDeletes, id)
		if isOwn {
			delete(p.dirs, fsPath)
			delete(p.ids, id)
		} else {
			p.gone[fsPath] = true
		}
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// fakeAttrs reads a path from the fake, reusing the caller's credentials.
func (p *fsProxy) fakeAttrs(orig *http.Request, fsPath string) *qumulo.FileAttributes {
	ref := strings.ReplaceAll(url.PathEscape(fsPath), "/", "%2F")
	req := httptest.NewRequest(http.MethodGet, "/v1/files/"+ref+"/info/attributes", nil)
	req.Header.Set("Authorization", orig.Header.Get("Authorization"))
	rec := p.forward(req)
	if rec.Code != http.StatusOK {
		return nil
	}
	var attrs qumulo.FileAttributes
	if json.Unmarshal(rec.Body.Bytes(), &attrs) != nil {
		return nil
	}
	return &attrs
}

func (p *fsProxy) isGone(fsPath string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gone[fsPath]
}

func (p *fsProxy) intentEntries() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for path := range p.dirs {
		if strings.HasPrefix(path, intentDir+"/") {
			out = append(out, strings.TrimPrefix(path, intentDir+"/"))
		}
	}
	return out
}

func (p *fsProxy) counts() (fileDeletes, refused, bucketDeletes int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.fileDeletes), len(p.refusedDelete), len(p.bucketDeletes)
}

func (p *fsProxy) setNonEmpty(fsPath string) {
	p.mu.Lock()
	p.nonEmpty[fsPath] = true
	p.mu.Unlock()
}

// proxyDriver builds a fresh Driver (a restarted process) bound to the proxy.
func proxyDriver(t *testing.T, p *fsProxy, fq *fakequmulo.Server, mutate func(*config.Driver)) *driver.Driver {
	t.Helper()
	caPath := filepath.Join(t.TempDir(), "proxy-ca.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Certificate().Raw})
	if err := os.WriteFile(caPath, block, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testDriverConfig(t, fq)
	cfg.DefaultEndpoint = p.URL
	cfg.CAFile = caPath
	if mutate != nil {
		mutate(&cfg)
	}
	return driver.New(cfg, staticSecrets{"token": []byte(fq.Token)}, testLogger(), driver.NewTestMetrics())
}

func proxyParams(p *fsProxy, fq *fakequmulo.Server) map[string]string {
	params := baseParams(fq)
	params["endpoint"] = p.URL
	return params
}

func optIn(c *config.Driver) { c.AllowUnconditionalPolicyWrites = true }

func createReq(name string, params map[string]string) *cosi.DriverCreateBucketRequest {
	return &cosi.DriverCreateBucketRequest{Name: name, Parameters: params}
}

func markerOf(fq *fakequmulo.Server, name string) string {
	b, ok := fq.Buckets[name]
	if !ok || b.Policy == nil {
		return ""
	}
	return b.Policy.ID()
}

// Fable wave-1 #5 reproduction: on a Core that returns no policy ETag the
// ownership marker cannot be written without the single-writer opt-in. The
// failed create must not leave an unowned bucket registered; after a restart
// with the opt-in the identical retry must succeed (it used to fail
// AlreadyExists forever).
func TestCreate_MissingETagRollsBackAndRecoversAfterRestartWithOptIn(t *testing.T) {
	fq := fakequmulo.New711()
	t.Cleanup(fq.Close)
	p := newFSProxy(t, fq)
	p.stripPolicyETag.Store(true)
	params := proxyParams(p, fq)
	ctx := context.Background()
	const name = "bc-noetag"
	root := naming.RootPath("/k8s-buckets", name)

	_, err := proxyDriver(t, p, fq, nil).DriverCreateBucket(ctx, createReq(name, params))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("missing ETag without opt-in must fail FailedPrecondition, got %v", err)
	}
	if _, ok := fq.Buckets[name]; ok {
		t.Fatal("failed create left the bucket registered without an ownership marker")
	}
	if !p.isGone(root) {
		t.Fatal("empty root created by the failed create was not removed")
	}
	if fileDeletes, _, _ := p.counts(); fileDeletes == 0 {
		t.Fatal("root was not removed by file ID")
	}
	if left := p.intentEntries(); len(left) != 0 {
		t.Fatalf("fully rolled back create left a durable intent: %v", left)
	}

	// A restarted driver still without the opt-in fails the same retryable
	// way and rolls back again: never a permanent AlreadyExists.
	_, err = proxyDriver(t, p, fq, nil).DriverCreateBucket(ctx, createReq(name, params))
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("retry without opt-in must stay FailedPrecondition, got %v", err)
	}
	if _, ok := fq.Buckets[name]; ok {
		t.Fatal("second failed create left the bucket registered")
	}

	// Restart with the opt-in: the identical retry completes.
	resp, err := proxyDriver(t, p, fq, optIn).DriverCreateBucket(ctx, createReq(name, params))
	if err != nil {
		t.Fatalf("retry after restart with %s must succeed: %v", config.EnvAllowUnconditionalPolicyWrites, err)
	}
	id, err := naming.ParseBucketID(resp.BucketId)
	if err != nil || !id.Managed || id.RootFileID == "" {
		t.Fatalf("bad bucket id %q: %v", resp.BucketId, err)
	}
	if !strings.HasPrefix(markerOf(fq, name), "qumulo-cosi-v1:"+name+":") {
		t.Fatalf("ownership marker missing: %q", markerOf(fq, name))
	}
	if left := p.intentEntries(); len(left) != 0 {
		t.Fatalf("completed create left a durable intent: %v", left)
	}
}

// Rollback never deletes a non-empty directory: the root is kept (only the
// registration is undone), and the durable intent lets a restarted driver
// re-adopt the root it created.
func TestCreate_RollbackKeepsNonEmptyRootAndRestartReadoptsIt(t *testing.T) {
	fq := fakequmulo.New711()
	t.Cleanup(fq.Close)
	p := newFSProxy(t, fq)
	p.stripPolicyETag.Store(true)
	params := proxyParams(p, fq)
	ctx := context.Background()
	const name = "bc-nonempty"
	root := naming.RootPath("/k8s-buckets", name)
	p.setNonEmpty(root)

	if _, err := proxyDriver(t, p, fq, nil).DriverCreateBucket(ctx, createReq(name, params)); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("want FailedPrecondition, got %v", err)
	}
	if _, ok := fq.Buckets[name]; ok {
		t.Fatal("bucket registration was not rolled back")
	}
	if p.isGone(root) {
		t.Fatal("a non-empty root directory was deleted")
	}
	if fileDeletes, refused, _ := p.counts(); refused != 1 || fileDeletes != 0 {
		t.Fatalf("want exactly one refused unlink of the non-empty root and no deletions, got refused=%d deleted=%d", refused, fileDeletes)
	}
	if left := p.intentEntries(); len(left) != 1 || !strings.HasPrefix(left[0], name+".") {
		t.Fatalf("durable intent must survive a partial rollback, got %v", left)
	}

	resp, err := proxyDriver(t, p, fq, optIn).DriverCreateBucket(ctx, createReq(name, params))
	if err != nil {
		t.Fatalf("restarted driver must re-adopt the root this create made: %v", err)
	}
	id, _ := naming.ParseBucketID(resp.BucketId)
	if id.RootFileID != "fid-"+name || !strings.HasPrefix(markerOf(fq, name), "qumulo-cosi-v1:"+name+":") {
		t.Fatalf("re-adopted create incomplete: id=%+v marker=%q", id, markerOf(fq, name))
	}
	if left := p.intentEntries(); len(left) != 0 {
		t.Fatalf("completed create left a durable intent: %v", left)
	}
}

// A create interrupted after the POST and before the ownership marker (here:
// the rollback cannot unregister, standing in for a crash) leaves the bucket
// registered without a marker. A restarted driver finishes it — with the
// opt-in, or without it once Core supplies an ETag — and a restarted driver
// that still cannot write the marker fails retryably without rolling back a
// bucket it did not create.
func TestCreate_InterruptedBeforeMarkerRecoversAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		name    string
		optIn   bool
		restore bool // Core supplies a usable ETag again
	}{
		{name: "opt-in", optIn: true},
		{name: "etag-restored-without-opt-in", restore: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fq := fakequmulo.New711()
			t.Cleanup(fq.Close)
			p := newFSProxy(t, fq)
			p.stripPolicyETag.Store(true)
			p.failBucketDelete.Store(true)
			params := proxyParams(p, fq)
			ctx := context.Background()
			const name = "bc-interrupted"
			root := naming.RootPath("/k8s-buckets", name)

			if _, err := proxyDriver(t, p, fq, nil).DriverCreateBucket(ctx, createReq(name, params)); err == nil {
				t.Fatal("expected the marker write to fail")
			}
			if _, ok := fq.Buckets[name]; !ok || markerOf(fq, name) != "" {
				t.Fatalf("setup: want a registered bucket without a marker, marker=%q", markerOf(fq, name))
			}
			if p.isGone(root) {
				t.Fatal("root of a still-registered bucket was removed")
			}
			if len(p.intentEntries()) != 1 {
				t.Fatalf("want one durable intent, got %v", p.intentEntries())
			}
			p.failBucketDelete.Store(false)
			_, _, bucketDeletesBefore := p.counts()

			// Restarted, still unable to write the marker: retryable failure,
			// and no rollback of a bucket this call did not create.
			_, err := proxyDriver(t, p, fq, nil).DriverCreateBucket(ctx, createReq(name, params))
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("want FailedPrecondition (not AlreadyExists) while the marker cannot be written, got %v", err)
			}
			if _, ok := fq.Buckets[name]; !ok {
				t.Fatal("a retry rolled back a bucket it did not create")
			}
			if _, _, after := p.counts(); after != bucketDeletesBefore {
				t.Fatalf("a retry that did not create the bucket tried to unregister it (%d -> %d)", bucketDeletesBefore, after)
			}

			if tc.restore {
				p.stripPolicyETag.Store(false)
			}
			mutate := func(*config.Driver) {}
			if tc.optIn {
				mutate = optIn
			}
			resp, err := proxyDriver(t, p, fq, mutate).DriverCreateBucket(ctx, createReq(name, params))
			if err != nil {
				t.Fatalf("restarted driver must finish its own interrupted create: %v", err)
			}
			id, _ := naming.ParseBucketID(resp.BucketId)
			if !id.Managed || id.RootFileID != "fid-"+name || !strings.HasPrefix(markerOf(fq, name), "qumulo-cosi-v1:"+name+":") {
				t.Fatalf("recovered create incomplete: id=%+v marker=%q", id, markerOf(fq, name))
			}
			if left := p.intentEntries(); len(left) != 0 {
				t.Fatalf("recovered create left a durable intent: %v", left)
			}
		})
	}
}

// Restart recovery must not weaken foreign-bucket refusal: an unmarked bucket
// with no durable intent, or one whose intent was recorded for different
// parameters, is AlreadyExists with nothing written — even with the opt-in.
func TestCreate_RestartRecoveryStillRefusesForeignAndConflictingBuckets(t *testing.T) {
	fq := fakequmulo.New711()
	t.Cleanup(fq.Close)
	p := newFSProxy(t, fq)
	ctx := context.Background()
	params := proxyParams(p, fq)

	// Foreign: registered by someone else at exactly the derived name/path.
	conn, err := qumulo.NewConnection(qumulo.DialConfig{
		Endpoint:    p.URL,
		Credentials: qumulo.Credentials{Token: fq.Token},
		TLS:         qumulo.TLSConfig{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	createFS := true
	const foreign = "bc-foreign"
	if _, err := conn.CreateBucket(ctx, qumulo.CreateBucketRequest{Name: foreign, Path: naming.RootPath("/k8s-buckets", foreign), CreateFSPath: &createFS}); err != nil {
		t.Fatal(err)
	}
	etag := fq.Buckets[foreign].ETag
	_, err = proxyDriver(t, p, fq, optIn).DriverCreateBucket(ctx, createReq(foreign, params))
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("foreign unmarked bucket must be AlreadyExists, got %v", err)
	}
	if _, ok := fq.Buckets[foreign]; !ok || fq.Buckets[foreign].ETag != etag || markerOf(fq, foreign) != "" {
		t.Fatal("refused adoption mutated or removed the foreign bucket")
	}
	if fileDeletes, refused, bucketDeletes := p.counts(); fileDeletes+refused+bucketDeletes != 0 {
		t.Fatalf("refused adoption attempted deletes: files=%d refused=%d buckets=%d", fileDeletes, refused, bucketDeletes)
	}

	// Conflicting: an interrupted create recorded its intent for one spec; a
	// retry with different parameters must not adopt the bucket.
	const name = "bc-conflict"
	p.stripPolicyETag.Store(true)
	p.failBucketDelete.Store(true)
	first := proxyParams(p, fq)
	first["quotaLimit"] = "1048576"
	if _, err := proxyDriver(t, p, fq, nil).DriverCreateBucket(ctx, createReq(name, first)); err == nil {
		t.Fatal("expected the marker write to fail")
	}
	p.failBucketDelete.Store(false)
	other := proxyParams(p, fq)
	other["quotaLimit"] = "2097152"
	_, err = proxyDriver(t, p, fq, optIn).DriverCreateBucket(ctx, createReq(name, other))
	if status.Code(err) != codes.AlreadyExists {
		t.Fatalf("retry with different parameters must be AlreadyExists, got %v", err)
	}
	if markerOf(fq, name) != "" || len(fq.Quota) != 0 {
		t.Fatalf("conflicting retry mutated the bucket: marker=%q quota=%v", markerOf(fq, name), fq.Quota)
	}
	if _, err := proxyDriver(t, p, fq, optIn).DriverCreateBucket(ctx, createReq(name, first)); err != nil {
		t.Fatalf("identical retry must recover: %v", err)
	}
}

// Within one process, a retry that adopts the bucket through the pending
// record did not create it, so a failed marker write must not roll it back.
func TestCreate_SameProcessRetryNeverRollsBackAdoptedBucket(t *testing.T) {
	fq := fakequmulo.New711()
	t.Cleanup(fq.Close)
	p := newFSProxy(t, fq)
	p.stripPolicyETag.Store(true)
	p.failBucketDelete.Store(true)
	params := proxyParams(p, fq)
	ctx := context.Background()
	const name = "bc-same-process"
	d := proxyDriver(t, p, fq, nil)
	if _, err := d.DriverCreateBucket(ctx, createReq(name, params)); err == nil {
		t.Fatal("expected the marker write to fail")
	}
	p.failBucketDelete.Store(false)
	_, _, before := p.counts()
	if _, err := d.DriverCreateBucket(ctx, createReq(name, params)); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("want FailedPrecondition, got %v", err)
	}
	if fileDeletes, refused, after := p.counts(); after != before || fileDeletes+refused != 0 {
		t.Fatalf("adopting retry rolled back: bucket deletes %d -> %d, file deletes %d, refused %d", before, after, fileDeletes, refused)
	}
	if _, ok := fq.Buckets[name]; !ok {
		t.Fatal("adopted bucket was unregistered")
	}
}

// QUMULO_ALLOW_TOKEN_PASSWORD_OVERLAP restores warn-and-prefer-token for a
// driver-level Secret holding both methods; without it the Secret is
// rejected (Unauthenticated) before anything is written.
func TestCreate_TokenPasswordOverlapSwitch(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	params := baseParams(fq)
	ctx := context.Background()
	both := staticSecrets{"token": []byte(fq.Token), "username": []byte("admin"), "password": []byte("wrong")}

	d := driver.New(testDriverConfig(t, fq), both, testLogger(), driver.NewTestMetrics())
	if _, err := d.DriverCreateBucket(ctx, createReq("bc-overlap", params)); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("overlapping Secret without the switch must be Unauthenticated, got %v", err)
	}
	if len(fq.Buckets) != 0 {
		t.Fatal("rejected credentials still created a bucket")
	}
	cfg := testDriverConfig(t, fq)
	cfg.AllowTokenPasswordOverlap = true
	d = driver.New(cfg, both, testLogger(), driver.NewTestMetrics())
	if _, err := d.DriverCreateBucket(ctx, createReq("bc-overlap", params)); err != nil {
		t.Fatalf("overlap switch must use the token: %v", err)
	}
}

type nsSecrets struct {
	mu    sync.Mutex
	reads []string
	data  map[string]map[string][]byte
}

func (s *nsSecrets) GetSecret(_ context.Context, ns, name string) (map[string][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads = append(s.reads, ns+"/"+name)
	d, ok := s.data[ns+"/"+name]
	if !ok {
		return nil, fmt.Errorf("secret %s/%s not found", ns, name)
	}
	return d, nil
}

// QUMULO_CREDENTIALS_SECRET_NAME/NAMESPACE select the Secret every RPC
// reads, including a namespace other than the driver's own that is not
// listed in QUMULO_SECRET_NAMESPACES.
func TestDriverLevelCredentialsSecretInOtherNamespace(t *testing.T) {
	fq := fakequmulo.New()
	t.Cleanup(fq.Close)
	secrets := &nsSecrets{data: map[string]map[string][]byte{"qumulo-admin/cosi-creds": {"token": []byte(fq.Token)}}}
	cfg := testDriverConfig(t, fq)
	cfg.CredentialsSecretName = "cosi-creds"
	cfg.CredentialsSecretNamespace = "qumulo-admin"
	d := driver.New(cfg, secrets, testLogger(), driver.NewTestMetrics())
	params := baseParams(fq)
	delete(params, "credentialsSecretName")
	delete(params, "credentialsSecretNamespace")
	resp, err := d.DriverCreateBucket(context.Background(), createReq("bc-ns", params))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DriverDeleteBucket(context.Background(), &cosi.DriverDeleteBucketRequest{BucketId: resp.BucketId}); err != nil {
		t.Fatal(err)
	}
	secrets.mu.Lock()
	defer secrets.mu.Unlock()
	if len(secrets.reads) == 0 {
		t.Fatal("driver-level Secret was never read")
	}
	for _, r := range secrets.reads {
		if r != "qumulo-admin/cosi-creds" {
			t.Fatalf("read the wrong Secret %q", r)
		}
	}
}
