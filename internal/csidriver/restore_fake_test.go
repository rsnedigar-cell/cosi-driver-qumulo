package csidriver

// Full-stack restore tests: the real Driver, qumuloBackend and qumuloRestoreFS
// against the shared HTTP fake (test/fake_qumulo), through a small reverse
// proxy that can hold a copy-chunk request in flight and can serve
// /aggregates/ for snapshot trees when the fake does not.
//
// Fake state is only read after a lock barrier (SeedFile takes the fake's
// mutex) and while no restore job is running, so the tests are race-clean.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
	fakequmulo "github.com/rsnedigar-cell/cosi-driver-qumulo/test/fake_qumulo"
)

const sharedFakeBarrier = "/zz-test-lock-barrier"

type sharedFake struct {
	t       *testing.T
	srv     *fakequmulo.Server
	proxy   *httptest.Server
	cfg     Config
	conn    *qumulo.Connection
	secrets map[string]string

	mu              sync.Mutex
	aggregates      map[string]string // "<directory id>@<snapshot id>" → JSON
	holdSource      string            // hold the first copy-chunk of this source file ID
	held            bool
	heldReady       chan struct{}
	release         chan struct{}
	late            chan int // simulate a backend which accepted a write before cancellation
	heldDestination string
	dropped         atomic.Bool // the held request was cancelled before delivery
}

func newSharedFake(t *testing.T) *sharedFake {
	t.Helper()
	f := &sharedFake{t: t, srv: fakequmulo.New711(), aggregates: map[string]string{}, heldReady: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(f.srv.Close)
	target, _ := url.Parse(f.srv.URL)
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	f.proxy = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/aggregates/") {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/files/"), "/aggregates/")
			f.mu.Lock()
			body, ok := f.aggregates[id+"@"+r.URL.Query().Get("snapshot")]
			f.mu.Unlock()
			if ok && r.URL.Query().Get("max-entries") == "0" {
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, body)
				return
			}
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/copy-chunk") {
			raw, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(raw))
			var in struct {
				SourceID string `json:"source_id"`
			}
			_ = json.Unmarshal(raw, &in)
			f.mu.Lock()
			hold := f.holdSource != "" && in.SourceID == f.holdSource && !f.held
			if hold {
				f.held = true
			}
			f.mu.Unlock()
			if hold {
				f.heldDestination = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/files/"), "/copy-chunk")
				close(f.heldReady)
				if f.late != nil {
					// Core accepted this operation. Losing the client cannot
					// recall it. Execute the identical request after release.
					accepted := r.Clone(context.WithoutCancel(r.Context()))
					accepted.Body = io.NopCloser(bytes.NewReader(raw))
					<-f.release
					recorder := httptest.NewRecorder()
					rp.ServeHTTP(recorder, accepted)
					f.late <- recorder.Code
					return
				}
				select {
				case <-f.release:
				case <-r.Context().Done():
					// The client gave up before the request reached Core.
					f.dropped.Store(true)
					return
				}
			}
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(f.proxy.Close)
	t.Cleanup(f.releaseHeld)
	pu, _ := url.Parse(f.proxy.URL)
	f.cfg = Config{
		Name: DefaultDriverName, Version: "test", Mode: "controller",
		Endpoint: f.proxy.URL, DataServer: pu.Hostname(), RESTPort: pu.Port(),
		BasePath: "/k8s-volumes", HandleKey: testHandleKey, SnapshotsEnabled: true,
		InsecureSkipTLSVerify: true, VersionFloor: DefaultVersionFloor,
		RestoreTimeout: time.Minute,
	}
	conn, err := qumulo.NewConnection(qumulo.DialConfig{Endpoint: f.srv.URL, Credentials: qumulo.Credentials{Token: f.srv.Token}, TLS: qumulo.TLSConfig{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	f.conn = conn
	f.secrets = map[string]string{"qumuloToken": f.srv.Token}
	return f
}

func (f *sharedFake) releaseHeld() {
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-f.release:
	default:
		close(f.release)
	}
}

// replica returns a new controller process (its own owner token) for the
// shared endpoint.
func (f *sharedFake) replica() *Driver {
	d := New(f.cfg, nil)
	d.snapshotDeletePoll = time.Millisecond
	d.snapshotDeleteWait = time.Second
	setRestoreTiming(testLease, testRenew, testWindow, d)
	return d
}

// barrier orders the test after every fake write made so far.
func (f *sharedFake) barrier() {
	f.srv.SeedFile(sharedFakeBarrier, qumulo.FileTypeDirectory, nil)
}

func (f *sharedFake) params(extra map[string]string) map[string]string {
	p := map[string]string{"protocol": "nfs", "allowedNetworks": "10.0.0.0/8"}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

func (f *sharedFake) request(name, snapID string, extra map[string]string) *csi.CreateVolumeRequest {
	req := &csi.CreateVolumeRequest{
		Name:               name,
		CapacityRange:      &csi.CapacityRange{RequiredBytes: 1 << 30},
		VolumeCapabilities: []*csi.VolumeCapability{mountCapability(csi.VolumeCapability_AccessMode_MULTI_NODE_MULTI_WRITER)},
		Parameters:         f.params(extra),
		Secrets:            f.secrets,
	}
	if snapID != "" {
		req.VolumeContentSource = &csi.VolumeContentSource{Type: &csi.VolumeContentSource_Snapshot{
			Snapshot: &csi.VolumeContentSource_SnapshotSource{SnapshotId: snapID},
		}}
	}
	return req
}

func (f *sharedFake) create(d *Driver, name, snapID string, extra map[string]string) (*csi.CreateVolumeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return d.CreateVolume(ctx, f.request(name, snapID, extra))
}

func (f *sharedFake) volPath(resp *csi.CreateVolumeResponse) string {
	f.t.Helper()
	h, err := decodeVolumeHandle(resp.GetVolume().GetVolumeId(), f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return h.FSPath
}

// populate builds a tree with nested directories, enough entries for
// several pages and files larger than one copy chunk.
func (f *sharedFake) populate(dir string) map[string]string {
	f.t.Helper()
	ctx := context.Background()
	files := map[string]string{
		"a.txt":             "alpha-contents",
		"b.bin":             strings.Repeat("B", 100),
		"c.txt":             "",
		"d.txt":             "delta",
		"e.txt":             "echo-echo-echo-echo",
		"sub/deep.txt":      "deep-contents",
		"sub/more.txt":      "more-more-more",
		"sub/x/y/z.txt":     "zulu-zulu-zulu-zulu-zulu",
		"sub/x/y/empty.txt": "",
		"sub/x/w.txt":       "whiskey",
	}
	for _, d := range []string{"sub", "sub/x", "sub/x/y"} {
		parent, name := dir, d
		if i := strings.LastIndex(d, "/"); i >= 0 {
			parent, name = dir+"/"+d[:i], d[i+1:]
		}
		if _, err := f.conn.CreateDirectory(ctx, parent, name); err != nil {
			f.t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	for p, body := range files {
		parent, name := dir, p
		if i := strings.LastIndex(p, "/"); i >= 0 {
			parent, name = dir+"/"+p[:i], p[i+1:]
		}
		if _, err := f.conn.CreateFile(ctx, parent, name); err != nil {
			f.t.Fatalf("create %s: %v", p, err)
		}
		f.srv.SeedFile(dir+"/"+p, qumulo.FileTypeFile, []byte(body))
	}
	return files
}

func (f *sharedFake) snapshot(d *Driver, name, volID string) string {
	f.t.Helper()
	resp, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: name, SourceVolumeId: volID, Secrets: f.secrets})
	if err != nil {
		f.t.Fatalf("CreateSnapshot: %v", err)
	}
	return resp.GetSnapshot().GetSnapshotId()
}

// serveAggregates registers /aggregates/ totals for a snapshot computed from
// the fake's frozen tree (the shared fake has no /aggregates/ route yet).
func (f *sharedFake) serveAggregates(snapID string) {
	f.t.Helper()
	h, err := decodeSnapshotHandle(snapID, f.cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	id, _ := strconv.Atoi(h.SnapshotID)
	f.barrier()
	var capacity, symlinks, other int64
	for _, node := range f.srv.SnapshotTrees[id] {
		switch node.Type {
		case qumulo.FileTypeFile:
			capacity += int64(len(node.Body))
		case qumulo.FileTypeDirectory, "":
		case qumulo.FileTypeSymlink:
			symlinks++
		default:
			other++
		}
	}
	f.mu.Lock()
	f.aggregates[h.SourceDirectory+"@"+h.SnapshotID] = fmt.Sprintf(`{"id":%q,"total_capacity":"%d","total_data":"%d","total_symlinks":"%d","total_other_objects":"%d"}`,
		h.SourceDirectory, capacity, capacity, symlinks, other)
	f.mu.Unlock()
}

// sourceWithSnapshot creates and populates a source volume, snapshots it and
// then changes the live source, returning the snapshot-time contents.
func (f *sharedFake) sourceWithSnapshot(d *Driver) (snapID, srcPath string, files map[string]string) {
	f.t.Helper()
	src, err := f.create(d, "pvc-src", "", nil)
	if err != nil {
		f.t.Fatalf("source volume: %v", err)
	}
	srcPath = f.volPath(src)
	files = f.populate(srcPath)
	snapID = f.snapshot(d, "snap-1", src.GetVolume().GetVolumeId())
	f.srv.SeedFile(srcPath+"/a.txt", qumulo.FileTypeFile, []byte("LIVE-CHANGED-AFTER-SNAPSHOT"))
	f.serveAggregates(snapID)
	return snapID, srcPath, files
}

func (f *sharedFake) fileID(p string) string {
	f.barrier()
	return f.srv.Files[p]
}

func (f *sharedFake) body(p string) (string, bool) {
	f.barrier()
	b, ok := f.srv.FileBodies[p]
	return string(b), ok
}

func (f *sharedFake) treeJobs() int {
	f.barrier()
	return len(f.srv.TreeJobs)
}

func (f *sharedFake) setKnobs(set func(*fakequmulo.Server)) {
	f.barrier()
	set(f.srv)
	f.barrier()
}

func (f *sharedFake) assertRestored(dst string, files map[string]string) {
	f.t.Helper()
	for p, want := range files {
		got, ok := f.body(dst + "/" + p)
		if !ok || got != want {
			f.t.Errorf("restored %s = %q (present=%v), want %q", p, got, ok, want)
		}
	}
}

func (f *sharedFake) exportDescription(path string) string {
	f.t.Helper()
	export, err := f.conn.GetNFSExport(context.Background(), path)
	if err != nil {
		f.t.Fatal(err)
	}
	return export.Description
}

// Blocker 2: a restore with the default quotaEnabled=true, small copy chunks
// (every non-trivial file needs several continuations, which the fake only
// accepts with the echoed source_stream_id/source_etag) and two-entry
// directory pages.
func TestSharedFakeRestoreMultiChunkMultiPage(t *testing.T) {
	for _, quota := range []string{"true", "false"} {
		t.Run("quotaEnabled="+quota, func(t *testing.T) {
			f := newSharedFake(t)
			d := f.replica()
			snapID, _, files := f.sourceWithSnapshot(d)
			f.setKnobs(func(s *fakequmulo.Server) { s.CopyChunkSize, s.DirectoryPageSize = 7, 2 })
			resp, err := f.create(d, "pvc-restore", snapID, map[string]string{"quotaEnabled": quota})
			if err != nil {
				t.Fatalf("restore: %v", err)
			}
			dst := f.volPath(resp)
			f.assertRestored(dst, files)
			if resp.GetVolume().GetContentSource().GetSnapshot().GetSnapshotId() != snapID {
				t.Fatal("restored volume omitted its content source")
			}
			h, _ := decodeVolumeHandle(resp.GetVolume().GetVolumeId(), f.cfg)
			if got := f.exportDescription(h.ResourceName); got != managedDescriptionForHandle(h) {
				t.Fatalf("restore was not published: %q", got)
			}
			// A lost-response retry returns the same volume without copying.
			again, err := f.create(d, "pvc-restore", snapID, map[string]string{"quotaEnabled": quota})
			if err != nil || again.GetVolume().GetVolumeId() != resp.GetVolume().GetVolumeId() {
				t.Fatalf("identical retry: %v", err)
			}
			if f.treeJobs() != 0 {
				t.Fatal("restore submitted a tree delete")
			}
		})
	}
}

// Blocker 4 end to end: listings that omit paging and child_count fail
// closed instead of restoring a truncated tree.
func TestSharedFakeRestoreRejectsListingWithoutPaging(t *testing.T) {
	f := newSharedFake(t)
	d := f.replica()
	snapID, _, _ := f.sourceWithSnapshot(d)
	f.setKnobs(func(s *fakequmulo.Server) { s.DirectoryPageSize, s.DirectoryMissingPaging = 2, true })
	if _, err := f.create(d, "pvc-restore", snapID, nil); status.Code(err) != codes.Aborted {
		t.Fatalf("restore from a listing without paging: %v", err)
	}
}

// NB1 end to end: /aggregates/ reports a symlink, so the restore fails before
// any directory, export or copy is created.
func TestSharedFakeRestoreRejectsSymlinksBeforeStaging(t *testing.T) {
	f := newSharedFake(t)
	d := f.replica()
	src, err := f.create(d, "pvc-src", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	srcPath := f.volPath(src)
	f.populate(srcPath)
	if _, err := f.conn.CreateFile(context.Background(), srcPath, "zlink"); err != nil {
		t.Fatal(err)
	}
	f.srv.SeedFile(srcPath+"/zlink", qumulo.FileTypeSymlink, nil)
	snapID := f.snapshot(d, "snap-1", src.GetVolume().GetVolumeId())
	f.serveAggregates(snapID)
	for _, quota := range []string{"true", "false"} {
		if _, err := f.create(d, "pvc-restore-"+quota, snapID, map[string]string{"quotaEnabled": quota}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("quotaEnabled=%s: restore of a snapshot with a symlink: %v", quota, err)
		}
	}
	exports, err := f.conn.ListNFSExports(context.Background())
	if err != nil || len(exports) != 1 {
		t.Fatalf("staging was created for an unrestorable snapshot: %d exports err=%v", len(exports), err)
	}
}

// partitionedBackend fails one replica's lease renewals.
type partitionedBackend struct {
	*qumuloBackend
	failRenew *atomic.Bool
}

func (b partitionedBackend) TransitionRestoreClaim(ctx context.Context, h volumeHandle, from, to restoreClaimState) error {
	if b.failRenew.Load() && from.Owner != "" && from.Owner == to.Owner {
		return &qumulo.APIError{StatusCode: 503, Description: "partitioned"}
	}
	return b.qumuloBackend.TransitionRestoreClaim(ctx, h, from, to)
}

type wrappingConnector struct {
	inner backendConnector
	wrap  func(*qumuloBackend) storageBackend
}

func (c wrappingConnector) Connect(ctx context.Context, endpoint, port string, secrets map[string]string) (storageBackend, error) {
	b, err := c.inner.Connect(ctx, endpoint, port, secrets)
	if err != nil {
		return nil, err
	}
	return c.wrap(b.(*qumuloBackend)), nil
}

// startHeldRestore starts a restore on replica a whose copy of b.bin is held
// in flight, and ends the RPC that started it (provisioner timeout).
func (f *sharedFake) startHeldRestore(a *Driver, snapID, srcPath string) *restoreJob {
	f.t.Helper()
	f.mu.Lock()
	f.holdSource = f.fileID(srcPath + "/b.bin")
	f.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := a.CreateVolume(ctx, f.request("pvc-restore", snapID, nil))
		errCh <- err
	}()
	select {
	case <-f.heldReady:
	case <-time.After(10 * time.Second):
		f.t.Fatal("replica A never copied b.bin")
	}
	job := runningRestoreJob(f.t, a)
	cancel()
	if err := <-errCh; status.Code(err) != codes.Canceled {
		f.t.Fatalf("replica A's RPC: %v", err)
	}
	return job
}

// Blocker 1, Fable's reproduction (TestW2P0_StaleControllerJobWritesInto…):
// replica A's RPC ends with a b.bin copy in flight and the provisioner's
// retries move to replica B. B can no longer restore and publish underneath
// A's live job; A finishes, verifies and publishes; B then returns that same
// volume, and data the application writes afterwards is never overwritten.
func TestSharedFakeStaleReplicaCannotOverwritePublishedVolume(t *testing.T) {
	f := newSharedFake(t)
	a, b := f.replica(), f.replica()
	snapID, srcPath, files := f.sourceWithSnapshot(a)
	jobA := f.startHeldRestore(a, snapID, srcPath)

	deadline := time.Now().Add(2 * testLease)
	for time.Now().Before(deadline) {
		if _, err := f.create(b, "pvc-restore", snapID, nil); status.Code(err) != codes.Aborted {
			t.Fatalf("replica B while A's job is alive: %v", err)
		}
		time.Sleep(4 * testRenew)
	}
	b.restoreMu.Lock()
	bJobs := len(b.restores)
	b.restoreMu.Unlock()
	if bJobs != 0 {
		t.Fatal("replica B started a restore job underneath A's")
	}

	f.releaseHeld()
	waitJob(t, jobA)
	if jobA.err != nil {
		t.Fatalf("replica A's job: %v", jobA.err)
	}
	respB, err := f.create(b, "pvc-restore", snapID, nil)
	if err != nil {
		t.Fatalf("replica B after A published: %v", err)
	}
	dst := f.volPath(respB)
	f.assertRestored(dst, files)

	// The workload starts and rewrites a file in its new volume.
	f.srv.SeedFile(dst+"/b.bin", qumulo.FileTypeFile, []byte("APP-DATA-WRITTEN-AFTER-PUBLISH"))
	respA, err := f.create(a, "pvc-restore", snapID, nil)
	if err != nil || respA.GetVolume().GetVolumeId() != respB.GetVolume().GetVolumeId() {
		t.Fatalf("replica A retry: %v", err)
	}
	time.Sleep(3 * testRenew)
	if got, _ := f.body(dst + "/b.bin"); got != "APP-DATA-WRITTEN-AFTER-PUBLISH" {
		t.Fatalf("published volume was overwritten: b.bin=%q", got)
	}
	if f.treeJobs() != 0 {
		t.Fatal("a tree delete was submitted")
	}
}

// Blocker 1, the failover case: replica A is cut off from Core for its
// renewals while a b.bin copy is in flight. A's job closes its write gate,
// cancels the in-flight request (which therefore never reaches Core) and
// stops without deleting anything. B takes the claim over only after the
// lease, restores and publishes; the application's data survives, and A's
// later retry returns B's volume.
func TestSharedFakeStaleReplicaSelfFencesBeforeTakeover(t *testing.T) {
	f := newSharedFake(t)
	a, b := f.replica(), f.replica()
	var failRenew atomic.Bool
	a.connector = wrappingConnector{inner: a.connector, wrap: func(q *qumuloBackend) storageBackend {
		return partitionedBackend{qumuloBackend: q, failRenew: &failRenew}
	}}
	snapID, srcPath, files := f.sourceWithSnapshot(b)
	jobA := f.startHeldRestore(a, snapID, srcPath)
	failRenew.Store(true)

	waitJob(t, jobA)
	if !errors.Is(jobA.err, errRestoreOwnershipLost) {
		t.Fatalf("replica A's job after losing its lease: %v", jobA.err)
	}
	// The client cancels at once; the proxy notices the closed request
	// asynchronously. It must give up the request rather than deliver it.
	for deadline := time.Now().Add(5 * time.Second); !f.dropped.Load() && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if !f.dropped.Load() {
		t.Fatal("replica A's in-flight copy was not cancelled when it lost its lease")
	}

	var (
		respB *csi.CreateVolumeResponse
		err   error
	)
	start := time.Now()
	for time.Since(start) < 5*testLease {
		if respB, err = f.create(b, "pvc-restore", snapID, nil); status.Code(err) != codes.Aborted {
			break
		}
		time.Sleep(testRenew)
	}
	if err != nil {
		t.Fatalf("replica B takeover: %v", err)
	}
	dst := f.volPath(respB)
	f.assertRestored(dst, files)
	f.srv.SeedFile(dst+"/b.bin", qumulo.FileTypeFile, []byte("APP-DATA-WRITTEN-AFTER-PUBLISH"))

	failRenew.Store(false)
	respA, err := f.create(a, "pvc-restore", snapID, nil)
	if err != nil || respA.GetVolume().GetVolumeId() != respB.GetVolume().GetVolumeId() {
		t.Fatalf("replica A retry after B published: %v", err)
	}
	if got, _ := f.body(dst + "/b.bin"); got != "APP-DATA-WRITTEN-AFTER-PUBLISH" {
		t.Fatalf("published volume was overwritten: b.bin=%q", got)
	}
	if f.treeJobs() != 0 {
		t.Fatal("a tree delete was submitted")
	}
}

// A copy that fails and a controller restart still converge: the failed
// job releases the claim, the new process resumes into the kept staging.
func TestSharedFakeRestartedControllerResumesFailedRestore(t *testing.T) {
	f := newSharedFake(t)
	a := f.replica()
	snapID, _, files := f.sourceWithSnapshot(a)
	f.setKnobs(func(s *fakequmulo.Server) { s.FailCopy, s.CopyChunkSize = true, 16 })
	if _, err := f.create(a, "pvc-restore", snapID, nil); status.Code(err) != codes.Unavailable {
		t.Fatalf("failing copy: %v", err)
	}
	f.setKnobs(func(s *fakequmulo.Server) { s.FailCopy = false })
	restarted := f.replica()
	resp, err := f.create(restarted, "pvc-restore", snapID, nil)
	if err != nil {
		t.Fatalf("restarted controller: %v", err)
	}
	f.assertRestored(f.volPath(resp), files)
	if f.treeJobs() != 0 {
		t.Fatal("a tree delete was submitted")
	}
}

type pausedValidationBackend struct {
	*qumuloBackend
	reached, resume chan struct{}
	calls           int
	failure         error
}

func (b *pausedValidationBackend) ValidateVolume(ctx context.Context, h volumeHandle) error {
	b.calls++
	if b.calls == 2 {
		close(b.reached)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-b.resume:
			return b.failure
		}
	}
	return b.qumuloBackend.ValidateVolume(ctx, h)
}

func TestSnapshotRetrySurvivesCreatorsValidationFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
		code    codes.Code
	}{
		{"transient", &qumulo.APIError{StatusCode: 503}, codes.Unavailable},
		{"deletion claim", errSourceDeleting, codes.NotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSharedFake(t)
			a, b := f.replica(), f.replica()
			src, err := f.create(a, "pvc-src", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			pause := &pausedValidationBackend{reached: make(chan struct{}), resume: make(chan struct{}), failure: tc.failure}
			a.connector = wrappingConnector{inner: a.connector, wrap: func(q *qumuloBackend) storageBackend { pause.qumuloBackend = q; return pause }}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req := &csi.CreateSnapshotRequest{Name: "two-controllers", SourceVolumeId: src.Volume.VolumeId, Secrets: f.secrets}
			result := make(chan error, 1)
			go func() { _, err := a.CreateSnapshot(ctx, req); result <- err }()
			select {
			case <-pause.reached:
			case err := <-result:
				t.Fatalf("creator returned early: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			returned := f.snapshot(b, req.Name, req.SourceVolumeId)
			close(pause.resume)
			if err := <-result; status.Code(err) != tc.code {
				t.Fatalf("creator: %v", err)
			}
			if again := f.snapshot(f.replica(), req.Name, req.SourceVolumeId); again != returned {
				t.Fatal("creator removed a published snapshot")
			}
			h, err := decodeSnapshotHandle(returned, f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			got, err := pause.GetSnapshot(ctx, h.SnapshotID)
			if err != nil || checkSnapshotIdentity(got, h.SnapshotID, h.SourceDirectory, h.NameSuffix) != nil {
				t.Fatalf("returned snapshot missing or deleting: %v", err)
			}
		})
	}
}

func TestAcceptedStaleCopyAfterPublicationCannotOverwriteApplicationData(t *testing.T) {
	f := newSharedFake(t)
	f.late = make(chan int, 1)
	a, b := f.replica(), f.replica()
	var failRenew atomic.Bool
	a.connector = wrappingConnector{inner: a.connector, wrap: func(q *qumuloBackend) storageBackend {
		return partitionedBackend{qumuloBackend: q, failRenew: &failRenew}
	}}
	snap, src, files := f.sourceWithSnapshot(b)
	job := f.startHeldRestore(a, snap, src)
	failRenew.Store(true)
	waitJob(t, job)
	if !errors.Is(job.err, errRestoreOwnershipLost) {
		t.Fatalf("lost owner: %v", job.err)
	}
	ctx := context.Background()
	if exports, err := f.conn.ListNFSExports(ctx); err != nil || len(exports) != 1 {
		t.Fatalf("published an unfinished restore: %d exports, %v", len(exports), err)
	}
	if shares, err := f.conn.ListSMBShares(ctx, false); err != nil || len(shares) != 0 {
		t.Fatalf("unfinished restore shared: %v", err)
	}
	if _, err := f.create(b, "pvc-restore", "", nil); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("plain request stole the restore: %v", err)
	}
	if _, err := f.create(b, "pvc-restore", snap, nil); status.Code(err) != codes.Aborted {
		t.Fatalf("premature takeover: %v", err)
	}
	time.Sleep(testLease + testRenew)
	restored, err := f.create(b, "pvc-restore", snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	dst := f.volPath(restored)
	f.assertRestored(dst, files)
	stale, err := f.conn.FileAttributesByID(ctx, f.heldDestination)
	if err != nil || !strings.HasPrefix(stale.Path, stagingPath(dst)+"/attempt-") || stale.ID == f.fileID(dst+"/b.bin") {
		t.Fatalf("not isolated: %+v, %v", stale, err)
	}
	const application = "new application data"
	f.srv.SeedFile(dst+"/b.bin", qumulo.FileTypeFile, []byte(application))
	f.releaseHeld()
	select {
	case code := <-f.late:
		if code != 200 {
			t.Fatalf("backend never executed accepted write: %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("delayed copy did not finish")
	}
	if got, _ := f.body(stale.Path); got != files["b.bin"] {
		t.Fatal("late write did not reach the old private file")
	}
	if got, _ := f.body(dst + "/b.bin"); got != application {
		t.Fatal("late write replaced application data")
	}
}

func TestRestoredVolume020CompatibilityAndProtocolIsolation(t *testing.T) {
	for _, proto := range []string{"nfs", "smb"} {
		t.Run(proto, func(t *testing.T) {
			f := newSharedFake(t)
			d := f.replica()
			snap, _, files := f.sourceWithSnapshot(d)
			params := map[string]string{"protocol": proto}
			if proto == "smb" {
				params["smbTrusteeAuthID"] = "42"
			}
			f.setKnobs(func(s *fakequmulo.Server) { s.FailCopy = true })
			if _, err := f.create(d, "pvc-restored", snap, params); status.Code(err) != codes.Unavailable {
				t.Fatalf("expected copy failure: %v", err)
			}
			if exports, err := f.conn.ListNFSExports(context.Background()); err != nil || len(exports) != 1 {
				t.Fatalf("unfinished NFS access: %d %v", len(exports), err)
			}
			if shares, err := f.conn.ListSMBShares(context.Background(), false); err != nil || len(shares) != 0 {
				t.Fatalf("unfinished SMB access: %d %v", len(shares), err)
			}
			f.setKnobs(func(s *fakequmulo.Server) { s.FailCopy = false })
			resp, err := f.create(f.replica(), "pvc-restored", snap, params)
			if err != nil {
				t.Fatal(err)
			}
			id := resp.Volume.VolumeId
			current, err := decodeVolumeHandle(id, f.cfg)
			if err != nil || !current.BoundDirectory || current.Capacity != 0 {
				t.Fatalf("directory binding missing: %v", err)
			}
			old, err := decodeLegacy020Handle(id, f.cfg)
			if err != nil || old.DirectoryID != current.DirectoryID || old.SpecFingerprint != current.SpecFingerprint || old.Capacity != 0 {
				t.Fatalf("0.2.0 failed to read restored volume: %v", err)
			}
			f.assertRestored(current.FSPath, files)
			source, err := decodeSnapshotHandle(snap, f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			source.SourceFSPath = "/k8s-volumes/nfs/" + volumeResourceName("pvc-src")
			legacy, err := source.encodeLegacy(f.cfg.HandleKey)
			if err != nil {
				t.Fatal(err)
			}
			again, err := f.create(f.replica(), "pvc-restored", legacy, params)
			if err != nil || again.GetVolume().GetVolumeId() != id || again.GetVolume().GetContentSource().GetSnapshot().GetSnapshotId() != legacy {
				t.Fatalf("legacy source retry: %v", err)
			}
			if _, err := d.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: id, Secrets: f.secrets}); err != nil {
				t.Fatal(err)
			}
			if f.fileID(current.FSPath) != "" || f.fileID(stagingPath(current.FSPath)) != "" {
				t.Fatal("destructive delete left the volume or its private reservation")
			}
		})
	}
}

func TestRestoreRejectsSameSizeWrongContentAndMissingRemainingLength(t *testing.T) {
	for _, tc := range []struct {
		name, reason   string
		corrupt, empty bool
	}{
		{"same size wrong content", "differs or is short at offset 524288", true, false},
		// Core 7.11.0 completes a copy with an empty (null) reply; an empty
		// reply after a short or corrupt copy is still caught by verification.
		{"empty completion reply with corrupt content", "differs or is short at offset 524288", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSharedFake(t)
			d := f.replica()
			src, err := f.create(d, "source", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			original := bytes.Repeat([]byte("a"), 2*verifyRangeBytes+13)
			file := f.volPath(src) + "/large"
			f.srv.SeedFile(file, qumulo.FileTypeFile, original)
			snapshot := f.snapshot(d, "bad-copy", src.Volume.VolumeId)
			f.srv.SeedFile(file, qumulo.FileTypeFile, []byte("live contents have since changed"))
			f.setKnobs(func(s *fakequmulo.Server) { s.CorruptLastCopyByte = tc.corrupt; s.CopyEmptyReply = tc.empty })
			if _, err := f.create(d, "target", snapshot, nil); status.Code(err) != codes.Aborted || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("incomplete verification: %v", err)
			}
			if exports, err := f.conn.ListNFSExports(context.Background()); err != nil || len(exports) != 1 {
				t.Fatalf("unverified volume exposed: %v", err)
			}
			f.barrier()
			var previous string
			for p, data := range f.srv.FileBodies {
				if strings.Contains(p, "/.csi-restore-") && strings.HasSuffix(p, "/large") {
					if len(data) != len(original) || bytes.Equal(data, original) == tc.corrupt {
						t.Fatal("invalid same-size test fixture")
					}
					previous = p
				}
			}
			if previous == "" {
				t.Fatal("unverified attempt missing")
			}
			f.setKnobs(func(s *fakequmulo.Server) { s.CorruptLastCopyByte = false; s.CopyEmptyReply = false })
			retry, err := f.create(f.replica(), "target", snapshot, nil)
			if err != nil {
				t.Fatal(err)
			}
			final := f.volPath(retry) + "/large"
			if got, _ := f.body(final); got != string(original) || f.fileID(previous) == f.fileID(final) {
				t.Fatal("did not independently restore and verify a fresh file")
			}
		})
	}
}

func TestRestoreRejectsExplicitSnapshotACLEvenAfterSourceChanges(t *testing.T) {
	f := newSharedFake(t)
	d := f.replica()
	src, err := f.create(d, "source", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	root := f.volPath(src)
	f.setKnobs(func(s *fakequmulo.Server) { s.ACLs[root] = &qumulo.ACL{Control: []string{"PRESENT"}} })
	snap := f.snapshot(d, "explicit-acl", src.Volume.VolumeId)
	f.setKnobs(func(s *fakequmulo.Server) { delete(s.ACLs, root) })
	if _, err := f.create(d, "dest", snap, nil); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "explicit ACL") {
		t.Fatalf("snapshot ACL was ignored: %v", err)
	}
	if exports, err := f.conn.ListNFSExports(context.Background()); err != nil || len(exports) != 1 {
		t.Fatalf("published despite ACL mismatch: %v", err)
	}
}

type unavailableExportBackend struct{ *qumuloBackend }

func (b unavailableExportBackend) EnsureNFS(context.Context, volumeOptions) (storageResource, error) {
	return storageResource{}, &qumulo.APIError{StatusCode: 503}
}

func TestRestoreReadySelectionSurvivesControllerRestart(t *testing.T) {
	f := newSharedFake(t)
	a := f.replica()
	snap, _, files := f.sourceWithSnapshot(a)
	a.connector = wrappingConnector{inner: a.connector, wrap: func(q *qumuloBackend) storageBackend { return unavailableExportBackend{q} }}
	if _, err := f.create(a, "target", snap, nil); status.Code(err) != codes.Unavailable {
		t.Fatalf("export failure: %v", err)
	}
	final := "/k8s-volumes/nfs/" + volumeResourceName("target")
	id := f.fileID(final)
	if id == "" {
		t.Fatal("verified tree was not installed")
	}
	if exports, err := f.conn.ListNFSExports(context.Background()); err != nil || len(exports) != 1 {
		t.Fatalf("unexpected exports: %v", err)
	}
	f.setKnobs(func(s *fakequmulo.Server) { s.FailCopy = true })
	got, err := f.create(f.replica(), "target", snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.fileID(f.volPath(got)) != id {
		t.Fatal("verified selection changed on restart")
	}
	f.assertRestored(final, files)
}

func TestRestoreInstallDoesNotClobberCompetingDirectory(t *testing.T) {
	f := newSharedFake(t)
	a := f.replica()
	snap, src, _ := f.sourceWithSnapshot(a)
	job := f.startHeldRestore(a, snap, src)
	final := "/k8s-volumes/nfs/" + volumeResourceName("pvc-restore")
	f.srv.SeedFile(final, qumulo.FileTypeDirectory, nil)
	f.srv.SeedFile(final+"/a.txt", qumulo.FileTypeFile, []byte("pre-existing"))
	f.releaseHeld()
	waitJob(t, job)
	if job.err != nil {
		t.Fatal(job.err)
	}
	if _, err := f.create(f.replica(), "pvc-restore", snap, nil); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("nonexclusive installation: %v", err)
	}
	if got, _ := f.body(final + "/a.txt"); got != "pre-existing" {
		t.Fatal("foreign file changed")
	}
	if exports, err := f.conn.ListNFSExports(context.Background()); err != nil || len(exports) != 1 {
		t.Fatalf("foreign directory exposed: %v", err)
	}
}
