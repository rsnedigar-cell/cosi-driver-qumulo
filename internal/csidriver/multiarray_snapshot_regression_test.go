package csidriver

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/qumulo"
)

func multiArraySnapshotTestConfig() Config {
	cfg := snapshotTestConfig()
	cfg.Address = DefaultControllerAddr
	cfg.MultiArrayEnabled = true
	cfg.Endpoint = "https://array-a.example.com"
	cfg.DataServer = "data-a.example.com"
	cfg.TrustedArrays = []TrustedArray{
		{ArrayID: "array-a", Endpoint: "https://array-a.example.com", RESTPort: "8000", DataServers: []string{"data-a.example.com"}, Tenants: []string{"team-a"}},
		{ArrayID: "array-b", Endpoint: "https://array-b.example.com", RESTPort: "8000", DataServers: []string{"data-b.example.com"}, Tenants: []string{"team-b"}},
	}
	return cfg
}

func TestMultiArraySnapshotV3RoundTripAndCollisionResistance(t *testing.T) {
	cfg := multiArraySnapshotTestConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	base := snapshotHandle{SnapshotID: "42", SourceDirectory: "dir-1", NameSuffix: snapshotNameSuffix("same-name")}
	var ids []string
	for i, array := range cfg.TrustedArrays {
		h := base
		h.Endpoint, h.RESTPort = array.Endpoint, array.RESTPort
		h.ArrayID, h.TenantID = array.ArrayID, array.Tenants[0]
		encoded, err := h.encode(cfg.HandleKey)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(encoded, snapshotHandleV3Prefix) {
			t.Fatalf("snapshot ID %q is not qs3", encoded)
		}
		decoded, err := decodeSnapshotHandle(encoded, cfg)
		if err != nil {
			t.Fatalf("decode array %d: %v", i, err)
		}
		if decoded.ArrayID != h.ArrayID || decoded.TenantID != h.TenantID || !sameEndpoint(decoded.Endpoint, h.Endpoint) || decoded.RESTPort != h.RESTPort {
			t.Fatalf("decoded wrong array: got %+v want %+v", decoded, h)
		}
		ids = append(ids, encoded)
	}
	if ids[0] == ids[1] {
		t.Fatal("identical Core snapshot identities on different arrays produced the same CSI ID")
	}
}

func TestCreateSnapshotIncludesArrayIdentity(t *testing.T) {
	cfg := multiArraySnapshotTestConfig()
	d := New(cfg, nil)
	backend := &fakeBackend{}
	d.connector = fakeConnector{backend: backend}
	h := volumeHandle{
		Protocol: protocolNFS, Endpoint: cfg.Endpoint, RESTPort: cfg.RESTPort, Server: cfg.DataServer,
		FSPath: "/k8s-volumes/nfs/pvc-a", DirectoryID: "dir-a", ResourceID: "export-a", ResourceName: "/exports/a",
		SpecFingerprint: testSpecFingerprint, NFSVersion: "4.1", ArrayID: "array-a", TenantID: "team-a", BoundDirectory: true,
	}
	volumeID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := d.CreateSnapshot(context.Background(), &csi.CreateSnapshotRequest{Name: "array-scoped", SourceVolumeId: volumeID})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeSnapshotHandle(resp.GetSnapshot().GetSnapshotId(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ArrayID != "array-a" || decoded.TenantID != "team-a" || !sameEndpoint(decoded.Endpoint, cfg.Endpoint) {
		t.Fatalf("CreateSnapshot lost array identity: %+v", decoded)
	}
}

func TestMultiArrayRestoreCannotCrossArray(t *testing.T) {
	cfg := multiArraySnapshotTestConfig()
	d := New(cfg, nil)
	backend := &fakeBackend{}
	d.connector = fakeConnector{backend: backend}
	h := snapshotHandle{
		Endpoint: cfg.TrustedArrays[0].Endpoint, RESTPort: "8000", SnapshotID: "42", SourceDirectory: "dir-a",
		NameSuffix: snapshotNameSuffix("source"), ArrayID: "array-a", TenantID: "team-a",
	}
	snapshotID, err := h.encode(cfg.HandleKey)
	if err != nil {
		t.Fatal(err)
	}
	req := restoreRequestFor("cross-array", snapshotID, map[string]string{
		"protocol": "nfs", "allowedNetworks": "192.0.2.0/24", "endpoint": cfg.TrustedArrays[1].Endpoint,
		"csi.storage.k8s.io/pvc/namespace": "team-b",
	})
	_, err = d.CreateVolume(context.Background(), req)
	if status.Code(err) != codes.InvalidArgument || backend.directory != "" {
		t.Fatalf("cross-array restore error=%v directory=%q, want rejection before mutation", err, backend.directory)
	}
}

func TestTamperedQS3DeleteIsNotTreatedAsUnknown(t *testing.T) {
	cfg := multiArraySnapshotTestConfig()
	d := New(cfg, nil)
	d.connector = fakeConnector{backend: &fakeBackend{}}
	_, err := d.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapshotHandleV3Prefix + "tampered"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("tampered qs3 delete error=%v, want InvalidArgument", err)
	}
}

// arrayRouter connects to the fake array behind each REST authority and
// records which arrays were contacted.
type arrayRouter struct {
	arrays    map[string]*fakeBackend
	contacted []string
}

func (r *arrayRouter) Connect(_ context.Context, endpoint, restPort string, _ map[string]string) (storageBackend, error) {
	authority := endpointHost(endpoint) + ":" + restPort
	backend, ok := r.arrays[authority]
	if !ok {
		return nil, fmt.Errorf("no array at %s", authority)
	}
	r.contacted = append(r.contacted, authority)
	return backend, nil
}

const (
	authorityA = "array-a.example.com:8000"
	authorityB = "array-b.example.com:8000"
	// sharedDirectoryID is the source directory ID on both fake arrays.
	sharedDirectoryID = "42"
)

// twoArrayFixture is one controller in front of two independent arrays. Each
// array holds one volume, and both volumes have the same directory ID.
type twoArrayFixture struct {
	driver           *Driver
	router           *arrayRouter
	a, b             *fakeBackend
	volumeA, volumeB string
}

func newTwoArrayFixture(t *testing.T) *twoArrayFixture {
	t.Helper()
	cfg := multiArraySnapshotTestConfig()
	cfg.StateDir = secureTempDir(t)
	d, err := NewWithEnterpriseOptions(cfg, nil, EnterpriseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if d.snapshotFences == nil {
		t.Fatal("a controller with a state directory did not create its snapshot fence store")
	}
	newArray := func(tenant string) *fakeBackend {
		return &fakeBackend{attrs: &qumulo.FileAttributes{ID: sharedDirectoryID, Path: "/k8s-volumes/" + tenant}}
	}
	f := &twoArrayFixture{driver: d, a: newArray("team-a"), b: newArray("team-b")}
	f.router = &arrayRouter{arrays: map[string]*fakeBackend{authorityA: f.a, authorityB: f.b}}
	d.connector = f.router
	d.snapshotDeletePoll, d.snapshotDeleteWait = testSnapshotPollInterval()
	f.volumeA = f.createVolume(t, 0)
	f.volumeB = f.createVolume(t, 1)
	for _, volumeID := range []string{f.volumeA, f.volumeB} {
		h, err := decodeVolumeHandle(volumeID, d.cfg)
		if err != nil || h.DirectoryID != sharedDirectoryID {
			t.Fatalf("volume handle = %+v err=%v, want directory ID %s", h, err, sharedDirectoryID)
		}
	}
	return f
}

func (f *twoArrayFixture) createVolume(t *testing.T, index int) string {
	t.Helper()
	array := f.driver.cfg.TrustedArrays[index]
	resp, err := f.driver.CreateVolume(context.Background(), restoreRequestFor("pvc-"+array.ArrayID, "", map[string]string{
		"protocol": "nfs", "allowedNetworks": "192.0.2.0/24",
		"endpoint":                         array.Endpoint,
		"csi.storage.k8s.io/pvc/namespace": array.Tenants[0],
	}))
	if err != nil {
		t.Fatalf("CreateVolume on %s: %v", array.ArrayID, err)
	}
	return resp.GetVolume().GetVolumeId()
}

func (f *twoArrayFixture) deleteVolume(volumeID string) error {
	_, err := f.driver.DeleteVolume(context.Background(), &csi.DeleteVolumeRequest{VolumeId: volumeID})
	return err
}

func (f *twoArrayFixture) reservation(t *testing.T, arrayID, name string) (SnapshotReservation, bool) {
	t.Helper()
	reservation, found, err := f.driver.snapshotFences.ForArray(arrayID).GetReservation(context.Background(), name)
	if err != nil {
		t.Fatalf("reservation %q on %s: %v", name, arrayID, err)
	}
	return reservation, found
}

func (f *twoArrayFixture) requireReservation(t *testing.T, arrayID, name, snapshotID string) {
	t.Helper()
	reservation, found := f.reservation(t, arrayID, name)
	if !found || reservation.ArrayID != arrayID || reservation.SnapshotID != snapshotID || reservation.SourceVolumeDirID != sharedDirectoryID {
		t.Fatalf("reservation %q on %s = %+v found=%t, want snapshot %s", name, arrayID, reservation, found, snapshotID)
	}
}

// Qumulo assigns directory and snapshot IDs per array. Deleting a volume on
// array B reconciles finalized reservations against B's inventory, where the
// snapshot of array A's volume does not exist. That must not release A's
// reservation, which is still accurate.
func TestDeleteVolumeKeepsLiveReservationOfAnotherArray(t *testing.T) {
	f := newTwoArrayFixture(t)
	f.a.snapshotSeq = 99
	createTestSnapshot(t, f.driver, "nightly", f.volumeA)
	// B has its own snapshots, none of them of the volume with ID 42.
	f.b.snapshots = append(f.b.snapshots, fakeSnapshot(7, "directory-7", snapshotNameSuffix("other")))
	f.requireReservation(t, "array-a", "nightly", "100")

	f.router.contacted = nil
	if err := f.deleteVolume(f.volumeB); err != nil {
		t.Fatalf("DeleteVolume on array B: %v", err)
	}
	if f.b.treeDelete != sharedDirectoryID || f.b.deletedRef == "" {
		t.Fatalf("volume on array B was not deleted: tree=%q resource=%q", f.b.treeDelete, f.b.deletedRef)
	}
	if slices.Contains(f.router.contacted, authorityA) {
		t.Fatalf("DeleteVolume on array B contacted %v", f.router.contacted)
	}
	f.requireReservation(t, "array-a", "nightly", "100")
	requireVolumeUntouched(t, f.a)
	if len(f.a.snapshots) != 1 || len(f.b.snapshots) != 1 {
		t.Fatalf("snapshots changed: a=%d b=%d", len(f.a.snapshots), len(f.b.snapshots))
	}

	// A's volume is still protected by its own snapshot.
	if err := f.deleteVolume(f.volumeA); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteVolume on array A: %v, want FailedPrecondition", err)
	}
	requireVolumeUntouched(t, f.a)
	f.requireReservation(t, "array-a", "nightly", "100")
}

// The arrays can also hold different snapshots with the same ID. A snapshot
// found on one array says nothing about the reservation of the other.
func TestDeleteVolumeReconcilesOnlyItsOwnArray(t *testing.T) {
	f := newTwoArrayFixture(t)
	snapshotA := createTestSnapshot(t, f.driver, "nightly", f.volumeA)
	snapshotB := createTestSnapshot(t, f.driver, "nightly", f.volumeB)
	if snapshotA == snapshotB {
		t.Fatal("snapshots on different arrays share a CSI ID")
	}
	f.requireReservation(t, "array-a", "nightly", "1")
	f.requireReservation(t, "array-b", "nightly", "1")

	// Another controller replica deleted B's snapshot, so this one holds a
	// stale reservation for B and an accurate one for A.
	f.b.snapshots = nil
	if err := f.deleteVolume(f.volumeB); err != nil {
		t.Fatalf("DeleteVolume on array B with a stale reservation: %v", err)
	}
	if reservation, found := f.reservation(t, "array-b", "nightly"); found {
		t.Fatalf("stale reservation on array B survived: %+v", reservation)
	}
	f.requireReservation(t, "array-a", "nightly", "1")
	requireVolumeUntouched(t, f.a)
}

func TestDeleteSnapshotKeepsReservationOfAnotherArray(t *testing.T) {
	f := newTwoArrayFixture(t)
	createTestSnapshot(t, f.driver, "nightly", f.volumeA)
	snapshotB := createTestSnapshot(t, f.driver, "nightly", f.volumeB)
	if _, err := f.driver.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: snapshotB}); err != nil {
		t.Fatalf("DeleteSnapshot on array B: %v", err)
	}
	if reservation, found := f.reservation(t, "array-b", "nightly"); found {
		t.Fatalf("DeleteSnapshot kept the reservation on array B: %+v", reservation)
	}
	f.requireReservation(t, "array-a", "nightly", "1")
	if len(f.a.snapshots) != 1 || len(f.b.snapshots) != 0 {
		t.Fatalf("snapshots left: a=%d b=%d, want 1 and 0", len(f.a.snapshots), len(f.b.snapshots))
	}
}

// In-flight work on one array neither blocks nor is released by the deletion
// of a volume with the same directory ID on another array.
func TestInFlightSnapshotFencesAreScopedToOneArray(t *testing.T) {
	ctx := context.Background()
	f := newTwoArrayFixture(t)
	fencesA := f.driver.snapshotFences.ForArray("array-a")
	if err := fencesA.AcquireSnapshotFence(ctx, sharedDirectoryID, "owner-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := fencesA.ReserveSnapshotName(ctx, "in-flight", sharedDirectoryID, "owner-a"); err != nil {
		t.Fatal(err)
	}
	if err := f.deleteVolume(f.volumeB); err != nil {
		t.Fatalf("snapshot in progress on array A blocked DeleteVolume on array B: %v", err)
	}
	if err := f.deleteVolume(f.volumeA); status.Code(err) != codes.Aborted && status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteVolume on array A during its own snapshot: %v, want it refused", err)
	}
	requireVolumeUntouched(t, f.a)
	if reservation, found := f.reservation(t, "array-a", "in-flight"); !found || reservation.OwnerID != "owner-a" {
		t.Fatalf("in-flight reservation on array A = %+v found=%t", reservation, found)
	}
	if err := fencesA.ReleaseSnapshotFence(ctx, sharedDirectoryID, "owner-a"); err != nil {
		t.Fatalf("array A lost its snapshot fence: %v", err)
	}
}

// Single-array installs keep the keys and the record encoding they already
// have on disk. Multi-array records name their array in both places.
func TestSnapshotFenceRecordsNameTheirArray(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		arrayID, reservationKey, fenceKey string
	}{
		{"", "snapshot-reservation/nightly", "volume-fence/42"},
		{"array-a", "snapshot-reservation@array-a/nightly", "volume-fence@array-a/42"},
	} {
		t.Run("array="+tc.arrayID, func(t *testing.T) {
			store := NewTestMemoryFenceStore()
			fences := NewSnapshotFenceManager(store).ForArray(tc.arrayID)
			if _, err := fences.ReserveSnapshotName(ctx, "nightly", sharedDirectoryID, "owner"); err != nil {
				t.Fatal(err)
			}
			if err := fences.AcquireSnapshotFence(ctx, sharedDirectoryID, "owner"); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{tc.reservationKey, tc.fenceKey} {
				raw, found, err := store.Read(ctx, key)
				if err != nil || !found {
					t.Fatalf("no record at %q: %v", key, err)
				}
				var record map[string]any
				if err := json.Unmarshal(raw, &record); err != nil {
					t.Fatal(err)
				}
				got, present := record["array_id"]
				if present != (tc.arrayID != "") || present && got != tc.arrayID {
					t.Fatalf("%s has array_id %v (present=%t), want %q", key, got, present, tc.arrayID)
				}
			}
		})
	}
}

// A record stored under one array's key that names another array is corrupt
// or was moved. It must stop the operation, not count as "no reservation".
func TestMisplacedSnapshotReservationFailsClosed(t *testing.T) {
	ctx := context.Background()
	store := NewTestMemoryFenceStore()
	manager := NewSnapshotFenceManager(store)
	if _, err := manager.ForArray("array-a").ReserveSnapshotName(ctx, "nightly", sharedDirectoryID, "owner"); err != nil {
		t.Fatal(err)
	}
	raw, _, err := store.Read(ctx, snapshotReservationKey("array-a", "nightly"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateExclusive(ctx, snapshotReservationKey("array-b", "nightly"), raw); err != nil {
		t.Fatal(err)
	}
	fencesB := manager.ForArray("array-b")
	if _, _, err := fencesB.GetReservation(ctx, "nightly"); err == nil {
		t.Fatal("array B accepted a reservation that belongs to array A")
	}
	if err := fencesB.CheckVolumeDeletionAllowed(ctx, sharedDirectoryID, true); err == nil {
		t.Fatal("volume deletion on array B ignored a misplaced reservation")
	}
}

func listAllSnapshots(t *testing.T, d *Driver, req *csi.ListSnapshotsRequest) []string {
	t.Helper()
	resp, err := d.ListSnapshots(context.Background(), req)
	if err != nil {
		t.Fatalf("ListSnapshots(%v): %v", req, err)
	}
	return listedSnapshotIDs(resp)
}

func listedSnapshotIDs(resp *csi.ListSnapshotsResponse) []string {
	var ids []string
	for _, entry := range resp.GetEntries() {
		ids = append(ids, entry.GetSnapshot().GetSnapshotId())
	}
	return ids
}

// twoArraySnapshots takes two snapshots per array. Both arrays number them 1
// and 2. The IDs are in listing order: array A's first.
func twoArraySnapshots(t *testing.T) (*twoArrayFixture, []string) {
	t.Helper()
	f := newTwoArrayFixture(t)
	ids := []string{
		createTestSnapshot(t, f.driver, "snap-1", f.volumeA),
		createTestSnapshot(t, f.driver, "snap-2", f.volumeA),
		createTestSnapshot(t, f.driver, "snap-1", f.volumeB),
		createTestSnapshot(t, f.driver, "snap-2", f.volumeB),
	}
	f.router.contacted = nil
	return f, ids
}

func TestListSnapshotsCoversEveryTrustedArray(t *testing.T) {
	f, ids := twoArraySnapshots(t)
	caps, err := f.driver.ControllerGetCapabilities(context.Background(), &csi.ControllerGetCapabilitiesRequest{})
	if err != nil || !hasControllerCapability(caps, csi.ControllerServiceCapability_RPC_LIST_SNAPSHOTS) {
		t.Fatalf("LIST_SNAPSHOTS is not advertised in multi-array mode: %v err=%v", caps, err)
	}

	resp, err := f.driver.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := listedSnapshotIDs(resp); !slices.Equal(got, ids) || resp.GetNextToken() != "" {
		t.Fatalf("listing = %v next=%q, want the IDs CreateSnapshot returned: %v", got, resp.GetNextToken(), ids)
	}
	for i, entry := range resp.GetEntries() {
		array, source := f.driver.cfg.TrustedArrays[0], f.volumeA
		if i >= 2 {
			array, source = f.driver.cfg.TrustedArrays[1], f.volumeB
		}
		h, err := decodeSnapshotHandle(entry.GetSnapshot().GetSnapshotId(), f.driver.cfg)
		if err != nil {
			t.Fatalf("listed snapshot ID %d is not accepted: %v", i, err)
		}
		if h.ArrayID != array.ArrayID || h.TenantID != array.Tenants[0] || !sameEndpoint(h.Endpoint, array.Endpoint) || h.RESTPort != array.RESTPort {
			t.Fatalf("listed snapshot %d = %+v, want array %s", i, h, array.ArrayID)
		}
		if entry.GetSnapshot().GetSourceVolumeId() != source {
			t.Fatalf("listed snapshot %d has source %q, want %q", i, entry.GetSnapshot().GetSourceVolumeId(), source)
		}
	}
	// The IDs work in the other snapshot RPCs, on their own array.
	if _, err := f.driver.DeleteSnapshot(context.Background(), &csi.DeleteSnapshotRequest{SnapshotId: ids[2]}); err != nil {
		t.Fatalf("DeleteSnapshot with a listed ID: %v", err)
	}
	if got, want := listAllSnapshots(t, f.driver, &csi.ListSnapshotsRequest{}), []string{ids[0], ids[1], ids[3]}; !slices.Equal(got, want) {
		t.Fatalf("listing after deletion = %v, want %v", got, want)
	}
}

func TestListSnapshotsFilterReadsOnlyItsArray(t *testing.T) {
	f, ids := twoArraySnapshots(t)
	for _, tc := range []struct {
		name      string
		req       *csi.ListSnapshotsRequest
		want      []string
		contacted string
	}{
		{"snapshot on A", &csi.ListSnapshotsRequest{SnapshotId: ids[1]}, ids[1:2], authorityA},
		{"snapshot on B", &csi.ListSnapshotsRequest{SnapshotId: ids[3]}, ids[3:4], authorityB},
		{"source on A", &csi.ListSnapshotsRequest{SourceVolumeId: f.volumeA}, ids[:2], authorityA},
		{"source on B", &csi.ListSnapshotsRequest{SourceVolumeId: f.volumeB}, ids[2:], authorityB},
		{"snapshot and source on B", &csi.ListSnapshotsRequest{SnapshotId: ids[2], SourceVolumeId: f.volumeB}, ids[2:3], authorityB},
		{"snapshot on A, source on B", &csi.ListSnapshotsRequest{SnapshotId: ids[0], SourceVolumeId: f.volumeB}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.router.contacted = nil
			if got := listAllSnapshots(t, f.driver, tc.req); !slices.Equal(got, tc.want) {
				t.Fatalf("listing = %v, want %v", got, tc.want)
			}
			for _, authority := range f.router.contacted {
				if authority != tc.contacted {
					t.Fatalf("listing contacted %v, want only %q", f.router.contacted, tc.contacted)
				}
			}
		})
	}
}

func TestListSnapshotsPaginatesAcrossArrays(t *testing.T) {
	f, ids := twoArraySnapshots(t)
	for size := int32(1); size <= int32(len(ids))+1; size++ {
		var got []string
		token := ""
		for page := 0; ; page++ {
			if page > len(ids) {
				t.Fatalf("page size %d does not terminate", size)
			}
			resp, err := f.driver.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{MaxEntries: size, StartingToken: token})
			if err != nil {
				t.Fatalf("page size %d token %q: %v", size, token, err)
			}
			got = append(got, listedSnapshotIDs(resp)...)
			if token = resp.GetNextToken(); token == "" {
				break
			}
			if len(resp.GetEntries()) != int(size) {
				t.Fatalf("page size %d returned %d entries and a next token", size, len(resp.GetEntries()))
			}
		}
		if !slices.Equal(got, ids) {
			t.Fatalf("page size %d listed %v, want %v", size, got, ids)
		}
	}
}

func TestListSnapshotsRejectsTokensOfOtherListings(t *testing.T) {
	f, _ := twoArraySnapshots(t)
	for _, tc := range []struct {
		name string
		req  *csi.ListSnapshotsRequest
	}{
		{"without an array", &csi.ListSnapshotsRequest{StartingToken: "1"}},
		{"without a snapshot", &csi.ListSnapshotsRequest{StartingToken: "array-a."}},
		{"invalid snapshot", &csi.ListSnapshotsRequest{StartingToken: "array-a.01x"}},
		{"unknown array", &csi.ListSnapshotsRequest{StartingToken: "array-aa.1"}},
		{"array after the last", &csi.ListSnapshotsRequest{StartingToken: "array-z.1"}},
		{"array outside the filter", &csi.ListSnapshotsRequest{StartingToken: "array-a.1", SourceVolumeId: f.volumeB}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.driver.ListSnapshots(context.Background(), tc.req); status.Code(err) != codes.Aborted {
				t.Fatalf("ListSnapshots(%v): %v, want Aborted", tc.req, err)
			}
		})
	}
}

// A listing without one of the arrays would look like deleted snapshots.
func TestListSnapshotsFailsWhenAnArrayCannotBeRead(t *testing.T) {
	f, ids := twoArraySnapshots(t)
	f.b.snapshotListErr = &qumulo.APIError{StatusCode: 503}
	if resp, err := f.driver.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("listing with array B down = %v err=%v, want Unavailable", resp, err)
	}
	if got := listAllSnapshots(t, f.driver, &csi.ListSnapshotsRequest{SourceVolumeId: f.volumeA}); !slices.Equal(got, ids[:2]) {
		t.Fatalf("listing for array A = %v, want %v", got, ids[:2])
	}
}

// Request credentials belong to one array and must not be sent to the others.
func TestListSnapshotsDoesNotSendRequestCredentialsToEveryArray(t *testing.T) {
	f, ids := twoArraySnapshots(t)
	secrets := map[string]string{"token": "request-token"}
	if _, err := f.driver.ListSnapshots(context.Background(), &csi.ListSnapshotsRequest{Secrets: secrets}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("listing across arrays with request credentials: %v, want InvalidArgument", err)
	}
	if len(f.router.contacted) != 0 {
		t.Fatalf("rejected listing contacted %v", f.router.contacted)
	}
	got := listAllSnapshots(t, f.driver, &csi.ListSnapshotsRequest{Secrets: secrets, SourceVolumeId: f.volumeB})
	if !slices.Equal(got, ids[2:]) {
		t.Fatalf("listing for array B = %v, want %v", got, ids[2:])
	}
}

// A publication record on array B that names a volume on array A does not
// prove anything about B's snapshot, although the directory IDs match.
func TestListSnapshotsOmitsPublicationOfAnotherArray(t *testing.T) {
	f, ids := twoArraySnapshots(t)
	if err := f.b.RecordSnapshotPublication(context.Background(), volumeHandle{}, f.b.snapshots[0], f.volumeA); err != nil {
		t.Fatal(err)
	}
	want := []string{ids[0], ids[1], ids[3]}
	if got := listAllSnapshots(t, f.driver, &csi.ListSnapshotsRequest{}); !slices.Equal(got, want) {
		t.Fatalf("listing = %v, want %v", got, want)
	}
	if got := listAllSnapshots(t, f.driver, &csi.ListSnapshotsRequest{SnapshotId: ids[2]}); len(got) != 0 {
		t.Fatalf("snapshot with a foreign publication was listed: %v", got)
	}
}
