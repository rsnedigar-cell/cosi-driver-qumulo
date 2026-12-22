package dataset

import (
	"context"
	"errors"
	"testing"
)

func TestFileBindingStoreSharedCASAndPersistence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	storeA, err := NewFileBindingStore(dir)
	if err != nil {
		t.Fatalf("NewFileBindingStore A: %v", err)
	}
	storeB, err := NewFileBindingStore(dir)
	if err != nil {
		t.Fatalf("NewFileBindingStore B: %v", err)
	}
	backend := newFakeBackend()
	binder := newTestBinder(backend, storeA, baseOptions())
	spec := testSpec()
	rec, err := binder.BindDataset(ctx, spec)
	if err != nil {
		t.Fatalf("BindDataset: %v", err)
	}
	gotB, err := storeB.Get(ctx, rec.DatasetID)
	if err != nil || gotB.Revision != rec.Revision || gotB.FileID != rec.FileID {
		t.Fatalf("replica B Get = %+v err=%v, want %+v", gotB, err, rec)
	}
	// Cross-instance CAS: a stale revision loses.
	next := gotB.Clone()
	next.Revision = gotB.Revision + 1
	next.State = StateActive
	if err := storeB.CompareAndSwap(ctx, rec.DatasetID, gotB.Revision, next); err != nil {
		t.Fatalf("fresh CompareAndSwap: %v", err)
	}
	stale := gotB.Clone()
	stale.Revision = gotB.Revision + 1
	if err := storeA.CompareAndSwap(ctx, rec.DatasetID, gotB.Revision, stale); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("stale CompareAndSwap = %v, want ErrRevisionConflict", err)
	}
	// A fresh instance after restart observes the durable records.
	storeC, err := NewFileBindingStore(dir)
	if err != nil {
		t.Fatalf("NewFileBindingStore C: %v", err)
	}
	list, err := storeC.List(ctx)
	if err != nil || len(list) != 1 || list[0].DatasetID != rec.DatasetID {
		t.Fatalf("restart List = %+v err=%v", list, err)
	}
	// Reserve rejects overlapping roots with durable records.
	conflicting := cloneSpec(testSpec())
	conflicting.DatasetID = "ds-conflict"
	reserved := &BindingRecord{DatasetID: conflicting.DatasetID, Spec: conflicting}
	if err := storeC.Reserve(ctx, reserved); !errors.Is(err, ErrBindingConflict) {
		t.Fatalf("reserve overlapping root = %v, want ErrBindingConflict", err)
	}
}

type verifierFakeBackend struct {
	*fakeBackend
	err error
}

func (v *verifierFakeBackend) VerifyNoDatasetResources(context.Context, string) error {
	return v.err
}

type noVerifyBackend struct {
	DatasetBackend
}

func TestUnbindDatasetUnknownRecordFailsClosedUnlessVerified(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryBindingStore()
	// No verifier: an unknown record must not silently report success.
	binder := newTestBinder(noVerifyBackend{newFakeBackend()}, store, baseOptions())
	if err := binder.UnbindDataset(ctx, "ds-unknown", UnbindOptions{DeleteData: true}); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("UnbindDataset unknown = %v, want ErrBindingNotFound", err)
	}
	// Verifier says resources still exist: fail closed.
	verifier := &verifierFakeBackend{fakeBackend: newFakeBackend(), err: errors.New("resource still carries marker")}
	binder = newTestBinder(verifier, store, baseOptions())
	if err := binder.UnbindDataset(ctx, "ds-unknown", UnbindOptions{DeleteData: true}); err == nil {
		t.Fatal("UnbindDataset succeeded while backend reported surviving resources")
	}
	// Verifier proves no resources remain: clean no-op.
	verifier.err = nil
	if err := binder.UnbindDataset(ctx, "ds-unknown", UnbindOptions{DeleteData: true}); err != nil {
		t.Fatalf("UnbindDataset verified clean = %v", err)
	}
}
