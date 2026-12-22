package journal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func localStoreTestRecord(id string, now time.Time) IntentRecord {
	return IntentRecord{
		ID: id, Kind: OpCreateVolume, State: StatePending, ResourceKey: "claim",
		Metadata: map[string]string{"request": "one"}, CreatedAt: now, UpdatedAt: now,
	}
}

func TestLocalStorePersistenceAndCrossInstanceFencing(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	first, err := NewLocalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewLocalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	rec := localStoreTestRecord("intent-a", now)
	if err := first.PutIntent(ctx, rec); err != nil {
		t.Fatalf("PutIntent: %v", err)
	}
	if err := second.PutIntent(ctx, rec); !errors.Is(err, ErrIntentExists) {
		t.Fatalf("cross-instance duplicate error = %v, want ErrIntentExists", err)
	}
	claimed, err := first.ClaimIntent(ctx, rec.ID, StatePending, 0, "owner-a", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("ClaimIntent: %v", err)
	}
	if _, err := second.ClaimIntent(ctx, rec.ID, StatePending, 0, "owner-b", now.Add(time.Minute)); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("stale cross-instance claim error = %v, want ErrStateConflict", err)
	}
	committed, err := second.UpdateStateFenced(ctx, rec.ID, StatePending, StateCommitted, "", claimed.Attempt, "owner-a", time.Time{})
	if err != nil {
		t.Fatalf("UpdateStateFenced through second instance: %v", err)
	}
	if committed.State != StateCommitted {
		t.Fatalf("state = %s, want committed", committed.State)
	}

	restarted, err := NewLocalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := restarted.GetIntent(ctx, rec.ID)
	if err != nil {
		t.Fatalf("GetIntent after restart: %v", err)
	}
	if got.State != StateCommitted || got.OwnerID != "owner-a" || got.Metadata["request"] != "one" {
		t.Fatalf("persisted record = %+v", got)
	}
	all, err := restarted.ListAll(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("ListAll = %+v, err=%v; want one record", all, err)
	}
	if err := restarted.DeleteIntent(ctx, rec.ID); err != nil {
		t.Fatalf("DeleteIntent: %v", err)
	}
	if _, err := first.GetIntent(ctx, rec.ID); !errors.Is(err, ErrIntentNotFound) {
		t.Fatalf("first instance after cross-instance delete error = %v, want ErrIntentNotFound", err)
	}
}

func TestLocalStoreConcurrentClaimsHaveOneWinner(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	first, err := NewLocalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewLocalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec := localStoreTestRecord("intent-race", time.Now().UTC())
	if err := first.PutIntent(ctx, rec); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for i, store := range []*LocalStore{first, second} {
		go func(owner int, store *LocalStore) {
			<-start
			_, err := store.ClaimIntent(ctx, rec.ID, StatePending, 0, string(rune('a'+owner)), time.Now().Add(time.Minute))
			results <- err
		}(i, store)
	}
	close(start)
	var winners, conflicts int
	for i := 0; i < 2; i++ {
		err := <-results
		switch {
		case err == nil:
			winners++
		case errors.Is(err, ErrStateConflict):
			conflicts++
		default:
			t.Fatalf("unexpected claim error: %v", err)
		}
	}
	if winners != 1 || conflicts != 1 {
		t.Fatalf("winners=%d conflicts=%d, want one of each", winners, conflicts)
	}
}

func TestLocalStoreCorruptIntentFailsClosedWithoutHidingPeers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := NewLocalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(dir, "broken.json")
	original := []byte("{not-json")
	if err := os.WriteFile(corruptPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	broken := localStoreTestRecord("broken", time.Now().UTC())
	if err := store.PutIntent(ctx, broken); !errors.Is(err, errCorruptRecord) {
		t.Fatalf("PutIntent over corrupt record error = %v, want errCorruptRecord", err)
	}
	if _, err := store.GetIntent(ctx, broken.ID); !errors.Is(err, errCorruptRecord) {
		t.Fatalf("GetIntent corrupt record error = %v, want errCorruptRecord", err)
	}
	got, err := os.ReadFile(corruptPath)
	if err != nil || string(got) != string(original) {
		t.Fatalf("corrupt record was replaced: %q err=%v", got, err)
	}
	peer := localStoreTestRecord("healthy-peer", time.Now().UTC())
	if err := store.PutIntent(ctx, peer); err != nil {
		t.Fatalf("valid peer PutIntent: %v", err)
	}
	pending, err := store.ListPending(ctx)
	if err != nil || len(pending) != 1 || pending[0].ID != peer.ID {
		t.Fatalf("ListPending = %+v err=%v, want only healthy peer", pending, err)
	}
	if corrupt := store.CorruptFiles(); len(corrupt) != 1 || corrupt[0] != "broken.json" {
		t.Fatalf("CorruptFiles = %v", corrupt)
	}
}
