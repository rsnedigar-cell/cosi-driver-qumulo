package policy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestFileAuditRecoveryRejectsTampering(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sink, err := NewFileAuditSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := newEd25519TestKey(t)
	signer, err := Ed25519Signer("recovery-key", priv)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := NewAuditLogger(signer, sink, WithAuditStreamID("recovery"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"one", "two"} {
		if _, err := logger.EmitEvent(ctx, AuditEvent{EventID: id, Actor: "driver", Action: "provision", Outcome: AuditOutcomeAllow}); err != nil {
			t.Fatalf("EmitEvent(%s): %v", id, err)
		}
	}

	path := sink.streamPath("recovery")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var first AuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	first.Actor = "attacker"
	tampered, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	lines[0] = string(tampered)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewFileAuditSink(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAuditLogger(signer, restarted, WithAuditStreamID("recovery")); !errors.Is(err, ErrAuditVerification) {
		t.Fatalf("recovery error = %v, want ErrAuditVerification", err)
	}
}
