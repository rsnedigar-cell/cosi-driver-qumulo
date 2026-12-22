package driver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/rsnedigar-cell/cosi-driver-qumulo/internal/policy"
)

// singleFileAuditSink is a durable append-only policy.AuditTransactionalSink
// that writes one JSON-lines file at the exact configured path. The existing
// policy.FileAuditSink (selected when the configured path is a directory)
// remains available for directory/stream-per-hash deployments.
type singleFileAuditSink struct {
	path string
	mu   sync.Mutex
}

func newSingleFileAuditSink(path string) (*singleFileAuditSink, error) {
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("create audit file directory: %w", err)
	}
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(clean, 0o600); err != nil {
		return nil, err
	}
	return &singleFileAuditSink{path: clean}, nil
}

var (
	_ policy.AuditTransactionalSink = (*singleFileAuditSink)(nil)
	_ policy.AuditHeadLoader        = (*singleFileAuditSink)(nil)
	_ policy.AuditEventLookup       = (*singleFileAuditSink)(nil)
)

func (s *singleFileAuditSink) withLock(ctx context.Context, fn func() error) error {
	if ctx != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return err
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if ctx != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	return fn()
}

func (s *singleFileAuditSink) readLocked() ([]policy.AuditEvent, error) {
	f, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var events []policy.AuditEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event policy.AuditEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return nil, fmt.Errorf("corrupt audit record: %w", err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return events, nil
}

func (s *singleFileAuditSink) appendLocked(event policy.AuditEvent) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func findAuditEvent(events []policy.AuditEvent, operationID string) (policy.AuditEvent, bool) {
	if operationID == "" {
		return policy.AuditEvent{}, false
	}
	for _, event := range events {
		if event.EventID == operationID || event.Metadata[policy.AuditMetadataOperationID] == operationID {
			return cloneAuditEvent(event), true
		}
	}
	return policy.AuditEvent{}, false
}

func cloneAuditEvent(event policy.AuditEvent) policy.AuditEvent {
	out := event
	if event.Metadata != nil {
		out.Metadata = make(map[string]string, len(event.Metadata))
		for k, v := range event.Metadata {
			out.Metadata[k] = v
		}
	}
	return out
}

func auditEventsSame(a, b policy.AuditEvent) bool {
	// Compare the signed/identifying fields; canonical hash covers all
	// metadata and payload fields.
	if a.EventID != b.EventID || a.Sequence != b.Sequence || a.EventHash != b.EventHash ||
		a.Signature != b.Signature || a.KeyID != b.KeyID || a.Algorithm != b.Algorithm {
		return false
	}
	ah, errA := policy.ComputeAuditEventHash(a)
	bh, errB := policy.ComputeAuditEventHash(b)
	return errA == nil && errB == nil && ah == bh
}

func headOf(events []policy.AuditEvent) policy.AuditStreamHead {
	head := policy.AuditStreamHead{StreamID: policy.DefaultAuditStreamID}
	for _, event := range events {
		if event.Sequence >= head.Sequence {
			head.Sequence = event.Sequence
			head.Hash = event.EventHash
		}
		if sid := event.Metadata[policy.AuditMetadataStreamID]; sid != "" {
			head.StreamID = sid
		}
	}
	return head
}

func (s *singleFileAuditSink) Emit(ctx context.Context, event policy.AuditEvent) error {
	opID := event.EventID
	if opID == "" {
		opID = event.Metadata[policy.AuditMetadataOperationID]
	}
	return s.withLock(ctx, func() error {
		events, err := s.readLocked()
		if err != nil {
			return err
		}
		if existing, ok := findAuditEvent(events, opID); ok {
			if !auditEventsSame(existing, event) {
				return fmt.Errorf("%w: operation id %q", policy.ErrAuditEventConflict, opID)
			}
			return nil
		}
		return s.appendLocked(cloneAuditEvent(event))
	})
}

func (s *singleFileAuditSink) CommitAuditEvent(ctx context.Context, expectedHead policy.AuditStreamHead, event policy.AuditEvent) (policy.AuditEvent, policy.AuditStreamHead, error) {
	opID := event.EventID
	if opID == "" {
		opID = event.Metadata[policy.AuditMetadataOperationID]
	}
	var result policy.AuditEvent
	var newHead policy.AuditStreamHead
	err := s.withLock(ctx, func() error {
		events, err := s.readLocked()
		if err != nil {
			return err
		}
		head := headOf(events)
		if existing, ok := findAuditEvent(events, opID); ok {
			if !auditEventsSame(existing, event) {
				return fmt.Errorf("%w: operation id %q", policy.ErrAuditEventConflict, opID)
			}
			result = existing
			newHead = head
			return nil
		}
		if head.Sequence != expectedHead.Sequence || head.Hash != expectedHead.Hash {
			return fmt.Errorf("%w: expected sequence %d hash %q, durable head is %d hash %q",
				policy.ErrAuditHeadConflict, expectedHead.Sequence, expectedHead.Hash, head.Sequence, head.Hash)
		}
		if err := s.appendLocked(cloneAuditEvent(event)); err != nil {
			return err
		}
		result = cloneAuditEvent(event)
		newHead = policy.AuditStreamHead{StreamID: head.StreamID, Sequence: event.Sequence, Hash: event.EventHash}
		return nil
	})
	if err != nil {
		return policy.AuditEvent{}, newHead, err
	}
	return result, newHead, nil
}

func (s *singleFileAuditSink) LoadAuditHead(ctx context.Context, streamID string) (policy.AuditStreamHead, error) {
	var head policy.AuditStreamHead
	err := s.withLock(ctx, func() error {
		events, err := s.readLocked()
		if err != nil {
			return err
		}
		head = headOf(events)
		if streamID != "" {
			head.StreamID = streamID
		}
		return nil
	})
	if err != nil {
		return policy.AuditStreamHead{}, err
	}
	return head, nil
}

func (s *singleFileAuditSink) LookupAuditEvent(ctx context.Context, _ string, operationID string) (policy.AuditEvent, bool, error) {
	var event policy.AuditEvent
	found := false
	err := s.withLock(ctx, func() error {
		events, err := s.readLocked()
		if err != nil {
			return err
		}
		event, found = findAuditEvent(events, operationID)
		return nil
	})
	return event, found, err
}
