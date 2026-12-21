package policy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// FileAuditSink is a durable, append-only AuditTransactionalSink. Each stream
// is stored as one JSON-lines file in a restricted directory; events are only
// ever appended, preserving the signed sequence/hash chain across restarts and
// controller replicas sharing the directory. A per-directory advisory lock
// serializes compare-head-and-append and duplicate operation-id checks.
type FileAuditSink struct {
	dir string
	mu  sync.Mutex
}

// NewFileAuditSink opens/creates a durable append-only audit sink rooted at
// dir.
func NewFileAuditSink(dir string) (*FileAuditSink, error) {
	if strings.TrimSpace(dir) == "" || strings.ContainsAny(dir, "\x00\r\n") {
		return nil, fmt.Errorf("audit sink directory is required")
	}
	clean := filepath.Clean(dir)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, fmt.Errorf("create audit sink directory: %w", err)
	}
	info, err := os.Stat(clean)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("audit sink path %q is not a directory", clean)
	}
	return &FileAuditSink{dir: clean}, nil
}

var _ AuditTransactionalSink = (*FileAuditSink)(nil)

func (s *FileAuditSink) streamPath(streamID string) string {
	if streamID == "" {
		streamID = DefaultAuditStreamID
	}
	sum := sha256.Sum256([]byte(streamID))
	return filepath.Join(s.dir, "audit-"+hex.EncodeToString(sum[:])+".jsonl")
}

func (s *FileAuditSink) withLock(ctx context.Context, fn func() error) error {
	if ctx != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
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

func (s *FileAuditSink) readStreamLocked(streamID string) ([]AuditEvent, AuditStreamHead, error) {
	if streamID == "" {
		streamID = DefaultAuditStreamID
	}
	head := AuditStreamHead{StreamID: streamID}
	f, err := os.Open(s.streamPath(streamID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, head, nil
		}
		return nil, head, err
	}
	defer f.Close()
	var events []AuditEvent
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event AuditEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return nil, head, fmt.Errorf("corrupt durable audit record: %w", err)
		}
		events = append(events, event)
		if event.Sequence >= head.Sequence {
			head.Sequence = event.Sequence
			head.Hash = event.EventHash
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, head, err
	}
	return events, head, nil
}

func auditStreamAndOp(event AuditEvent) (string, string) {
	streamID := auditEventStreamID(event)
	if streamID == "" {
		streamID = DefaultAuditStreamID
	}
	opID := auditEventOperationID(event)
	if opID == "" {
		opID = event.EventID
	}
	return streamID, opID
}

func findAuditByOp(events []AuditEvent, opID string) (AuditEvent, bool) {
	if opID == "" {
		return AuditEvent{}, false
	}
	for _, event := range events {
		_, eventOp := auditStreamAndOp(event)
		if event.EventID == opID || eventOp == opID {
			return event, true
		}
	}
	return AuditEvent{}, false
}

func (s *FileAuditSink) appendLocked(streamID string, event AuditEvent) error {
	path := s.streamPath(streamID)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(event)
	if err != nil {
		_ = f.Close()
		return err
	}
	raw = append(raw, '\n')
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *FileAuditSink) Emit(ctx context.Context, event AuditEvent) error {
	streamID, opID := auditStreamAndOp(event)
	return s.withLock(ctx, func() error {
		events, head, err := s.readStreamLocked(streamID)
		if err != nil {
			return err
		}
		if existing, ok := findAuditByOp(events, opID); ok {
			if !auditEventsSameContent(existing, event) {
				return fmt.Errorf("%w: operation id %q", ErrAuditEventConflict, opID)
			}
			return nil
		}
		if expected, hasExpected := auditExpectedHeadFromContext(ctx); hasExpected {
			if expected.StreamID != "" && expected.StreamID != streamID {
				return fmt.Errorf("audit stream id mismatch: expected %q, event %q", expected.StreamID, streamID)
			}
			if head.Sequence != expected.Sequence || head.Hash != expected.Hash {
				return fmt.Errorf("%w: expected sequence %d hash %q, durable head is %d hash %q",
					ErrAuditHeadConflict, expected.Sequence, expected.Hash, head.Sequence, head.Hash)
			}
		}
		return s.appendLocked(streamID, event)
	})
}

func (s *FileAuditSink) CommitAuditEvent(ctx context.Context, expectedHead AuditStreamHead, event AuditEvent) (AuditEvent, AuditStreamHead, error) {
	streamID, opID := auditStreamAndOp(event)
	if expectedHead.StreamID != "" && expectedHead.StreamID != streamID {
		return AuditEvent{}, AuditStreamHead{}, fmt.Errorf("audit stream id mismatch: expected %q, event %q", expectedHead.StreamID, streamID)
	}
	var result AuditEvent
	var newHead AuditStreamHead
	err := s.withLock(ctx, func() error {
		events, head, err := s.readStreamLocked(streamID)
		if err != nil {
			return err
		}
		if existing, ok := findAuditByOp(events, opID); ok {
			if !auditEventsSameContent(existing, event) {
				return fmt.Errorf("%w: operation id %q", ErrAuditEventConflict, opID)
			}
			result = cloneAuditEvent(existing)
			newHead = head
			return nil
		}
		if head.Sequence != expectedHead.Sequence || head.Hash != expectedHead.Hash {
			return fmt.Errorf("%w: expected sequence %d hash %q, durable head is %d hash %q",
				ErrAuditHeadConflict, expectedHead.Sequence, expectedHead.Hash, head.Sequence, head.Hash)
		}
		if err := s.appendLocked(streamID, event); err != nil {
			return err
		}
		result = cloneAuditEvent(event)
		newHead = AuditStreamHead{StreamID: streamID, Sequence: event.Sequence, Hash: event.EventHash}
		return nil
	})
	if err != nil {
		return AuditEvent{}, newHead, err
	}
	return result, newHead, nil
}

func (s *FileAuditSink) LoadAuditHead(ctx context.Context, streamID string) (AuditStreamHead, error) {
	if streamID == "" {
		streamID = DefaultAuditStreamID
	}
	var head AuditStreamHead
	err := s.withLock(ctx, func() error {
		var err error
		_, head, err = s.readStreamLocked(streamID)
		return err
	})
	if err != nil {
		return AuditStreamHead{}, err
	}
	head.StreamID = streamID
	return head, nil
}

func (s *FileAuditSink) LookupAuditEvent(ctx context.Context, streamID, operationID string) (AuditEvent, bool, error) {
	if streamID == "" {
		streamID = DefaultAuditStreamID
	}
	var event AuditEvent
	var found bool
	err := s.withLock(ctx, func() error {
		events, _, err := s.readStreamLocked(streamID)
		if err != nil {
			return err
		}
		event, found = findAuditByOp(events, operationID)
		return nil
	})
	if err != nil {
		return AuditEvent{}, false, err
	}
	if !found {
		return AuditEvent{}, false, nil
	}
	return cloneAuditEvent(event), true, nil
}

// LoadAuditEvents implements AuditChainLoader for fail-closed startup
// recovery. It returns the complete stream in append order.
func (s *FileAuditSink) LoadAuditEvents(ctx context.Context, streamID string) ([]AuditEvent, error) {
	return s.Events(ctx, streamID)
}

// Events returns all persisted events for streamID in append order.
func (s *FileAuditSink) Events(ctx context.Context, streamID string) ([]AuditEvent, error) {
	var events []AuditEvent
	err := s.withLock(ctx, func() error {
		var err error
		events, _, err = s.readStreamLocked(streamID)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make([]AuditEvent, len(events))
	for i := range events {
		out[i] = cloneAuditEvent(events[i])
	}
	return out, nil
}
