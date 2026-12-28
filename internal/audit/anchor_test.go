package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type memoryAnchor struct {
	head Checkpoint
	fail error
}

func (a *memoryAnchor) Current() (Checkpoint, error) {
	return a.head, nil
}

func (a *memoryAnchor) Advance(expected, next Checkpoint) error {
	if a.fail != nil {
		return a.fail
	}
	if a.head == next {
		return nil // idempotent retry after an ambiguous transport result
	}
	if a.head != expected || next.Sequence != expected.Sequence+1 || !validCheckpoint(next) {
		return errors.New("checkpoint compare-and-advance rejected")
	}
	a.head = next
	return nil
}

func TestAnchoredAuditAdvancesAndDetectsLocalRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	anchor := &memoryAnchor{}
	logger, err := OpenAnchored(path, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if err = logger.Record(Event{Event: "test", SessionID: "session-1", PartyIDs: []uint16{1, 2}, Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	local, err := Verify(path)
	if err != nil || local != anchor.head || local.Sequence != 1 {
		t.Fatalf("local and external checkpoints diverged: local=%+v anchor=%+v err=%v", local, anchor.head, err)
	}
	if _, err = OpenAnchored(path, anchor); err != nil {
		t.Fatalf("matching checkpoint failed to reopen: %v", err)
	}
	if err = os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenAnchored(path, anchor); err == nil {
		t.Fatal("truncated local audit chain matched the external checkpoint")
	}
}

func TestAnchoredAuditFailsClosedWhenAdvanceIsUnavailable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	anchor := &memoryAnchor{fail: errors.New("anchor unavailable")}
	logger, err := OpenAnchored(path, anchor)
	if err != nil {
		t.Fatal(err)
	}
	event := Event{Event: "test", SessionID: "session-1", PartyIDs: []uint16{1, 2}, Result: "ok"}
	if err = logger.Record(event); err == nil {
		t.Fatal("record succeeded without an external checkpoint")
	}
	if err = logger.Record(event); err == nil {
		t.Fatal("faulted anchored logger accepted another record")
	}
	local, verifyErr := Verify(path)
	if verifyErr != nil || local.Sequence != 1 || anchor.head.Sequence != 0 {
		t.Fatalf("expected durable but unanchored local record: local=%+v anchor=%+v err=%v", local, anchor.head, verifyErr)
	}
	anchor.fail = nil
	if _, err = OpenAnchored(path, anchor); err == nil {
		t.Fatal("reopen accepted a local head not committed by the anchor")
	}
}

func TestOpenAnchoredRequiresValidIndependentCheckpoint(t *testing.T) {
	if _, err := OpenAnchored(filepath.Join(t.TempDir(), "audit.jsonl"), nil); err == nil {
		t.Fatal("nil anchor accepted")
	}
	anchor := &memoryAnchor{head: Checkpoint{Sequence: 1, Hash: "not-a-hash"}}
	if _, err := OpenAnchored(filepath.Join(t.TempDir(), "audit.jsonl"), anchor); err == nil {
		t.Fatal("malformed external checkpoint accepted")
	}
}
