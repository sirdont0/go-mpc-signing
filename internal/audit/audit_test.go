package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestAuditRecordContainsOnlyMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = logger.Record(Event{
		Event: "sign_completed", SessionID: "session-1", OperationID: "operation-1",
		PartyIDs: []uint16{1, 2}, Purpose: "transaction", Digest: "abc123", Result: "signature_share_created",
	}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]any
	if err = json.Unmarshal([]byte(strings.TrimSpace(string(b))), &event); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"message", "signature", "share", "nonce", "payload", "private_key"} {
		if _, exists := event[forbidden]; exists {
			t.Fatalf("sensitive field %q appeared in audit event", forbidden)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("audit mode = %o, want 600", info.Mode().Perm())
	}
}

func TestAuditChainAndTamperDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"operation-1", "operation-2"} {
		if err = logger.Record(Event{Event: "test", OperationID: id, PartyIDs: []uint16{1, 2}, Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	head, err := Verify(path)
	if err != nil || head.Sequence != 2 || len(head.Hash) != 64 {
		t.Fatalf("bad checkpoint: %+v %v", head, err)
	}
	logger, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = logger.Record(Event{Event: "test", OperationID: "operation-3", PartyIDs: []uint16{1, 2}, Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	newHead, err := Verify(path)
	if err != nil || newHead.Sequence != 3 || newHead.Hash == head.Hash {
		t.Fatalf("bad extended checkpoint: %+v %v", newHead, err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(original), "\n"), "\n")
	for _, tampered := range []string{
		strings.Replace(string(original), "operation-1", "operation-X", 1),
		lines[1] + "\n" + lines[0] + "\n" + lines[2] + "\n",
		strings.TrimSuffix(string(original), "\n"),
	} {
		if err = os.WriteFile(path, []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err = Verify(path); err == nil {
			t.Fatal("tampered audit accepted")
		}
		if _, err = Open(path); err == nil {
			t.Fatal("tampered audit reopened")
		}
	}
}

func TestAuditRecordOnceIsIdempotentAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	event := Event{
		Event: "dkg_completed", SessionID: "dkg-session-1", OperationID: "dkg:dkg-session-1",
		KeyID: strings.Repeat("a", 64), PartyIDs: []uint16{1, 2}, Result: "local_key_share_persisted",
	}
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = logger.RecordOnce(event); err != nil {
		t.Fatal(err)
	}
	if err = logger.RecordOnce(event); err != nil {
		t.Fatalf("same-process retry was not idempotent: %v", err)
	}

	logger, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = logger.RecordOnce(event); err != nil {
		t.Fatalf("restart retry was not idempotent: %v", err)
	}
	changed := event
	changed.Result = "different_result"
	if err = logger.RecordOnce(changed); err == nil {
		t.Fatal("reused audit idempotency key with different metadata")
	}

	head, err := Verify(path)
	if err != nil || head.Sequence != 1 {
		t.Fatalf("idempotent retries duplicated the audit event: head=%+v err=%v", head, err)
	}
}

func TestAuditRecordRemainsAppendOnlyForLifecycleEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	reserved := Event{Event: "dkg", SessionID: "dkg-session-2", OperationID: "dkg:dkg-session-2", PartyIDs: []uint16{1, 2}, Result: "reserved"}
	persisted := reserved
	persisted.KeyID = strings.Repeat("c", 64)
	persisted.Result = "persisted"
	if err = logger.Record(reserved); err != nil {
		t.Fatal(err)
	}
	if err = logger.Record(persisted); err != nil {
		t.Fatalf("append-only lifecycle event was rejected: %v", err)
	}

	logger, err = Open(path)
	if err != nil {
		t.Fatalf("valid repeated lifecycle events did not reopen: %v", err)
	}
	if err = logger.RecordOnce(persisted); err != nil {
		t.Fatalf("latest lifecycle event was not recognized after restart: %v", err)
	}
	if err = logger.RecordOnce(reserved); err == nil {
		t.Fatal("stale lifecycle metadata was accepted as the latest idempotent event")
	}
	if head, verifyErr := Verify(path); verifyErr != nil || head.Sequence != 2 {
		t.Fatalf("append-only lifecycle events changed unexpectedly: head=%+v err=%v", head, verifyErr)
	}
}

func TestAuditRejectsSymlinkAndExternalAppend(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err = os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	event := Event{Event: "test", PartyIDs: []uint16{1, 2}, Result: "ok"}
	if err = l.Record(event); err == nil {
		t.Fatal("symlink accepted")
	}
	body, err := os.ReadFile(target)
	if err != nil || string(body) != "unchanged" {
		t.Fatal("symlink target modified")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = l.Record(event); err == nil {
		t.Fatal("faulted logger accepted event")
	}
	l, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Record(event); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("external\n"); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if err = l.Record(event); err == nil {
		t.Fatal("external append not detected")
	}
}

func TestAuditRejectsOwnerExecutableMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = logger.Record(Event{Event: "test", PartyIDs: []uint16{1, 2}, Result: "ok"}); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err = Verify(path); err == nil {
		t.Fatal("owner-executable audit file was accepted")
	}
	if _, err = Open(path); err == nil {
		t.Fatal("owner-executable audit file was reopened")
	}
}

func TestConcurrentIndependentLoggersCannotForkAuditChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, logger := range []*Logger{first, second} {
		wg.Add(1)
		go func(logger *Logger) {
			defer wg.Done()
			<-start
			results <- logger.Record(Event{
				Event: "concurrent_write", PartyIDs: []uint16{1, 2},
				Purpose: strings.Repeat("x", 512<<10), Result: "test",
			})
		}(logger)
	}
	close(start)
	wg.Wait()
	close(results)

	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one stale logger append to succeed, got %d", successes)
	}
	head, err := Verify(path)
	if err != nil || head.Sequence != 1 {
		t.Fatalf("concurrent writers forked or corrupted the audit chain: head=%+v err=%v", head, err)
	}
}
