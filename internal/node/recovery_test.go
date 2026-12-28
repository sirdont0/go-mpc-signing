package node

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/store"
	"github.com/bytemare/dkg"
	"github.com/bytemare/secret-sharing/keys"
)

const recoveryTestPassphrase = "recovery-test-passphrase-long"

type recoveryTestAnchor struct {
	head audit.Checkpoint
	fail bool
}

func (a *recoveryTestAnchor) Current() (audit.Checkpoint, error) {
	return a.head, nil
}

func (a *recoveryTestAnchor) Advance(expected, next audit.Checkpoint) error {
	if a.fail {
		return errors.New("simulated checkpoint service outage")
	}
	if a.head == next {
		return nil
	}
	if a.head != expected || next.Sequence != expected.Sequence+1 {
		return errors.New("checkpoint compare-and-advance rejected")
	}
	a.head = next
	return nil
}

func makeRecoveryTestKeyShare(t *testing.T) (*keys.KeyShare, []*dkg.Round1Data) {
	t.Helper()
	party1, err := dkg.Edwards25519Sha512.NewParticipant(1, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	party2, err := dkg.Edwards25519Sha512.NewParticipant(2, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	round1a, err := party1.Start()
	if err != nil {
		t.Fatal(err)
	}
	round1b, err := party2.Start()
	if err != nil {
		t.Fatal(err)
	}
	round1 := []*dkg.Round1Data{round1a, round1b}
	round2a, err := party1.Continue(round1)
	if err != nil {
		t.Fatal(err)
	}
	round2b, err := party2.Continue(round1)
	if err != nil {
		t.Fatal(err)
	}
	share, err := party1.Finalize(round1, []*dkg.Round2Data{round2b[1]})
	if err != nil {
		t.Fatal(err)
	}
	round2b[1].SecretShare.Zero()
	round2a[2].SecretShare.Zero()
	party2.Clear()
	return share, round1
}

func TestDKGFinalizeAuditFailureRecoversExactlyOnce(t *testing.T) {
	dir := t.TempDir()
	journalPath := filepath.Join(dir, journalFileName)
	auditPath := filepath.Join(dir, "audit.jsonl")
	keyPath := filepath.Join(dir, keyFileName)
	const sessionID = "dkg-commit-recovery-001"
	const digest = "dkg-recovery-digest"

	journal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve(sessionID, "dkg:"+sessionID, digest); err != nil {
		t.Fatal(err)
	}
	anchor := &recoveryTestAnchor{}
	auditLog, err := audit.OpenAnchored(auditPath, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if err = auditLog.Record(audit.Event{
		Event: "dkg_started", SessionID: sessionID, OperationID: "dkg:" + sessionID,
		PartyIDs: []uint16{1, 2}, Digest: digest, Result: "reserved",
	}); err != nil {
		t.Fatal(err)
	}

	keyShare, round1 := makeRecoveryTestKeyShare(t)
	transcript := dkgTranscript(sessionID, round1)
	n := &Node{
		cfg:     Config{ID: 1, DataDir: dir, Passphrase: recoveryTestPassphrase},
		journal: journal,
		audit:   auditLog,
	}
	anchor.fail = true
	if err = n.commitDKGKeyShare(sessionID, transcript, keyShare); err == nil {
		t.Fatal("DKG commit succeeded while the external audit checkpoint was unavailable")
	}
	if n.keyShare != nil || !n.dkgCommitPending {
		t.Fatal("key became usable in memory after an ambiguous audit commit")
	}
	if keyShare.SecretKey() != nil {
		t.Fatal("failed in-memory key share still exposes a secret scalar")
	}
	record, ok := journal.Record(sessionID)
	if !ok || record.Status != "finalizing" || record.Transcript != transcript {
		t.Fatalf("journal did not retain recoverable finalization intent: %+v exists=%v", record, ok)
	}
	if _, err = os.Stat(keyPath); err != nil {
		t.Fatalf("keystore was not durably published before audit failure: %v", err)
	}

	localHead, err := audit.Verify(auditPath)
	if err != nil || localHead.Sequence != 2 {
		t.Fatalf("expected local audit append before anchor failure: head=%+v err=%v", localHead, err)
	}
	if _, err = audit.OpenAnchored(auditPath, anchor); err == nil {
		t.Fatal("stale external checkpoint did not fail closed")
	}

	// Simulate the external checkpoint service reconciling an ambiguous
	// Advance result. Recovery must discover the already-appended event and not
	// append it a second time.
	anchor.fail = false
	anchor.head = localHead
	recoveredAudit, err := audit.OpenAnchored(auditPath, anchor)
	if err != nil {
		t.Fatal(err)
	}
	recoveredJournal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	recoveredShare, recoveredKeyID, err := recoverPersistentState(recoveredJournal, recoveredAudit, keyPath, recoveryTestPassphrase, 1)
	if err != nil {
		t.Fatal(err)
	}
	if recoveredShare == nil || recoveredKeyID != record.KeyID {
		t.Fatal("recovery did not restore the committed key share")
	}
	if final, exists := recoveredJournal.Record(sessionID); !exists || final.Status != "completed" {
		t.Fatalf("recovery did not complete the journal: %+v exists=%v", final, exists)
	}
	if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 2 {
		t.Fatalf("recovery duplicated the DKG completion audit event: head=%+v err=%v", head, verifyErr)
	}
	zeroKeyShare(recoveredShare)

	// A second restart is a no-op: neither the key nor audit event is replaced.
	recoveredAudit, err = audit.OpenAnchored(auditPath, anchor)
	if err != nil {
		t.Fatal(err)
	}
	recoveredJournal, err = store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	recoveredShare, _, err = recoverPersistentState(recoveredJournal, recoveredAudit, keyPath, recoveryTestPassphrase, 1)
	if err != nil {
		t.Fatal(err)
	}
	zeroKeyShare(recoveredShare)
	if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 2 {
		t.Fatalf("repeated recovery changed the audit chain: head=%+v err=%v", head, verifyErr)
	}
}

func TestFinalizingDKGWithoutKeystoreIsAbortedOnRestart(t *testing.T) {
	dir := t.TempDir()
	journalPath := filepath.Join(dir, journalFileName)
	journal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "dkg-no-keystore-001"
	if err = journal.Reserve(sessionID, "dkg:"+sessionID, "digest"); err != nil {
		t.Fatal(err)
	}
	if err = journal.BeginFinalize(sessionID, strings.Repeat("a", 64), strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	share, keyID, err := recoverPersistentState(journal, auditLog, filepath.Join(dir, keyFileName), recoveryTestPassphrase, 1)
	if err != nil {
		t.Fatal(err)
	}
	if share != nil || keyID != "" {
		t.Fatal("recovery returned a key for a DKG whose keystore was never published")
	}
	if record, ok := journal.Record(sessionID); !ok || record.Status != "aborted" {
		t.Fatalf("incomplete DKG was not terminally aborted: %+v exists=%v", record, ok)
	}
	if head, verifyErr := audit.Verify(filepath.Join(dir, "audit.jsonl")); verifyErr != nil || head.Sequence != 1 {
		t.Fatalf("recovered abort was not audited: head=%+v err=%v", head, verifyErr)
	}
}

func TestCompletedDKGWithoutKeystoreFailsClosed(t *testing.T) {
	dir := t.TempDir()
	journal, err := store.OpenJournal(filepath.Join(dir, journalFileName))
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "dkg-missing-key-001"
	if err = journal.Reserve(sessionID, "dkg:"+sessionID, "digest"); err != nil {
		t.Fatal(err)
	}
	if err = journal.BeginFinalize(sessionID, strings.Repeat("a", 64), strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err = journal.CompleteFinalize(sessionID); err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = recoverPersistentState(journal, auditLog, filepath.Join(dir, keyFileName), recoveryTestPassphrase, 1); err == nil {
		t.Fatal("completed DKG without a keystore did not fail closed")
	}
}

func TestRepeatedDKGFinalizeReturnsSamePublicResultOnlyForSameTranscript(t *testing.T) {
	dir := t.TempDir()
	journal, err := store.OpenJournal(filepath.Join(dir, journalFileName))
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "dkg-repeat-finalize-001"
	if err = journal.Reserve(sessionID, "dkg:"+sessionID, "digest"); err != nil {
		t.Fatal(err)
	}
	share, round1 := makeRecoveryTestKeyShare(t)
	n := &Node{
		cfg:     Config{ID: 1, DataDir: dir, Passphrase: recoveryTestPassphrase},
		journal: journal,
		audit:   auditLog,
	}
	if err = n.commitDKGKeyShare(sessionID, dkgTranscript(sessionID, round1), share); err != nil {
		t.Fatal(err)
	}
	defer zeroKeyShare(n.keyShare)

	makeRequest := func(messages []*dkg.Round1Data) *http.Request {
		t.Helper()
		encoded := []string{
			base64.StdEncoding.EncodeToString(messages[0].Encode()),
			base64.StdEncoding.EncodeToString(messages[1].Encode()),
		}
		body, marshalErr := json.Marshal(dkgFinalizeRequest{SessionID: sessionID, Round1: encoded})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		return httptest.NewRequest(http.MethodPost, "/v1/dkg/finalize", strings.NewReader(string(body)))
	}
	first := httptest.NewRecorder()
	n.handleDKGFinalize(first, makeRequest(round1))
	if first.Code != http.StatusOK {
		t.Fatalf("same-transcript finalize retry returned HTTP %d: %s", first.Code, first.Body.String())
	}
	var firstResponse map[string]string
	if err = json.Unmarshal(first.Body.Bytes(), &firstResponse); err != nil || firstResponse["key_id"] != n.keyID {
		t.Fatalf("retry did not return the committed public result: response=%v err=%v", firstResponse, err)
	}
	secondShare, otherRound1 := makeRecoveryTestKeyShare(t)
	defer zeroKeyShare(secondShare)
	second := httptest.NewRecorder()
	n.handleDKGFinalize(second, makeRequest(otherRound1))
	if second.Code != http.StatusConflict {
		t.Fatalf("different-transcript finalize retry returned HTTP %d, want 409", second.Code)
	}
}

func TestFinalizingDKGWithKeystoreRecoversMissingAuditEvent(t *testing.T) {
	dir := t.TempDir()
	journalPath := filepath.Join(dir, journalFileName)
	auditPath := filepath.Join(dir, "audit.jsonl")
	keyPath := filepath.Join(dir, keyFileName)
	const sessionID = "dkg-keystore-before-audit-001"

	journal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve(sessionID, "dkg:"+sessionID, "digest"); err != nil {
		t.Fatal(err)
	}
	keyShare, round1 := makeRecoveryTestKeyShare(t)
	defer func() {
		if keyShare != nil {
			zeroKeyShare(keyShare)
		}
	}()
	keyID := keyIdentifier(keyShare.VerificationKey().Encode())
	transcript := dkgTranscript(sessionID, round1)
	if err = journal.BeginFinalize(sessionID, keyID, transcript); err != nil {
		t.Fatal(err)
	}
	if err = store.SaveKeyShare(keyPath, recoveryTestPassphrase, 1, keyShare); err != nil {
		t.Fatal(err)
	}
	zeroKeyShare(keyShare)
	keyShare = nil

	// Model a crash after the encrypted share was atomically published but
	// before the completion audit event was appended.
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	recoveredShare, recoveredKeyID, err := recoverPersistentState(journal, auditLog, keyPath, recoveryTestPassphrase, 1)
	if err != nil {
		t.Fatal(err)
	}
	if recoveredShare == nil || recoveredKeyID != keyID {
		t.Fatal("recovery did not restore the key share and append its missing audit event")
	}
	zeroKeyShare(recoveredShare)
	if record, ok := journal.Record(sessionID); !ok || record.Status != "completed" {
		t.Fatalf("recovery did not complete the DKG journal: %+v exists=%v", record, ok)
	}
	if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
		t.Fatalf("recovery did not append exactly one DKG completion event: head=%+v err=%v", head, verifyErr)
	}

	// A second restart must neither replace the share nor duplicate the event.
	reopenedJournal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	reopenedAudit, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	recoveredShare, recoveredKeyID, err = recoverPersistentState(reopenedJournal, reopenedAudit, keyPath, recoveryTestPassphrase, 1)
	if err != nil {
		t.Fatal(err)
	}
	if recoveredShare == nil || recoveredKeyID != keyID {
		t.Fatal("repeated recovery did not restore the same key share")
	}
	zeroKeyShare(recoveredShare)
	if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
		t.Fatalf("repeated recovery duplicated the DKG completion event: head=%+v err=%v", head, verifyErr)
	}
}

func TestCompletedDKGWithKeystoreRestoresAfterRestartBeforePublish(t *testing.T) {
	dir := t.TempDir()
	journalPath := filepath.Join(dir, journalFileName)
	auditPath := filepath.Join(dir, "audit.jsonl")
	keyPath := filepath.Join(dir, keyFileName)
	const sessionID = "dkg-completed-before-publish-001"

	journal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve(sessionID, "dkg:"+sessionID, "digest"); err != nil {
		t.Fatal(err)
	}
	keyShare, round1 := makeRecoveryTestKeyShare(t)
	defer func() {
		if keyShare != nil {
			zeroKeyShare(keyShare)
		}
	}()
	keyID := keyIdentifier(keyShare.VerificationKey().Encode())
	transcript := dkgTranscript(sessionID, round1)
	if err = journal.BeginFinalize(sessionID, keyID, transcript); err != nil {
		t.Fatal(err)
	}
	if err = store.SaveKeyShare(keyPath, recoveryTestPassphrase, 1, keyShare); err != nil {
		t.Fatal(err)
	}
	zeroKeyShare(keyShare)
	keyShare = nil
	auditLog, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = auditLog.RecordOnce(dkgCompletedEvent(sessionID, "dkg:"+sessionID, keyID)); err != nil {
		t.Fatal(err)
	}
	if err = journal.CompleteFinalize(sessionID); err != nil {
		t.Fatal(err)
	}

	// Model a crash after the durable journal commit but before Node publishes
	// the restored key share into its in-memory active state.
	reopenedJournal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	reopenedAudit, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	recoveredShare, recoveredKeyID, err := recoverPersistentState(reopenedJournal, reopenedAudit, keyPath, recoveryTestPassphrase, 1)
	if err != nil {
		t.Fatal(err)
	}
	if recoveredShare == nil || recoveredKeyID != keyID {
		t.Fatal("restart did not restore the durably completed key share")
	}
	zeroKeyShare(recoveredShare)
	if record, ok := reopenedJournal.Record(sessionID); !ok || record.Status != "completed" {
		t.Fatalf("completed DKG state changed during recovery: %+v exists=%v", record, ok)
	}
	if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
		t.Fatalf("completed DKG recovery changed the audit chain: head=%+v err=%v", head, verifyErr)
	}
}

func TestAbortingDKGRecoveryIsIdempotentAcrossAuditBoundary(t *testing.T) {
	for _, auditAlreadyWritten := range []bool{false, true} {
		name := "before-audit"
		if auditAlreadyWritten {
			name = "after-audit-before-terminal-journal"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			journalPath := filepath.Join(dir, journalFileName)
			auditPath := filepath.Join(dir, "audit.jsonl")
			const sessionID = "dkg-aborting-recovery-001"
			operationID := "dkg:" + sessionID

			journal, err := store.OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			if err = journal.Reserve(sessionID, operationID, "digest"); err != nil {
				t.Fatal(err)
			}
			if err = journal.BeginAbort(sessionID); err != nil {
				t.Fatal(err)
			}
			auditLog, err := audit.Open(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			if auditAlreadyWritten {
				if err = auditLog.RecordOnce(audit.Event{
					Event: "dkg_aborted", SessionID: sessionID, OperationID: operationID,
					PartyIDs: []uint16{1, 2}, Digest: "digest", Result: "aborted",
				}); err != nil {
					t.Fatal(err)
				}
			}

			share, keyID, err := recoverPersistentState(journal, auditLog, filepath.Join(dir, keyFileName), recoveryTestPassphrase, 1)
			if err != nil {
				t.Fatal(err)
			}
			if share != nil || keyID != "" {
				t.Fatal("recovery returned a key for an aborting DKG")
			}
			if record, ok := journal.Record(sessionID); !ok || record.Status != "aborted" {
				t.Fatalf("recovery did not terminalize the DKG abort: %+v exists=%v", record, ok)
			}
			if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
				t.Fatalf("abort recovery did not preserve exactly one audit event: head=%+v err=%v", head, verifyErr)
			}

			reopenedJournal, err := store.OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			reopenedAudit, err := audit.Open(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			if share, keyID, err = recoverPersistentState(reopenedJournal, reopenedAudit, filepath.Join(dir, keyFileName), recoveryTestPassphrase, 1); err != nil {
				t.Fatal(err)
			}
			if share != nil || keyID != "" {
				t.Fatal("repeated abort recovery returned a key")
			}
			if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
				t.Fatalf("repeated abort recovery duplicated its audit event: head=%+v err=%v", head, verifyErr)
			}
		})
	}
}

func TestCompletingSignRecoveryFinishesAuditAndJournalExactlyOnce(t *testing.T) {
	for _, auditAlreadyWritten := range []bool{false, true} {
		name := "before-audit"
		if auditAlreadyWritten {
			name = "after-audit-before-terminal-journal"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			journalPath := filepath.Join(dir, journalFileName)
			auditPath := filepath.Join(dir, "audit.jsonl")
			const sessionID = "sign-completing-001"
			const operationID = "sign-operation-001"
			keyID := strings.Repeat("a", 64)
			digest := strings.Repeat("b", 64)
			const purpose = "transaction"

			// Construct the exact durable state left by a process that has
			// produced a signature share and persisted its completion intent.
			record := map[string]any{
				"session_id": sessionID, "operation_id": operationID, "digest": digest,
				"key_id": keyID, "purpose": purpose, "status": "completing",
				"created_at": "2026-12-28T00:00:00Z", "updated_at": "2026-12-28T00:00:01Z",
			}
			encoded, err := json.Marshal(map[string]any{
				"version": 1, "records": map[string]any{sessionID: record},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(journalPath, encoded, 0o600); err != nil {
				t.Fatal(err)
			}
			journal, err := store.OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			auditLog, err := audit.Open(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			event := audit.Event{
				Event: "sign_completed", SessionID: sessionID, OperationID: operationID,
				KeyID: keyID, PartyIDs: []uint16{1, 2}, Purpose: purpose,
				Digest: digest, Result: "signature_share_created",
			}
			if auditAlreadyWritten {
				if err = auditLog.RecordOnce(event); err != nil {
					t.Fatal(err)
				}
			}

			share, recoveredKeyID, err := recoverPersistentState(journal, auditLog, filepath.Join(dir, keyFileName), recoveryTestPassphrase, 1)
			if err != nil {
				t.Fatal(err)
			}
			if share != nil || recoveredKeyID != "" {
				t.Fatal("signing recovery unexpectedly returned a key share")
			}
			if final, ok := journal.Record(sessionID); !ok || final.Status != "signed" {
				t.Fatalf("recovery did not complete the signing journal: %+v exists=%v", final, ok)
			}
			if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
				t.Fatalf("recovery did not preserve exactly one completion audit event: head=%+v err=%v", head, verifyErr)
			}

			reopenedJournal, err := store.OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			reopenedAudit, err := audit.Open(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = recoverPersistentState(reopenedJournal, reopenedAudit, filepath.Join(dir, keyFileName), recoveryTestPassphrase, 1); err != nil {
				t.Fatal(err)
			}
			if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
				t.Fatalf("repeated signing recovery duplicated the audit event: head=%+v err=%v", head, verifyErr)
			}
		})
	}
}

func TestAbortingSignRecoveryIsIdempotentAcrossAuditBoundary(t *testing.T) {
	for _, auditAlreadyWritten := range []bool{false, true} {
		name := "before-audit"
		if auditAlreadyWritten {
			name = "after-audit-before-terminal-journal"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			journalPath := filepath.Join(dir, journalFileName)
			auditPath := filepath.Join(dir, "audit.jsonl")
			const sessionID = "sign-aborting-001"
			const operationID = "sign-abort-operation-001"
			keyID := strings.Repeat("a", 64)
			digest := strings.Repeat("b", 64)
			const purpose = "transaction"
			record := map[string]any{
				"session_id": sessionID, "operation_id": operationID, "digest": digest,
				"key_id": keyID, "purpose": purpose, "status": "aborting",
				"created_at": "2026-12-28T00:00:00Z", "updated_at": "2026-12-28T00:00:01Z",
			}
			encoded, err := json.Marshal(map[string]any{
				"version": 1, "records": map[string]any{sessionID: record},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(journalPath, encoded, 0o600); err != nil {
				t.Fatal(err)
			}
			journal, err := store.OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			auditLog, err := audit.Open(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			if auditAlreadyWritten {
				if err = auditLog.RecordOnce(signAbortedEvent(store.OperationRecord{
					SessionID: sessionID, OperationID: operationID, Digest: digest,
					KeyID: keyID, Purpose: purpose,
				})); err != nil {
					t.Fatal(err)
				}
			}

			share, recoveredKeyID, err := recoverPersistentState(journal, auditLog, filepath.Join(dir, keyFileName), recoveryTestPassphrase, 1)
			if err != nil {
				t.Fatal(err)
			}
			if share != nil || recoveredKeyID != "" {
				t.Fatal("signing abort recovery unexpectedly returned a key share")
			}
			if final, ok := journal.Record(sessionID); !ok || final.Status != "aborted" {
				t.Fatalf("recovery did not complete the signing abort: %+v exists=%v", final, ok)
			}
			if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
				t.Fatalf("abort recovery did not preserve exactly one audit event: head=%+v err=%v", head, verifyErr)
			}

			reopenedJournal, err := store.OpenJournal(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			reopenedAudit, err := audit.Open(auditPath)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = recoverPersistentState(reopenedJournal, reopenedAudit, filepath.Join(dir, keyFileName), recoveryTestPassphrase, 1); err != nil {
				t.Fatal(err)
			}
			if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
				t.Fatalf("repeated abort recovery duplicated its audit event: head=%+v err=%v", head, verifyErr)
			}
		})
	}
}

func TestSignAbortAuditCheckpointFailureRemainsRecoverable(t *testing.T) {
	dir := t.TempDir()
	journalPath := filepath.Join(dir, journalFileName)
	auditPath := filepath.Join(dir, "audit.jsonl")
	const sessionID = "sign-abort-checkpoint-001"
	keyID := strings.Repeat("a", 64)
	digest := strings.Repeat("b", 64)

	journal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.ReserveWithContext(sessionID, "sign-abort-checkpoint-op", digest, keyID, "transaction"); err != nil {
		t.Fatal(err)
	}
	anchor := &recoveryTestAnchor{fail: true}
	auditLog, err := audit.OpenAnchored(auditPath, anchor)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{cfg: Config{ID: 1}, journal: journal, audit: auditLog}
	if err = n.abortSignSessionLocked(sessionID); err == nil {
		t.Fatal("signing abort succeeded while the external audit checkpoint was unavailable")
	}
	if record, ok := journal.Record(sessionID); !ok || record.Status != "aborting" {
		t.Fatalf("failed audit append did not retain recoverable abort intent: %+v exists=%v", record, ok)
	}
	localHead, err := audit.Verify(auditPath)
	if err != nil || localHead.Sequence != 1 {
		t.Fatalf("expected local abort audit append before checkpoint failure: head=%+v err=%v", localHead, err)
	}

	anchor.fail = false
	anchor.head = localHead
	reopenedJournal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	reopenedAudit, err := audit.OpenAnchored(auditPath, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = recoverPersistentState(reopenedJournal, reopenedAudit, filepath.Join(dir, keyFileName), recoveryTestPassphrase, 1); err != nil {
		t.Fatal(err)
	}
	if record, ok := reopenedJournal.Record(sessionID); !ok || record.Status != "aborted" {
		t.Fatalf("recovery did not complete the signing abort: %+v exists=%v", record, ok)
	}
	if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
		t.Fatalf("recovery duplicated the signing abort event: head=%+v err=%v", head, verifyErr)
	}
}

func TestDKGAbortCanRetryAfterAuditCheckpointReconciliation(t *testing.T) {
	dir := t.TempDir()
	journalPath := filepath.Join(dir, journalFileName)
	auditPath := filepath.Join(dir, "audit.jsonl")
	const sessionID = "dkg-abort-retry-001"
	operationID := "dkg:" + sessionID

	journal, err := store.OpenJournal(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve(sessionID, operationID, "digest"); err != nil {
		t.Fatal(err)
	}
	anchor := &recoveryTestAnchor{fail: true}
	auditLog, err := audit.OpenAnchored(auditPath, anchor)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{cfg: Config{ID: 1}, journal: journal, audit: auditLog}
	if err = n.abortDKGSessionLocked(sessionID); err == nil {
		t.Fatal("DKG abort succeeded while the external audit checkpoint was unavailable")
	}
	if record, ok := journal.Record(sessionID); !ok || record.Status != "aborting" {
		t.Fatalf("failed audit checkpoint did not retain DKG abort intent: %+v exists=%v", record, ok)
	}
	localHead, err := audit.Verify(auditPath)
	if err != nil || localHead.Sequence != 1 {
		t.Fatalf("expected local DKG abort event before checkpoint failure: head=%+v err=%v", localHead, err)
	}

	anchor.fail = false
	anchor.head = localHead
	reconciledAudit, err := audit.OpenAnchored(auditPath, anchor)
	if err != nil {
		t.Fatal(err)
	}
	n.audit = reconciledAudit
	if err = n.abortDKGSessionLocked(sessionID); err != nil {
		t.Fatalf("live DKG abort retry did not finish after checkpoint reconciliation: %v", err)
	}
	if record, ok := journal.Record(sessionID); !ok || record.Status != "aborted" {
		t.Fatalf("live DKG abort retry did not terminalize the journal: %+v exists=%v", record, ok)
	}
	if head, verifyErr := audit.Verify(auditPath); verifyErr != nil || head.Sequence != 1 {
		t.Fatalf("live DKG abort retry duplicated the audit event: head=%+v err=%v", head, verifyErr)
	}
}
