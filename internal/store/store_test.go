package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bytemare/dkg"
	"github.com/bytemare/secret-sharing/keys"
)

func makeKeyShare(t *testing.T) *keys.KeyShare {
	t.Helper()
	a, err := dkg.Edwards25519Sha512.NewParticipant(1, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	b, err := dkg.Edwards25519Sha512.NewParticipant(2, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	r1a, err := a.Start()
	if err != nil {
		t.Fatal(err)
	}
	r1b, err := b.Start()
	if err != nil {
		t.Fatal(err)
	}
	r1 := []*dkg.Round1Data{r1a, r1b}
	r2a, err := a.Continue(r1)
	if err != nil {
		t.Fatal(err)
	}
	r2b, err := b.Continue(r1)
	if err != nil {
		t.Fatal(err)
	}
	share, err := a.Finalize(r1, []*dkg.Round2Data{r2b[1]})
	if err != nil {
		t.Fatal(err)
	}
	_ = r2a
	return share
}

func TestEncryptedKeyShareRoundTrip(t *testing.T) {
	share := makeKeyShare(t)
	path := filepath.Join(t.TempDir(), "keyshare.enc")
	passphrase := "correct-horse-battery-staple"
	if err := SaveKeyShare(path, passphrase, 1, share); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadKeyShare(path, passphrase, 1)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Identifier() != share.Identifier() || !bytes.Equal(loaded.VerificationKey().Encode(), share.VerificationKey().Encode()) {
		t.Fatal("key share round trip changed public metadata")
	}
	if _, err = LoadKeyShare(path, "wrong-passphrase-is-long-enough", 1); err == nil {
		t.Fatal("wrong passphrase was accepted")
	}
	if err = SaveKeyShare(path, passphrase, 1, share); !errors.Is(err, ErrKeystoreExists) {
		t.Fatalf("existing key store overwrite: got %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("keystore mode = %o, want 600", info.Mode().Perm())
	}
}

func TestJournalRejectsReplayAndRecoversPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operations.json")
	journal, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve("session-1", "operation-1", "digest-1"); err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve("session-1", "operation-2", "digest-2"); err == nil {
		t.Fatal("session replay was accepted")
	}
	if err = journal.Reserve("session-2", "operation-1", "digest-3"); err == nil {
		t.Fatal("operation ID replay was accepted")
	}

	reopened, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := reopened.AbortOutstanding()
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].Status != "aborted" {
		t.Fatalf("unexpected recovery result: %+v", recovered)
	}
	if err = reopened.Reserve("session-1", "operation-3", "digest-4"); err == nil {
		t.Fatal("aborted session ID was reused")
	}
	if err = reopened.Reserve("session-3", "operation-1", "digest-5"); err == nil {
		t.Fatal("aborted operation ID was reused")
	}
}

func TestCompletedDKGSessionCannotBeReused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operations.json")
	journal, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve("dkg-session-1", "dkg:dkg-session-1", "dkg-digest"); err != nil {
		t.Fatal(err)
	}
	if err = journal.SetStatus("dkg-session-1", "completed"); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.Reserve("dkg-session-1", "dkg:dkg-session-1", "dkg-digest"); err == nil {
		t.Fatal("completed DKG session ID was reused after reopening the journal")
	}
}

func TestPendingDKGSessionIsAbortedAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operations.json")
	journal, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve("dkg-pending-1", "dkg:dkg-pending-1", "dkg-digest"); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := reopened.AbortOutstanding()
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].OperationID != "dkg:dkg-pending-1" || recovered[0].Status != "aborted" {
		t.Fatalf("unexpected DKG recovery result: %+v", recovered)
	}
	if err = reopened.Reserve("dkg-pending-1", "dkg:dkg-pending-1", "dkg-digest"); err == nil {
		t.Fatal("recovered DKG session ID was reused")
	}
}

func TestDKGFinalizeJournalIsRecoverableAndIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operations.json")
	journal, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	keyID := strings.Repeat("a", 64)
	transcript := strings.Repeat("b", 64)
	if err = journal.Reserve("dkg-finalize-1", "dkg:dkg-finalize-1", "dkg-digest"); err != nil {
		t.Fatal(err)
	}
	if err = journal.BeginFinalize("dkg-finalize-1", keyID, transcript); err != nil {
		t.Fatal(err)
	}
	record, ok := journal.Record("dkg-finalize-1")
	if !ok || record.Status != "finalizing" || record.KeyID != keyID || record.Transcript != transcript {
		t.Fatalf("finalization intent was not persisted: %+v exists=%v", record, ok)
	}

	reopened, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.BeginFinalize("dkg-finalize-1", keyID, transcript); err != nil {
		t.Fatalf("same finalization intent was not idempotent: %v", err)
	}
	if err = reopened.BeginFinalize("dkg-finalize-1", strings.Repeat("c", 64), transcript); err == nil {
		t.Fatal("pending finalization accepted a different key identity")
	}
	if err = reopened.CompleteFinalize("dkg-finalize-1"); err != nil {
		t.Fatal(err)
	}
	if err = reopened.CompleteFinalize("dkg-finalize-1"); err != nil {
		t.Fatalf("completion retry was not idempotent: %v", err)
	}
	final, ok := reopened.Record("dkg-finalize-1")
	if !ok || final.Status != "completed" || final.KeyID != keyID || final.Transcript != transcript {
		t.Fatalf("final journal record mismatch: %+v exists=%v", final, ok)
	}
}

func TestSigningCompletionJournalIsRecoverableAndIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operations.json")
	keyID := strings.Repeat("a", 64)
	journal, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.ReserveWithContext("sign-session-1", "sign-operation-1", "digest-1", keyID, "transaction"); err != nil {
		t.Fatal(err)
	}
	if err = journal.BeginSign("sign-session-1"); err != nil {
		t.Fatal(err)
	}
	record, ok := journal.Record("sign-session-1")
	if !ok || record.Status != "completing" || record.KeyID != keyID || record.Purpose != "transaction" {
		t.Fatalf("signing completion intent was not persisted: %+v exists=%v", record, ok)
	}

	reopened, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.BeginSign("sign-session-1"); err != nil {
		t.Fatalf("same signing completion intent was not idempotent: %v", err)
	}
	if err = reopened.CompleteSign("sign-session-1"); err != nil {
		t.Fatal(err)
	}
	if err = reopened.CompleteSign("sign-session-1"); err != nil {
		t.Fatalf("signing completion retry was not idempotent: %v", err)
	}
	final, ok := reopened.Record("sign-session-1")
	if !ok || final.Status != "signed" || final.KeyID != keyID || final.Purpose != "transaction" {
		t.Fatalf("final signing journal record mismatch: %+v exists=%v", final, ok)
	}
}

func TestJournalAbortIntentSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "operations.json")
	journal, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve("abort-recovery-1", "operation-abort-recovery-1", "digest"); err != nil {
		t.Fatal(err)
	}
	if err = journal.BeginAbort("abort-recovery-1"); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.CompleteAbort("abort-recovery-1"); err != nil {
		t.Fatal(err)
	}
	record, ok := reopened.Record("abort-recovery-1")
	if !ok || record.Status != "aborted" {
		t.Fatalf("abort recovery did not reach terminal state: %+v exists=%v", record, ok)
	}
}

func TestPrivateFilePermissionsEnforced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateFile(path); err == nil {
		t.Fatal("overly permissive file was accepted")
	}
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateFile(path); err == nil {
		t.Fatal("owner-executable private file was accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateFile(path); err != nil {
		t.Fatal(err)
	}
}

func TestSaveKeyShareRejectsExistingPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyshare.enc")
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveKeyShare(path, "correct-horse-battery-staple", 1, makeKeyShare(t)); !errors.Is(err, ErrKeystoreExists) {
		t.Fatalf("existing path should not be overwritten: got %v", err)
	}
}

func TestPrivateFileRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivateFile(link); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestAtomicExclusivePublish(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	errs := make(chan error, 2)
	for _, payload := range []string{"first", "second"} {
		go func(p string) { errs <- writeAtomicMode(path, []byte(p), 0o600, true) }(payload)
	}
	var succeeded, existing int
	for i := 0; i < 2; i++ {
		err := <-errs
		if err == nil {
			succeeded++
		} else if errors.Is(err, os.ErrExist) {
			existing++
		} else {
			t.Fatal(err)
		}
	}
	if succeeded != 1 || existing != 1 {
		t.Fatalf("successful=%d exists=%d", succeeded, existing)
	}
	data, err := readPrivateFile(path)
	if err != nil || (string(data) != "first" && string(data) != "second") {
		t.Fatalf("bad publication: %q %v", data, err)
	}
}

func TestJournalFailsClosedAfterWriteFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "journal")
	j, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	j.path = filepath.Join(dir, "not-a-directory", "journal")
	if err = os.WriteFile(filepath.Dir(j.path), []byte("block"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = j.Reserve("s1", "o1", "d1"); err == nil {
		t.Fatal("write failure ignored")
	}
	j.path = path
	if err = j.Reserve("s2", "o2", "d2"); err == nil {
		t.Fatal("faulted journal accepted new operation")
	}
	if err = j.SetStatus("s1", "signed"); err == nil {
		t.Fatal("faulted journal committed signature")
	}
	if _, err = j.AbortOutstanding(); err == nil {
		t.Fatal("faulted journal recovered without reopening")
	}
}

func TestJournalRejectsInconsistentRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	for _, body := range []string{
		`{"version":1,"records":{"s1":{"session_id":"other","operation_id":"o1","digest":"d","status":"signed"}}}`,
		`{"version":1,"records":{"s1":{"session_id":"s1","operation_id":"o1","digest":"d","status":"invalid"}}}`,
		`{"version":1,"records":{"s1":{"session_id":"s1","operation_id":"o1","digest":"d","status":"signed"},"s2":{"session_id":"s2","operation_id":"o1","digest":"d","status":"reserved"}}}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenJournal(path); err == nil {
			t.Fatal("corrupt journal accepted")
		}
	}
}

func TestParticipantDirLockExclusive(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	first, err := LockParticipantDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := LockParticipantDir(dir); err == nil {
		second.Close()
		first.Close()
		t.Fatal("duplicate participant ownership accepted")
	}
	if err = first.Close(); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, ".participant.lock")
	if err = os.Chmod(lockPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if lock, lockErr := LockParticipantDir(dir); lockErr == nil {
		_ = lock.Close()
		t.Fatal("owner-executable participant lock file was accepted")
	}
	if err = os.Chmod(lockPath, 0o600); err != nil {
		t.Fatal(err)
	}
	next, err := LockParticipantDir(dir)
	if err != nil {
		t.Fatalf("lock not released: %v", err)
	}
	defer next.Close()
}
