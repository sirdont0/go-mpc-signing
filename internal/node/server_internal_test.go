package node

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/protocol"
	"example.com/standalone-mpc/internal/store"
	"github.com/bytemare/dkg"
	"github.com/bytemare/ecc"
)

func TestAbortAllSessionsBurnsOperationsAndClearsEphemeralState(t *testing.T) {
	dir := t.TempDir()
	journal, err := store.OpenJournal(filepath.Join(dir, "operations.json"))
	if err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve("dkg-session", "dkg:dkg-session", "dkg-digest"); err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve("sign-session", "sign-operation", "sign-digest"); err != nil {
		t.Fatal(err)
	}

	participant, err := dkg.Edwards25519Sha512.NewParticipant(1, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = participant.Start(); err != nil {
		t.Fatal(err)
	}
	localRound1 := []byte("public-round1-buffer")
	round2InSecret := ecc.Edwards25519Sha512.NewScalar().Random()
	round2OutSecret := ecc.Edwards25519Sha512.NewScalar().Random()
	dkgState := &dkgSession{
		participant: participant,
		localRound1: localRound1,
		phase:       "continued",
		round2In:    &dkg.Round2Data{SecretShare: round2InSecret},
		round2Out:   &dkg.Round2Data{SecretShare: round2OutSecret},
	}
	n := &Node{
		cfg:     Config{ID: 1},
		journal: journal,
		audit:   auditLog,
		dkgSessions: map[string]*dkgSession{
			"dkg-session": dkgState,
		},
		signSessions: map[string]*signingSession{
			"sign-session": {request: protocol.SigningRequest{
				SessionID: "sign-session", OperationID: "sign-operation", Purpose: "transaction",
			}, digest: "sign-digest"},
		},
	}

	n.abortAllSessions()
	if len(n.dkgSessions) != 0 || len(n.signSessions) != 0 {
		t.Fatal("active session maps were not cleared")
	}
	if !round2InSecret.IsZero() || !round2OutSecret.IsZero() {
		t.Fatal("Round-2 secret shares were not zeroized")
	}
	if !bytes.Equal(localRound1, make([]byte, len(localRound1))) {
		t.Fatal("local Round-1 buffer was not wiped")
	}
	if _, err = participant.Start(); err == nil {
		t.Fatal("aborted DKG participant remained reusable")
	}
	for _, sessionID := range []string{"dkg-session", "sign-session"} {
		record, ok := journal.Record(sessionID)
		if !ok || record.Status != "aborted" {
			t.Fatalf("session %s was not durably aborted: %+v", sessionID, record)
		}
	}
	head, err := audit.Verify(filepath.Join(dir, "audit.jsonl"))
	if err != nil || head.Sequence != 2 {
		t.Fatalf("shutdown audit events missing: %+v %v", head, err)
	}
	n.abortAllSessions()
	secondHead, err := audit.Verify(filepath.Join(dir, "audit.jsonl"))
	if err != nil || secondHead.Sequence != head.Sequence {
		t.Fatalf("repeated cleanup was not idempotent: %+v %v", secondHead, err)
	}
}

func TestProductionNodeRequiresExternalAuditAnchor(t *testing.T) {
	if _, err := New(Config{RequireAuditAnchor: true}); err == nil || !strings.Contains(err.Error(), "external audit checkpoint anchor") {
		t.Fatalf("production node did not require an external audit anchor: %v", err)
	}
}
