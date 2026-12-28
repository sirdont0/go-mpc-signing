package dkg

import (
	"bytes"
	"testing"
)

func TestParticipantProofContextBindsRound1ProofToSession(t *testing.T) {
	contextA := []byte("standalone-mpc/test/session-A")
	sender, err := Edwards25519Sha512.NewParticipantWithContext(2, 2, 2, contextA)
	if err != nil {
		t.Fatal(err)
	}
	// The constructor must take ownership of a copy, not the caller's slice.
	for i := range contextA {
		contextA[i] ^= 0xff
	}
	round1, err := sender.Start()
	if err != nil {
		t.Fatal(err)
	}

	receiverSameSession, err := Edwards25519Sha512.NewParticipantWithContext(1, 2, 2, []byte("standalone-mpc/test/session-A"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = receiverSameSession.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err = receiverSameSession.Continue([]*Round1Data{round1}); err != nil {
		t.Fatalf("same-session proof was rejected: %v", err)
	}

	receiverOtherSession, err := Edwards25519Sha512.NewParticipantWithContext(1, 2, 2, []byte("standalone-mpc/test/session-B"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = receiverOtherSession.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err = receiverOtherSession.Continue([]*Round1Data{round1}); err == nil {
		t.Fatal("Round-1 proof from another session was accepted")
	}
}

func TestContextAwareVerificationKeyRequiresExactProofContext(t *testing.T) {
	proofContext := []byte("standalone-mpc/test/verification-key-context")
	participants := make([]*Participant, 2)
	round1 := make([]*Round1Data, 2)
	for i := range participants {
		var err error
		participants[i], err = Edwards25519Sha512.NewParticipantWithContext(uint16(i+1), 2, 2, proofContext)
		if err != nil {
			t.Fatal(err)
		}
		round1[i], err = participants[i].Start()
		if err != nil {
			t.Fatal(err)
		}
	}

	if _, err := VerificationKeyFromRound1WithContext(Edwards25519Sha512, proofContext, round1); err != nil {
		t.Fatalf("matching proof context was rejected: %v", err)
	}
	if _, err := VerificationKeyFromRound1WithContext(Edwards25519Sha512, []byte("other-context"), round1); err == nil {
		t.Fatal("verification key accepted proofs from a different context")
	}
	if _, err := VerificationKeyFromRound1WithContext(Edwards25519Sha512, nil, round1); err == nil {
		t.Fatal("context-aware verification accepted an empty context")
	}
	if _, err := Edwards25519Sha512.NewParticipantWithContext(1, 2, 2, bytes.Repeat([]byte{1}, maxProofContextBytes+1)); err == nil {
		t.Fatal("oversized proof context was accepted")
	}
}
