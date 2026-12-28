package dkg

import (
	"testing"

	"github.com/bytemare/ecc"
)

func TestParticipantClearZeroizesSecretStateAndIsIdempotent(t *testing.T) {
	participant, err := Edwards25519Sha512.NewParticipant(1, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	secretShare := participant.secretShare
	polynomial := append([]*ecc.Scalar(nil), participant.polynomial...)
	commitment := append([]*ecc.Element(nil), participant.commitment...)

	participant.Clear()
	participant.Clear()

	if !secretShare.IsZero() {
		t.Fatal("participant secret share was not zeroized")
	}
	for i, coefficient := range polynomial {
		if !coefficient.IsZero() {
			t.Fatalf("polynomial coefficient %d was not zeroized", i)
		}
	}
	for i, coefficient := range commitment {
		if !coefficient.IsIdentity() {
			t.Fatalf("commitment coefficient %d was not cleared", i)
		}
	}
	if participant.secrets != nil || participant.commitment != nil || participant.verifiedCommitments != nil {
		t.Fatal("participant retained intermediary state after Clear")
	}
	if _, err = participant.Start(); err == nil {
		t.Fatal("cleared participant was reusable")
	}
}
