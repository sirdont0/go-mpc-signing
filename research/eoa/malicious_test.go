package eoa

import (
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/bnb-chain/tss-lib/v4/ecdsa/keygen"
	"github.com/bnb-chain/tss-lib/v4/ecdsa/signing"
	"github.com/bnb-chain/tss-lib/v4/tss"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

// The transport supplies the authenticated peer and broadcast channel; the
// message type must agree with the phase and its protocol routing semantics.
// Proof verification remains in the pinned threshold library.
func decodeBNB(raw []byte, from *tss.PartyID, broadcast, dkg bool) (tss.ParsedMessage, error) {
	if len(raw) == 0 || len(raw) > maxFrame {
		return nil, errors.New("invalid GG18 frame size")
	}
	msg, err := tss.ParseWireMessage(raw, from, broadcast)
	if err != nil || msg == nil || !msg.ValidateBasic() {
		return nil, errors.New("invalid GG18 message")
	}
	var expectedBroadcast, keygenMessage bool
	switch msg.Content().(type) {
	case *keygen.KGRound1Message, *keygen.KGRound2Message2, *keygen.KGRound3Message:
		keygenMessage, expectedBroadcast = true, true
	case *keygen.KGRound2Message1:
		keygenMessage = true
	case *signing.SignRound1Message1, *signing.SignRound2Message:
	case *signing.SignRound1Message2, *signing.SignRound3Message, *signing.SignRound4Message, *signing.SignRound5Message, *signing.SignRound6Message, *signing.SignRound7Message, *signing.SignRound8Message, *signing.SignRound9Message:
		expectedBroadcast = true
	default:
		return nil, errors.New("unsupported GG18 message type")
	}
	if dkg != keygenMessage || broadcast != expectedBroadcast {
		return nil, errors.New("GG18 routing or phase mismatch")
	}
	return msg, nil
}

func (l *link) markFault() {
	l.faultSent = true
	fmt.Println("injected lab fault: " + l.fault)
}

// Test-only mutation of a generated message in a synthetic-key child process.
// Never log the payload or modify the sender's live library state.
func (l *link) mutateBNB(raw []byte, from *tss.PartyID, broadcast bool) ([]byte, bool, error) {
	if l.fault == "" || l.faultSent {
		return raw, broadcast, nil
	}
	msg, err := tss.ParseWireMessage(raw, from, broadcast)
	if err != nil {
		return nil, false, err
	}
	var altered proto.Message
	switch m := msg.Content().(type) {
	case *keygen.KGRound1Message:
		switch l.fault {
		case "bnb-broadcast":
			l.markFault()
			return raw, !broadcast, nil
		case "bnb-short-modulus":
			cp := proto.Clone(m).(*keygen.KGRound1Message)
			cp.PaillierN = []byte{1}
			altered = cp
		case "bnb-bad-dln-proof":
			cp := proto.Clone(m).(*keygen.KGRound1Message)
			if len(cp.Dlnproof_1) == 0 {
				return nil, false, errors.New("test fixture missing proof")
			}
			cp.Dlnproof_1[len(cp.Dlnproof_1)-1] = changedInteger(cp.Dlnproof_1[len(cp.Dlnproof_1)-1])
			if !cp.ValidateBasic() {
				return nil, false, errors.New("test proof should pass basic validation")
			}
			altered = cp
		}
	case *signing.SignRound1Message1:
		if l.fault == "bnb-bad-sign-proof" {
			cp := proto.Clone(m).(*signing.SignRound1Message1)
			if len(cp.RangeProofAlice) == 0 {
				return nil, false, errors.New("test fixture missing proof")
			}
			cp.RangeProofAlice[len(cp.RangeProofAlice)-1] = changedInteger(cp.RangeProofAlice[len(cp.RangeProofAlice)-1])
			if !cp.ValidateBasic() {
				return nil, false, errors.New("test proof should pass basic validation")
			}
			altered = cp
		}
	}
	if altered == nil {
		return raw, broadcast, nil
	}
	wire, err := anypb.New(altered)
	if err != nil {
		return nil, false, err
	}
	raw, err = proto.Marshal(wire)
	if err != nil {
		return nil, false, err
	}
	l.markFault()
	return raw, broadcast, nil
}

func changedInteger(b []byte) []byte {
	n := new(big.Int).SetBytes(b)
	return n.Add(n, big.NewInt(1)).Bytes()
}

func TestMaliciousPeer(t *testing.T) {
	for _, tc := range []struct{ kind, fault string }{
		{"CMP", "cmp-broadcast"},
		{"GG18", "bnb-broadcast"},
		{"GG18", "bnb-short-modulus"},
		{"GG18", "bnb-bad-dln-proof"},
		{"GG18", "bnb-bad-sign-proof"},
	} {
		t.Run(tc.kind+"/"+tc.fault, func(t *testing.T) {
			_, err := runPair(t, tc.kind, pairOptions{missing: -1, crashParty: -1, fault: tc.fault, samples: 1, skipLocal: true})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func FuzzBNBDecode(f *testing.F) {
	f.Add([]byte{0xff}, true, true)
	f.Add([]byte{}, false, false)
	from := tss.NewPartyID("A", "A", big.NewInt(1))
	f.Fuzz(func(t *testing.T, raw []byte, broadcast, dkg bool) {
		if len(raw) > maxFrame {
			return
		}
		msg, err := decodeBNB(raw, from, broadcast, dkg)
		if err == nil && (msg == nil || !msg.ValidateBasic() || msg.IsBroadcast() != broadcast) {
			t.Fatal("invalid decoded message")
		}
	})
}
