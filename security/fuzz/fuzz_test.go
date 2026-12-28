package fuzz

import (
	"testing"

	"github.com/bytemare/dkg"
	"github.com/bytemare/frost"
)

func FuzzDKGRound1Decode(f *testing.F) {
	f.Add([]byte{0x05, 0x01, 0x00, 0x01, 0x00})
	f.Add([]byte("not a protocol message"))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 4096 {
			t.Skip()
		}
		message := new(dkg.Round1Data)
		_ = message.Decode(input)
	})
}

func FuzzDKGRound2Decode(f *testing.F) {
	f.Add([]byte{0x05, 0x01, 0x00, 0x02, 0x00})
	f.Add([]byte("not a protocol message"))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 4096 {
			t.Skip()
		}
		message := new(dkg.Round2Data)
		_ = message.Decode(input)
	})
}

func FuzzFROSTCommitmentListDecode(f *testing.F) {
	f.Add([]byte{0x05, 0x02, 0x00})
	f.Add([]byte("not a commitment list"))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 4096 {
			t.Skip()
		}
		_, _ = frost.DecodeList(input)
	})
}
