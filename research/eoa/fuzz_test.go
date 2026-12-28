package eoa

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"testing"
)

func FuzzFrameDecode(f *testing.F) {
	b, _ := json.Marshal(frame{Phase: "test", Seq: 1, Kind: "protocol", Payload: []byte{1}})
	var framed bytes.Buffer
	_ = binary.Write(&framed, binary.BigEndian, uint32(len(b)))
	framed.Write(b)
	f.Add(framed.Bytes())
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxFrame+4 {
			return
		}
		_, _ = readFrame(bytes.NewReader(b))
	})
}
func FuzzCMPDecode(f *testing.F) {
	m := protocol.Message{SSID: []byte{1}, From: "A", To: "B", Protocol: "cmp/test", RoundNumber: 1, Data: []byte{1}}
	raw, _ := m.MarshalBinary()
	f.Add(raw)
	f.Add([]byte{0xff})
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxFrame {
			return
		}
		m, err := decodeCMP(b)
		if err == nil {
			raw, err := m.MarshalBinary()
			if err != nil || !bytes.Equal(raw, b) {
				t.Fatal("noncanonical message accepted")
			}
		}
	})
}
func FuzzUnsignedTx(f *testing.F) {
	raw, _ := encodeUnsigned(fixture(0))
	f.Add(raw)
	f.Add([]byte{2, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1024 {
			return
		}
		_, _ = validatedTx(b, b)
		tx, err := validatedTx(b, raw)
		if err == nil && (tx == nil || !bytes.Equal(b, raw)) {
			t.Fatal("unapproved bytes accepted")
		}
	})
}
