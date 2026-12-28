package protocol

import (
	"bytes"
	"testing"
)

func validRequest() SigningRequest {
	return SigningRequest{
		SessionID: "session-001", OperationID: "operation-001", Purpose: "transaction",
		Context: []byte("network=demo;chain=local"), Message: []byte("transfer 10 units"),
	}
}

func TestSigningBytesBindAllContext(t *testing.T) {
	base := validRequest()
	original, err := base.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	variants := []SigningRequest{base, base, base, base, base}
	variants[0].SessionID += "-other"
	variants[1].OperationID += "-other"
	variants[2].Purpose = "admin"
	variants[3].Context = []byte("network=other;chain=local")
	variants[4].Message = []byte("transfer 11 units")
	for i, variant := range variants {
		encoded, encodeErr := variant.SigningBytes()
		if encodeErr != nil {
			t.Fatalf("variant %d: %v", i, encodeErr)
		}
		if bytes.Equal(original, encoded) {
			t.Fatalf("variant %d did not change canonical signing bytes", i)
		}
	}
	if bytes.Contains(original, []byte("STANDALONE-MPC-SIGNING-V1")) == false {
		t.Fatal("domain separator is missing")
	}
}

func TestSigningRequestBounds(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*SigningRequest)
	}{
		{"empty session", func(r *SigningRequest) { r.SessionID = "" }},
		{"invalid operation ID", func(r *SigningRequest) { r.OperationID = "../admin" }},
		{"empty purpose", func(r *SigningRequest) { r.Purpose = "" }},
		{"oversized context", func(r *SigningRequest) { r.Context = make([]byte, MaxContextBytes+1) }},
		{"empty message", func(r *SigningRequest) { r.Message = nil }},
		{"oversized message", func(r *SigningRequest) { r.Message = make([]byte, MaxMessageBytes+1) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := validRequest()
			test.mutate(&req)
			if _, err := req.SigningBytes(); err == nil {
				t.Fatal("invalid request was accepted")
			}
		})
	}
}

func TestValidateParticipants(t *testing.T) {
	for _, ids := range [][]uint16{{1, 2}, {2, 1}} {
		if err := ValidateParticipants(ids, 1, 2); err != nil {
			t.Fatalf("valid roster rejected: %v", err)
		}
	}
	for _, ids := range [][]uint16{{1}, {1, 1}, {1, 3}, {0, 2}, {1, 2, 3}} {
		if err := ValidateParticipants(ids, 1, 2); err == nil {
			t.Fatalf("invalid roster accepted: %v", ids)
		}
	}
}

func FuzzSigningRequest(f *testing.F) {
	f.Add("session-1", "operation-1", "transaction", []byte("context"), []byte("message"))
	f.Add("", "", "", []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, session, operation, purpose string, contextBytes, message []byte) {
		request := SigningRequest{SessionID: session, OperationID: operation, Purpose: purpose, Context: contextBytes, Message: message}
		encoded, err := request.SigningBytes()
		if err == nil && len(encoded) == 0 {
			t.Fatal("valid request produced empty signing bytes")
		}
	})
}
