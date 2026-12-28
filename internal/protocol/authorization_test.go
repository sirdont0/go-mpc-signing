package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationBindsKeyAndRequest(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000000, 0)
	keyID := strings.Repeat("a", 64)
	req := validRequest()
	expires := now.Add(time.Minute).Unix()
	payload, err := ApprovalBytes(req, keyID, expires)
	if err != nil {
		t.Fatal(err)
	}
	req.Authorization = &Authorization{KeyID: keyID, ExpiresUnix: expires, Signature: ed25519.Sign(priv, payload)}
	if err = VerifyAuthorization(req, keyID, pub, now); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*SigningRequest){
		func(r *SigningRequest) { r.SessionID += "x" },
		func(r *SigningRequest) { r.OperationID += "x" },
		func(r *SigningRequest) { r.Purpose += "x" },
		func(r *SigningRequest) { r.Context = []byte("other") },
		func(r *SigningRequest) { r.Message = []byte("other") },
		func(r *SigningRequest) { r.Authorization.ExpiresUnix++ },
		func(r *SigningRequest) { r.Authorization = nil },
	} {
		variant := req
		a := *req.Authorization
		variant.Authorization = &a
		change(&variant)
		if VerifyAuthorization(variant, keyID, pub, now) == nil {
			t.Fatal("altered approval accepted")
		}
	}
	if VerifyAuthorization(req, strings.Repeat("b", 64), pub, now) == nil {
		t.Fatal("cross-key approval accepted")
	}
	if VerifyAuthorization(req, keyID, pub, now.Add(time.Minute)) == nil {
		t.Fatal("expired approval accepted")
	}
	if VerifyAuthorization(req, keyID, pub, now.Add(-MaxApprovalTTL)) == nil {
		t.Fatal("excessive TTL accepted")
	}
	if VerifyAuthorization(req, keyID, nil, now) == nil {
		t.Fatal("unverifiable approval silently accepted")
	}
}
