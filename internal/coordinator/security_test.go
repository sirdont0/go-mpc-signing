package coordinator

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/bytemare/dkg"
	"github.com/bytemare/ecc"
	"github.com/bytemare/frost"
	"github.com/bytemare/secret-sharing/keys"
)

func TestGenerateKeyAbortsBothPeersAfterAmbiguousFirstStart(t *testing.T) {
	var party1Reserved atomic.Bool
	var party1Aborts, party2Aborts atomic.Int32
	party1Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/dkg/start":
			// Model a participant that committed the start but whose response was
			// lost/failed from the coordinator's point of view.
			party1Reserved.Store(true)
			http.Error(w, "ambiguous response", http.StatusBadGateway)
		case "/v1/dkg/abort":
			if party1Reserved.Load() {
				party1Aborts.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"aborted"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer party1Server.Close()
	party2Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/dkg/abort" {
			party2Aborts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"aborted"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer party2Server.Close()

	c := &Coordinator{
		Party1: &ParticipantClient{ID: 1, baseURL: party1Server.URL, http: party1Server.Client()},
		Party2: &ParticipantClient{ID: 2, baseURL: party2Server.URL, http: party2Server.Client()},
	}
	if _, err := c.GenerateKey(context.Background(), "ambiguous-dkg-start"); err == nil {
		t.Fatal("failed first DKG start unexpectedly succeeded")
	}
	if party1Aborts.Load() != 1 || party2Aborts.Load() != 1 {
		t.Fatalf("abort calls after ambiguous start: party1=%d party2=%d", party1Aborts.Load(), party2Aborts.Load())
	}
}

func TestSignatureShareRosterGuardAndIndependentVerifier(t *testing.T) {
	partyA, err := dkg.Edwards25519Sha512.NewParticipant(1, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	partyB, err := dkg.Edwards25519Sha512.NewParticipant(2, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	r1A, err := partyA.Start()
	if err != nil {
		t.Fatal(err)
	}
	r1B, err := partyB.Start()
	if err != nil {
		t.Fatal(err)
	}
	round1 := []*dkg.Round1Data{r1A, r1B}
	r2A, err := partyA.Continue(round1)
	if err != nil {
		t.Fatal(err)
	}
	r2B, err := partyB.Continue(round1)
	if err != nil {
		t.Fatal(err)
	}
	keyA, err := partyA.Finalize(round1, []*dkg.Round2Data{r2B[1]})
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := partyB.Finalize(round1, []*dkg.Round2Data{r2A[2]})
	if err != nil {
		t.Fatal(err)
	}
	if !keyA.VerificationKey().Equal(keyB.VerificationKey()) {
		t.Fatal("DKG group keys differ")
	}

	publicShares := []*keys.PublicKeyShare{keyA.PublicKeyShare(), keyB.PublicKeyShare()}
	configuration := &frost.Configuration{
		Ciphersuite: frost.Ed25519, Threshold: 2, MaxSigners: 2,
		VerificationKey: keyA.VerificationKey(), SignerPublicKeyShares: publicShares,
	}
	if err = configuration.Init(); err != nil {
		t.Fatal(err)
	}
	signerA, err := configuration.Signer(keyA)
	if err != nil {
		t.Fatal(err)
	}
	signerB, err := configuration.Signer(keyB)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("STANDALONE-MPC-SIGNING-V1\x00synthetic test operation")
	commitments := frost.CommitmentList{signerA.Commit(), signerB.Commit()}
	commitments.Sort()
	shareA, err := signerA.Sign(message, commitments)
	if err != nil {
		t.Fatal(err)
	}
	shareB, err := signerB.Sign(message, commitments)
	if err != nil {
		t.Fatal(err)
	}

	if err = validateSignatureShares([]*frost.SignatureShare{shareA}); err == nil {
		t.Fatal("missing participant share was accepted")
	}
	if err = validateSignatureShares([]*frost.SignatureShare{shareA, shareA}); err == nil {
		t.Fatal("duplicate participant share was accepted")
	}
	if err = validateSignatureShares([]*frost.SignatureShare{shareA, {SignerIdentifier: 3, Group: ecc.Edwards25519Sha512}}); err == nil {
		t.Fatal("unknown participant share was accepted")
	}
	if err = validateSignatureShares([]*frost.SignatureShare{shareA, shareB}); err != nil {
		t.Fatalf("valid 2-of-2 roster rejected: %v", err)
	}

	// Regression: the pinned dependency previously returned an aggregate object
	// for missing/duplicated shares. The application-level roster guard must
	// reject those inputs before invoking aggregation.
	for name, shares := range map[string][]*frost.SignatureShare{
		"missing":   {shareA},
		"duplicate": {shareA, shareA},
	} {
		if err = validateSignatureShares(shares); err == nil {
			t.Fatalf("%s set passed the application guard", name)
		}
		if aggregate, aggregateErr := configuration.AggregateSignatures(message, shares, commitments, true); aggregateErr == nil {
			raw := append(aggregate.R.Encode(), aggregate.Z.Encode()...)
			if ed25519.Verify(ed25519.PublicKey(keyA.VerificationKey().Encode()), message, raw) {
				t.Fatalf("invalid %s aggregate unexpectedly verified", name)
			}
		}
	}

	aggregate, err := configuration.AggregateSignatures(message, []*frost.SignatureShare{shareA, shareB}, commitments, true)
	if err != nil {
		t.Fatal(err)
	}
	raw := append(aggregate.R.Encode(), aggregate.Z.Encode()...)
	publicKey := ed25519.PublicKey(keyA.VerificationKey().Encode())
	if !ed25519.Verify(publicKey, message, raw) {
		t.Fatal("standard Ed25519 verifier rejected valid FROST output")
	}
	if ed25519.Verify(publicKey, []byte("modified message"), raw) {
		t.Fatal("modified message was accepted")
	}
	raw[0] ^= 1
	if ed25519.Verify(publicKey, message, raw) {
		t.Fatal("modified signature was accepted")
	}
}
