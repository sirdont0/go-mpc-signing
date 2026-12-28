package coordinator

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"example.com/standalone-mpc/internal/frostguard"
	"example.com/standalone-mpc/internal/protocol"
	"github.com/bytemare/ecc"
	"github.com/bytemare/frost"
	"github.com/bytemare/secret-sharing/keys"
)

type Coordinator struct {
	Party1 *ParticipantClient
	Party2 *ParticipantClient
}

type KeyInfo struct {
	KeyID           string
	VerificationKey []byte
	PublicShares    map[uint16][]byte
}

type SignResult struct {
	OperationID  string
	PublicKey    []byte
	Signature    []byte
	SigningBytes []byte
	Digest       string
}

type round1Response struct {
	Round1 string `json:"round1"`
}
type finalizeResponse struct {
	KeyID           string `json:"key_id"`
	VerificationKey string `json:"verification_key"`
	PublicShare     string `json:"public_share"`
}
type prepareResponse struct {
	Commitment string `json:"commitment"`
	Digest     string `json:"digest"`
}
type shareResponse struct {
	SignatureShare string `json:"signature_share"`
}

func (c *Coordinator) validate() error {
	if c.Party1 == nil || c.Party2 == nil || c.Party1.ID != 1 || c.Party2.ID != 2 {
		return errors.New("coordinator requires participant-1 and participant-2 clients")
	}
	return nil
}

func (c *Coordinator) Health(ctx context.Context) error {
	if err := c.validate(); err != nil {
		return err
	}
	for _, party := range []*ParticipantClient{c.Party1, c.Party2} {
		var response struct {
			PartyID uint16 `json:"party_id"`
			Ready   bool   `json:"ready"`
		}
		if err := party.Get(ctx, "/healthz", &response); err != nil {
			return err
		}
		if response.PartyID != party.ID {
			return fmt.Errorf("participant identity mismatch: expected %d got %d", party.ID, response.PartyID)
		}
	}
	return nil
}

func (c *Coordinator) GenerateKey(ctx context.Context, sessionID string) (*KeyInfo, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if !protocol.ValidIdentifier(sessionID) {
		return nil, errors.New("invalid DKG session ID")
	}
	started := false
	defer func() {
		if started {
			c.abortDKG(sessionID)
		}
	}()
	var r1 [2]round1Response
	// A failed or timed-out HTTP response is ambiguous: the participant may
	// already have reserved the session and created its Round-1 state.
	started = true
	if err := c.Party1.Post(ctx, "/v1/dkg/start", map[string]string{"session_id": sessionID}, &r1[0]); err != nil {
		return nil, err
	}
	if err := c.Party2.Post(ctx, "/v1/dkg/start", map[string]string{"session_id": sessionID}, &r1[1]); err != nil {
		return nil, err
	}
	round1 := []string{r1[0].Round1, r1[1].Round1}
	continueRequest := map[string]any{"session_id": sessionID, "round1_messages": round1}
	for _, party := range []*ParticipantClient{c.Party1, c.Party2} {
		var response struct {
			Status string `json:"status"`
		}
		if err := party.Post(ctx, "/v1/dkg/continue", continueRequest, &response); err != nil {
			return nil, err
		}
	}
	// Both peers have validated the complete public transcript before either
	// participant sends its secret round-2 package directly over mTLS.
	for _, party := range []*ParticipantClient{c.Party1, c.Party2} {
		var response struct {
			Status string `json:"status"`
		}
		if err := party.Post(ctx, "/v1/dkg/send-round2", map[string]string{"session_id": sessionID}, &response); err != nil {
			return nil, err
		}
	}
	var finalized [2]finalizeResponse
	finalizeRequest := map[string]any{"session_id": sessionID, "round1_messages": round1}
	if err := c.Party1.Post(ctx, "/v1/dkg/finalize", finalizeRequest, &finalized[0]); err != nil {
		return nil, err
	}
	if err := c.Party2.Post(ctx, "/v1/dkg/finalize", finalizeRequest, &finalized[1]); err != nil {
		return nil, err
	}
	key1, err := base64.StdEncoding.DecodeString(finalized[0].VerificationKey)
	if err != nil {
		return nil, errors.New("participant-1 returned invalid group public key")
	}
	key2, err := base64.StdEncoding.DecodeString(finalized[1].VerificationKey)
	if err != nil || finalized[0].KeyID != finalized[1].KeyID || !equalBytes(key1, key2) {
		return nil, errors.New("participants finalized different group public keys")
	}
	share1, err := base64.StdEncoding.DecodeString(finalized[0].PublicShare)
	if err != nil {
		return nil, errors.New("participant-1 returned invalid public key share")
	}
	share2, err := base64.StdEncoding.DecodeString(finalized[1].PublicShare)
	if err != nil {
		return nil, errors.New("participant-2 returned invalid public key share")
	}
	for _, item := range []struct {
		client *ParticipantClient
		peer   string
	}{{c.Party1, finalized[1].PublicShare}, {c.Party2, finalized[0].PublicShare}} {
		var response struct {
			Status string `json:"status"`
		}
		if err = item.client.Post(ctx, "/v1/keys/peer-share", map[string]string{"key_id": finalized[0].KeyID, "public_share": item.peer}, &response); err != nil {
			return nil, err
		}
	}
	started = false
	return &KeyInfo{KeyID: finalized[0].KeyID, VerificationKey: key1, PublicShares: map[uint16][]byte{1: share1, 2: share2}}, nil
}

func (c *Coordinator) abortDKG(sessionID string) {
	for _, party := range []*ParticipantClient{c.Party1, c.Party2} {
		if party != nil {
			var ignored map[string]string
			_ = party.Post(context.Background(), "/v1/dkg/abort", map[string]string{"session_id": sessionID}, &ignored)
		}
	}
}

func (c *Coordinator) Sign(ctx context.Context, key *KeyInfo, request protocol.SigningRequest) (*SignResult, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if key == nil || len(key.VerificationKey) != ed25519.PublicKeySize || len(key.PublicShares) != 2 {
		return nil, errors.New("complete public key information is required")
	}
	canonical, err := request.SigningBytes()
	if err != nil {
		return nil, err
	}
	digestBytes := sha256.Sum256(canonical)
	digest := fmt.Sprintf("%x", digestBytes)
	reserved := false
	defer func() {
		if reserved {
			c.abortSign(request.SessionID)
		}
	}()
	var prepared [2]prepareResponse
	prepareRequest := map[string]any{"request": request}
	reserved = true // also abort if a request times out after the peer committed it
	if err = c.Party1.Post(ctx, "/v1/sign/prepare", prepareRequest, &prepared[0]); err != nil {
		return nil, err
	}
	if err = c.Party2.Post(ctx, "/v1/sign/prepare", prepareRequest, &prepared[1]); err != nil {
		return nil, err
	}
	if prepared[0].Digest != digest || prepared[1].Digest != digest {
		return nil, errors.New("participants prepared different signing contexts")
	}
	commitments := make(frost.CommitmentList, 2)
	for i, preparedParty := range prepared {
		encoded, decodeErr := base64.StdEncoding.DecodeString(preparedParty.Commitment)
		if decodeErr != nil {
			return nil, errors.New("participant returned malformed commitment")
		}
		commitments[i] = new(frost.Commitment)
		if decodeErr = commitments[i].Decode(encoded); decodeErr != nil {
			return nil, errors.New("participant returned malformed commitment")
		}
	}
	commitments.Sort()
	if commitments[0].SignerID != 1 || commitments[1].SignerID != 2 || commitments[0].Group != ecc.Edwards25519Sha512 || commitments[1].Group != ecc.Edwards25519Sha512 {
		return nil, errors.New("FROST commitment set does not match the fixed 2-of-2 profile")
	}
	encodedCommitments := base64.StdEncoding.EncodeToString(commitments.Encode())
	completeRequest := map[string]any{"request": request, "commitments": encodedCommitments}
	var responses [2]shareResponse
	if err = c.Party1.Post(ctx, "/v1/sign/complete", completeRequest, &responses[0]); err != nil {
		return nil, err
	}
	if err = c.Party2.Post(ctx, "/v1/sign/complete", completeRequest, &responses[1]); err != nil {
		return nil, err
	}
	shares := make([]*frost.SignatureShare, 2)
	for i, response := range responses {
		encoded, decodeErr := base64.StdEncoding.DecodeString(response.SignatureShare)
		if decodeErr != nil {
			return nil, errors.New("participant returned malformed signature share")
		}
		shares[i] = new(frost.SignatureShare)
		if decodeErr = shares[i].Decode(encoded); decodeErr != nil {
			return nil, errors.New("participant returned malformed signature share")
		}
	}
	if err = validateSignatureShares(shares); err != nil {
		return nil, err
	}
	publicShares := make([]*keys.PublicKeyShare, 2)
	for i, id := range []uint16{1, 2} {
		publicShares[i] = new(keys.PublicKeyShare)
		if err = publicShares[i].Decode(key.PublicShares[id]); err != nil || publicShares[i].Identifier() != id {
			return nil, fmt.Errorf("invalid public key share for participant %d", id)
		}
	}
	verificationKey := ecc.Edwards25519Sha512.NewElement()
	if err = verificationKey.Decode(key.VerificationKey); err != nil {
		return nil, errors.New("invalid group verification key")
	}
	configuration := &frost.Configuration{
		Ciphersuite: frost.Ed25519, Threshold: 2, MaxSigners: 2,
		VerificationKey: verificationKey, SignerPublicKeyShares: publicShares,
	}
	if err = configuration.Init(); err != nil {
		return nil, fmt.Errorf("validate coordinator FROST configuration: %w", err)
	}
	aggregate, err := frostguard.VerifyAndAggregate(configuration, canonical, shares, commitments)
	if err != nil {
		return nil, fmt.Errorf("FROST aggregation failed: %w", err)
	}
	signature := append(aggregate.R.Encode(), aggregate.Z.Encode()...)
	if !ed25519.Verify(ed25519.PublicKey(key.VerificationKey), canonical, signature) {
		return nil, errors.New("independent standard Ed25519 verification failed")
	}
	reserved = false
	return &SignResult{
		OperationID: request.OperationID,
		PublicKey:   append([]byte(nil), key.VerificationKey...),
		Signature:   signature, SigningBytes: canonical, Digest: digest,
	}, nil
}

func (c *Coordinator) abortSign(sessionID string) {
	for _, party := range []*ParticipantClient{c.Party1, c.Party2} {
		if party != nil {
			var ignored map[string]string
			_ = party.Post(context.Background(), "/v1/sign/abort", map[string]string{"session_id": sessionID}, &ignored)
		}
	}
}

func validateSignatureShares(shares []*frost.SignatureShare) error {
	if len(shares) != 2 || shares[0] == nil || shares[1] == nil {
		return errors.New("exactly two non-empty signature shares are required")
	}
	if shares[0].SignerIdentifier == shares[1].SignerIdentifier {
		return errors.New("duplicate signature share rejected")
	}
	if !((shares[0].SignerIdentifier == 1 && shares[1].SignerIdentifier == 2) || (shares[0].SignerIdentifier == 2 && shares[1].SignerIdentifier == 1)) {
		return errors.New("signature share roster does not match participants 1 and 2")
	}
	if shares[0].Group != ecc.Edwards25519Sha512 || shares[1].Group != ecc.Edwards25519Sha512 {
		return errors.New("signature share group mismatch")
	}
	return nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
