package protocol

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"
)

const MaxApprovalTTL = 5 * time.Minute

// Authorization is an independent authority's approval of a single signing
// request for one FROST key. It is not a threshold signature and does not
// change the existing canonical FROST message format.
type Authorization struct {
	KeyID       string `json:"key_id"`
	ExpiresUnix int64  `json:"expires_unix"`
	Signature   []byte `json:"signature"`
}

// ApprovalBytes is the canonical, profile-specific intent an independent
// authority signs using Ed25519. The authority private key never goes to the
// coordinator or participants.
func ApprovalBytes(request SigningRequest, keyID string, expiresUnix int64) ([]byte, error) {
	key, err := hex.DecodeString(keyID)
	if err != nil || len(key) != 32 || expiresUnix <= 0 {
		return nil, errors.New("invalid approval key ID or expiration")
	}
	digest, err := request.Digest()
	if err != nil {
		return nil, err
	}
	out := []byte("STANDALONE-MPC-AUTHORIZATION-V1\x00frost-ed25519\x00")
	out = append(out, key...)
	out = binary.BigEndian.AppendUint64(out, uint64(expiresUnix))
	out = append(out, digest[:]...)
	return out, nil
}

// VerifyAuthorization applies the local trusted public key, not a key
// supplied by the coordinator. Nil key is the legacy demonstration profile;
// it deliberately rejects a supplied but unverifiable approval.
func VerifyAuthorization(request SigningRequest, keyID string, authority ed25519.PublicKey, now time.Time) error {
	if len(authority) == 0 {
		if request.Authorization != nil {
			return errors.New("approval authority is not configured")
		}
		return nil
	}
	a := request.Authorization
	if len(authority) != ed25519.PublicKeySize || a == nil || a.KeyID != keyID || len(a.Signature) != ed25519.SignatureSize {
		return errors.New("missing or invalid approval")
	}
	if a.ExpiresUnix <= now.Unix() || a.ExpiresUnix > now.Add(MaxApprovalTTL).Unix() {
		return errors.New("approval expired or exceeds maximum TTL")
	}
	message, err := ApprovalBytes(request, a.KeyID, a.ExpiresUnix)
	if err != nil || !ed25519.Verify(authority, message, a.Signature) {
		return errors.New("approval signature rejected")
	}
	return nil
}
