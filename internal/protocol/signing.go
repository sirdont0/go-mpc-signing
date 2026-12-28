package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
)

const (
	MaxMessageBytes = 64 << 10
	MaxContextBytes = 4 << 10
	MaxPurposeBytes = 64
)

var (
	ErrInvalidRequest = errors.New("invalid signing request")
	idPattern         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// SigningRequest is immutable protocol input. The canonical bytes include the
// session, operation and purpose, so changing metadata changes the signature.
type SigningRequest struct {
	SessionID     string         `json:"session_id"`
	OperationID   string         `json:"operation_id"`
	Purpose       string         `json:"purpose"`
	Context       []byte         `json:"context,omitempty"`
	Message       []byte         `json:"message"`
	Authorization *Authorization `json:"authorization,omitempty"`
}

func (r SigningRequest) Validate() error {
	if !ValidIdentifier(r.SessionID) || !ValidIdentifier(r.OperationID) {
		return fmt.Errorf("%w: session_id and operation_id must be 1..128 ASCII identifier characters", ErrInvalidRequest)
	}
	if len(r.Purpose) == 0 || len(r.Purpose) > MaxPurposeBytes {
		return fmt.Errorf("%w: purpose length must be 1..%d bytes", ErrInvalidRequest, MaxPurposeBytes)
	}
	if len(r.Context) > MaxContextBytes || len(r.Message) == 0 || len(r.Message) > MaxMessageBytes {
		return fmt.Errorf("%w: context or message length is outside the allowed range", ErrInvalidRequest)
	}
	return nil
}

func ValidIdentifier(value string) bool { return idPattern.MatchString(value) }

// SigningBytes applies an unambiguous length-prefixed domain-separated format.
// Consumers must verify the resulting signature against these bytes, not the
// raw Message field.
func (r SigningRequest) SigningBytes() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteString("STANDALONE-MPC-SIGNING-V1\x00")
	for _, field := range [][]byte{
		[]byte(r.SessionID),
		[]byte(r.OperationID),
		[]byte(r.Purpose),
		r.Context,
		r.Message,
	} {
		// #nosec G115 -- Validate() caps every encoded field at 64 KiB.
		if err := binary.Write(&out, binary.BigEndian, uint32(len(field))); err != nil {
			return nil, err
		}
		out.Write(field)
	}
	return out.Bytes(), nil
}

func (r SigningRequest) Digest() ([32]byte, error) {
	var zero [32]byte
	b, err := r.SigningBytes()
	if err != nil {
		return zero, err
	}
	return sha256.Sum256(b), nil
}

// ValidateParticipants enforces the exact 2-of-2 roster used by this profile.
func ValidateParticipants(ids []uint16, expectedA, expectedB uint16) error {
	if len(ids) != 2 || expectedA == 0 || expectedB == 0 || expectedA == expectedB {
		return errors.New("participant set must contain exactly two distinct non-zero IDs")
	}
	if ids[0] == ids[1] || !((ids[0] == expectedA && ids[1] == expectedB) || (ids[0] == expectedB && ids[1] == expectedA)) {
		return errors.New("participant set does not match the configured 2-of-2 roster")
	}
	return nil
}
