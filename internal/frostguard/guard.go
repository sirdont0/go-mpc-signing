// Package frostguard serializes calls that use the process-global mutable
// hash state in bytemare/frost v0.0.0-20260616005703-316cadd937fd.
// Keep the lock process-wide, not per signer/configuration. It is never held
// during networking or disk I/O. Re-evaluate this mitigation on upgrades.
package frostguard

import (
	"sync"

	"github.com/bytemare/frost"
)

var hashMu sync.Mutex

func Commit(s *frost.Signer) *frost.Commitment {
	hashMu.Lock()
	defer hashMu.Unlock()
	return s.Commit()
}

func Sign(s *frost.Signer, message []byte, commitments frost.CommitmentList) (*frost.SignatureShare, error) {
	hashMu.Lock()
	defer hashMu.Unlock()
	return s.Sign(message, commitments)
}

func VerifyAndAggregate(c *frost.Configuration, message []byte, shares []*frost.SignatureShare, commitments frost.CommitmentList) (*frost.Signature, error) {
	hashMu.Lock()
	defer hashMu.Unlock()
	for _, share := range shares {
		if err := c.VerifySignatureShare(share, message, commitments); err != nil {
			return nil, err
		}
	}
	return c.AggregateSignatures(message, shares, commitments, true)
}
