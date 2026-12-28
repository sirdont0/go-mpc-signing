package audit

import (
	"encoding/hex"
	"errors"
	"fmt"
)

// CheckpointAnchor is an independent monotonic store for the audit chain head.
// Implementations must persist state outside the participant's failure domain,
// compare-and-advance atomically, reject rollback/forks, and make retrying the
// same expected->next transition idempotent. Network implementations must use
// authenticated transport and bounded I/O.
type CheckpointAnchor interface {
	Current() (Checkpoint, error)
	Advance(expected, next Checkpoint) error
}

// OpenAnchored opens and verifies the local chain, then requires its head to
// match the independently retained checkpoint. A missing, stale, or advanced
// anchor is a hard failure rather than an invitation to reset either side.
func OpenAnchored(path string, anchor CheckpointAnchor) (*Logger, error) {
	if anchor == nil {
		return nil, errors.New("external audit checkpoint anchor is required")
	}
	logger, err := Open(path)
	if err != nil {
		return nil, err
	}
	remote, err := anchor.Current()
	if err != nil {
		return nil, fmt.Errorf("read external audit checkpoint: %w", err)
	}
	if !validCheckpoint(remote) || remote != logger.head {
		return nil, fmt.Errorf("local audit head does not match external checkpoint: local=%+v external=%+v", logger.head, remote)
	}
	logger.anchor = anchor
	return logger, nil
}

func validCheckpoint(checkpoint Checkpoint) bool {
	if checkpoint.Sequence == 0 {
		return checkpoint.Hash == ""
	}
	if len(checkpoint.Hash) != 64 {
		return false
	}
	_, err := hex.DecodeString(checkpoint.Hash)
	return err == nil
}

// OpenLocalOnly makes the absence of an external anchor explicit at call
// sites that intentionally run a local demo. It does not provide rollback
// protection and must not be used when the deployment requires anchoring.
func OpenLocalOnly(path string) (*Logger, error) {
	return Open(path)
}
