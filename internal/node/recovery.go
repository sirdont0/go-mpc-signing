package node

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/store"
	"github.com/bytemare/secret-sharing/keys"
)

func recoverPersistentState(journal *store.Journal, auditLog *audit.Logger, keyPath, passphrase string, partyID uint16) (*keys.KeyShare, string, error) {
	records := journal.Records()
	_, statErr := os.Lstat(keyPath)
	hasKeyShare := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, "", statErr
	}

	var keyShare *keys.KeyShare
	keyID := ""
	if hasKeyShare {
		var err error
		keyShare, err = store.LoadKeyShare(keyPath, passphrase, partyID)
		if err != nil {
			return nil, "", fmt.Errorf("load participant key share: %w", err)
		}
		keyID = keyIdentifier(keyShare.VerificationKey().Encode())
	}

	// Finish any abort whose audit append or journal terminal write was
	// interrupted. The operation-specific event key makes this retry idempotent.
	for _, record := range records {
		if record.Status != "aborting" {
			continue
		}
		if hasKeyShare && isDKGOperation(record) && record.KeyID != "" {
			zeroKeyShare(keyShare)
			return nil, "", errors.New("aborting DKG record conflicts with an existing key share")
		}
		if err := recordRecoveredAbort(journal, auditLog, record); err != nil {
			zeroKeyShare(keyShare)
			return nil, "", err
		}
	}

	// A signing share is withheld until its completion audit event is durable.
	// If the process stopped after BeginSign or after the audit append, finish
	// the same idempotent event before making the journal terminal. New signed
	// and aborted records are also checked on restart to repair an interrupted
	// terminal write; legacy records without signing metadata remain readable.
	for _, record := range records {
		switch record.Status {
		case "completing", "signed":
			if record.Status == "signed" && record.Purpose == "" {
				continue // legacy signed record; its original audit metadata is unavailable
			}
			if isDKGOperation(record) || record.KeyID == "" || record.Purpose == "" {
				zeroKeyShare(keyShare)
				return nil, "", errors.New("signing completion record is missing valid signing metadata")
			}
			if hasKeyShare && record.KeyID != keyID {
				zeroKeyShare(keyShare)
				return nil, "", errors.New("signing journal key identity does not match the encrypted key share")
			}
			if err := auditLog.RecordOnce(signCompletedEvent(record)); err != nil {
				zeroKeyShare(keyShare)
				return nil, "", fmt.Errorf("audit recovered signing completion %s: %w", record.OperationID, err)
			}
			if record.Status == "completing" {
				if err := journal.CompleteSign(record.SessionID); err != nil {
					zeroKeyShare(keyShare)
					return nil, "", fmt.Errorf("complete recovered signing journal %s: %w", record.OperationID, err)
				}
			}
		case "aborted":
			if record.Purpose == "" {
				continue // legacy abort record; its original audit metadata is unavailable
			}
			if isDKGOperation(record) || record.KeyID == "" {
				zeroKeyShare(keyShare)
				return nil, "", errors.New("signing abort record is missing valid signing metadata")
			}
			if hasKeyShare && record.KeyID != keyID {
				zeroKeyShare(keyShare)
				return nil, "", errors.New("aborted signing record key identity does not match the encrypted key share")
			}
			if err := auditLog.RecordOnce(signAbortedEvent(record)); err != nil {
				zeroKeyShare(keyShare)
				return nil, "", fmt.Errorf("audit recovered signing abort %s: %w", record.OperationID, err)
			}
		}
	}

	if hasKeyShare {
		var committed *store.OperationRecord
		for i := range records {
			record := &records[i]
			if !isDKGOperation(*record) {
				if record.Status == "finalizing" {
					zeroKeyShare(keyShare)
					return nil, "", errors.New("non-DKG operation cannot be in finalizing state")
				}
				if record.Status == "reserved" {
					if err := recordRecoveredAbort(journal, auditLog, *record); err != nil {
						zeroKeyShare(keyShare)
						return nil, "", err
					}
				}
				continue
			}
			switch record.Status {
			case "reserved", "finalizing", "completed":
				if committed != nil {
					zeroKeyShare(keyShare)
					return nil, "", errors.New("multiple non-aborted DKG records conflict with one key share")
				}
				committed = record
			case "aborting":
				// Already handled above.
			}
		}
		if committed == nil {
			zeroKeyShare(keyShare)
			return nil, "", errors.New("keystore exists without a matching DKG journal record")
		}

		record := *committed
		if record.Status == "reserved" {
			// Compatibility recovery for the previous write order, which could
			// crash after publishing the keystore but before marking the journal.
			if err := journal.BeginFinalize(record.SessionID, keyID, record.Transcript); err != nil {
				zeroKeyShare(keyShare)
				return nil, "", fmt.Errorf("recover legacy DKG finalization intent: %w", err)
			}
			record, _ = journal.Record(record.SessionID)
		}
		if record.Status != "finalizing" && record.Status != "completed" {
			zeroKeyShare(keyShare)
			return nil, "", errors.New("keystore does not match a recoverable DKG state")
		}
		if record.KeyID != "" && record.KeyID != keyID {
			zeroKeyShare(keyShare)
			return nil, "", errors.New("keystore key identity does not match DKG journal")
		}
		if record.KeyID == "" {
			if err := journal.SetKeyID(record.SessionID, keyID); err != nil {
				zeroKeyShare(keyShare)
				return nil, "", fmt.Errorf("bind recovered key identity: %w", err)
			}
		}
		if err := auditLog.RecordOnce(dkgCompletedEvent(record.SessionID, record.OperationID, keyID)); err != nil {
			zeroKeyShare(keyShare)
			return nil, "", fmt.Errorf("audit recovered DKG finalization: %w", err)
		}
		if record.Status == "finalizing" {
			if err := journal.CompleteFinalize(record.SessionID); err != nil {
				zeroKeyShare(keyShare)
				return nil, "", fmt.Errorf("complete recovered DKG journal: %w", err)
			}
		}
		return keyShare, keyID, nil
	}

	for _, record := range records {
		if record.Status == "completed" && isDKGOperation(record) {
			return nil, "", errors.New("DKG journal is completed but the encrypted key share is missing")
		}
		if record.Status == "reserved" || record.Status == "aborting" || (record.Status == "finalizing" && isDKGOperation(record)) {
			if err := recordRecoveredAbort(journal, auditLog, record); err != nil {
				return nil, "", err
			}
		}
		if record.Status == "finalizing" && !isDKGOperation(record) {
			return nil, "", errors.New("non-DKG operation cannot be in finalizing state")
		}
	}

	return nil, "", nil
}

func recordRecoveredAbort(journal *store.Journal, auditLog *audit.Logger, record store.OperationRecord) error {
	if record.Status == "reserved" || record.Status == "finalizing" {
		if err := journal.BeginAbort(record.SessionID); err != nil {
			return fmt.Errorf("mark interrupted operation for abort: %w", err)
		}
	}
	event := signAbortAuditEvent(record)
	if isDKGOperation(record) {
		// Use the same stable event identity and metadata for runtime and
		// recovered DKG aborts, so a crash after audit append cannot duplicate it.
		event = dkgAbortedEvent(record)
	}
	if err := auditLog.RecordOnce(event); err != nil {
		return fmt.Errorf("audit interrupted operation %s: %w", record.OperationID, err)
	}
	if err := journal.CompleteAbort(record.SessionID); err != nil {
		return fmt.Errorf("complete interrupted operation abort %s: %w", record.OperationID, err)
	}
	return nil
}

func isDKGOperation(record store.OperationRecord) bool {
	return record.OperationID == "dkg:"+record.SessionID && strings.HasPrefix(record.OperationID, "dkg:")
}

func dkgCompletedEvent(sessionID, operationID, keyID string) audit.Event {
	return audit.Event{
		Event: "dkg_completed", SessionID: sessionID, OperationID: operationID,
		KeyID: keyID, PartyIDs: []uint16{1, 2}, Result: "local_key_share_persisted",
	}
}

func dkgAbortedEvent(record store.OperationRecord) audit.Event {
	return audit.Event{
		Event: "dkg_aborted", SessionID: record.SessionID, OperationID: record.OperationID,
		PartyIDs: []uint16{1, 2}, Digest: record.Digest, Result: "aborted",
	}
}

func signCompletedEvent(record store.OperationRecord) audit.Event {
	return audit.Event{
		Event: "sign_completed", SessionID: record.SessionID, OperationID: record.OperationID,
		KeyID: record.KeyID, PartyIDs: []uint16{1, 2}, Purpose: record.Purpose,
		Digest: record.Digest, Result: "signature_share_created",
	}
}

func signAbortedEvent(record store.OperationRecord) audit.Event {
	return audit.Event{
		Event: "sign_aborted", SessionID: record.SessionID, OperationID: record.OperationID,
		KeyID: record.KeyID, PartyIDs: []uint16{1, 2}, Purpose: record.Purpose,
		Digest: record.Digest, Result: "aborted",
	}
}

func signAbortAuditEvent(record store.OperationRecord) audit.Event {
	if record.Purpose != "" {
		return signAbortedEvent(record)
	}
	return audit.Event{
		Event: "sign_recovered_abort", SessionID: record.SessionID,
		OperationID: record.OperationID, PartyIDs: []uint16{1, 2},
		Digest: record.Digest, Result: "aborted_after_process_restart",
	}
}

func zeroKeyShare(share *keys.KeyShare) {
	if share != nil {
		share.Clear()
	}
}
