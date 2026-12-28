package store

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type OperationRecord struct {
	SessionID   string    `json:"session_id"`
	OperationID string    `json:"operation_id"`
	Digest      string    `json:"digest"`
	KeyID       string    `json:"key_id,omitempty"`
	Purpose     string    `json:"purpose,omitempty"`
	Transcript  string    `json:"transcript,omitempty"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type journalFile struct {
	Version int                        `json:"version"`
	Records map[string]OperationRecord `json:"records"`
}

type Journal struct {
	mu      sync.Mutex
	path    string
	records map[string]OperationRecord
	faulted bool
}

func OpenJournal(path string) (*Journal, error) {
	j := &Journal{path: path, records: make(map[string]OperationRecord)}
	b, err := readPrivateFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, err
	}
	var file journalFile
	if err = json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("decode operation journal: %w", err)
	}
	if file.Version != 1 || file.Records == nil {
		return nil, errors.New("unsupported or malformed operation journal")
	}
	operations := make(map[string]bool, len(file.Records))
	for id, record := range file.Records {
		if id == "" || id != record.SessionID || record.OperationID == "" || record.Digest == "" || operations[record.OperationID] {
			return nil, errors.New("inconsistent operation journal")
		}
		switch record.Status {
		case "reserved", "finalizing", "aborting", "completing", "signed", "completed", "aborted":
		default:
			return nil, errors.New("invalid operation status in journal")
		}
		if record.KeyID != "" && !validDigest(record.KeyID) {
			return nil, errors.New("invalid key ID in operation journal")
		}
		if record.Purpose != "" && (record.KeyID == "" || len(record.Purpose) > 64 || strings.TrimSpace(record.Purpose) != record.Purpose || strings.ContainsAny(record.Purpose, "\x00\r\n")) {
			return nil, errors.New("invalid signing metadata in operation journal")
		}
		if record.Status == "completing" && (record.KeyID == "" || record.Purpose == "") {
			return nil, errors.New("signing completion intent is missing signing metadata")
		}
		if record.Transcript != "" && !validDigest(record.Transcript) {
			return nil, errors.New("invalid transcript in operation journal")
		}
		operations[record.OperationID] = true
	}
	j.records = file.Records
	return j, nil
}

func validDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// Reserve is durable and happens before a FROST nonce commitment is created.
// A crash can therefore burn an operation, but cannot make it replayable.
func (j *Journal) Reserve(sessionID, operationID, digest string) error {
	return j.ReserveWithContext(sessionID, operationID, digest, "", "")
}

// ReserveWithContext persists the public key identity and signing purpose with
// the operation reservation so startup recovery can reproduce the exact audit
// event after a crash between signing and the terminal journal transition.
func (j *Journal) ReserveWithContext(sessionID, operationID, digest, keyID, purpose string) error {
	if (keyID == "") != (purpose == "") || (keyID != "" && !validDigest(keyID)) || len(purpose) > 64 || strings.TrimSpace(purpose) != purpose || strings.ContainsAny(purpose, "\x00\r\n") {
		return errors.New("invalid operation signing context")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return errors.New("operation journal unavailable after persistence failure")
	}
	if sessionID == "" || operationID == "" || digest == "" {
		return errors.New("invalid operation record")
	}
	if _, exists := j.records[sessionID]; exists {
		return errors.New("session_id has already been used")
	}
	for _, record := range j.records {
		if record.OperationID == operationID {
			return errors.New("operation_id has already been used")
		}
	}
	now := time.Now().UTC()
	j.records[sessionID] = OperationRecord{
		SessionID: sessionID, OperationID: operationID, Digest: digest, KeyID: keyID, Purpose: purpose,
		Status: "reserved", CreatedAt: now, UpdatedAt: now,
	}
	if err := j.persist(); err != nil {
		j.faulted = true
		return err
	}
	return nil
}

// BeginSign durably records that the signature share has been produced but is
// not yet releasable. The audit event must be persisted before CompleteSign.
func (j *Journal) BeginSign(sessionID string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return errors.New("operation journal unavailable after persistence failure")
	}
	record, ok := j.records[sessionID]
	if !ok {
		return errors.New("unknown operation session")
	}
	if record.Status == "completing" {
		if record.KeyID != "" && record.Purpose != "" && !strings.HasPrefix(record.OperationID, "dkg:") {
			return nil
		}
		return errors.New("signing completion intent is missing valid signing metadata")
	}
	if record.Status != "reserved" || strings.HasPrefix(record.OperationID, "dkg:") || record.KeyID == "" || record.Purpose == "" {
		return errors.New("operation is not ready to enter signing completion")
	}
	record.Status = "completing"
	record.UpdatedAt = time.Now().UTC()
	j.records[sessionID] = record
	if err := j.persist(); err != nil {
		j.faulted = true
		return err
	}
	return nil
}

// CompleteSign makes a signing operation terminal only after its audit event
// has been durably appended. Repeating completion after restart is harmless.
func (j *Journal) CompleteSign(sessionID string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return errors.New("operation journal unavailable after persistence failure")
	}
	record, ok := j.records[sessionID]
	if !ok {
		return errors.New("unknown operation session")
	}
	if record.Status == "signed" && record.KeyID != "" && record.Purpose != "" && !strings.HasPrefix(record.OperationID, "dkg:") {
		return nil
	}
	if record.Status != "completing" || strings.HasPrefix(record.OperationID, "dkg:") || record.KeyID == "" || record.Purpose == "" {
		return errors.New("signing operation is not ready to complete")
	}
	record.Status = "signed"
	record.UpdatedAt = time.Now().UTC()
	j.records[sessionID] = record
	if err := j.persist(); err != nil {
		j.faulted = true
		return err
	}
	return nil
}

func (j *Journal) SetStatus(sessionID, status string) error {
	if status != "signed" && status != "completed" && status != "aborted" {
		return errors.New("invalid terminal operation status")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return errors.New("operation journal unavailable after persistence failure")
	}
	record, ok := j.records[sessionID]
	if !ok {
		return errors.New("unknown operation session")
	}
	if record.Status != "reserved" {
		return fmt.Errorf("operation is already terminal: %s", record.Status)
	}
	record.Status = status
	record.UpdatedAt = time.Now().UTC()
	j.records[sessionID] = record
	if err := j.persist(); err != nil {
		j.faulted = true
		return err
	}
	return nil
}

// BeginFinalize durably records the key identity and public DKG transcript
// before the encrypted key share is published. A restart can then distinguish
// an interrupted commit from an abandoned DKG session.
func (j *Journal) BeginFinalize(sessionID, keyID, transcript string) error {
	if !validDigest(keyID) || (transcript != "" && !validDigest(transcript)) {
		return errors.New("invalid DKG finalization metadata")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return errors.New("operation journal unavailable after persistence failure")
	}
	record, ok := j.records[sessionID]
	if !ok {
		return errors.New("unknown operation session")
	}
	if record.Status == "finalizing" {
		if record.KeyID == keyID && record.Transcript == transcript {
			return nil
		}
		return errors.New("DKG finalization metadata does not match pending commit")
	}
	if record.Status != "reserved" || record.OperationID != "dkg:"+sessionID {
		return fmt.Errorf("operation cannot enter DKG finalization from status %q", record.Status)
	}
	record.Status = "finalizing"
	record.KeyID = keyID
	record.Transcript = transcript
	record.UpdatedAt = time.Now().UTC()
	j.records[sessionID] = record
	if err := j.persist(); err != nil {
		j.faulted = true
		return err
	}
	return nil
}

func (j *Journal) CompleteFinalize(sessionID string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return errors.New("operation journal unavailable after persistence failure")
	}
	record, ok := j.records[sessionID]
	if !ok {
		return errors.New("unknown operation session")
	}
	if record.Status == "completed" && strings.HasPrefix(record.OperationID, "dkg:") {
		return nil
	}
	if record.Status != "finalizing" || !strings.HasPrefix(record.OperationID, "dkg:") || record.KeyID == "" {
		return errors.New("DKG operation is not ready to complete")
	}
	record.Status = "completed"
	record.UpdatedAt = time.Now().UTC()
	j.records[sessionID] = record
	if err := j.persist(); err != nil {
		j.faulted = true
		return err
	}
	return nil
}

// SetKeyID upgrades a legacy completed DKG record that predates persisted
// finalization metadata. It never replaces an already bound key identity.
func (j *Journal) SetKeyID(sessionID, keyID string) error {
	if !validDigest(keyID) {
		return errors.New("invalid DKG key ID")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return errors.New("operation journal unavailable after persistence failure")
	}
	record, ok := j.records[sessionID]
	if !ok || !strings.HasPrefix(record.OperationID, "dkg:") {
		return errors.New("unknown DKG operation session")
	}
	if record.KeyID == keyID {
		return nil
	}
	if record.KeyID != "" || record.Status != "completed" {
		return errors.New("DKG key identity conflicts with journal")
	}
	record.KeyID = keyID
	record.UpdatedAt = time.Now().UTC()
	j.records[sessionID] = record
	if err := j.persist(); err != nil {
		j.faulted = true
		return err
	}
	return nil
}

// BeginAbort and CompleteAbort make the audit event part of the durable
// recovery protocol: a crash after the state transition leaves an aborting
// record that startup can safely audit and finish.
func (j *Journal) BeginAbort(sessionID string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return errors.New("operation journal unavailable after persistence failure")
	}
	record, ok := j.records[sessionID]
	if !ok {
		return errors.New("unknown operation session")
	}
	if record.Status == "aborting" || record.Status == "aborted" {
		return nil
	}
	if record.Status != "reserved" && record.Status != "finalizing" {
		return fmt.Errorf("operation cannot enter abort from status %q", record.Status)
	}
	record.Status = "aborting"
	record.UpdatedAt = time.Now().UTC()
	j.records[sessionID] = record
	if err := j.persist(); err != nil {
		j.faulted = true
		return err
	}
	return nil
}

func (j *Journal) CompleteAbort(sessionID string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return errors.New("operation journal unavailable after persistence failure")
	}
	record, ok := j.records[sessionID]
	if !ok {
		return errors.New("unknown operation session")
	}
	if record.Status == "aborted" {
		return nil
	}
	if record.Status != "aborting" {
		return errors.New("operation is not pending abort")
	}
	record.Status = "aborted"
	record.UpdatedAt = time.Now().UTC()
	j.records[sessionID] = record
	if err := j.persist(); err != nil {
		j.faulted = true
		return err
	}
	return nil
}

func (j *Journal) Record(sessionID string) (OperationRecord, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	record, ok := j.records[sessionID]
	return record, ok
}

func (j *Journal) Records() []OperationRecord {
	j.mu.Lock()
	defer j.mu.Unlock()
	records := make([]OperationRecord, 0, len(j.records))
	for _, record := range j.records {
		records = append(records, record)
	}
	sort.Slice(records, func(i, k int) bool { return records[i].SessionID < records[k].SessionID })
	return records
}

// AbortOutstanding terminalizes operations that were reserved before a
// process restart. FROST nonce state is intentionally volatile and is never
// reconstructed after restart.
func (j *Journal) AbortOutstanding() ([]OperationRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.faulted {
		return nil, errors.New("operation journal unavailable after persistence failure")
	}
	var aborted []OperationRecord
	now := time.Now().UTC()
	for id, record := range j.records {
		if record.Status == "reserved" {
			record.Status = "aborted"
			record.UpdatedAt = now
			j.records[id] = record
			aborted = append(aborted, record)
		}
	}
	if len(aborted) == 0 {
		return nil, nil
	}
	if err := j.persist(); err != nil {
		j.faulted = true
		return nil, err
	}
	return aborted, nil
}

func (j *Journal) persist() error {
	return writeJSONAtomic(j.path, journalFile{Version: 1, Records: j.records}, 0o600)
}
