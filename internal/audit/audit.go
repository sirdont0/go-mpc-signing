package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Event intentionally has no fields for messages, signatures, shares, nonces,
// private keys, or protocol payloads.
type Event struct {
	Time        time.Time `json:"time"`
	Event       string    `json:"event"`
	SessionID   string    `json:"session_id,omitempty"`
	OperationID string    `json:"operation_id,omitempty"`
	KeyID       string    `json:"key_id,omitempty"`
	PartyIDs    []uint16  `json:"party_ids"`
	Purpose     string    `json:"purpose,omitempty"`
	Digest      string    `json:"digest,omitempty"`
	Result      string    `json:"result"`
}

const maxRecordBytes = 1 << 20
const chainDomain = "standalone-mpc-audit-chain-v1\x00"

type entry struct {
	Event
	Sequence uint64 `json:"sequence"`
	Previous string `json:"previous_hash"`
	Hash     string `json:"hash"`
}

// Checkpoint is public metadata that can be retained by an independent audit
// sink. A local, unanchored hash chain alone cannot prove absence of truncation
// or a full rewrite by the owner of the filesystem.
type Checkpoint struct {
	Sequence uint64 `json:"sequence"`
	Hash     string `json:"hash"`
}

type Logger struct {
	mu             sync.Mutex
	path           string
	head           Checkpoint
	size           int64
	faulted        bool
	anchor         CheckpointAnchor
	recordedEvents map[string]string
}

func validEvent(event Event) bool {
	return event.Event != "" && event.Result != "" && len(event.PartyIDs) == 2 && event.PartyIDs[0] != event.PartyIDs[1]
}

func hashEntry(e entry) (string, error) {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(chainDomain))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// openFile validates the actual inode and rejects final-component symlinks,
// nonregular files and overly broad permissions. The parent must be private.
func openFile(path string, flags int) (*os.File, error) {
	fd, err := unix.Open(path, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open audit log", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close() // cleanup on rejected descriptor; no data was written
		return nil, err
	}
	mode := info.Mode()
	if !mode.IsRegular() || mode.Perm()&^0o600 != 0 || mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		_ = f.Close() // cleanup on rejected descriptor; no data was written
		return nil, errors.New("audit log must be a regular file with permissions no broader than 0600")
	}
	return f, nil
}

func verifyReader(r io.Reader) (Checkpoint, int64, error) {
	head, size, _, err := verifyReaderEvents(r)
	return head, size, err
}

func verifyReaderEvents(r io.Reader) (Checkpoint, int64, map[string]string, error) {
	var head Checkpoint
	var size int64
	recordedEvents := make(map[string]string)
	reader := bufio.NewReaderSize(r, maxRecordBytes)
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			return head, size, recordedEvents, nil
		}
		if err != nil {
			return Checkpoint{}, 0, nil, errors.New("audit log has a truncated or oversized record")
		}
		var e entry
		if err = json.Unmarshal(line, &e); err != nil {
			return Checkpoint{}, 0, nil, errors.New("invalid audit record")
		}
		if !validEvent(e.Event) || e.Time.IsZero() || e.Sequence != head.Sequence+1 || e.Previous != head.Hash || e.Hash == "" {
			return Checkpoint{}, 0, nil, errors.New("audit chain continuity failed (legacy unchained logs require explicit migration)")
		}
		hash, err := hashEntry(e)
		if err != nil || hash != e.Hash {
			return Checkpoint{}, 0, nil, errors.New("audit record hash mismatch")
		}
		encoded, err := json.Marshal(e)
		if err != nil || !bytes.Equal(append(encoded, '\n'), line) {
			return Checkpoint{}, 0, nil, errors.New("noncanonical audit record")
		}
		if e.OperationID != "" {
			key, fingerprint, identityErr := eventIdentity(e.Event)
			if identityErr != nil {
				return Checkpoint{}, 0, nil, identityErr
			}
			// Record is append-only: a lifecycle may legitimately emit multiple
			// events with the same event name and operation ID but different
			// results. Keep the latest fingerprint for RecordOnce retry checks.
			recordedEvents[key] = fingerprint
		}
		head = Checkpoint{Sequence: e.Sequence, Hash: e.Hash}
		size += int64(len(line))
	}
}

// Verify validates every record, returning the final checkpoint. Retain the
// checkpoint independently if truncation detection is a requirement.
func Verify(path string) (Checkpoint, error) {
	f, err := openFile(path, unix.O_RDONLY)
	if err != nil {
		return Checkpoint{}, err
	}
	defer f.Close()
	if err = unix.Flock(int(f.Fd()), unix.LOCK_SH); err != nil {
		return Checkpoint{}, fmt.Errorf("lock audit log for verification: %w", err)
	}
	head, _, err := verifyReader(f)
	return head, err
}

func Open(path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	l := &Logger{path: path, recordedEvents: make(map[string]string)}
	f, err := openFile(path, unix.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err = unix.Flock(int(f.Fd()), unix.LOCK_SH); err != nil {
		return nil, fmt.Errorf("lock audit log for opening: %w", err)
	}
	l.head, l.size, l.recordedEvents, err = verifyReaderEvents(f)
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Logger) Record(event Event) error {
	return l.record(event, false)
}

// RecordOnce durably appends an operation event at most once. The event name
// and operation ID form its idempotency key; retries must carry identical
// metadata. This closes the crash window between audit persistence and the
// journal's terminal state transition.
func (l *Logger) RecordOnce(event Event) error {
	if event.OperationID == "" {
		return errors.New("idempotent audit event requires an operation ID")
	}
	return l.record(event, true)
}

func (l *Logger) record(event Event, once bool) error {
	if !validEvent(event) {
		return errors.New("invalid audit event")
	}
	key, fingerprint, err := eventIdentity(event)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.faulted {
		return errors.New("audit unavailable after write failure")
	}
	if event.OperationID != "" {
		if previous, exists := l.recordedEvents[key]; exists {
			if once && previous == fingerprint {
				return nil
			}
			if once && previous != fingerprint {
				return errors.New("audit idempotency key reused with different metadata")
			}
		}
	}
	event.Time = time.Now().UTC()
	e := entry{Event: event, Sequence: l.head.Sequence + 1, Previous: l.head.Hash}
	e.Hash, err = hashEntry(e)
	if err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if len(b) > maxRecordBytes {
		return errors.New("audit record exceeds size limit")
	}
	err = l.append(b)
	if err != nil {
		// Any partial write or ambiguous sync poisons this logger. Do not append
		// another record using an uncertain chain head.
		l.faulted = true
		return err
	}
	next := Checkpoint{Sequence: e.Sequence, Hash: e.Hash}
	if l.anchor != nil {
		if err = l.anchor.Advance(l.head, next); err != nil {
			// The local record is already durable, but its external checkpoint is
			// ambiguous. Poison this logger and require reconciliation on reopen.
			l.faulted = true
			return fmt.Errorf("advance external audit checkpoint: %w", err)
		}
	}
	l.head = next
	l.size += int64(len(b))
	if event.OperationID != "" {
		l.recordedEvents[key] = fingerprint
	}
	return nil
}

func eventIdentity(event Event) (string, string, error) {
	if event.OperationID == "" {
		return "", "", nil
	}
	event.Time = time.Time{}
	encoded, err := json.Marshal(event)
	if err != nil {
		return "", "", err
	}
	fingerprint := sha256.Sum256(encoded)
	return event.Event + "\x00" + event.OperationID, hex.EncodeToString(fingerprint[:]), nil
}

func (l *Logger) append(b []byte) error {
	f, err := openFile(l.path, unix.O_CREAT|unix.O_APPEND|unix.O_WRONLY)
	if err != nil {
		return err
	}
	// Multiple Logger instances (or cooperating processes) must not both
	// validate the same stale size and append conflicting sequence numbers.
	// The lock is released by Close on every path, including write failures.
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		_ = f.Close()
		return fmt.Errorf("lock audit log for append: %w", err)
	}
	info, err := f.Stat()
	if err == nil && info.Size() != l.size {
		err = errors.New("audit log size changed outside logger")
	}
	if err == nil {
		var n int
		n, err = f.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if l.size == 0 {
		dir, err := os.Open(filepath.Dir(l.path))
		if err != nil {
			return err
		}
		syncErr := dir.Sync()
		closeErr := dir.Close()
		if syncErr != nil {
			return fmt.Errorf("sync audit directory: %w", syncErr)
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
