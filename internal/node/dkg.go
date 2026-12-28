package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/protocol"
	"example.com/standalone-mpc/internal/store"
	"github.com/bytemare/dkg"
	"github.com/bytemare/ecc"
	"github.com/bytemare/secret-sharing/keys"
)

type dkgStartRequest struct {
	SessionID string `json:"session_id"`
}

type dkgContinueRequest struct {
	SessionID string   `json:"session_id"`
	Round1    []string `json:"round1_messages"`
}

type dkgFinalizeRequest struct {
	SessionID string   `json:"session_id"`
	Round1    []string `json:"round1_messages"`
}

type dkgAbortRequest struct {
	SessionID string `json:"session_id"`
}

type peerRound2Request struct {
	SessionID  string `json:"session_id"`
	Sender     uint16 `json:"sender_id"`
	Recipient  uint16 `json:"recipient_id"`
	Payload    []byte `json:"payload"`
	Transcript string `json:"transcript"`
}

// UnmarshalJSON keeps the secret payload in byte slices. The raw base64 field
// is explicitly wiped after decoding instead of being retained as a string.
func (req *peerRound2Request) UnmarshalJSON(data []byte) error {
	if req == nil {
		return errors.New("nil peer round-2 request")
	}
	storeWipe(req.Payload)
	*req = peerRound2Request{}

	decoder := json.NewDecoder(bytes.NewReader(data))
	opening, err := decoder.Token()
	if err != nil {
		return err
	}
	if delimiter, ok := opening.(json.Delim); !ok || delimiter != '{' {
		return errors.New("peer round-2 request must be a JSON object")
	}

	var decoded peerRound2Request
	transferred := false
	defer func() {
		if !transferred {
			storeWipe(decoded.Payload)
		}
	}()

	seen := make(map[string]struct{}, 5)
	for decoder.More() {
		token, tokenErr := decoder.Token()
		if tokenErr != nil {
			return tokenErr
		}
		name, ok := token.(string)
		if !ok {
			return errors.New("peer round-2 field name must be a string")
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("duplicate peer round-2 field %q", name)
		}
		seen[name] = struct{}{}

		var raw json.RawMessage
		if err = decoder.Decode(&raw); err != nil {
			return err
		}
		switch name {
		case "session_id":
			err = json.Unmarshal(raw, &decoded.SessionID)
		case "sender_id":
			err = json.Unmarshal(raw, &decoded.Sender)
		case "recipient_id":
			err = json.Unmarshal(raw, &decoded.Recipient)
		case "payload":
			err = json.Unmarshal(raw, &decoded.Payload)
		case "transcript":
			err = json.Unmarshal(raw, &decoded.Transcript)
		default:
			storeWipe(raw)
			return fmt.Errorf("unknown peer round-2 field %q", name)
		}
		storeWipe(raw)
		if err != nil {
			return fmt.Errorf("invalid peer round-2 field %q: %w", name, err)
		}
	}
	closing, err := decoder.Token()
	if err != nil {
		return err
	}
	if delimiter, ok := closing.(json.Delim); !ok || delimiter != '}' {
		return errors.New("peer round-2 request object was not closed")
	}
	if len(seen) != 5 {
		return errors.New("peer round-2 request must contain exactly five fields")
	}
	var trailing json.RawMessage
	if err = decoder.Decode(&trailing); err != io.EOF {
		storeWipe(trailing)
		if err == nil {
			return errors.New("trailing data after peer round-2 request")
		}
		return err
	}

	*req = decoded
	transferred = true
	return nil
}

func marshalPeerRound2Request(req peerRound2Request) ([]byte, error) {
	if !protocol.ValidIdentifier(req.SessionID) || req.Sender == 0 || req.Recipient == 0 || req.Sender == req.Recipient || len(req.Payload) == 0 || len(req.Transcript) != sha256.Size*2 {
		return nil, errors.New("invalid peer round-2 request")
	}
	if _, err := hex.DecodeString(req.Transcript); err != nil {
		return nil, errors.New("invalid peer round-2 transcript")
	}
	sessionID, err := json.Marshal(req.SessionID)
	if err != nil {
		return nil, err
	}
	transcript, err := json.Marshal(req.Transcript)
	if err != nil {
		return nil, err
	}
	encodedPayloadLen := base64.StdEncoding.EncodedLen(len(req.Payload))
	if encodedPayloadLen > maxRequestBytes-512 {
		return nil, errors.New("peer round-2 payload is too large")
	}
	body := make([]byte, 0, len(sessionID)+len(transcript)+encodedPayloadLen+96)
	body = append(body, `{"session_id":`...)
	body = append(body, sessionID...)
	body = append(body, `,"sender_id":`...)
	body = strconv.AppendUint(body, uint64(req.Sender), 10)
	body = append(body, `,"recipient_id":`...)
	body = strconv.AppendUint(body, uint64(req.Recipient), 10)
	body = append(body, `,"payload":"`...)
	body = base64.StdEncoding.AppendEncode(body, req.Payload)
	body = append(body, `","transcript":`...)
	body = append(body, transcript...)
	body = append(body, '}')
	return body, nil
}

func decodePeerRound2JSON(w http.ResponseWriter, r *http.Request, dst *peerRound2Request) error {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return errors.New("wrong HTTP method")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	body, err := io.ReadAll(r.Body)
	defer storeWipe(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return err
	}
	if err = json.Unmarshal(body, dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return err
	}
	return nil
}

func (n *Node) handleDKGStart(w http.ResponseWriter, r *http.Request) {
	var req dkgStartRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return
	}
	if !protocol.ValidIdentifier(req.SessionID) {
		writeError(w, http.StatusBadRequest, "invalid session_id")
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.dkgCommitPending {
		writeError(w, http.StatusServiceUnavailable, "a previous DKG commit requires process recovery")
		return
	}
	if n.keyShare != nil {
		writeError(w, http.StatusConflict, "participant already has an active key share")
		return
	}
	if _, exists := n.dkgSessions[req.SessionID]; exists {
		writeError(w, http.StatusConflict, "session_id has already been used")
		return
	}
	if len(n.dkgSessions) >= maxDKGSessions {
		writeError(w, http.StatusConflict, "another DKG session is already active")
		return
	}
	operationID := "dkg:" + req.SessionID
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("standalone-mpc-dkg-v1\x00"+req.SessionID)))
	if err := n.journal.Reserve(req.SessionID, operationID, digest); err != nil {
		writeError(w, http.StatusConflict, "DKG session has already been used")
		return
	}
	if err := n.audit.Record(audit.Event{
		Event: "dkg_started", SessionID: req.SessionID, OperationID: operationID,
		PartyIDs: []uint16{1, 2}, Digest: digest, Result: "reserved",
	}); err != nil {
		n.abortDKGSessionLocked(req.SessionID)
		writeError(w, http.StatusInternalServerError, "audit write failed; DKG was aborted")
		return
	}
	proofContext := dkgProofContext(req.SessionID)
	participant, err := dkg.Edwards25519Sha512.NewParticipantWithContext(n.cfg.ID, 2, 2, proofContext)
	if err != nil {
		n.abortDKGSessionLocked(req.SessionID)
		logDKGError(n.cfg.ID, req.SessionID, "participant_init", err)
		writeError(w, http.StatusInternalServerError, "could not initialize DKG")
		return
	}
	round1, err := participant.Start()
	if err != nil {
		participant.Clear()
		n.abortDKGSessionLocked(req.SessionID)
		logDKGError(n.cfg.ID, req.SessionID, "round1", err)
		writeError(w, http.StatusInternalServerError, "could not start DKG")
		return
	}
	encoded := round1.Encode()
	if len(encoded) == 0 {
		participant.Clear()
		n.abortDKGSessionLocked(req.SessionID)
		writeError(w, http.StatusInternalServerError, "could not encode DKG round 1")
		return
	}
	session := &dkgSession{participant: participant, phase: "started", localRound1: append([]byte(nil), encoded...)}
	session.timer = time.AfterFunc(2*time.Minute, func() {
		n.abortDKGSession(req.SessionID)
	})
	n.dkgSessions[req.SessionID] = session
	writeJSON(w, http.StatusOK, map[string]string{"round1": encodeB64(encoded)})
}

func (n *Node) handleDKGContinue(w http.ResponseWriter, r *http.Request) {
	var req dkgContinueRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return
	}
	round1, err := decodeRound1Set(req.Round1)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid DKG round 1 set")
		return
	}
	n.mu.Lock()
	session := n.dkgSessions[req.SessionID]
	if session == nil || session.phase != "started" || session.participant == nil {
		n.mu.Unlock()
		writeError(w, http.StatusConflict, "DKG session is not in round 1 state")
		return
	}
	if !bytes.Equal(session.localRound1, round1[n.cfg.ID-1].Encode()) {
		n.abortDKGSessionLocked(req.SessionID)
		n.mu.Unlock()
		writeError(w, http.StatusConflict, "DKG local round 1 commitment changed")
		return
	}
	outgoing, err := session.participant.Continue(round1)
	if err != nil {
		n.abortDKGSessionLocked(req.SessionID)
		n.mu.Unlock()
		logDKGError(n.cfg.ID, req.SessionID, "round2", err)
		writeError(w, http.StatusBadRequest, "DKG round 1 verification failed")
		return
	}
	secretPackage := outgoing[n.cfg.PeerID]
	if secretPackage == nil {
		n.abortDKGSessionLocked(req.SessionID)
		n.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "DKG did not produce the peer package")
		return
	}
	session.round1 = round1
	session.transcript = dkgTranscript(req.SessionID, round1)
	session.round2Out = secretPackage
	session.phase = "continued"
	n.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"status": "round2_prepared_locally"})
}

// handleDKGSendRound2 is a separate phase so both peers can first validate
// the complete public round-1 transcript before either sends secret material.
func (n *Node) handleDKGSendRound2(w http.ResponseWriter, r *http.Request) {
	var req dkgAbortRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return
	}
	n.mu.Lock()
	session := n.dkgSessions[req.SessionID]
	if session == nil || session.phase != "continued" || session.round2Out == nil || session.round2Sending {
		n.mu.Unlock()
		writeError(w, http.StatusConflict, "DKG round 2 package is not available")
		return
	}
	session.round2Sending = true
	sendCtx, cancel := context.WithCancel(r.Context())
	session.round2Cancel = cancel
	// The session owns round2Out and abort may zero it at any time. Take an
	// independent scalar snapshot while holding n.mu; never serialize a scalar
	// that the timeout/abort path can concurrently mutate.
	secretPackage := cloneRound2Data(session.round2Out)
	transcript := session.transcript
	n.mu.Unlock()
	defer func() {
		cancel()
		if secretPackage != nil && secretPackage.SecretShare != nil {
			secretPackage.SecretShare.Zero()
		}
	}()
	encoded := secretPackage.Encode()
	if len(encoded) == 0 {
		n.abortDKGSession(req.SessionID)
		writeError(w, http.StatusInternalServerError, "could not encode DKG peer package")
		return
	}
	err := n.sendRound2(sendCtx, req.SessionID, secretPackage.SenderIdentifier, secretPackage.RecipientIdentifier, transcript, encoded)
	storeWipe(encoded)
	n.mu.Lock()
	current := n.dkgSessions[req.SessionID]
	stillActive := current == session
	if stillActive {
		current.round2Cancel = nil
		if current.round2Out != nil && current.round2Out.SecretShare != nil {
			current.round2Out.SecretShare.Zero()
		}
		current.round2Out = nil
		current.round2Sending = false
	}
	n.mu.Unlock()
	if !stillActive {
		writeError(w, http.StatusConflict, "DKG session was aborted during round 2 delivery")
		return
	}
	if err != nil {
		n.abortDKGSession(req.SessionID)
		logDKGError(n.cfg.ID, req.SessionID, "peer_delivery", err)
		writeError(w, http.StatusBadGateway, "confidential DKG peer delivery failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "round2_sent_directly_to_peer"})
}

func cloneRound2Data(source *dkg.Round2Data) *dkg.Round2Data {
	if source == nil {
		return nil
	}
	clone := *source
	if source.SecretShare != nil {
		clone.SecretShare = source.SecretShare.Copy()
	}
	return &clone
}

func (n *Node) sendRound2(ctx context.Context, sessionID string, sender, recipient uint16, transcript string, payload []byte) error {
	body, err := marshalPeerRound2Request(peerRound2Request{
		SessionID: sessionID, Sender: sender, Recipient: recipient, Payload: payload, Transcript: transcript,
	})
	if err != nil {
		return err
	}
	defer storeWipe(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.peerEndpoint("/internal/v1/dkg/round2"), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := n.peerClient.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("peer returned HTTP %d", response.StatusCode)
	}
	return nil
}

func (n *Node) handlePeerRound2(w http.ResponseWriter, r *http.Request) {
	var req peerRound2Request
	defer func() { storeWipe(req.Payload) }()
	if err := decodePeerRound2JSON(w, r, &req); err != nil {
		return
	}
	if !protocol.ValidIdentifier(req.SessionID) || req.Sender != n.cfg.PeerID || req.Recipient != n.cfg.ID {
		writeError(w, http.StatusBadRequest, "invalid DKG peer envelope")
		return
	}
	package2 := new(dkg.Round2Data)
	if err := package2.Decode(req.Payload); err != nil || package2.Group != ecc.Edwards25519Sha512 || package2.SenderIdentifier != req.Sender || package2.RecipientIdentifier != req.Recipient {
		if package2.SecretShare != nil {
			package2.SecretShare.Zero()
		}
		writeError(w, http.StatusBadRequest, "invalid DKG peer package")
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	session := n.dkgSessions[req.SessionID]
	if session == nil || session.phase != "continued" || session.round2In != nil {
		package2.SecretShare.Zero()
		writeError(w, http.StatusConflict, "DKG session is not expecting a peer package")
		return
	}
	if session.transcript == "" || req.Transcript != session.transcript {
		package2.SecretShare.Zero()
		n.abortDKGSessionLocked(req.SessionID)
		writeError(w, http.StatusConflict, "DKG peer transcript mismatch")
		return
	}
	session.round2In = package2
	writeJSON(w, http.StatusOK, map[string]string{"status": "accepted"})
}

func (n *Node) handleDKGFinalize(w http.ResponseWriter, r *http.Request) {
	var req dkgFinalizeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return
	}
	if !protocol.ValidIdentifier(req.SessionID) {
		writeError(w, http.StatusBadRequest, "invalid session_id")
		return
	}
	round1, err := decodeRound1Set(req.Round1)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid DKG round 1 set")
		return
	}
	n.mu.Lock()
	session := n.dkgSessions[req.SessionID]
	transcript := dkgTranscript(req.SessionID, round1)
	if session == nil {
		record, exists := n.journal.Record(req.SessionID)
		if n.dkgCommitPending || (exists && record.Status == "finalizing") {
			n.mu.Unlock()
			writeError(w, http.StatusServiceUnavailable, "DKG commit is pending process recovery")
			return
		}
		if exists && record.OperationID == "dkg:"+req.SessionID && record.Status == "completed" &&
			record.Transcript != "" && record.Transcript == transcript && n.keyShare != nil && n.keyID == record.KeyID {
			response := map[string]string{
				"key_id":           n.keyID,
				"verification_key": encodeB64(n.keyShare.VerificationKey().Encode()),
				"public_share":     encodeB64(n.keyShare.PublicKeyShare().Encode()),
			}
			n.mu.Unlock()
			writeJSON(w, http.StatusOK, response)
			return
		}
		n.mu.Unlock()
		writeError(w, http.StatusConflict, "DKG session is not ready to finalize")
		return
	}
	if session == nil || session.phase != "continued" || session.participant == nil || session.round2In == nil || session.round2Sending {
		n.mu.Unlock()
		writeError(w, http.StatusConflict, "DKG session is not ready to finalize")
		return
	}
	if !sameRound1(session.round1, round1) {
		n.abortDKGSessionLocked(req.SessionID)
		n.mu.Unlock()
		writeError(w, http.StatusBadRequest, "DKG transcript substitution rejected")
		return
	}
	keyShare, err := session.participant.Finalize(round1, []*dkg.Round2Data{session.round2In})
	if session.round2In.SecretShare != nil {
		session.round2In.SecretShare.Zero()
	}
	if err != nil {
		n.abortDKGSessionLocked(req.SessionID)
		n.mu.Unlock()
		logDKGError(n.cfg.ID, req.SessionID, "finalize", err)
		writeError(w, http.StatusBadRequest, "DKG finalization failed")
		return
	}
	if err = n.commitDKGKeyShare(req.SessionID, transcript, keyShare); err != nil {
		n.clearDKGSessionLocked(req.SessionID)
		n.mu.Unlock()
		logDKGError(n.cfg.ID, req.SessionID, "commit", err)
		writeError(w, http.StatusInternalServerError, "DKG commit is incomplete; key use is blocked until recovery")
		return
	}
	n.clearDKGSessionLocked(req.SessionID)
	response := map[string]string{
		"key_id":           n.keyID,
		"verification_key": encodeB64(keyShare.VerificationKey().Encode()),
		"public_share":     encodeB64(keyShare.PublicKeyShare().Encode()),
	}
	n.mu.Unlock()
	writeJSON(w, http.StatusOK, response)
}

func (n *Node) commitDKGKeyShare(sessionID, transcript string, keyShare *keys.KeyShare) error {
	if keyShare == nil || keyShare.Identifier() != n.cfg.ID {
		n.dkgCommitPending = true
		zeroKeyShare(keyShare)
		return errors.New("finalized key share does not belong to this participant")
	}
	keyID := keyIdentifier(keyShare.VerificationKey().Encode())
	if err := n.journal.BeginFinalize(sessionID, keyID, transcript); err != nil {
		n.dkgCommitPending = true
		zeroKeyShare(keyShare)
		return fmt.Errorf("persist DKG finalization intent: %w", err)
	}
	if err := store.SaveKeyShare(filepath.Join(n.cfg.DataDir, keyFileName), n.cfg.Passphrase, n.cfg.ID, keyShare); err != nil {
		n.dkgCommitPending = true
		zeroKeyShare(keyShare)
		return fmt.Errorf("persist encrypted key share: %w", err)
	}
	if err := n.audit.RecordOnce(dkgCompletedEvent(sessionID, "dkg:"+sessionID, keyID)); err != nil {
		n.dkgCommitPending = true
		zeroKeyShare(keyShare)
		return fmt.Errorf("persist DKG completion audit event: %w", err)
	}
	if err := n.journal.CompleteFinalize(sessionID); err != nil {
		n.dkgCommitPending = true
		zeroKeyShare(keyShare)
		return fmt.Errorf("commit DKG journal state: %w", err)
	}
	n.keyShare = keyShare
	n.keyID = keyID
	return nil
}

func (n *Node) handleDKGAbort(w http.ResponseWriter, r *http.Request) {
	var req dkgAbortRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return
	}
	if !protocol.ValidIdentifier(req.SessionID) {
		writeError(w, http.StatusBadRequest, "invalid session_id")
		return
	}
	if err := n.abortDKGSession(req.SessionID); err != nil {
		writeError(w, http.StatusInternalServerError, "DKG abort audit commit is incomplete; operation remains blocked for recovery")
		return
	}
	if record, ok := n.journal.Record(req.SessionID); ok && record.Status == "aborted" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "aborted"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "already_terminal_or_unknown"})
}

func (n *Node) abortDKGSession(sessionID string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.abortDKGSessionLocked(sessionID)
}

func (n *Node) abortDKGSessionLocked(sessionID string) error {
	n.clearDKGSessionLocked(sessionID)
	record, ok := n.journal.Record(sessionID)
	if !ok || !isDKGOperation(record) {
		return nil
	}
	switch record.Status {
	case "reserved":
		if err := n.journal.BeginAbort(sessionID); err != nil {
			logDKGError(n.cfg.ID, sessionID, "journal_abort", err)
			return err
		}
	case "aborting":
	case "aborted":
		if err := n.audit.RecordOnce(dkgAbortedEvent(record)); err != nil {
			logDKGError(n.cfg.ID, sessionID, "audit_abort", err)
			return err
		}
		if err := n.journal.CompleteAbort(sessionID); err != nil {
			logDKGError(n.cfg.ID, sessionID, "journal_abort_complete", err)
			return err
		}
		return nil
	default:
		return nil
	}
	if err := n.audit.RecordOnce(dkgAbortedEvent(record)); err != nil {
		logDKGError(n.cfg.ID, sessionID, "audit_abort", err)
		return err
	}
	if err := n.journal.CompleteAbort(sessionID); err != nil {
		logDKGError(n.cfg.ID, sessionID, "journal_abort_complete", err)
		return err
	}
	return nil
}

func (n *Node) clearDKGSessionLocked(sessionID string) {
	if session := n.dkgSessions[sessionID]; session != nil {
		if session.round2Cancel != nil {
			session.round2Cancel()
			session.round2Cancel = nil
		}
		if session.timer != nil {
			session.timer.Stop()
		}
		if session.participant != nil {
			session.participant.Clear()
			session.participant = nil
		}
		if session.round2In != nil && session.round2In.SecretShare != nil {
			session.round2In.SecretShare.Zero()
		}
		if session.round2Out != nil && session.round2Out.SecretShare != nil {
			session.round2Out.SecretShare.Zero()
		}
		storeWipe(session.localRound1)
		session.localRound1 = nil
		session.round1 = nil
		session.transcript = ""
		delete(n.dkgSessions, sessionID)
	}
}

func decodeRound1Set(encodedMessages []string) ([]*dkg.Round1Data, error) {
	if len(encodedMessages) != 2 {
		return nil, errors.New("exactly two round 1 messages are required")
	}
	messages := make([]*dkg.Round1Data, 0, 2)
	ids := make([]uint16, 0, 2)
	for _, encoded := range encodedMessages {
		payload, err := decodeB64(encoded)
		if err != nil {
			return nil, err
		}
		message := new(dkg.Round1Data)
		err = message.Decode(payload)
		storeWipe(payload)
		if err != nil || message.Group != ecc.Edwards25519Sha512 {
			return nil, errors.New("invalid round 1 message or ciphersuite")
		}
		messages = append(messages, message)
		ids = append(ids, message.SenderIdentifier)
	}
	if err := protocol.ValidateParticipants(ids, 1, 2); err != nil {
		return nil, err
	}
	if messages[0].SenderIdentifier > messages[1].SenderIdentifier {
		messages[0], messages[1] = messages[1], messages[0]
	}
	return messages, nil
}

// dkgProofContext binds each Round-1 proof's Fiat-Shamir challenge to a unique
// DKG session and its immutable protocol parameters. The session ID is length-
// prefixed and included as bytes, not merely carried in an unauthenticated tag.
func dkgProofContext(sessionID string) []byte {
	proofContext := []byte("standalone-mpc/frost-ed25519/dkg-session-proof/v1\x00")
	proofContext = append(proofContext, byte(dkg.Edwards25519Sha512))
	proofContext = binary.BigEndian.AppendUint16(proofContext, 2) // threshold
	proofContext = binary.BigEndian.AppendUint16(proofContext, 2) // max signers
	proofContext = binary.BigEndian.AppendUint16(proofContext, 2) // roster size
	proofContext = binary.BigEndian.AppendUint16(proofContext, 1)
	proofContext = binary.BigEndian.AppendUint16(proofContext, 2)
	proofContext = binary.BigEndian.AppendUint16(proofContext, uint16(len(sessionID)))
	proofContext = append(proofContext, sessionID...)
	return proofContext
}

// dkgTranscript binds the authenticated peer envelope to the session and to
// the ordered public round-1 transcript. The proof itself is separately bound
// to dkgProofContext by the DKG library's Fiat-Shamir challenge.
func dkgTranscript(sessionID string, round1 []*dkg.Round1Data) string {
	h := sha256.New()
	h.Write([]byte("standalone-mpc-frost-ed25519-dkg-transcript-v1\x00"))
	write := func(b []byte) {
		// #nosec G115 -- sessionID <= 128 bytes and the validated two Round1 messages are bounded by maxRequestBytes (1 MiB).
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b))))
		h.Write(b)
	}
	write([]byte(sessionID))
	for _, m := range round1 {
		write(m.Encode())
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sameRound1(a, b []*dkg.Round1Data) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].Encode(), b[i].Encode()) {
			return false
		}
	}
	return true
}

func logDKGError(party uint16, session, stage string, err error) {
	log.Printf("party=%d event=dkg_failed session=%s stage=%s error=%v", party, session, stage, err)
}

func storeWipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
