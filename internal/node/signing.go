package node

import (
	"bytes"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"time"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/frostguard"
	"example.com/standalone-mpc/internal/protocol"
	"example.com/standalone-mpc/internal/store"
	"github.com/bytemare/ecc"
	"github.com/bytemare/frost"
	"github.com/bytemare/secret-sharing/keys"
)

type peerShareRequest struct {
	KeyID       string `json:"key_id"`
	PublicShare string `json:"public_share"`
}

type prepareSignRequest struct {
	Request protocol.SigningRequest `json:"request"`
}

type prepareSignResponse struct {
	Commitment string `json:"commitment"`
	Digest     string `json:"digest"`
}

type completeSignRequest struct {
	Request     protocol.SigningRequest `json:"request"`
	Commitments string                  `json:"commitments"`
}

type abortSignRequest struct {
	SessionID string `json:"session_id"`
}

func (n *Node) handlePeerShare(w http.ResponseWriter, r *http.Request) {
	var req peerShareRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return
	}
	encoded, err := decodeB64(req.PublicShare)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid public share encoding")
		return
	}
	defer storeWipe(encoded)
	peer := new(keys.PublicKeyShare)
	if err = peer.Decode(encoded); err != nil || peer.Identifier() != n.cfg.PeerID {
		writeError(w, http.StatusBadRequest, "peer public share does not match the configured participant")
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.keyShare == nil || req.KeyID != n.keyID {
		writeError(w, http.StatusConflict, "key identifier does not match the local key share")
		return
	}
	if peer.Group() != ecc.Edwards25519Sha512 {
		writeError(w, http.StatusBadRequest, "peer public share uses an unsupported group")
		return
	}
	if _, err = n.frostConfiguration(peer); err != nil {
		writeError(w, http.StatusBadRequest, "peer public share is inconsistent with the group key")
		return
	}
	if err = store.SavePublicShare(filepath.Join(n.cfg.DataDir, peerFileName), n.keyID, n.cfg.PeerID, encoded); err != nil {
		writeError(w, http.StatusInternalServerError, "could not persist peer public metadata")
		return
	}
	n.peerShare = peer
	writeJSON(w, http.StatusOK, map[string]string{"status": "peer_public_share_registered"})
}

func (n *Node) handleSignPrepare(w http.ResponseWriter, r *http.Request) {
	var req prepareSignRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return
	}
	digestBytes, err := req.Request.Digest()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid signing request")
		return
	}
	digest := fmt.Sprintf("%x", digestBytes)
	if _, allowed := n.allowedPurposes[req.Request.Purpose]; !allowed {
		writeError(w, http.StatusForbidden, "purpose is not allowed by this participant's local policy")
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.keyShare == nil || n.peerShare == nil {
		writeError(w, http.StatusConflict, "MPC key is not fully configured")
		return
	}
	if err = protocol.VerifyAuthorization(req.Request, n.keyID, n.cfg.ApprovalPublicKey, time.Now()); err != nil {
		writeError(w, http.StatusForbidden, "independent signing approval rejected")
		return
	}
	if len(n.signSessions) >= maxSignSessions {
		writeError(w, http.StatusTooManyRequests, "too many active signing sessions")
		return
	}
	configuration, err := n.frostConfiguration(n.peerShare)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "local FROST configuration is invalid")
		return
	}
	signer, err := configuration.Signer(n.keyShare)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not initialize local signer")
		return
	}
	if err = n.journal.ReserveWithContext(req.Request.SessionID, req.Request.OperationID, digest, n.keyID, req.Request.Purpose); err != nil {
		writeError(w, http.StatusConflict, "session or operation has already been used")
		return
	}
	commitment := frostguard.Commit(signer)
	if commitment == nil || len(commitment.Encode()) == 0 {
		if commitment != nil {
			signer.ClearNonceCommitment(commitment.CommitmentID)
		}
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusInternalServerError, "could not create FROST commitment")
		return
	}
	if err = n.audit.Record(audit.Event{
		Event: "sign_prepared", SessionID: req.Request.SessionID,
		OperationID: req.Request.OperationID, PartyIDs: []uint16{1, 2},
		Purpose: req.Request.Purpose, Digest: digest, Result: "commitment_created",
	}); err != nil {
		signer.ClearNonceCommitment(commitment.CommitmentID)
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusInternalServerError, "audit write failed; signing was aborted")
		return
	}
	n.signSessions[req.Request.SessionID] = &signingSession{
		request: req.Request, digest: digest, signer: signer, commitment: commitment,
		expiresAt: time.Now().Add(30 * time.Second),
	}
	n.signSessions[req.Request.SessionID].timer = time.AfterFunc(30*time.Second, func() {
		n.abortSignSession(req.Request.SessionID)
	})
	writeJSON(w, http.StatusOK, prepareSignResponse{Commitment: encodeB64(commitment.Encode()), Digest: digest})
}

func (n *Node) handleSignComplete(w http.ResponseWriter, r *http.Request) {
	var req completeSignRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return
	}
	canonical, err := req.Request.SigningBytes()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid signing request")
		return
	}
	digestBytes, err := req.Request.Digest()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid signing request")
		return
	}
	digest := fmt.Sprintf("%x", digestBytes)
	encodedCommitments, err := decodeB64(req.Commitments)
	if err != nil {
		n.abortSignSession(req.Request.SessionID)
		writeError(w, http.StatusBadRequest, "invalid commitment encoding")
		return
	}
	defer storeWipe(encodedCommitments)
	commitments, err := frost.DecodeList(encodedCommitments)
	if err != nil || len(commitments) != 2 {
		n.abortSignSession(req.Request.SessionID)
		writeError(w, http.StatusBadRequest, "exactly two valid commitments are required")
		return
	}
	commitments.Sort()
	ids := commitments.Participants()
	if err = protocol.ValidateParticipants(ids, 1, 2); err != nil {
		n.abortSignSession(req.Request.SessionID)
		writeError(w, http.StatusBadRequest, "commitment roster is invalid")
		return
	}
	for _, commitment := range commitments {
		if commitment == nil || commitment.Group != ecc.Edwards25519Sha512 {
			n.abortSignSession(req.Request.SessionID)
			writeError(w, http.StatusBadRequest, "commitment group is invalid")
			return
		}
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	session := n.signSessions[req.Request.SessionID]
	if session == nil {
		writeError(w, http.StatusConflict, "signing session is not active")
		return
	}
	if time.Now().After(session.expiresAt) {
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusConflict, "signing session expired")
		return
	}
	if session.timer != nil {
		session.timer.Stop()
	}
	if err = protocol.VerifyAuthorization(req.Request, n.keyID, n.cfg.ApprovalPublicKey, time.Now()); err != nil || !sameAuthorization(session.request.Authorization, req.Request.Authorization) {
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusForbidden, "independent signing approval rejected")
		return
	}
	if session.request.OperationID != req.Request.OperationID || session.digest != digest {
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusConflict, "signing context substitution rejected")
		return
	}
	ownCommitment := commitments.Get(n.cfg.ID)
	if ownCommitment == nil || !bytes.Equal(ownCommitment.Encode(), session.commitment.Encode()) {
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusBadRequest, "participant commitment does not match the prepared session")
		return
	}
	if err = session.signer.VerifyCommitmentList(commitments); err != nil {
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusBadRequest, "commitment set failed local verification")
		return
	}
	share, err := frostguard.Sign(session.signer, canonical, commitments)
	if err != nil {
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusBadRequest, "FROST signing round failed")
		return
	}
	if share == nil || share.SignatureShare == nil {
		delete(n.signSessions, req.Request.SessionID)
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusInternalServerError, "FROST signing returned an empty signature share")
		return
	}
	defer share.SignatureShare.Zero()
	if err = n.journal.BeginSign(req.Request.SessionID); err != nil {
		delete(n.signSessions, req.Request.SessionID)
		n.abortSignSessionLockedAndLog(req.Request.SessionID)
		writeError(w, http.StatusInternalServerError, "could not persist signing completion intent; signature share withheld")
		return
	}
	record, ok := n.journal.Record(req.Request.SessionID)
	if !ok {
		delete(n.signSessions, req.Request.SessionID)
		writeError(w, http.StatusInternalServerError, "signing completion record disappeared; signature share withheld")
		return
	}
	if err = n.audit.RecordOnce(signCompletedEvent(record)); err != nil {
		delete(n.signSessions, req.Request.SessionID)
		writeError(w, http.StatusInternalServerError, "audit write failed; signature share withheld")
		return
	}
	if err = n.journal.CompleteSign(req.Request.SessionID); err != nil {
		delete(n.signSessions, req.Request.SessionID)
		writeError(w, http.StatusInternalServerError, "audit is durable but signing journal completion is pending recovery; signature share withheld")
		return
	}
	delete(n.signSessions, req.Request.SessionID)
	encodedShare := share.Encode()
	defer storeWipe(encodedShare)
	writeJSON(w, http.StatusOK, map[string]string{"signature_share": encodeB64(encodedShare)})
}

func (n *Node) handleSignAbort(w http.ResponseWriter, r *http.Request) {
	var req abortSignRequest
	if err := decodeJSON(w, r, &req); err != nil {
		return
	}
	if !protocol.ValidIdentifier(req.SessionID) {
		writeError(w, http.StatusBadRequest, "invalid session_id")
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.journal.Record(req.SessionID); ok {
		if err := n.abortSignSessionLocked(req.SessionID); err != nil {
			writeError(w, http.StatusInternalServerError, "abort audit commit is incomplete; operation remains blocked for recovery")
			return
		}
		if record, exists := n.journal.Record(req.SessionID); exists && record.Status == "aborted" {
			writeJSON(w, http.StatusOK, map[string]string{"status": "aborted"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "already_terminal_or_unknown"})
}

func (n *Node) abortSignSessionLocked(sessionID string) error {
	if session := n.signSessions[sessionID]; session != nil {
		if session.signer != nil && session.commitment != nil {
			session.signer.ClearNonceCommitment(session.commitment.CommitmentID)
		}
		if session.timer != nil {
			session.timer.Stop()
		}
		delete(n.signSessions, sessionID)
	}
	record, ok := n.journal.Record(sessionID)
	if !ok {
		return nil
	}
	switch record.Status {
	case "reserved":
		if err := n.journal.BeginAbort(sessionID); err != nil {
			return fmt.Errorf("persist signing abort intent: %w", err)
		}
	case "aborting":
	case "aborted":
		if record.Purpose != "" {
			if err := n.audit.RecordOnce(signAbortedEvent(record)); err != nil {
				return fmt.Errorf("audit terminal signing abort: %w", err)
			}
		}
		if err := n.journal.CompleteAbort(sessionID); err != nil {
			return fmt.Errorf("verify terminal signing abort journal: %w", err)
		}
		return nil
	default:
		return nil
	}
	if err := n.audit.RecordOnce(signAbortAuditEvent(record)); err != nil {
		return fmt.Errorf("audit signing abort: %w", err)
	}
	if err := n.journal.CompleteAbort(sessionID); err != nil {
		return fmt.Errorf("complete signing abort journal: %w", err)
	}
	return nil
}

func (n *Node) abortSignSessionLockedAndLog(sessionID string) {
	if err := n.abortSignSessionLocked(sessionID); err != nil {
		log.Printf("party=%d event=sign_abort_incomplete session=%s error=%v", n.cfg.ID, sessionID, err)
	}
}

func (n *Node) abortSignSession(sessionID string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.abortSignSessionLockedAndLog(sessionID)
}

// Authorization is immutable between prepare and complete.
func sameAuthorization(a, b *protocol.Authorization) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.KeyID == b.KeyID && a.ExpiresUnix == b.ExpiresUnix && bytes.Equal(a.Signature, b.Signature)
}
