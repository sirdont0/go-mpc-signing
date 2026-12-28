package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/protocol"
	"example.com/standalone-mpc/internal/store"
	"example.com/standalone-mpc/internal/transport"
	"github.com/bytemare/dkg"
	"github.com/bytemare/frost"
	"github.com/bytemare/secret-sharing/keys"
)

const (
	maxRequestBytes = 1 << 20
	maxDKGSessions  = 1
	maxSignSessions = 16
	keyFileName     = "keyshare.enc"
	peerFileName    = "peer-public.json"
	journalFileName = "operations.json"
)

type Config struct {
	ID                 uint16
	PeerID             uint16
	Listen             string
	PeerURL            string
	DataDir            string
	CertFile           string
	KeyFile            string
	CAFile             string
	Passphrase         string
	AllowedPurposes    []string
	ApprovalPublicKey  ed25519.PublicKey
	AuditAnchor        audit.CheckpointAnchor
	RequireAuditAnchor bool
}

type dkgSession struct {
	participant   *dkg.Participant
	localRound1   []byte
	transcript    string
	round1        []*dkg.Round1Data
	round2In      *dkg.Round2Data
	round2Out     *dkg.Round2Data
	round2Sending bool
	round2Cancel  context.CancelFunc
	phase         string
	timer         *time.Timer
}

type signingSession struct {
	request    protocol.SigningRequest
	digest     string
	signer     *frost.Signer
	commitment *frost.Commitment
	expiresAt  time.Time
	timer      *time.Timer
}

type Node struct {
	cfg              Config
	mu               sync.Mutex
	journal          *store.Journal
	audit            auditRecorder
	allowedPurposes  map[string]struct{}
	keyShare         *keys.KeyShare
	peerShare        *keys.PublicKeyShare
	keyID            string
	dkgCommitPending bool
	dkgSessions      map[string]*dkgSession
	signSessions     map[string]*signingSession
	serverTLS        *tls.Config
	peerClient       *http.Client
	mux              *http.ServeMux
}

type auditRecorder interface {
	Record(audit.Event) error
	RecordOnce(audit.Event) error
}

func New(cfg Config) (*Node, error) {
	if cfg.RequireAuditAnchor && cfg.AuditAnchor == nil {
		return nil, errors.New("production participant requires an external audit checkpoint anchor")
	}
	if cfg.ID == 0 || cfg.PeerID == 0 || cfg.ID == cfg.PeerID {
		return nil, errors.New("participant IDs must be distinct and non-zero")
	}
	if cfg.ID > 2 || cfg.PeerID > 2 {
		return nil, errors.New("this implementation is the fixed 2-of-2 profile with participant IDs 1 and 2")
	}
	if cfg.Listen == "" || cfg.DataDir == "" || cfg.CertFile == "" || cfg.KeyFile == "" || cfg.CAFile == "" {
		return nil, errors.New("listen, data-dir, cert, key and ca are required")
	}
	if len(cfg.ApprovalPublicKey) != 0 && len(cfg.ApprovalPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("invalid approval authority public key")
	}
	cfg.ApprovalPublicKey = append(ed25519.PublicKey(nil), cfg.ApprovalPublicKey...)
	if len(cfg.Passphrase) < 12 {
		return nil, errors.New("MPC_PASSPHRASE must contain at least 12 characters")
	}
	peerURL, err := url.Parse(cfg.PeerURL)
	if err != nil || peerURL.Scheme != "https" || peerURL.Host == "" || peerURL.User != nil {
		return nil, errors.New("peer-url must be an https URL without embedded credentials")
	}
	if err = os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create participant data directory: %w", err)
	}
	dataDirInfo, err := os.Lstat(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("inspect participant data directory: %w", err)
	}
	if !dataDirInfo.IsDir() || dataDirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("participant data-dir must be a real directory, not a symlink")
	}
	if dataDirInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("participant data-dir permissions must be 0700 or stricter")
	}
	journal, err := store.OpenJournal(filepath.Join(cfg.DataDir, journalFileName))
	if err != nil {
		return nil, fmt.Errorf("open operation journal: %w", err)
	}
	var auditLog *audit.Logger
	if cfg.AuditAnchor != nil {
		auditLog, err = audit.OpenAnchored(filepath.Join(cfg.DataDir, "audit.jsonl"), cfg.AuditAnchor)
	} else {
		auditLog, err = audit.OpenLocalOnly(filepath.Join(cfg.DataDir, "audit.jsonl"))
	}
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	n := &Node{
		cfg: cfg, journal: journal, audit: auditLog,
		allowedPurposes: make(map[string]struct{}, len(cfg.AllowedPurposes)),
		dkgSessions:     make(map[string]*dkgSession),
		signSessions:    make(map[string]*signingSession),
		mux:             http.NewServeMux(),
	}
	for _, purpose := range cfg.AllowedPurposes {
		if purpose == "" || len(purpose) > protocol.MaxPurposeBytes {
			return nil, errors.New("allowed purpose must contain 1..64 bytes")
		}
		n.allowedPurposes[purpose] = struct{}{}
	}
	keyPath := filepath.Join(cfg.DataDir, keyFileName)
	n.keyShare, n.keyID, err = recoverPersistentState(journal, auditLog, keyPath, cfg.Passphrase, cfg.ID)
	if err != nil {
		return nil, fmt.Errorf("recover participant DKG and operation state: %w", err)
	}
	if n.keyShare != nil {
		peerPath := filepath.Join(cfg.DataDir, peerFileName)
		if _, peerErr := os.Lstat(peerPath); peerErr == nil {
			var encoded []byte
			encoded, err = store.LoadPublicShare(peerPath, n.keyID, cfg.PeerID)
			if err != nil {
				zeroKeyShare(n.keyShare)
				n.keyShare = nil
				n.keyID = ""
				return nil, fmt.Errorf("load peer public share: %w", err)
			}
			peer := new(keys.PublicKeyShare)
			if err = peer.Decode(encoded); err != nil || peer.Identifier() != cfg.PeerID {
				zeroKeyShare(n.keyShare)
				n.keyShare = nil
				n.keyID = ""
				return nil, errors.New("stored peer public share is invalid")
			}
			if _, err = n.frostConfiguration(peer); err != nil {
				zeroKeyShare(n.keyShare)
				n.keyShare = nil
				n.keyID = ""
				return nil, fmt.Errorf("stored peer public share is inconsistent: %w", err)
			}
			n.peerShare = peer
		}
	}
	n.registerRoutes()
	return n, nil
}

func (n *Node) Serve(ctx context.Context) error {
	serverTLS, err := transport.LoadServerTLS(n.cfg.CertFile, n.cfg.KeyFile, n.cfg.CAFile)
	if err != nil {
		return err
	}
	n.serverTLS = serverTLS
	peerTLS, err := transport.LoadClientTLS(n.cfg.CertFile, n.cfg.KeyFile, n.cfg.CAFile, fmt.Sprintf("participant-%d", n.cfg.PeerID))
	if err != nil {
		return err
	}
	n.peerClient = &http.Client{
		Transport: &http.Transport{TLSClientConfig: peerTLS},
		Timeout:   8 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	listener, err := net.Listen("tcp", n.cfg.Listen)
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           n.mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	shutdownSignal := make(chan struct{})
	shutdownFinished := make(chan struct{})
	go func() {
		defer close(shutdownFinished)
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdownCtx)
		case <-shutdownSignal:
		}
	}()
	log.Printf("party=%d event=listener_started address=%s tls=1.3_mtls", n.cfg.ID, n.cfg.Listen)
	err = server.Serve(tls.NewListener(listener, serverTLS))
	close(shutdownSignal)
	<-shutdownFinished
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = server.Shutdown(shutdownCtx)
	cancel()
	n.abortAllSessions()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (n *Node) abortAllSessions() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for sessionID := range n.dkgSessions {
		n.abortDKGSessionLocked(sessionID)
	}
	for sessionID := range n.signSessions {
		n.abortSignSessionLockedAndLog(sessionID)
	}
	zeroKeyShare(n.keyShare)
	n.keyShare = nil
	n.keyID = ""
}

func (n *Node) registerRoutes() {
	n.mux.HandleFunc("/healthz", n.handleHealth)
	n.mux.HandleFunc("/v1/dkg/start", n.coordinatorOnly(n.handleDKGStart))
	n.mux.HandleFunc("/v1/dkg/continue", n.coordinatorOnly(n.handleDKGContinue))
	n.mux.HandleFunc("/v1/dkg/send-round2", n.coordinatorOnly(n.handleDKGSendRound2))
	n.mux.HandleFunc("/v1/dkg/finalize", n.coordinatorOnly(n.handleDKGFinalize))
	n.mux.HandleFunc("/v1/dkg/abort", n.coordinatorOnly(n.handleDKGAbort))
	n.mux.HandleFunc("/v1/keys/peer-share", n.coordinatorOnly(n.handlePeerShare))
	n.mux.HandleFunc("/v1/sign/prepare", n.coordinatorOnly(n.handleSignPrepare))
	n.mux.HandleFunc("/v1/sign/complete", n.coordinatorOnly(n.handleSignComplete))
	n.mux.HandleFunc("/v1/sign/abort", n.coordinatorOnly(n.handleSignAbort))
	n.mux.HandleFunc("/internal/v1/dkg/round2", n.peerOnly(n.handlePeerRound2))
}

type authedHandler func(http.ResponseWriter, *http.Request)

func (n *Node) coordinatorOnly(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !n.authorizedAs(r, "spiffe://standalone-mpc/coordinator") {
			writeError(w, http.StatusForbidden, "client identity is not authorized")
			return
		}
		next(w, r)
	}
}

func (n *Node) peerOnly(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !n.authorizedAs(r, fmt.Sprintf("spiffe://standalone-mpc/participant/%d", n.cfg.PeerID)) {
			writeError(w, http.StatusForbidden, "peer identity is not authorized")
			return
		}
		next(w, r)
	}
}

func (n *Node) authorizedAs(r *http.Request, identityURI string) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	for _, uri := range r.TLS.PeerCertificates[0].URIs {
		if uri.String() == identityURI {
			return true
		}
	}
	return false
}

func (n *Node) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || !n.authorizedAs(r, "spiffe://standalone-mpc/coordinator") {
		writeError(w, http.StatusForbidden, "client identity is not authorized")
		return
	}
	n.mu.Lock()
	ready := n.keyShare != nil && n.peerShare != nil
	n.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"party_id": n.cfg.ID, "ready": ready})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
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
	if err = validateJSONNoDuplicateKeys(body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return err
	}
	var extra any
	if err = decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "request must contain exactly one JSON value")
		return errors.New("trailing JSON data")
	}
	return nil
}

// validateJSONNoDuplicateKeys rejects ambiguous object encodings before the
// request is decoded into structs. encoding/json otherwise accepts duplicate
// keys and applies last-value-wins semantics, including in nested objects.
func validateJSONNoDuplicateKeys(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := consumeJSONValue(decoder); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("request must contain exactly one JSON value")
		}
		return err
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, tokenErr := decoder.Token()
			if tokenErr != nil {
				return tokenErr
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key must be a string")
			}
			normalized := strings.ToLower(key)
			if _, exists := seen[normalized]; exists {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[normalized] = struct{}{}
			if err = consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, closeErr := decoder.Token()
		if closeErr != nil {
			return closeErr
		}
		if closing != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for decoder.More() {
			if err = consumeJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, closeErr := decoder.Token()
		if closeErr != nil {
			return closeErr
		}
		if closing != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func decodeB64(value string) ([]byte, error) { return base64.StdEncoding.DecodeString(value) }
func encodeB64(value []byte) string          { return base64.StdEncoding.EncodeToString(value) }

func keyIdentifier(publicKey []byte) string {
	digest := sha256.Sum256(append([]byte("standalone-mpc-key-id-v1\x00"), publicKey...))
	return hex.EncodeToString(digest[:])
}

func (n *Node) frostConfiguration(peer *keys.PublicKeyShare) (*frost.Configuration, error) {
	if n.keyShare == nil || peer == nil {
		return nil, errors.New("local and peer public key shares are required")
	}
	shares := []*keys.PublicKeyShare{n.keyShare.PublicKeyShare(), peer}
	if shares[0].Identifier() > shares[1].Identifier() {
		shares[0], shares[1] = shares[1], shares[0]
	}
	configuration := &frost.Configuration{
		Ciphersuite: frost.Ed25519, Threshold: 2, MaxSigners: 2,
		VerificationKey: n.keyShare.VerificationKey(), SignerPublicKeyShares: shares,
	}
	if err := configuration.Init(); err != nil {
		return nil, fmt.Errorf("validate FROST public configuration: %w", err)
	}
	return configuration, nil
}

func (n *Node) peerEndpoint(path string) string {
	return strings.TrimRight(n.cfg.PeerURL, "/") + path
}
