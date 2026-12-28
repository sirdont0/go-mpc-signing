package node_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/standalone-mpc/internal/coordinator"
	"example.com/standalone-mpc/internal/node"
	"example.com/standalone-mpc/internal/protocol"
	"example.com/standalone-mpc/internal/transport"
	"github.com/bytemare/frost"
)

const testPassphrase = "integration-test-passphrase"

type testSystem struct {
	coord   *coordinator.Coordinator
	party1  *coordinator.ParticipantClient
	party2  *coordinator.ParticipantClient
	pki     transport.DemoPKI
	url1    string
	cancel1 context.CancelFunc
	cancel2 context.CancelFunc
	done    []chan error
}

func startTestSystem(t *testing.T) *testSystem {
	return startTestSystemWithApproval(t, nil)
}

func startTestSystemWithApproval(t *testing.T, authority ed25519.PublicKey) *testSystem {
	t.Helper()
	root := t.TempDir()
	pki, err := transport.GenerateDemoPKI(root + "/pki")
	if err != nil {
		t.Fatal(err)
	}
	port1, err := testFreePort()
	if err != nil {
		t.Fatal(err)
	}
	port2, err := testFreePort()
	if err != nil {
		t.Fatal(err)
	}
	url1 := fmt.Sprintf("https://127.0.0.1:%d", port1)
	url2 := fmt.Sprintf("https://127.0.0.1:%d", port2)
	party1Node, err := node.New(node.Config{
		ID: 1, PeerID: 2, Listen: fmt.Sprintf("127.0.0.1:%d", port1), PeerURL: url2,
		DataDir: root + "/party-1", CertFile: pki.Party1Cert, KeyFile: pki.Party1Key,
		CAFile: pki.CAFile, Passphrase: testPassphrase, AllowedPurposes: []string{"transaction"}, ApprovalPublicKey: authority,
	})
	if err != nil {
		t.Fatal(err)
	}
	party2Node, err := node.New(node.Config{
		ID: 2, PeerID: 1, Listen: fmt.Sprintf("127.0.0.1:%d", port2), PeerURL: url1,
		DataDir: root + "/party-2", CertFile: pki.Party2Cert, KeyFile: pki.Party2Key,
		CAFile: pki.CAFile, Passphrase: testPassphrase, AllowedPurposes: []string{"transaction"}, ApprovalPublicKey: authority,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	done := []chan error{make(chan error, 1), make(chan error, 1)}
	go func() { done[0] <- party1Node.Serve(ctx1) }()
	go func() { done[1] <- party2Node.Serve(ctx2) }()
	party1, err := coordinator.NewParticipantClient(1, url1, pki.CoordinatorCert, pki.CoordinatorKey, pki.CAFile)
	if err != nil {
		cancel1()
		cancel2()
		t.Fatal(err)
	}
	party2, err := coordinator.NewParticipantClient(2, url2, pki.CoordinatorCert, pki.CoordinatorKey, pki.CAFile)
	if err != nil {
		cancel1()
		cancel2()
		t.Fatal(err)
	}
	system := &testSystem{
		coord:  &coordinator.Coordinator{Party1: party1, Party2: party2},
		party1: party1, party2: party2, pki: pki, url1: url1,
		cancel1: cancel1, cancel2: cancel2, done: done,
	}
	deadline, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	for {
		if err = system.coord.Health(deadline); err == nil {
			break
		}
		select {
		case <-deadline.Done():
			system.close()
			t.Fatalf("participant startup failed: %v", deadline.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Cleanup(system.close)
	return system
}

func (s *testSystem) close() {
	s.cancel1()
	s.cancel2()
	s.party1.Close()
	s.party2.Close()
	for i, done := range s.done {
		if done == nil {
			continue
		}
		select {
		case <-done:
			s.done[i] = nil
		case <-time.After(2 * time.Second):
		}
	}
}

func (s *testSystem) stopParty2(t *testing.T) {
	t.Helper()
	s.cancel2()
	select {
	case <-s.done[1]:
		s.done[1] = nil
	case <-time.After(2 * time.Second):
		t.Fatal("participant-2 server did not stop")
	}
}

func (s *testSystem) generateKey(t *testing.T) *coordinator.KeyInfo {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	key, err := s.coord.GenerateKey(ctx, "keygen-integration-001")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestContextSubstitutionReplayAndIndependentLocalPolicy(t *testing.T) {
	system := startTestSystem(t)
	key := system.generateKey(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	request := protocol.SigningRequest{
		SessionID: "signing-context-test-001", OperationID: "operation-context-test-001",
		Purpose: "transaction", Context: []byte("chain=demo"), Message: []byte("transfer 7 units"),
	}
	denied := request
	denied.SessionID = "signing-policy-test-001"
	denied.OperationID = "operation-policy-test-001"
	denied.Purpose = "admin"
	var deniedResponse map[string]string
	if err := system.party1.Post(ctx, "/v1/sign/prepare", map[string]any{"request": denied}, &deniedResponse); err == nil {
		t.Fatal("participant accepted a purpose outside its local allowlist")
	}

	var prepared [2]struct {
		Commitment string `json:"commitment"`
		Digest     string `json:"digest"`
	}
	prepare := map[string]any{"request": request}
	if err := system.party1.Post(ctx, "/v1/sign/prepare", prepare, &prepared[0]); err != nil {
		t.Fatal(err)
	}
	if err := system.party2.Post(ctx, "/v1/sign/prepare", prepare, &prepared[1]); err != nil {
		t.Fatal(err)
	}
	commitments := make(frost.CommitmentList, 2)
	for i, response := range prepared {
		encoded, err := base64.StdEncoding.DecodeString(response.Commitment)
		if err != nil {
			t.Fatal(err)
		}
		commitments[i] = new(frost.Commitment)
		if err = commitments[i].Decode(encoded); err != nil {
			t.Fatal(err)
		}
	}
	commitments.Sort()
	modified := request
	modified.Context = []byte("chain=attacker-substituted")
	var completeResponse map[string]string
	err := system.party1.Post(ctx, "/v1/sign/complete", map[string]any{
		"request": modified, "commitments": base64.StdEncoding.EncodeToString(commitments.Encode()),
	}, &completeResponse)
	if err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("context substitution was not rejected with conflict: %v", err)
	}
	var ignored map[string]string
	_ = system.party2.Post(ctx, "/v1/sign/abort", map[string]string{"session_id": request.SessionID}, &ignored)
	if _, err = system.coord.Sign(ctx, key, request); err == nil {
		t.Fatal("aborted signing session was replayed")
	}

	valid := protocol.SigningRequest{
		SessionID: "signing-valid-test-001", OperationID: "operation-valid-test-001",
		Purpose: "transaction", Context: []byte("chain=demo"), Message: []byte("transfer 8 units"),
	}
	result, err := system.coord.Sign(ctx, key, valid)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(result.PublicKey), result.SigningBytes, result.Signature) {
		t.Fatal("independent Ed25519 verifier rejected signature")
	}
	if _, err = system.coord.Sign(ctx, key, valid); err == nil {
		t.Fatal("completed operation was replayed")
	}
}

func TestAbortedDKGSessionCannotBeReusedAndOnlyOneCanBeActive(t *testing.T) {
	system := startTestSystem(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var response map[string]string
	first := "dkg-session-replay-001"
	if err := system.party1.Post(ctx, "/v1/dkg/start", map[string]string{"session_id": first}, &response); err != nil {
		t.Fatal(err)
	}
	if err := system.party1.Post(ctx, "/v1/dkg/start", map[string]string{"session_id": "dkg-session-parallel-002"}, &response); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("second concurrent DKG session was not rejected: %v", err)
	}
	if err := system.party1.Post(ctx, "/v1/dkg/abort", map[string]string{"session_id": first}, &response); err != nil {
		t.Fatal(err)
	}
	if err := system.party1.Post(ctx, "/v1/dkg/start", map[string]string{"session_id": first}, &response); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("aborted DKG session ID was reused: %v", err)
	}
	second := "dkg-session-after-abort-003"
	if err := system.party1.Post(ctx, "/v1/dkg/start", map[string]string{"session_id": second}, &response); err != nil {
		t.Fatalf("new DKG session after abort was rejected: %v", err)
	}
	if err := system.party1.Post(ctx, "/v1/dkg/abort", map[string]string{"session_id": second}, &response); err != nil {
		t.Fatal(err)
	}
}

func TestParticipantCertificateCannotUseCoordinatorAPI(t *testing.T) {
	system := startTestSystem(t)
	tlsConfig, err := transport.LoadClientTLS(system.pki.Party1Cert, system.pki.Party1Key, system.pki.CAFile, "participant-1")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig}, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	request, err := http.NewRequest(http.MethodPost, system.url1+"/v1/dkg/start", strings.NewReader(`{"session_id":"unauthorized-test"}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("participant identity got HTTP %d, want 403", response.StatusCode)
	}
}

func TestMissingParticipantProducesNoSignature(t *testing.T) {
	system := startTestSystem(t)
	key := system.generateKey(t)
	// Stop the actual participant-2 HTTP service. Participant 1 may reserve and
	// prepare, but the coordinator must not return a signature without both shares.
	system.stopParty2(t)
	request := protocol.SigningRequest{
		SessionID: "signing-missing-peer-001", OperationID: "operation-missing-peer-001",
		Purpose: "transaction", Context: []byte("chain=demo"), Message: []byte("transfer 9 units"),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if result, err := system.coord.Sign(ctx, key, request); err == nil || result != nil {
		t.Fatal("coordinator returned a signature without the second participant")
	}
	var response map[string]string
	if err := system.party1.Post(ctx, "/v1/sign/prepare", map[string]any{"request": request}, &response); err == nil {
		t.Fatal("participant-1 allowed reuse of the aborted signing session")
	}
}

func TestParticipantDataDirectoryMustBePrivate(t *testing.T) {
	root := t.TempDir()
	pki, err := transport.GenerateDemoPKI(filepath.Join(root, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "shared-data")
	if err = os.Mkdir(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = node.New(node.Config{
		ID: 1, PeerID: 2, Listen: "127.0.0.1:9101", PeerURL: "https://participant-2:9102",
		DataDir: dataDir, CertFile: pki.Party1Cert, KeyFile: pki.Party1Key,
		CAFile: pki.CAFile, Passphrase: testPassphrase, AllowedPurposes: []string{"transaction"},
	})
	if err == nil || !strings.Contains(err.Error(), "permissions must be 0700") {
		t.Fatalf("insecure participant data directory was not rejected: %v", err)
	}
}

func testFreePort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

// A coordinator may not substitute a different valid round-one message for
// the participant's own contribution, even if it has the same participant ID.
func TestDKGRejectsOwnRound1Substitution(t *testing.T) {
	system := startTestSystem(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var old, a, b map[string]string
	post := func(c *coordinator.ParticipantClient, path, session string, out *map[string]string) {
		t.Helper()
		if err := c.Post(ctx, path, map[string]string{"session_id": session}, out); err != nil {
			t.Fatal(err)
		}
	}
	post(system.party1, "/v1/dkg/start", "dkg-old", &old)
	var ignored map[string]string
	post(system.party1, "/v1/dkg/abort", "dkg-old", &ignored)
	post(system.party1, "/v1/dkg/start", "dkg-new", &a)
	post(system.party2, "/v1/dkg/start", "dkg-new", &b)
	if a["round1"] == old["round1"] {
		t.Fatal("fixture unexpectedly reused a contribution")
	}
	err := system.party1.Post(ctx, "/v1/dkg/continue", map[string]any{"session_id": "dkg-new", "round1_messages": []string{old["round1"], b["round1"]}}, &ignored)
	if err == nil || !strings.Contains(err.Error(), "local round 1 commitment changed") {
		t.Fatalf("own round1 substitution not rejected: %v", err)
	}
	post(system.party2, "/v1/dkg/abort", "dkg-new", &ignored)
}

// An authenticated peer must not accept a secret package if the coordinator
// presented different public transcripts to the two parties. A stale proof
// from the previous session must fail during Fiat-Shamir verification, before
// either participant sends a secret Round-2 package.
func TestDKGRejectsPeerTranscriptSubstitution(t *testing.T) {
	system := startTestSystem(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var old, a, b, ignored map[string]string
	post := func(c *coordinator.ParticipantClient, path, session string, out *map[string]string) {
		t.Helper()
		if err := c.Post(ctx, path, map[string]string{"session_id": session}, out); err != nil {
			t.Fatal(err)
		}
	}
	post(system.party1, "/v1/dkg/start", "dkg-peer-old", &old)
	post(system.party1, "/v1/dkg/abort", "dkg-peer-old", &ignored)
	post(system.party1, "/v1/dkg/start", "dkg-peer-new", &a)
	post(system.party2, "/v1/dkg/start", "dkg-peer-new", &b)
	if err := system.party1.Post(ctx, "/v1/dkg/continue", map[string]any{"session_id": "dkg-peer-new", "round1_messages": []string{a["round1"], b["round1"]}}, &ignored); err != nil {
		t.Fatalf("matching session transcript rejected: %v", err)
	}
	err := system.party2.Post(ctx, "/v1/dkg/continue", map[string]any{"session_id": "dkg-peer-new", "round1_messages": []string{old["round1"], b["round1"]}}, &ignored)
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("cross-session peer proof was not rejected during Continue: %v", err)
	}
	for _, c := range []*coordinator.ParticipantClient{system.party1, system.party2} {
		if err := c.Post(ctx, "/v1/dkg/finalize", map[string]any{"session_id": "dkg-peer-new", "round1_messages": []string{a["round1"], b["round1"]}}, &ignored); err == nil {
			t.Fatal("aborted DKG finalized")
		}
	}
	if err := system.party1.Post(ctx, "/v1/dkg/abort", map[string]string{"session_id": "dkg-peer-new"}, &ignored); err != nil {
		t.Fatal(err)
	}
}

func TestIndependentSignedAuthorization(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	system := startTestSystemWithApproval(t, pub)
	key := system.generateKey(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req := protocol.SigningRequest{SessionID: "approval-session", OperationID: "approval-operation", Purpose: "transaction", Message: []byte("synthetic transaction"), Context: []byte("local profile")}
	var ignored map[string]string
	for _, p := range []*coordinator.ParticipantClient{system.party1, system.party2} {
		if err = p.Post(ctx, "/v1/sign/prepare", map[string]any{"request": req}, &ignored); err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatalf("missing approval not rejected: %v", err)
		}
	}
	expires := time.Now().Add(time.Minute).Unix()
	payload, err := protocol.ApprovalBytes(req, key.KeyID, expires)
	if err != nil {
		t.Fatal(err)
	}
	req.Authorization = &protocol.Authorization{KeyID: key.KeyID, ExpiresUnix: expires, Signature: ed25519.Sign(priv, payload)}
	altered := req
	altered.Message = []byte("substituted message")
	for _, p := range []*coordinator.ParticipantClient{system.party1, system.party2} {
		if err = p.Post(ctx, "/v1/sign/prepare", map[string]any{"request": altered}, &ignored); err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatalf("altered signed intent not rejected: %v", err)
		}
	}
	result, err := system.coord.Sign(ctx, key, req)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(key.VerificationKey), result.SigningBytes, result.Signature) {
		t.Fatal("approved operation signature invalid")
	}
	if _, err = system.coord.Sign(ctx, key, req); err == nil {
		t.Fatal("approved operation replayed")
	}
}

func TestConcurrentSigningAndReplay(t *testing.T) {
	system := startTestSystem(t)
	key := system.generateKey(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const count = 12
	errs := make(chan error, count)
	for i := 0; i < count; i++ {
		go func(i int) {
			req := protocol.SigningRequest{SessionID: fmt.Sprintf("concurrent-session-%d", i), OperationID: fmt.Sprintf("concurrent-operation-%d", i), Purpose: "transaction", Message: []byte("synthetic concurrent operation")}
			result, err := system.coord.Sign(ctx, key, req)
			if err == nil && !ed25519.Verify(ed25519.PublicKey(key.VerificationKey), result.SigningBytes, result.Signature) {
				err = fmt.Errorf("independent signature verification failed")
			}
			errs <- err
		}(i)
	}
	for i := 0; i < count; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		go func(i int) {
			req := protocol.SigningRequest{SessionID: fmt.Sprintf("duplicate-session-%d", i), OperationID: "same-concurrent-operation", Purpose: "transaction", Message: []byte("synthetic replay")}
			result, err := system.coord.Sign(ctx, key, req)
			if err == nil && !ed25519.Verify(ed25519.PublicKey(key.VerificationKey), result.SigningBytes, result.Signature) {
				err = fmt.Errorf("invalid signature")
			}
			errs <- err
		}(i)
	}
	ok := 0
	for i := 0; i < 2; i++ {
		if <-errs == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("concurrent operation ID was successful %d times", ok)
	}
	t.Logf("%d concurrent unique signatures verified; exactly one duplicate operation succeeded", count)
}

func TestSigningSessionLimit(t *testing.T) {
	system := startTestSystem(t)
	system.generateKey(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var response map[string]string
	for i := 0; i < 16; i++ {
		req := protocol.SigningRequest{SessionID: fmt.Sprintf("limit-session-%d", i), OperationID: fmt.Sprintf("limit-operation-%d", i), Purpose: "transaction", Message: []byte("synthetic")}
		if err := system.party1.Post(ctx, "/v1/sign/prepare", map[string]any{"request": req}, &response); err != nil {
			t.Fatal(err)
		}
	}
	req := protocol.SigningRequest{SessionID: "limit-new-session", OperationID: "limit-new-operation", Purpose: "transaction", Message: []byte("synthetic")}
	if err := system.party1.Post(ctx, "/v1/sign/prepare", map[string]any{"request": req}, &response); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("session limit not enforced: %v", err)
	}
	if err := system.party1.Post(ctx, "/v1/sign/abort", map[string]string{"session_id": "limit-session-0"}, &response); err != nil {
		t.Fatal(err)
	}
	if err := system.party1.Post(ctx, "/v1/sign/prepare", map[string]any{"request": req}, &response); err != nil {
		t.Fatalf("rejected admission incorrectly burned operation: %v", err)
	}
}
