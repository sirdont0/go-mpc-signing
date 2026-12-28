package node

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/store"
	"github.com/bytemare/dkg"
	"github.com/bytemare/ecc"
)

func TestAbortCancelsInFlightRound2SendWithoutSharingSecretScalar(t *testing.T) {
	const sessionID = "round2-abort-race"
	secret := ecc.Edwards25519Sha512.NewScalar().Random()
	expected := append([]byte(nil), secret.Encode()...)
	defer storeWipe(expected)
	package2 := &dkg.Round2Data{
		Group: ecc.Edwards25519Sha512, SenderIdentifier: 1,
		RecipientIdentifier: 2, SecretShare: secret,
	}
	received := make(chan []byte, 1)
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		received <- body
		<-r.Context().Done()
	}))
	defer peer.Close()
	peerClient := peer.Client()
	defer peerClient.CloseIdleConnections()

	dir := t.TempDir()
	journal, err := store.OpenJournal(filepath.Join(dir, "journal.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = journal.Reserve(sessionID, "dkg:"+sessionID, "digest"); err != nil {
		t.Fatal(err)
	}
	auditLog, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		cfg:     Config{ID: 1, PeerID: 2, PeerURL: peer.URL},
		journal: journal, audit: auditLog, peerClient: peerClient,
		dkgSessions: map[string]*dkgSession{
			sessionID: {
				phase: "continued", transcript: strings.Repeat("a", 64), round2Out: package2,
			},
		},
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/v1/dkg/send-round2", strings.NewReader(`{"session_id":"`+sessionID+`"}`))
	done := make(chan struct{})
	go func() {
		n.handleDKGSendRound2(response, request)
		close(done)
	}()

	var body []byte
	select {
	case body = <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("Round-2 package was not delivered to the peer transport")
	}
	defer storeWipe(body)
	var envelope peerRound2Request
	if err = json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("peer envelope did not decode: %v", err)
	}
	defer storeWipe(envelope.Payload)
	decoded := new(dkg.Round2Data)
	if err = decoded.Decode(envelope.Payload); err != nil {
		t.Fatalf("peer package did not decode: %v", err)
	}
	if !bytes.Equal(decoded.SecretShare.Encode(), expected) {
		t.Fatal("Round-2 snapshot changed before transport")
	}
	decoded.SecretShare.Zero()

	// Abort while the network request is still in flight. It must cancel the
	// request and clear the session-owned scalar without mutating the snapshot
	// being serialized/sent by the handler.
	n.abortDKGSession(sessionID)
	if !secret.IsZero() {
		t.Fatal("abort did not zero the session-owned Round-2 scalar")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Round-2 handler did not stop after abort cancellation")
	}
	if response.Code != http.StatusConflict {
		t.Fatalf("handler status = %d, want %d", response.Code, http.StatusConflict)
	}
	if len(n.dkgSessions) != 0 {
		t.Fatal("aborted DKG session remained active")
	}
	if record, ok := journal.Record(sessionID); !ok || record.Status != "aborted" {
		t.Fatalf("journal status after abort = %+v, exists=%v", record, ok)
	}
}

func TestPeerRound2PayloadKeepsBase64JSONWireFormat(t *testing.T) {
	payload := []byte{0x00, 0x01, 0x7f, 0x80, 0xff}
	request := peerRound2Request{
		SessionID: "session-1", Sender: 1, Recipient: 2,
		Payload: payload, Transcript: strings.Repeat("a", 64),
	}
	raw, err := marshalPeerRound2Request(request)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	var encoded string
	if err = json.Unmarshal(fields["payload"], &encoded); err != nil {
		t.Fatalf("payload is no longer a JSON base64 string: %v", err)
	}
	if want := base64.StdEncoding.EncodeToString(payload); encoded != want {
		t.Fatalf("wire payload = %q, want %q", encoded, want)
	}
	var decoded peerRound2Request
	if err = json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.Payload, payload) {
		t.Fatalf("round-trip payload = %x, want %x", decoded.Payload, payload)
	}
	if decoded.SessionID != request.SessionID || decoded.Sender != request.Sender || decoded.Recipient != request.Recipient || decoded.Transcript != request.Transcript {
		t.Fatalf("round-trip metadata mismatch: %+v", decoded)
	}
}

func TestPeerRound2JSONRejectsUnknownFieldsAndInvalidBase64(t *testing.T) {
	transcript := strings.Repeat("a", 64)
	for name, raw := range map[string]string{
		"unknown field":     `{"session_id":"session-1","sender_id":1,"recipient_id":2,"payload":"AA==","transcript":"` + transcript + `","extra":true}`,
		"invalid base64":    `{"session_id":"session-1","sender_id":1,"recipient_id":2,"payload":"%%%","transcript":"` + transcript + `"}`,
		"duplicate sender":  `{"session_id":"session-1","sender_id":1,"sender_id":2,"recipient_id":2,"payload":"AA==","transcript":"` + transcript + `"}`,
		"duplicate payload": `{"session_id":"session-1","sender_id":1,"recipient_id":2,"payload":"AQ==","payload":"Ag==","transcript":"` + transcript + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var decoded peerRound2Request
			if err := json.Unmarshal([]byte(raw), &decoded); err == nil {
				t.Fatal("invalid peer request was accepted")
			}
		})
	}
}

func FuzzPeerRound2RequestUnmarshal(f *testing.F) {
	seed, err := marshalPeerRound2Request(peerRound2Request{
		SessionID: "session-1", Sender: 1, Recipient: 2,
		Payload: []byte{0x00, 0x01, 0x02}, Transcript: strings.Repeat("a", 64),
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"session_id":"session-1","sender_id":1,"recipient_id":2,"payload":"%%%","transcript":"` + strings.Repeat("a", 64) + `"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > maxRequestBytes {
			t.Skip()
		}
		var req peerRound2Request
		_ = json.Unmarshal(input, &req)
		storeWipe(req.Payload)
	})
}

func TestDecodeJSONRejectsDuplicateKeysAtEveryDepth(t *testing.T) {
	for name, body := range map[string]string{
		"top-level duplicate":   `{"session_id":"first","session_id":"second"}`,
		"nested duplicate":      `{"request":{"session_id":"first","session_id":"second"}}`,
		"case-folded duplicate": `{"request":{"session_id":"first","SESSION_ID":"second"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			var decoded struct {
				SessionID string `json:"session_id"`
				Request   struct {
					SessionID string `json:"session_id"`
				} `json:"request"`
			}
			if err := decodeJSON(recorder, request, &decoded); err == nil {
				t.Fatal("duplicate JSON object key was accepted")
			}
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
			}
		})
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"session_id":"one","request":{"session_id":"two"}}`))
	var decoded struct {
		SessionID string `json:"session_id"`
		Request   struct {
			SessionID string `json:"session_id"`
		} `json:"request"`
	}
	if err := decodeJSON(recorder, request, &decoded); err != nil {
		t.Fatalf("valid JSON rejected: %v", err)
	}
	if decoded.SessionID != "one" || decoded.Request.SessionID != "two" {
		t.Fatalf("unexpected decoded request: %+v", decoded)
	}
}

func FuzzValidateJSONNoDuplicateKeys(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`{"session_id":"one"}`,
		`{"session_id":"one","session_id":"two"}`,
		`{"request":{"session_id":"one","SESSION_ID":"two"}}`,
		`{"items":[{"id":1},{"id":2}]}`,
		`{"escaped":"\\u0061","nested":{"ok":true}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > maxRequestBytes {
			t.Skip()
		}
		_ = validateJSONNoDuplicateKeys(input)
	})
}
