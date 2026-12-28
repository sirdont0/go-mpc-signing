package audit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func newTestHTTPAnchor(t *testing.T) (*httptest.Server, *HTTPCheckpointAnchor, func() Checkpoint) {
	t.Helper()
	var mu sync.Mutex
	head := &Checkpoint{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/streams/test-stream/checkpoint" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(*head)
		case http.MethodPut:
			var update checkpointUpdate
			if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
				http.Error(w, "invalid update", http.StatusBadRequest)
				return
			}
			if *head == update.Next {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if *head != update.Expected || update.Next.Sequence != update.Expected.Sequence+1 || !validCheckpoint(update.Next) {
				w.WriteHeader(http.StatusConflict)
				return
			}
			*head = update.Next
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	client := server.Client()
	client.Timeout = 2 * time.Second
	anchor, err := NewHTTPCheckpointAnchor(server.URL, "test-stream", client)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	return server, anchor, func() Checkpoint {
		mu.Lock()
		defer mu.Unlock()
		return *head
	}
}

func TestHTTPCheckpointAnchorEndToEndAndIdempotentAdvance(t *testing.T) {
	server, anchor, remoteHead := newTestHTTPAnchor(t)
	defer server.Close()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := OpenAnchored(path, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if err = logger.Record(Event{Event: "sign_prepared", SessionID: "session-1", PartyIDs: []uint16{1, 2}, Result: "reserved"}); err != nil {
		t.Fatal(err)
	}
	localHead, err := Verify(path)
	if err != nil || localHead.Sequence != 1 || remoteHead() != localHead {
		t.Fatalf("HTTP anchor did not persist the checkpoint: local=%+v remote=%+v err=%v", localHead, remoteHead(), err)
	}
	if err = anchor.Advance(Checkpoint{}, localHead); err != nil {
		t.Fatalf("idempotent retry was not accepted: %v", err)
	}
	if _, err = OpenAnchored(path, anchor); err != nil {
		t.Fatalf("anchored log did not reopen: %v", err)
	}
	wrong := Checkpoint{Sequence: 1, Hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	if err = anchor.Advance(Checkpoint{}, wrong); err == nil {
		t.Fatal("conflicting checkpoint transition was accepted")
	}
}

func TestHTTPCheckpointAnchorRejectsUnsafeConfiguration(t *testing.T) {
	client := &http.Client{Timeout: time.Second}
	for _, endpoint := range []string{"http://anchor.invalid", "https://user:pass@anchor.invalid", "https://anchor.invalid?token=secret"} {
		if _, err := NewHTTPCheckpointAnchor(endpoint, "stream", client); err == nil {
			t.Fatalf("unsafe endpoint accepted: %s", endpoint)
		}
	}
	if _, err := NewHTTPCheckpointAnchor("https://anchor.invalid", "stream", &http.Client{}); err == nil {
		t.Fatal("unbounded HTTP client accepted")
	}
	if _, err := NewHTTPCheckpointAnchor("https://anchor.invalid", "../stream", client); err == nil {
		t.Fatal("path-like stream identifier accepted")
	}
	if _, err := decodeCheckpoint([]byte(`{"sequence":0,"sequence":1,"hash":""}`)); err == nil {
		t.Fatal("duplicate checkpoint response field accepted")
	}
}

func TestHTTPCheckpointAnchorRejectsNullCheckpointFields(t *testing.T) {
	for _, body := range []string{
		`{"sequence":null,"hash":""}`,
		`{"sequence":0,"hash":null}`,
		`{"sequence":null,"hash":null}`,
	} {
		if _, err := decodeCheckpoint([]byte(body)); err == nil {
			t.Fatalf("null checkpoint field accepted: %s", body)
		}
	}
	if checkpoint, err := decodeCheckpoint([]byte(`{"sequence":0,"hash":""}`)); err != nil || checkpoint != (Checkpoint{}) {
		t.Fatalf("valid genesis checkpoint rejected: %+v err=%v", checkpoint, err)
	}
}
