package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
)

const maxAnchorResponseBytes = 4 << 10

type HTTPCheckpointAnchor struct {
	endpoint string
	client   *http.Client
}

type checkpointUpdate struct {
	Expected Checkpoint `json:"expected"`
	Next     Checkpoint `json:"next"`
}

// NewHTTPCheckpointAnchor creates a client for the reference checkpoint API.
// The caller must supply a bounded http.Client whose Transport authenticates
// the independent anchor service (normally TLS with mutual certificate auth).
// Redirects are disabled so credentials and checkpoint data cannot be sent to
// an unapproved origin.
func NewHTTPCheckpointAnchor(endpoint, streamID string, client *http.Client) (*HTTPCheckpointAnchor, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("audit anchor endpoint must be an https URL without credentials, query, or fragment")
	}
	if streamID == "" || len(streamID) > 128 || strings.TrimSpace(streamID) != streamID {
		return nil, errors.New("audit anchor stream ID must contain 1..128 URL-safe characters")
	}
	for _, r := range streamID {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return nil, errors.New("audit anchor stream ID must contain only letters, digits, dot, underscore, or hyphen")
		}
	}
	if client == nil || client.Timeout <= 0 {
		return nil, errors.New("audit anchor HTTP client must have a positive timeout")
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + "/v1/streams/" + streamID + "/checkpoint"
	parsed.RawPath = ""
	return &HTTPCheckpointAnchor{endpoint: parsed.String(), client: &clientCopy}, nil
}

func (a *HTTPCheckpointAnchor) Current() (Checkpoint, error) {
	request, err := http.NewRequest(http.MethodGet, a.endpoint, nil)
	if err != nil {
		return Checkpoint{}, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := a.client.Do(request)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("request external checkpoint: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Checkpoint{}, fmt.Errorf("external checkpoint returned HTTP %d", response.StatusCode)
	}
	body, err := readAnchorBody(response.Body)
	if err != nil {
		return Checkpoint{}, err
	}
	checkpoint, err := decodeCheckpoint(body)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("decode external checkpoint: %w", err)
	}
	if !validCheckpoint(checkpoint) {
		return Checkpoint{}, errors.New("external checkpoint is malformed")
	}
	return checkpoint, nil
}

func (a *HTTPCheckpointAnchor) Advance(expected, next Checkpoint) error {
	if expected.Sequence == math.MaxUint64 || !validCheckpoint(expected) || !validCheckpoint(next) || next.Sequence != expected.Sequence+1 {
		return errors.New("invalid audit checkpoint transition")
	}
	body, err := json.Marshal(checkpointUpdate{Expected: expected, Next: next})
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPut, a.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response, err := a.client.Do(request)
	if err != nil {
		return fmt.Errorf("advance external checkpoint: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxAnchorResponseBytes))
		return nil
	}
	if response.StatusCode == http.StatusConflict {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxAnchorResponseBytes))
		current, currentErr := a.Current()
		if currentErr == nil && current == next {
			return nil // the previous request committed but its response was lost
		}
		if currentErr != nil {
			return fmt.Errorf("external checkpoint compare-and-advance conflict; reread failed: %w", currentErr)
		}
		return fmt.Errorf("external checkpoint compare-and-advance conflict (current=%+v)", current)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxAnchorResponseBytes))
	return fmt.Errorf("external checkpoint advance returned HTTP %d", response.StatusCode)
}

func readAnchorBody(reader io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxAnchorResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxAnchorResponseBytes {
		return nil, errors.New("external checkpoint response exceeds size limit")
	}
	return body, nil
}

func decodeCheckpoint(body []byte) (Checkpoint, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	opening, err := decoder.Token()
	if err != nil {
		return Checkpoint{}, err
	}
	if delimiter, ok := opening.(json.Delim); !ok || delimiter != '{' {
		return Checkpoint{}, errors.New("checkpoint response must be an object")
	}
	var checkpoint Checkpoint
	seen := make(map[string]struct{}, 2)
	for decoder.More() {
		keyToken, tokenErr := decoder.Token()
		if tokenErr != nil {
			return Checkpoint{}, tokenErr
		}
		key, ok := keyToken.(string)
		if !ok {
			return Checkpoint{}, errors.New("checkpoint field name must be a string")
		}
		if _, exists := seen[key]; exists {
			return Checkpoint{}, fmt.Errorf("duplicate checkpoint field %q", key)
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err = decoder.Decode(&raw); err != nil {
			return Checkpoint{}, err
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return Checkpoint{}, fmt.Errorf("checkpoint field %q must not be null", key)
		}
		switch key {
		case "sequence":
			err = json.Unmarshal(raw, &checkpoint.Sequence)
		case "hash":
			err = json.Unmarshal(raw, &checkpoint.Hash)
		default:
			return Checkpoint{}, fmt.Errorf("unknown checkpoint field %q", key)
		}
		if err != nil {
			return Checkpoint{}, fmt.Errorf("invalid checkpoint field %q: %w", key, err)
		}
	}
	closing, err := decoder.Token()
	if err != nil {
		return Checkpoint{}, err
	}
	if closing != json.Delim('}') || len(seen) != 2 {
		return Checkpoint{}, errors.New("checkpoint response must contain exactly sequence and hash")
	}
	var trailing any
	if err = decoder.Decode(&trailing); err != io.EOF {
		return Checkpoint{}, errors.New("trailing data in checkpoint response")
	}
	return checkpoint, nil
}
