package coordinator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"example.com/standalone-mpc/internal/transport"
)

type ParticipantClient struct {
	ID      uint16
	baseURL string
	http    *http.Client
}

func NewParticipantClient(id uint16, baseURL, certFile, keyFile, caFile string) (*ParticipantClient, error) {
	if id == 0 || id > 2 {
		return nil, fmt.Errorf("unsupported participant ID %d", id)
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return nil, fmt.Errorf("participant URL must be https and contain no credentials")
	}
	tlsConfig, err := transport.LoadClientTLS(certFile, keyFile, caFile, fmt.Sprintf("participant-%d", id))
	if err != nil {
		return nil, err
	}
	return &ParticipantClient{
		ID: id, baseURL: strings.TrimRight(baseURL, "/"),
		http: &http.Client{
			Transport: &http.Transport{TLSClientConfig: tlsConfig},
			Timeout:   10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *ParticipantClient) Close() { c.http.CloseIdleConnections() }

func (c *ParticipantClient) Get(ctx context.Context, path string, response any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	return c.do(request, response)
}

func (c *ParticipantClient) Post(ctx context.Context, path string, requestBody, responseBody any) error {
	b, err := json.Marshal(requestBody)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	return c.do(request, responseBody)
}

func (c *ParticipantClient) do(request *http.Request, responseBody any) error {
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
	if err != nil {
		return err
	}
	if len(b) > 1<<20 {
		return fmt.Errorf("participant response exceeds 1 MiB")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var failure struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &failure)
		if failure.Error == "" {
			failure.Error = response.Status
		}
		return fmt.Errorf("participant-%d returned HTTP %d: %s", c.ID, response.StatusCode, failure.Error)
	}
	if responseBody == nil || len(b) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(responseBody); err != nil {
		return fmt.Errorf("decode participant-%d response: %w", c.ID, err)
	}
	return nil
}
