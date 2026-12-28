package node_test

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"example.com/standalone-mpc/internal/coordinator"
	"example.com/standalone-mpc/internal/protocol"
)

// Relay TLS bytes unchanged, so the real participant still authenticates the
// coordinator and vice versa. A new accepted socket can be reset on demand.
func TestDelayedAndResetTransport(t *testing.T) {
	system := startTestSystem(t)
	key := system.generateKey(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	target := strings.TrimPrefix(system.url1, "https://")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	blocked := false
	active := map[net.Conn]struct{}{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if blocked {
				mu.Unlock()
				conn.Close()
				continue
			}
			active[conn] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { conn.Close(); mu.Lock(); delete(active, conn); mu.Unlock() }()
				upstream, err := net.DialTimeout("tcp", target, time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				// Small deterministic latency at connection establishment; not a WAN benchmark.
				time.Sleep(40 * time.Millisecond)
				done := make(chan struct{})
				go func() { _, _ = io.Copy(upstream, conn); upstream.Close(); close(done) }()
				_, _ = io.Copy(conn, upstream)
				conn.Close()
				<-done
			}()
		}
	}()
	defer func() {
		listener.Close()
		mu.Lock()
		for c := range active {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	client, err := coordinator.NewParticipantClient(1, "https://"+listener.Addr().String(), system.pki.CoordinatorCert, system.pki.CoordinatorKey, system.pki.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	coord := &coordinator.Coordinator{Party1: client, Party2: system.party2}
	req := func(id string) protocol.SigningRequest {
		return protocol.SigningRequest{SessionID: "net-session-" + id, OperationID: "net-operation-" + id, Purpose: "transaction", Message: []byte("synthetic transport test")}
	}
	verify := func(id string) {
		t.Helper()
		result, err := coord.Sign(ctx, key, req(id))
		if err != nil {
			t.Fatal(err)
		}
		if !ed25519.Verify(ed25519.PublicKey(key.VerificationKey), result.SigningBytes, result.Signature) {
			t.Fatal("invalid signature")
		}
	}
	verify("delayed")
	// Reserve before severing the network, then prove that no complete round
	// can reach the participant through the reset relay.
	interrupted := req("interrupted")
	var response map[string]string
	if err = client.Post(ctx, "/v1/sign/prepare", map[string]any{"request": interrupted}, &response); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	blocked = true
	for c := range active {
		c.Close()
	}
	mu.Unlock()
	if result, signErr := coord.Sign(ctx, key, interrupted); signErr == nil || result != nil {
		t.Fatal("signature returned across network reset")
	}
	mu.Lock()
	blocked = false
	mu.Unlock()
	client.Close()
	// Resolve ambiguous state through the healthy authenticated direct path.
	if err = system.party1.Post(ctx, "/v1/sign/abort", map[string]string{"session_id": interrupted.SessionID}, &response); err != nil {
		t.Fatal(err)
	}
	if result, signErr := coord.Sign(ctx, key, interrupted); signErr == nil || result != nil {
		t.Fatal("interrupted operation replayed after recovery")
	}
	verify("recovered")
}
