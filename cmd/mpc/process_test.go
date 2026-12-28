package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/coordinator"
	"example.com/standalone-mpc/internal/protocol"
	"example.com/standalone-mpc/internal/store"
	"example.com/standalone-mpc/internal/transport"
)

// Re-exec the actual serve path, rather than a goroutine pretending to be
// an independent process. No real key, endpoint, or money is used.
func TestMPCParticipantWorker(t *testing.T) {
	if os.Getenv("MPC_TEST_WORKER") != "1" {
		t.Skip("child process only")
	}
	for i, arg := range os.Args {
		if arg == "--" {
			if err := runServe(os.Args[i+1:]); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("missing participant arguments")
}

func TestProcessRestartRejectsReplay(t *testing.T) { processRestartAndStress(t, 0) }
func TestProcessStress(t *testing.T) {
	if os.Getenv("MPC_LAB_STRESS") != "1" {
		t.Skip("enable with MPC_LAB_STRESS=1")
	}
	processRestartAndStress(t, 20)
}
func processRestartAndStress(t *testing.T, waves int) {
	root := t.TempDir()
	pki, err := transport.GenerateDemoPKI(filepath.Join(root, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var ports [2]int
	for i := range ports {
		ports[i], err = freePort()
		if err != nil {
			t.Fatal(err)
		}
	}
	urls := [2]string{fmt.Sprintf("https://127.0.0.1:%d", ports[0]), fmt.Sprintf("https://127.0.0.1:%d", ports[1])}
	certs := [2]string{pki.Party1Cert, pki.Party2Cert}
	keys := [2]string{pki.Party1Key, pki.Party2Key}
	dirs := [2]string{filepath.Join(root, "party-1"), filepath.Join(root, "party-2")}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(60+waves*10)*time.Second)
	defer cancel()
	var cmds [2]*exec.Cmd
	command := func(i int, parent context.Context) *exec.Cmd {
		args := []string{"-test.run=^TestMPCParticipantWorker$", "-test.timeout=6m", "--",
			fmt.Sprintf("--id=%d", i+1), fmt.Sprintf("--peer-id=%d", 2-i),
			fmt.Sprintf("--listen=127.0.0.1:%d", ports[i]), "--peer-url=" + urls[1-i],
			"--data-dir=" + dirs[i], "--cert=" + certs[i], "--key=" + keys[i], "--ca=" + pki.CAFile, "--allowed-purposes=transaction"}
		cmd := exec.CommandContext(parent, exe, args...)
		cmd.Env = withEnv(withEnv(os.Environ(), "MPC_TEST_WORKER", "1"), "MPC_PASSPHRASE", demoPassphrase)
		return cmd
	}
	start := func(i int) {
		t.Helper()
		cmd := command(i, ctx)
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds[i] = cmd
	}
	kill := func(i int) {
		t.Helper()
		if cmds[i] == nil {
			return
		}
		if err := cmds[i].Process.Kill(); err != nil {
			t.Errorf("kill participant %d: %v", i, err)
		}
		if err := cmds[i].Wait(); err == nil {
			t.Errorf("participant %d did not exit after SIGKILL", i)
		}
		cmds[i] = nil
	}
	defer func() {
		for i := range cmds {
			if cmds[i] != nil {
				_ = cmds[i].Process.Kill()
				_ = cmds[i].Wait()
			}
		}
	}()
	for i := range cmds {
		start(i)
	}
	var clients [2]*coordinator.ParticipantClient
	for i := range clients {
		clients[i], err = coordinator.NewParticipantClient(uint16(i+1), urls[i], pki.CoordinatorCert, pki.CoordinatorKey, pki.CAFile)
		if err != nil {
			t.Fatal(err)
		}
		defer clients[i].Close()
	}
	c := &coordinator.Coordinator{Party1: clients[0], Party2: clients[1]}
	wait := func() {
		t.Helper()
		readyCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		if err := waitForParticipants(readyCtx, c); err != nil {
			t.Fatal(err)
		}
	}
	wait()
	// A second OS process cannot load/recover the same operation journal.
	dupCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	output, err := command(0, dupCtx).CombinedOutput()
	if err == nil || !strings.Contains(string(output), "data directory is already locked") {
		t.Fatal("duplicate data-directory process was not rejected by the lock")
	}

	// Kill one process with a DKG reservation, reopen the same directory,
	// and verify that the exact previous session is durably burned.
	var response map[string]string
	for _, p := range clients {
		if err = p.Post(ctx, "/v1/dkg/start", map[string]string{"session_id": "interrupted-dkg"}, &response); err != nil {
			t.Fatal(err)
		}
	}
	kill(0)
	clients[0].Close()
	start(0)
	wait()
	if err = clients[0].Post(ctx, "/v1/dkg/start", map[string]string{"session_id": "interrupted-dkg"}, &response); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("interrupted DKG replay accepted: %v", err)
	}
	if err = clients[1].Post(ctx, "/v1/dkg/abort", map[string]string{"session_id": "interrupted-dkg"}, &response); err != nil {
		t.Fatal(err)
	}
	key, err := c.GenerateKey(ctx, "fresh-dkg")
	if err != nil {
		t.Fatal(err)
	}

	// Repeat with each participant: a commitment exists before SIGKILL.
	// An absent participant produces no signature; after restart the same
	// session and operation (under a fresh session) are rejected.
	for i := range clients {
		request := protocol.SigningRequest{SessionID: fmt.Sprintf("interrupted-sign-%d", i), OperationID: fmt.Sprintf("interrupted-operation-%d", i), Purpose: "transaction", Message: []byte("synthetic"), Context: []byte("restart-test")}
		for _, p := range clients {
			if err = p.Post(ctx, "/v1/sign/prepare", map[string]any{"request": request}, &response); err != nil {
				t.Fatal(err)
			}
		}
		kill(i)
		clients[i].Close()
		// No network connection to the dead process, independent of the other participant.
		if err = clients[i].Get(ctx, "/healthz", &response); err == nil {
			t.Fatal("killed participant still reachable")
		}
		offline := request
		offline.SessionID += "-offline"
		offline.OperationID += "-offline"
		if result, signErr := c.Sign(ctx, key, offline); signErr == nil || result != nil {
			t.Fatal("signature returned with a killed participant")
		}
		start(i)
		wait()
		if err = clients[i].Post(ctx, "/v1/sign/prepare", map[string]any{"request": request}, &response); err == nil || !strings.Contains(err.Error(), "409") {
			t.Fatalf("interrupted signing replay accepted: %v", err)
		}
		changed := request
		changed.SessionID += "-new"
		if err = clients[i].Post(ctx, "/v1/sign/prepare", map[string]any{"request": changed}, &response); err == nil || !strings.Contains(err.Error(), "409") {
			t.Fatalf("operation replay via new session accepted: %v", err)
		}
		if err = clients[1-i].Post(ctx, "/v1/sign/abort", map[string]string{"session_id": request.SessionID}, &response); err != nil {
			t.Fatal(err)
		}
		j, err := store.OpenJournal(filepath.Join(dirs[i], "operations.json"))
		if err != nil {
			t.Fatal(err)
		}
		record, ok := j.Record(request.SessionID)
		if !ok || record.Status != "aborted" {
			t.Fatal("recovered operation was not terminal")
		}
	}
	fresh := protocol.SigningRequest{SessionID: "post-restart-sign", OperationID: "post-restart-operation", Purpose: "transaction", Message: []byte("synthetic post restart")}
	result, err := c.Sign(ctx, key, fresh)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(key.VerificationKey), result.SigningBytes, result.Signature) {
		t.Fatal("original key no longer verifies after restart")
	}
	if waves > 0 {
		const concurrency = 12
		type observation struct {
			latency time.Duration
			err     error
		}
		samples := make([]time.Duration, 0, waves*concurrency)
		start := time.Now()
		for wave := range waves {
			out := make(chan observation, concurrency)
			for i := range concurrency {
				go func(n int) {
					req := protocol.SigningRequest{SessionID: fmt.Sprintf("stress-session-%d", n), OperationID: fmt.Sprintf("stress-operation-%d", n), Purpose: "transaction", Message: []byte(fmt.Sprintf("synthetic stress %d", n))}
					begin := time.Now()
					signed, err := c.Sign(ctx, key, req)
					if err == nil && (signed == nil || !ed25519.Verify(ed25519.PublicKey(key.VerificationKey), signed.SigningBytes, signed.Signature)) {
						err = fmt.Errorf("invalid signature %d", n)
					}
					out <- observation{time.Since(begin), err}
				}(wave*concurrency + i)
			}
			var failed error
			for range concurrency {
				r := <-out
				samples = append(samples, r.latency)
				if r.err != nil {
					failed = r.err
				}
			}
			if failed != nil {
				t.Fatal(failed)
			}
		}
		wall := time.Since(start)
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		p := func(pct int) time.Duration { return samples[(len(samples)*pct+99)/100-1] }
		t.Logf("FROST_STRESS n=%d concurrency=%d wall_ms=%d throughput_ops_s=%.2f p50/p95/p99_ms=%d/%d/%d", len(samples), concurrency, wall.Milliseconds(), float64(len(samples))/wall.Seconds(), p(50).Milliseconds(), p(95).Milliseconds(), p(99).Milliseconds())
		for i := range dirs {
			j, err := store.OpenJournal(filepath.Join(dirs[i], "operations.json"))
			if err != nil {
				t.Fatal(err)
			}
			for n := range waves * concurrency {
				r, ok := j.Record(fmt.Sprintf("stress-session-%d", n))
				if !ok || r.Status != "signed" {
					t.Fatalf("stress durable marker missing for party %d operation %d", i, n)
				}
			}
		}
	}
	for i := range dirs {
		path := filepath.Join(dirs[i], "audit.jsonl")
		head, err := audit.Verify(path)
		if err != nil || head.Sequence == 0 {
			t.Fatalf("audit chain after restart invalid: %+v %v", head, err)
		}
		checkProcessAudit(t, path, fresh, result)
	}
	t.Log("real process SIGKILL, exclusive ownership, DKG/sign replay rejection, and original key verified after restart")
}

func checkProcessAudit(t *testing.T, path string, request protocol.SigningRequest, result *coordinator.SignResult) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	completed := 0
	for {
		var event struct {
			Time        time.Time `json:"time"`
			Event       string    `json:"event"`
			SessionID   string    `json:"session_id"`
			OperationID string    `json:"operation_id"`
			KeyID       string    `json:"key_id"`
			PartyIDs    []uint16  `json:"party_ids"`
			Purpose     string    `json:"purpose"`
			Digest      string    `json:"digest"`
			Result      string    `json:"result"`
			Sequence    uint64    `json:"sequence"`
			Previous    string    `json:"previous_hash"`
			Hash        string    `json:"hash"`
		}
		err := decoder.Decode(&event)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal("audit record does not match the metadata-only schema")
		}
		if event.Event != "sign_completed" || event.OperationID != request.OperationID {
			continue
		}
		completed++
		if event.SessionID != request.SessionID || event.Digest != result.Digest ||
			event.Purpose != request.Purpose || !slices.Equal(event.PartyIDs, []uint16{1, 2}) ||
			event.Result != "signature_share_created" {
			t.Fatal("completion record does not match the operation, parties, or local outcome")
		}
	}
	if completed != 1 {
		t.Fatalf("want one completion audit record for the signed operation, got %d", completed)
	}
}
