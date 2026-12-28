package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"example.com/standalone-mpc/internal/coordinator"
	"example.com/standalone-mpc/internal/node"
	"example.com/standalone-mpc/internal/protocol"
	"example.com/standalone-mpc/internal/store"
	"example.com/standalone-mpc/internal/transport"
	"example.com/standalone-mpc/pkg/mpcprofile"
)

const demoPassphrase = "demo-only-passphrase-not-for-production"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "demo":
		err = runDemo(os.Args[2:])
	case "help", "-h", "--help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mpc:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`Standalone MPC Signing Service

Commands:
  mpc demo   Run a complete local two-process DKG + FROST signing demo.
  mpc serve  Run one participant process with mTLS.

Participant configuration is supplied with flags; the keystore passphrase
must be provided through MPC_PASSPHRASE, never as a command-line argument.`)
}

func runServe(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	backend := flags.String("backend", string(mpcprofile.FROST), "standalone backend (research-only backends are rejected)")
	id := flags.String("id", "0", "participant ID (1 or 2)")
	peerID := flags.String("peer-id", "0", "peer participant ID (1 or 2)")
	listen := flags.String("listen", "127.0.0.1:9101", "listen address")
	peerURL := flags.String("peer-url", "", "peer HTTPS URL")
	dataDir := flags.String("data-dir", "", "private participant data directory")
	cert := flags.String("cert", "", "participant certificate PEM")
	key := flags.String("key", "", "participant private key PEM")
	ca := flags.String("ca", "", "trusted CA certificate PEM")
	approvalKey := flags.String("approval-public-key", "", "optional independent Ed25519 authority public key (64 hex characters; requires signed intent)")
	allowedPurposes := flags.String("allowed-purposes", "", "comma-separated locally approved signing purposes; empty denies all signing")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if err := mpcprofile.RequireStandalone(mpcprofile.ID(*backend)); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("serve takes no positional arguments")
	}
	idValue, err := strconv.ParseUint(*id, 10, 16)
	if err != nil || idValue == 0 || idValue > 2 {
		return errors.New("participant ID must be 1 or 2")
	}
	peerIDValue, err := strconv.ParseUint(*peerID, 10, 16)
	if err != nil || peerIDValue == 0 || peerIDValue > 2 || peerIDValue == idValue {
		return errors.New("peer participant ID must be the other ID (1 or 2)")
	}
	var authority ed25519.PublicKey
	if *approvalKey != "" {
		decoded, decodeErr := hex.DecodeString(*approvalKey)
		if decodeErr != nil || len(decoded) != ed25519.PublicKeySize {
			return errors.New("approval-public-key must be 64 hex characters")
		}
		authority = ed25519.PublicKey(decoded)
	}
	passphrase := os.Getenv("MPC_PASSPHRASE")
	// Lock before New loads and recovers the journal. Competing CLI processes
	// cannot independently reserve operations against stale in-memory state.
	lock, err := store.LockParticipantDir(*dataDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	participant, err := node.New(node.Config{
		ID: uint16(idValue), PeerID: uint16(peerIDValue), Listen: *listen, PeerURL: *peerURL,
		DataDir: *dataDir, CertFile: *cert, KeyFile: *key, CAFile: *ca, Passphrase: passphrase,
		AllowedPurposes: splitPurposes(*allowedPurposes), ApprovalPublicKey: authority,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return participant.Serve(ctx)
}

func runDemo(args []string) error {
	flags := flag.NewFlagSet("demo", flag.ContinueOnError)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("demo takes no positional arguments")
	}
	root, err := os.MkdirTemp("", "standalone-mpc-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	// #nosec G302 -- a private temporary directory must be 0700, not 0600.
	if err = os.Chmod(root, 0o700); err != nil {
		return err
	}
	pki, err := transport.GenerateDemoPKI(filepath.Join(root, "pki"))
	if err != nil {
		return err
	}
	port1, err := freePort()
	if err != nil {
		return err
	}
	port2, err := freePort()
	if err != nil {
		return err
	}
	url1 := fmt.Sprintf("https://127.0.0.1:%d", port1)
	url2 := fmt.Sprintf("https://127.0.0.1:%d", port2)
	executable, err := os.Executable()
	if err != nil {
		return err
	}

	commands := []*exec.Cmd{
		// #nosec G204 -- os.Executable() selects this binary; args are constants or locally generated values; no shell is used.
		exec.Command(executable, "serve", "--id=1", "--peer-id=2", "--listen", fmt.Sprintf("127.0.0.1:%d", port1), "--peer-url", url2, "--data-dir", filepath.Join(root, "party-1"), "--cert", pki.Party1Cert, "--key", pki.Party1Key, "--ca", pki.CAFile, "--allowed-purposes=demo-transaction"),
		// #nosec G204 -- os.Executable() selects this binary; args are constants or locally generated values; no shell is used.
		exec.Command(executable, "serve", "--id=2", "--peer-id=1", "--listen", fmt.Sprintf("127.0.0.1:%d", port2), "--peer-url", url1, "--data-dir", filepath.Join(root, "party-2"), "--cert", pki.Party2Cert, "--key", pki.Party2Key, "--ca", pki.CAFile, "--allowed-purposes=demo-transaction"),
	}
	for _, command := range commands {
		command.Env = withEnv(os.Environ(), "MPC_PASSPHRASE", demoPassphrase)
		command.Stdout, command.Stderr = os.Stdout, os.Stderr
		if err = command.Start(); err != nil {
			stopChildren(commands)
			return fmt.Errorf("start participant process: %w", err)
		}
	}
	defer stopChildren(commands)

	party1, err := coordinator.NewParticipantClient(1, url1, pki.CoordinatorCert, pki.CoordinatorKey, pki.CAFile)
	if err != nil {
		return err
	}
	defer party1.Close()
	party2, err := coordinator.NewParticipantClient(2, url2, pki.CoordinatorCert, pki.CoordinatorKey, pki.CAFile)
	if err != nil {
		return err
	}
	defer party2.Close()
	coord := &coordinator.Coordinator{Party1: party1, Party2: party2}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err = waitForParticipants(ctx, coord); err != nil {
		return err
	}

	keySession, err := randomID("keygen")
	if err != nil {
		return err
	}
	keyInfo, err := coord.GenerateKey(ctx, keySession)
	if err != nil {
		return fmt.Errorf("distributed key generation: %w", err)
	}
	signSession, err := randomID("sign")
	if err != nil {
		return err
	}
	operationID, err := randomID("operation")
	if err != nil {
		return err
	}
	request := protocol.SigningRequest{
		SessionID: signSession, OperationID: operationID,
		Purpose: "demo-transaction", Context: []byte("local-two-party-demo"),
		Message: []byte("synthetic transaction: transfer 1 demo token"),
	}
	result, err := coord.Sign(ctx, keyInfo, request)
	if err != nil {
		return fmt.Errorf("threshold signing: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(result.PublicKey), result.SigningBytes, result.Signature) {
		return errors.New("final independent Ed25519 verification failed")
	}
	fmt.Println("\nMPC demo completed")
	fmt.Printf("participants: 1 + 2 (2-of-2)\nkey ID: %s\npublic key: %s\noperation ID: %s\nsigning digest: %s\nsignature: %s\nverification: PASS (crypto/ed25519)\n",
		keyInfo.KeyID, hex.EncodeToString(result.PublicKey), result.OperationID, result.Digest, hex.EncodeToString(result.Signature))
	fmt.Println("secret shares and DKG round-2 packages were not returned by the coordinator API")
	return nil
}

func waitForParticipants(ctx context.Context, coord *coordinator.Coordinator) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := coord.Health(ctx); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("participants did not become ready: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func freePort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func randomID(prefix string) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + "-" + hex.EncodeToString(b), nil
}

func splitPurposes(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func withEnv(environment []string, key, value string) []string {
	out := make([]string, 0, len(environment)+1)
	prefix := key + "="
	for _, item := range environment {
		if !strings.HasPrefix(item, prefix) {
			out = append(out, item)
		}
	}
	return append(out, prefix+value)
}

func stopChildren(commands []*exec.Cmd) {
	for _, command := range commands {
		if command != nil && command.Process != nil {
			_ = command.Process.Signal(os.Interrupt)
		}
	}
	for _, command := range commands {
		if command != nil && command.Process != nil {
			_ = command.Wait()
		}
	}
}
