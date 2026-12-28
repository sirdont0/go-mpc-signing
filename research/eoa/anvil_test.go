package eoa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
)

// Official Foundry v1.11.0 per-platform manifest digests, not moving tags.
func anvilImage() (string, error) {
	const prefix = "ghcr.io/foundry-rs/foundry@sha256:"
	switch runtime.GOARCH {
	case "arm64":
		return prefix + "b8990eb9d5245ac98aa96769c9fb673d80d29b94cbd6474ea93535a80a942d81", nil
	case "amd64":
		return prefix + "31f52859173539e66d63e1d025fd5f0920103303c2dfe60e99cddd7816866b0b", nil
	default:
		return "", errors.New("no pinned Anvil image for this architecture")
	}
}

// Spawn an isolated local Anvil with no pre-funded accounts, no fork URL,
// no mounted host files and a Docker-assigned loopback port. No caller-supplied
// RPC address or chain is accepted. The only funded account is the synthetic
// public DKG address. The process is stopped even on test failure.
func launchAnvil(t *testing.T) (*rpc.Client, *ethclient.Client) {
	t.Helper()
	image, err := anvilImage()
	if err != nil {
		t.Fatal(err)
	}
	name := "mpc-anvil-lab-" + freshID()[:20]
	docker := func(ctx context.Context, args ...string) (string, error) {
		b, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(string(b)))
		}
		return strings.TrimSpace(string(b)), nil
	}
	// Register cleanup before starting, so an interrupted docker run cannot
	// leave a container created by this test alive. The unique name is ours.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := docker(ctx, "rm", "-f", name)
		if err != nil && !strings.Contains(err.Error(), "No such container") {
			t.Errorf("Anvil cleanup: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	_, err = docker(ctx, "run", "--rm", "--detach", "--name", name, "--pull=never", "--publish", "127.0.0.1::8545", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--entrypoint", "anvil", image, "--host", "0.0.0.0", "--port", "8545", "--chain-id", "1337", "--accounts", "0", "--silent")
	if err != nil {
		t.Fatal(err)
	}
	port, err := docker(ctx, "port", name, "8545/tcp")
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(port)
	n, parseErr := strconv.Atoi(portText)
	if err != nil || parseErr != nil || host != "127.0.0.1" || n < 1 || n > 65535 {
		t.Fatal("Anvil is not bound to a single loopback port")
	}
	// No proxy or redirects; only the Docker-assigned loopback endpoint.
	transport := &http.Transport{Proxy: nil}
	t.Cleanup(transport.CloseIdleConnections)
	httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("RPC redirects rejected") }}
	rpcClient, err := rpc.DialOptions(ctx, "http://"+net.JoinHostPort(host, portText), rpc.WithHTTPClient(httpClient))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rpcClient.Close)
	var version string
	for {
		err = rpcClient.CallContext(ctx, &version, "web3_clientVersion")
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("Anvil readiness timeout")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !strings.Contains(strings.ToLower(version), "anvil") {
		t.Fatal("unexpected RPC implementation")
	}
	client := ethclient.NewClient(rpcClient)
	id, err := client.ChainID(ctx)
	if err != nil || id == nil || id.Cmp(big.NewInt(int64(localEVM))) != 0 {
		t.Fatal("unexpected Anvil chain ID")
	}
	var accounts []common.Address
	if err = rpcClient.CallContext(ctx, &accounts, "eth_accounts"); err != nil || len(accounts) != 0 {
		t.Fatal("Anvil exposed prefunded signer accounts")
	}
	t.Logf("ANVIL version=%s image=%s", version, image)
	return rpcClient, client
}

func TestDurableAnvilPipeline(t *testing.T) {
	if os.Getenv("EOA_LAB_ANVIL") != "1" {
		t.Skip("enable with EOA_LAB_ANVIL=1; requires pinned Docker image")
	}
	for _, kind := range []string{"CMP", "GG18"} {
		t.Run(kind, func(t *testing.T) {
			rpcClient, client := launchAnvil(t)
			h := newDurableHarness(t, kind)
			key := h.success("dkg", nil)
			profile := profileFor(kind, key[0].Public, h.authority)
			pub, err := crypto.DecompressPubkey(profile.Public)
			if err != nil {
				t.Fatal(err)
			}
			sender := crypto.PubkeyToAddress(*pub)
			initial := big.NewInt(1_000_000_000_000_000_000)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var ignored json.RawMessage
			if err = rpcClient.CallContext(ctx, &ignored, "anvil_setBalance", sender, hexutil.EncodeBig(initial)); err != nil {
				t.Fatal(err)
			}
			var raws [][]byte
			// Each h.success re-execs two workers; one persistent DKG across three restarts.
			for i := range 5 {
				res := h.success("sign", []signedIntent{makeIntent(t, profile, h.signer, uint64(i))})
				if len(res[0].Signed) != 1 || len(res[1].Signed) != 1 || !bytes.Equal(res[0].Signed[0], res[1].Signed[0]) {
					t.Fatal("Anvil signing mismatch")
				}
				raws = append(raws, res[0].Signed[0])
			}
			verifyLocalSequence(t, raws, pub, initial, client, func(ctx context.Context, hash common.Hash) (*types.Receipt, error) {
				for {
					r, err := client.TransactionReceipt(ctx, hash)
					if err == nil {
						return r, nil
					}
					if !errors.Is(err, ethereum.NotFound) {
						return nil, err
					}
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(50 * time.Millisecond):
					}
				}
			})
			t.Logf("ANVIL_E2E %s receipts=%d persisted_key_restarts=%d", kind, len(raws), len(raws))
		})
	}
}
