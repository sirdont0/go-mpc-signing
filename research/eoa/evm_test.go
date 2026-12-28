package eoa

import (
	"context"
	"crypto/ecdsa"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/ethconfig"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/node"
)

// In-process, non-networked dev chain. No external RPC, real funds or private
// key are available. Only the public MPC address is funded in genesis.
func executeLocal(t *testing.T, raw []byte, pub *ecdsa.PublicKey) {
	t.Helper()
	executeLocalSequence(t, [][]byte{raw}, pub)
}

// Verify each consecutive transfer, receipt, balance, and nonce on one local
// chain, rather than resetting genesis between transactions.
func executeLocalSequence(t *testing.T, raws [][]byte, pub *ecdsa.PublicKey) {
	t.Helper()
	if len(raws) == 0 {
		t.Fatal("empty local pipeline")
	}
	sender := crypto.PubkeyToAddress(*pub)
	initial := big.NewInt(1_000_000_000_000_000_000)
	backend := simulated.NewBackend(types.GenesisAlloc{sender: {Balance: new(big.Int).Set(initial)}}, func(n *node.Config, _ *ethconfig.Config) {
		n.P2P.ListenAddr = ""
		n.P2P.NoDial = true
		n.P2P.MaxPeers = 0
		n.HTTPHost = ""
		n.WSHost = ""
		n.IPCPath = ""
	})
	defer func() {
		if err := backend.Close(); err != nil {
			t.Error(err)
		}
	}()
	verifyLocalSequence(t, raws, pub, initial, backend.Client(), func(ctx context.Context, hash common.Hash) (*types.Receipt, error) {
		backend.Commit()
		return backend.Client().TransactionReceipt(ctx, hash)
	})
}

type localChainClient interface {
	ChainID(context.Context) (*big.Int, error)
	SendTransaction(context.Context, *types.Transaction) error
	BalanceAt(context.Context, common.Address, *big.Int) (*big.Int, error)
	NonceAt(context.Context, common.Address, *big.Int) (uint64, error)
}

// Both independent EVM engines use precisely the same acceptance checks.
func verifyLocalSequence(t *testing.T, raws [][]byte, pub *ecdsa.PublicKey, initial *big.Int, client localChainClient, receiptFor func(context.Context, common.Hash) (*types.Receipt, error)) {
	t.Helper()
	if len(raws) == 0 {
		t.Fatal("empty local pipeline")
	}
	sender := crypto.PubkeyToAddress(*pub)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	id, err := client.ChainID(ctx)
	if err != nil || id == nil || id.Cmp(new(big.Int).SetUint64(uint64(localEVM))) != 0 {
		t.Fatal("unexpected local chain")
	}
	wantFrom := new(big.Int).Set(initial)
	wantTo := new(big.Int)
	from, err := client.BalanceAt(ctx, sender, nil)
	if err != nil || from.Cmp(initial) != 0 {
		t.Fatal("unexpected genesis funding")
	}
	nonce, err := client.NonceAt(ctx, sender, nil)
	if err != nil || nonce != 0 {
		t.Fatal("unexpected genesis nonce")
	}
	for i, raw := range raws {
		expected, _, err := approvedTxFor(uint64(i), localEVM)
		if err != nil {
			t.Fatal(err)
		}
		if err = verifySigned(raw, expected, pub); err != nil {
			t.Fatal(err)
		}
		sep, _, err := approvedTx(uint64(i))
		if err != nil {
			t.Fatal(err)
		}
		if verifySigned(raw, sep, pub) == nil {
			t.Fatal("local signature accepted as Sepolia")
		}
		var tx types.Transaction
		if err = tx.UnmarshalBinary(raw); err != nil {
			t.Fatal(err)
		}
		receiver := *tx.To()
		if err = client.SendTransaction(ctx, &tx); err != nil {
			t.Fatal(err)
		}
		receipt, err := receiptFor(ctx, tx.Hash())
		if err != nil {
			t.Fatal(err)
		}
		if receipt == nil || receipt.TxHash != tx.Hash() {
			t.Fatal("wrong local receipt")
		}
		if receipt.Status != types.ReceiptStatusSuccessful || receipt.GasUsed < 21000 || receipt.GasUsed > tx.Gas() {
			t.Fatalf("local transaction status=%d gas_used=%d", receipt.Status, receipt.GasUsed)
		}
		wantTo.Add(wantTo, tx.Value())
		wantFrom.Sub(wantFrom, tx.Value())
		wantFrom.Sub(wantFrom, new(big.Int).Mul(new(big.Int).SetUint64(receipt.GasUsed), receipt.EffectiveGasPrice))
		to, err := client.BalanceAt(ctx, receiver, nil)
		if err != nil || to.Cmp(wantTo) != 0 {
			t.Fatal("recipient balance mismatch")
		}
		from, err := client.BalanceAt(ctx, sender, nil)
		if err != nil || from.Cmp(wantFrom) != 0 {
			t.Fatal("sender accounting mismatch")
		}
		nonce, err := client.NonceAt(ctx, sender, nil)
		if err != nil || nonce != uint64(i+1) {
			t.Fatal("sender nonce mismatch")
		}
	}
	t.Logf("local EVM chain=%d receipts=%d balances and nonce verified", id.Uint64(), len(raws))
}

func TestProfileIsolation(t *testing.T) {
	raw, err := encodeUnsigned(fixtureFor(0, localEVM))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = validatedTx(raw, raw); err == nil {
		t.Fatal("local tx accepted by Sepolia profile")
	}
	if _, err = validatedTxFor(raw, raw, localEVM); err != nil {
		t.Fatal(err)
	}
}
