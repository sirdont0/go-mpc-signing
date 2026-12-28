package eoa

import (
	"bytes"
	"crypto/ecdsa"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// A synthetic, offline, pre-agreed intent. No generic signing endpoint exists.
// Both research processes independently construct and validate these exact bytes.
type unsigned1559 struct {
	ChainID    *big.Int
	Nonce      uint64
	Tip        *big.Int
	Fee        *big.Int
	Gas        uint64
	To         common.Address
	Value      *big.Int
	Data       []byte
	AccessList types.AccessList
}

type chainProfile uint64

const (
	sepolia  chainProfile = 11155111
	localEVM chainProfile = 1337
)

func fixture(nonce uint64) unsigned1559 { return fixtureFor(nonce, sepolia) }
func gasLimit(profile chainProfile) uint64 {
	if profile == localEVM {
		return 300000
	}
	return 21000
}
func fixtureFor(nonce uint64, profile chainProfile) unsigned1559 {
	return unsigned1559{new(big.Int).SetUint64(uint64(profile)), nonce, big.NewInt(1_000_000_000), big.NewInt(2_000_000_000), gasLimit(profile), common.HexToAddress("0x0000000000000000000000000000000000001234"), big.NewInt(123456789), nil, nil}
}

func encodeUnsigned(u unsigned1559) ([]byte, error) {
	b, err := rlp.EncodeToBytes(u)
	if err != nil {
		return nil, err
	}
	return append([]byte{types.DynamicFeeTxType}, b...), nil
}

func validatedTx(raw, approved []byte) (*types.Transaction, error) {
	return validatedTxFor(raw, approved, sepolia)
}
func validatedTxFor(raw, approved []byte, profile chainProfile) (*types.Transaction, error) {
	if profile != sepolia && profile != localEVM {
		return nil, errors.New("unknown chain profile")
	}
	if len(raw) < 2 || len(raw) > 1024 || raw[0] != types.DynamicFeeTxType || !bytes.Equal(raw, approved) {
		return nil, errors.New("unapproved transaction")
	}
	var u unsigned1559
	if err := rlp.DecodeBytes(raw[1:], &u); err != nil {
		return nil, errors.New("malformed unsigned transaction")
	}
	canonical, err := encodeUnsigned(u)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, errors.New("noncanonical unsigned transaction")
	}
	if u.ChainID == nil || u.ChainID.Cmp(new(big.Int).SetUint64(uint64(profile))) != 0 || u.To == (common.Address{}) || u.Gas != gasLimit(profile) || len(u.Data) != 0 || len(u.AccessList) != 0 || u.Value == nil || u.Value.Sign() <= 0 || u.Value.BitLen() > 256 || u.Tip == nil || u.Fee == nil || u.Tip.Sign() < 0 || u.Fee.Sign() <= 0 || u.Tip.Cmp(u.Fee) > 0 || u.Fee.Cmp(big.NewInt(10_000_000_000)) > 0 {
		return nil, errors.New("transaction outside lab policy")
	}
	return types.NewTx(&types.DynamicFeeTx{ChainID: u.ChainID, Nonce: u.Nonce, GasTipCap: u.Tip, GasFeeCap: u.Fee, Gas: u.Gas, To: &u.To, Value: u.Value, Data: u.Data, AccessList: u.AccessList}), nil
}

func approvedTx(nonce uint64) (*types.Transaction, []byte, error) {
	return approvedTxFor(nonce, sepolia)
}
func approvedTxFor(nonce uint64, profile chainProfile) (*types.Transaction, []byte, error) {
	raw, err := encodeUnsigned(fixtureFor(nonce, profile))
	if err != nil {
		return nil, nil, err
	}
	tx, err := validatedTxFor(raw, raw, profile)
	if err != nil {
		return nil, nil, err
	}
	signer := types.NewLondonSigner(tx.ChainId())
	hash := signer.Hash(tx)
	if hash != crypto.Keccak256Hash(raw) {
		return nil, nil, errors.New("EIP-1559 hash mismatch")
	}
	return tx, hash[:], nil
}

// Convert public r/s, not secret scalars. No private key reconstruction.
// EIP-2 normalization and recovery against the exact DKG public key.
func signedTx(tx *types.Transaction, pub *ecdsa.PublicKey, r, s *big.Int) ([]byte, error) {
	n := crypto.S256().Params().N
	if tx == nil || pub == nil || pub.X == nil || pub.Y == nil || !crypto.S256().IsOnCurve(pub.X, pub.Y) || r == nil || s == nil || r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return nil, errors.New("invalid public signature")
	}
	signer := types.NewLondonSigner(tx.ChainId())
	digest := signer.Hash(tx)
	pub = &ecdsa.PublicKey{Curve: crypto.S256(), X: pub.X, Y: pub.Y}
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return nil, errors.New("ECDSA verification failed")
	}
	low := new(big.Int).Set(s)
	if low.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		low.Sub(n, low)
	}
	sig := make([]byte, 65)
	r.FillBytes(sig[:32])
	low.FillBytes(sig[32:64])
	var matched int
	for parity := byte(0); parity < 2; parity++ {
		sig[64] = parity
		if !crypto.ValidateSignatureValues(parity, r, low, true) {
			continue
		}
		recovered, err := crypto.SigToPub(digest[:], sig)
		if err == nil && recovered.X.Cmp(pub.X) == 0 && recovered.Y.Cmp(pub.Y) == 0 {
			matched++
			break
		}
	}
	if matched != 1 {
		return nil, errors.New("Ethereum public key recovery failed")
	}
	result, err := tx.WithSignature(signer, sig)
	if err != nil {
		return nil, err
	}
	raw, err := result.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err := verifySigned(raw, tx, pub); err != nil {
		return nil, err
	}
	return raw, nil
}

func verifySigned(raw []byte, expected *types.Transaction, pub *ecdsa.PublicKey) error {
	if len(raw) == 0 || len(raw) > 1024 || expected == nil || pub == nil || pub.X == nil || pub.Y == nil || !crypto.S256().IsOnCurve(pub.X, pub.Y) {
		return errors.New("invalid signed transaction or public key")
	}
	var decoded types.Transaction
	if err := decoded.UnmarshalBinary(raw); err != nil {
		return err
	}
	signer := types.NewLondonSigner(expected.ChainId())
	if decoded.Type() != types.DynamicFeeTxType || decoded.ChainId().Cmp(expected.ChainId()) != 0 || signer.Hash(&decoded) != signer.Hash(expected) {
		return errors.New("signed transaction changed")
	}
	canonical, err := decoded.MarshalBinary()
	if err != nil || !bytes.Equal(raw, canonical) {
		return errors.New("noncanonical signed transaction")
	}
	v, r, s := decoded.RawSignatureValues()
	if !v.IsUint64() || v.Uint64() > 1 || !crypto.ValidateSignatureValues(byte(v.Uint64()), r, s, true) {
		return errors.New("invalid Ethereum signature")
	}
	sender, err := types.Sender(signer, &decoded)
	if err != nil || sender != crypto.PubkeyToAddress(*pub) {
		return errors.New("wrong EOA")
	}
	hash := signer.Hash(expected)
	if !ecdsa.Verify(pub, hash[:], r, s) {
		return errors.New("independent signature verification failed")
	}
	return nil
}

func TestUnsignedPolicy(t *testing.T) {
	good := fixture(1)
	raw, err := encodeUnsigned(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validatedTx(raw, raw); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*unsigned1559){"chain": func(u *unsigned1559) { u.ChainID = big.NewInt(1) }, "recipient": func(u *unsigned1559) { u.To = common.Address{} }, "amount": func(u *unsigned1559) { u.Value = big.NewInt(0) }, "nonce": func(u *unsigned1559) { u.Nonce++ }, "fee": func(u *unsigned1559) { u.Fee = big.NewInt(100_000_000_000) }, "tip": func(u *unsigned1559) { u.Tip = big.NewInt(3_000_000_000) }, "data": func(u *unsigned1559) { u.Data = []byte{1} }, "gas": func(u *unsigned1559) { u.Gas++ }, "access-list": func(u *unsigned1559) { u.AccessList = types.AccessList{{Address: u.To}} }}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			u := fixture(1)
			mutate(&u)
			changed, err := encodeUnsigned(u)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = validatedTx(changed, raw); err == nil {
				t.Fatal("accepted altered approval")
			}
			if name != "nonce" {
				if _, err = validatedTx(changed, changed); err == nil {
					t.Fatal("accepted out-of-policy transaction")
				}
			}
		})
	}
	// A valid nonzero alternative is still forbidden by the exact approval.
	for _, mutate := range []func(*unsigned1559){
		func(u *unsigned1559) { u.To = common.HexToAddress("0x5678") },
		func(u *unsigned1559) { u.Value = big.NewInt(2) },
		func(u *unsigned1559) { u.Fee = big.NewInt(3_000_000_000) },
	} {
		u := fixture(1)
		mutate(&u)
		changed, err := encodeUnsigned(u)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := validatedTx(changed, changed); err != nil {
			t.Fatal("expected policy-valid alternative", err)
		}
		if _, err := validatedTx(changed, raw); err == nil {
			t.Fatal("approval substitution accepted")
		}
	}
	for _, bad := range [][]byte{nil, {1, 2}, append(append([]byte(nil), raw...), 0)} {
		if _, err := validatedTx(bad, bad); err == nil {
			t.Fatal("accepted malformed bytes")
		}
	}
}
