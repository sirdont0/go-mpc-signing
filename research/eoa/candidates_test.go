package eoa

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
	"time"

	bcommon "github.com/bnb-chain/tss-lib/v4/common"
	"github.com/bnb-chain/tss-lib/v4/ecdsa/keygen"
	"github.com/bnb-chain/tss-lib/v4/ecdsa/signing"
	"github.com/bnb-chain/tss-lib/v4/tss"
	"github.com/ethereum/go-ethereum/crypto"
	tecdsa "github.com/taurusgroup/multi-party-sig/pkg/ecdsa"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

type candidate interface {
	keygen(phase string) (*ecdsa.PublicKey, error)
	sign(phase string, digest []byte) (*big.Int, *big.Int, error)
}

type cmpParty struct {
	l          *link
	self, peer party.ID
	ids        []party.ID
	config     *cmp.Config
}

// Use the upstream documented nil (serial) pool. In the pinned alpha
// pool implementation a worker can decrement its last outstanding counter
// before sending on an unbuffered notification channel; the caller can then
// return without draining that notification and strand the worker. Avoid
// reusing that pool across protocol rounds. Two parties still run separately.
func newCMP(l *link, index int) *cmpParty {
	ids := []party.ID{"A", "B"}
	return &cmpParty{l: l, self: ids[index], peer: ids[1-index], ids: ids}
}
func (p *cmpParty) keygen(phase string) (*ecdsa.PublicKey, error) {
	res, err := p.run(phase, cmp.Keygen(curve.Secp256k1{}, p.self, p.ids, 1, nil))
	if err != nil {
		return nil, err
	}
	cfg, ok := res.(*cmp.Config)
	if !ok || cfg.ID != p.self || cfg.Threshold != 1 {
		return nil, errors.New("invalid CMP key configuration")
	}
	p.config = cfg
	compressed, err := cfg.PublicPoint().MarshalBinary()
	if err != nil {
		return nil, err
	}
	return crypto.DecompressPubkey(compressed)
}
func (p *cmpParty) sign(phase string, digest []byte) (*big.Int, *big.Int, error) {
	res, err := p.run(phase, cmp.Sign(p.config, p.ids, digest, nil))
	if err != nil {
		return nil, nil, err
	}
	sig, ok := res.(*tecdsa.Signature)
	if !ok || !sig.Verify(p.config.PublicPoint(), digest) {
		return nil, nil, errors.New("CMP signature verification failed")
	}
	r, err := sig.R.XScalar().MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	s, err := sig.S.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return new(big.Int).SetBytes(r), new(big.Int).SetBytes(s), nil
}

// Upstream Message.UnmarshalBinary returns nil even when CBOR decoding fails.
// In this lab require a nonempty header and an exact re-encoding before use.
func decodeCMP(raw []byte) (*protocol.Message, error) {
	if len(raw) == 0 || len(raw) > maxFrame {
		return nil, errors.New("invalid CMP message size")
	}
	var m protocol.Message
	if err := m.UnmarshalBinary(raw); err != nil {
		return nil, errors.New("malformed CMP message")
	}
	canonical, err := m.MarshalBinary()
	if err != nil || len(m.SSID) == 0 || m.From == "" || m.Protocol == "" || len(m.Data) == 0 || !bytes.Equal(canonical, raw) {
		return nil, errors.New("noncanonical CMP message")
	}
	return &m, nil
}
func (p *cmpParty) run(phase string, start protocol.StartFunc) (any, error) {
	h, err := protocol.NewMultiHandler(start, []byte(phase))
	if err != nil {
		return nil, err
	}
	timer := time.NewTimer(phaseTimeout)
	defer timer.Stop()
	peerDone := false
	out := h.Listen()
	for {
		select {
		case msg, ok := <-out:
			if !ok {
				res, err := h.Result()
				if err != nil {
					return nil, errors.New("CMP protocol aborted")
				}
				if err = p.l.barrier(phase, peerDone, timer.C); err != nil {
					return nil, err
				}
				return res, nil
			}
			if msg.From != p.self || !msg.IsFor(p.peer) {
				return nil, errors.New("invalid outgoing CMP routing")
			}
			raw, err := msg.MarshalBinary()
			if err != nil {
				return nil, err
			}
			broadcast := msg.Broadcast
			if p.l.fault == "cmp-broadcast" && !p.l.faultSent {
				broadcast = !broadcast
				p.l.markFault()
			}
			if err = p.l.send(phase, "protocol", broadcast, raw); err != nil {
				return nil, err
			}
		case rr, ok := <-p.l.in:
			if !ok {
				return nil, io.EOF
			}
			f, err := p.l.accept(rr, phase)
			if err != nil {
				return nil, err
			}
			if f.Kind == "done" {
				if peerDone {
					return nil, errors.New("duplicate barrier")
				}
				peerDone = true
				continue
			}
			if f.Kind != "protocol" || peerDone {
				return nil, errors.New("unexpected protocol message")
			}
			m, err := decodeCMP(f.Payload)
			if err != nil || m.From != p.peer || m.Broadcast != f.Broadcast || !h.CanAccept(m) {
				return nil, errors.New("CMP message rejected")
			}
			h.Accept(m)
		case <-timer.C:
			return nil, errors.New("CMP round timeout")
		}
	}
}

type bnbParty struct {
	l      *link
	index  int
	ids    tss.SortedPartyIDs
	config *keygen.LocalPartySaveData
}

func newBNB(l *link, index int) *bnbParty {
	ids := tss.SortPartyIDs(tss.UnSortedPartyIDs{tss.NewPartyID("A", "A", big.NewInt(1)), tss.NewPartyID("B", "B", big.NewInt(2))})
	return &bnbParty{l: l, index: index, ids: ids}
}

// v4 requires a fresh secret positive session nonce, not a public operation ID.
// Both lab parties contribute independent CSPRNG bytes over their private pipe;
// the public phase binds the derived nonce to the exact operation/digest.
func (p *bnbParty) params(phase string) (*tss.Parameters, error) {
	var self [32]byte
	if _, err := rand.Read(self[:]); err != nil {
		return nil, err
	}
	noncePhase := phase + "/nonce"
	if err := p.l.send(noncePhase, "nonce", false, self[:]); err != nil {
		return nil, err
	}
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	var peer []byte
	select {
	case rr, ok := <-p.l.in:
		if !ok {
			return nil, io.EOF
		}
		f, err := p.l.accept(rr, noncePhase)
		if err != nil || f.Kind != "nonce" {
			return nil, errors.New("session nonce exchange rejected")
		}
		peer = f.Payload
	case <-timer.C:
		return nil, errors.New("session nonce exchange timeout")
	}
	h := sha256.New()
	h.Write([]byte("EOA-LAB-BNB-V4-SESSION\x00"))
	h.Write([]byte(phase))
	if p.index == 0 {
		h.Write(self[:])
		h.Write(peer)
	} else {
		h.Write(peer)
		h.Write(self[:])
	}
	nonce := new(big.Int).SetBytes(h.Sum(nil))
	clear(self[:])
	clear(peer)
	switch os.Getenv("EOA_LAB_WRONG_NONCE_PHASE") {
	case "dkg":
		if strings.Contains(phase, "/dkg") {
			nonce.Add(nonce, big.NewInt(1))
		}
	case "sign":
		if strings.Contains(phase, "/sign/") {
			nonce.Add(nonce, big.NewInt(1))
		}
	}
	if nonce.Sign() <= 0 {
		return nil, errors.New("invalid session nonce")
	}

	params := tss.NewParameters(tss.S256(), tss.NewPeerContext(p.ids), p.ids[p.index], 2, 1)
	params.SetConcurrency(2)
	params.SetSafePrimeGenTimeout(phaseTimeout - 10*time.Second)
	params.SetSessionNonce(nonce)
	return params, nil
}
func (p *bnbParty) keygen(phase string) (*ecdsa.PublicKey, error) {
	out := make(chan tss.Message, 64)
	end := make(chan *keygen.LocalPartySaveData, 1)
	params, err := p.params(phase)
	if err != nil {
		return nil, err
	}
	local := keygen.NewLocalParty(params, out, end)
	cfg, err := runBNB(p, phase, local, out, end)
	if err != nil {
		return nil, err
	}
	if cfg == nil || cfg.ECDSAPub == nil || cfg.ShareID == nil || cfg.ShareID.Cmp(p.ids[p.index].KeyInt()) != 0 {
		return nil, errors.New("invalid GG18 key configuration")
	}
	p.config = cfg
	return cfg.ECDSAPub.ToECDSAPubKey(), nil
}
func (p *bnbParty) sign(phase string, digest []byte) (*big.Int, *big.Int, error) {
	out := make(chan tss.Message, 64)
	end := make(chan *bcommon.SignatureData, 1)
	params, err := p.params(phase)
	if err != nil {
		return nil, nil, err
	}
	local := signing.NewLocalParty(new(big.Int).SetBytes(digest), params, *p.config, out, end, len(digest))
	sig, err := runBNB(p, phase, local, out, end)
	if err != nil {
		return nil, nil, err
	}
	if sig == nil {
		return nil, nil, errors.New("missing GG18 signature")
	}
	return new(big.Int).SetBytes(sig.R), new(big.Int).SetBytes(sig.S), nil
}
func runBNB[T any](p *bnbParty, phase string, local tss.Party, out <-chan tss.Message, end <-chan T) (T, error) {
	var zero T
	timer := time.NewTimer(phaseTimeout)
	defer timer.Stop()
	started := make(chan error, 1)
	go func() {
		if err := local.Start(); err != nil {
			started <- errors.New("GG18 protocol start failed")
		} else {
			started <- nil
		}
	}()
	// Fresh prime generation is bounded by library configuration; process-level
	// timeout also bounds library calls that are not context-aware.
	select {
	case err := <-started:
		if err != nil {
			return zero, err
		}
	case <-timer.C:
		return zero, errors.New("GG18 start timeout")
	}
	peerDone := false
	send := func(msg tss.Message) error {
		raw, routing, err := msg.WireBytes()
		if err != nil || routing == nil || routing.From.Id != p.ids[p.index].Id {
			return errors.New("invalid GG18 routing")
		}
		if !routing.IsBroadcast && (len(routing.To) != 1 || routing.To[0].Id != p.ids[1-p.index].Id) {
			return errors.New("invalid GG18 destination")
		}
		raw, broadcast, err := p.l.mutateBNB(raw, routing.From, routing.IsBroadcast)
		if err != nil {
			return err
		}
		return p.l.send(phase, "protocol", broadcast, raw)
	}
	for {
		select {
		case msg := <-out:
			if err := send(msg); err != nil {
				return zero, err
			}
		case res := <-end:
			// The end channel may be selected before an already queued outgoing frame.
			for {
				select {
				case msg := <-out:
					if err := send(msg); err != nil {
						return zero, err
					}
				default:
					if err := p.l.barrier(phase, peerDone, timer.C); err != nil {
						return zero, err
					}
					return res, nil
				}
			}
		case rr, ok := <-p.l.in:
			if !ok {
				return zero, io.EOF
			}
			f, err := p.l.accept(rr, phase)
			if err != nil {
				return zero, err
			}
			if f.Kind == "done" {
				if peerDone {
					return zero, errors.New("duplicate barrier")
				}
				peerDone = true
				continue
			}
			if f.Kind != "protocol" || peerDone {
				return zero, errors.New("unexpected protocol message")
			}
			msg, decodeErr := decodeBNB(f.Payload, p.ids[1-p.index], f.Broadcast, strings.HasSuffix(phase, "/dkg"))
			if decodeErr != nil {
				return zero, errors.New("GG18 message rejected")
			}
			if _, err := local.Update(msg); err != nil {
				return zero, errors.New("GG18 message rejected")
			}
		case <-timer.C:
			return zero, fmt.Errorf("GG18 round timeout")
		}
	}
}
