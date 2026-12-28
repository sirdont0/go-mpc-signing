package eoa

// This is an integration lab, not a custody endpoint. Only synthetic local-chain
// transactions are accepted. The test parent provisions wrapping keys and PKI;
// it is not an independent production trust domain.
import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/store"
	"example.com/standalone-mpc/internal/transport"
	"github.com/bnb-chain/tss-lib/v4/ecdsa/keygen"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

const durablePrefix = "EOA_DURABLE_RESULT "
const durableTenant = "synthetic-local-eoa"

// Common metadata is immutable and authenticated with each party's wrapping
// key. It is also bound to the independent approval and the peer transcript.
type durableProfile struct {
	Version        int
	Backend        string
	Implementation string
	Chain          uint64
	Epoch          uint64
	Threshold      int
	Parties        [2]string
	Tenant         string
	Public         []byte
	Authority      []byte
}

func profileFor(kind string, pub, authority []byte) durableProfile {
	version := "taurusgroup/multi-party-sig@v0.7.0-alpha-2025-01-28"
	if kind == "GG18" {
		version = "bnb-chain/tss-lib/v4@v4.0.0-20260923032227-f204718ae595"
	}
	return durableProfile{1, kind, version, uint64(localEVM), 1, 2, [2]string{"A", "B"}, durableTenant, pub, authority}
}
func (p durableProfile) id() string {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(append([]byte("MPC-EOA-LAB-KEY-v1\x00"), b...))
	return hex.EncodeToString(h[:])
}

type durableEnvelope struct {
	Profile    durableProfile
	Party      int
	Nonce      []byte
	Ciphertext []byte
}

func (e durableEnvelope) aad() []byte {
	b, _ := json.Marshal(struct {
		Profile durableProfile
		Party   int
	}{e.Profile, e.Party})
	return append([]byte("MPC-EOA-LAB-SHARE-v1\x00"), b...)
}
func sealShare(profile durableProfile, party int, key, plain []byte) (durableEnvelope, error) {
	e := durableEnvelope{Profile: profile, Party: party}
	if len(key) != 32 || len(plain) == 0 || len(plain) > maxFrame {
		return e, errors.New("invalid share envelope input")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return e, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return e, err
	}
	e.Nonce = make([]byte, gcm.NonceSize())
	if _, err = rand.Read(e.Nonce); err != nil {
		return e, err
	}
	e.Ciphertext = gcm.Seal(nil, e.Nonce, plain, e.aad())
	return e, nil
}
func openShare(e durableEnvelope, kind string, party int, authority, key []byte) ([]byte, error) {
	if kind != "CMP" && kind != "GG18" {
		return nil, errors.New("unknown profile")
	}
	expected := profileFor(kind, e.Profile.Public, authority)
	if e.Party != party || e.Profile.id() != expected.id() || len(e.Profile.Public) != 33 || len(key) != 32 || len(e.Ciphertext) > maxFrame+16 || len(e.Ciphertext) < 16 {
		return nil, errors.New("share metadata mismatch")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(e.Nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid share nonce")
	}
	return gcm.Open(nil, e.Nonce, e.Ciphertext, e.aad())
}

func removeOrphanShare(path, dir, keyID string) error {
	if keyID == "" {
		return nil
	}
	raw, err := store.ReadPrivateFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var env durableEnvelope
	if err = json.Unmarshal(raw, &env); err != nil {
		return errors.New("orphan DKG share envelope is invalid")
	}
	if env.Profile.id() != keyID {
		return nil
	}
	activeRaw, activeErr := store.ReadPrivateFile(filepath.Join(dir, "active.json"))
	if activeErr == nil {
		var activeID string
		if json.Unmarshal(activeRaw, &activeID) != nil || activeID != "" {
			return errors.New("refusing to remove a share while an activation marker exists")
		}
	} else if !errors.Is(activeErr, os.ErrNotExist) {
		return activeErr
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func serializeCandidate(p candidate) ([]byte, error) {
	switch p := p.(type) {
	case *cmpParty:
		return p.config.MarshalBinary()
	case *bnbParty:
		return json.Marshal(p.config)
	default:
		return nil, errors.New("unknown candidate")
	}
}
func restoreCandidate(p candidate, plain []byte) (*ecdsa.PublicKey, error) {
	switch p := p.(type) {
	case *cmpParty:
		cfg := cmp.EmptyConfig(curve.Secp256k1{})
		if err := cfg.UnmarshalBinary(plain); err != nil {
			return nil, errors.New("CMP share decode rejected")
		}
		ids := cfg.PartyIDs()
		if cfg.ID != p.self || cfg.Threshold != 1 || len(ids) != 2 || ids[0] != "A" || ids[1] != "B" {
			return nil, errors.New("CMP share identity mismatch")
		}
		b, err := cfg.PublicPoint().MarshalBinary()
		if err != nil {
			return nil, err
		}
		pub, err := crypto.DecompressPubkey(b)
		if err != nil {
			return nil, err
		}
		p.config = cfg
		return pub, nil
	case *bnbParty:
		var cfg keygen.LocalPartySaveData
		if err := json.Unmarshal(plain, &cfg); err != nil {
			return nil, errors.New("GG18 share decode rejected")
		}
		if !cfg.ValidateWithProof() || cfg.Xi == nil || cfg.Xi.Sign() <= 0 || cfg.Xi.Cmp(crypto.S256().Params().N) >= 0 || cfg.ShareID == nil || cfg.ShareID.Cmp(p.ids[p.index].KeyInt()) != 0 || cfg.ECDSAPub == nil || !cfg.ECDSAPub.ValidateBasic() || len(cfg.Ks) != 2 || len(cfg.BigXj) != 2 || len(cfg.PaillierPKs) != 2 || len(cfg.NTildej) != 2 || len(cfg.H1j) != 2 || len(cfg.H2j) != 2 {
			return nil, errors.New("GG18 share identity mismatch")
		}
		for i := range 2 {
			if cfg.Ks[i] == nil || cfg.Ks[i].Cmp(p.ids[i].KeyInt()) != 0 || cfg.BigXj[i] == nil || !cfg.BigXj[i].ValidateBasic() || cfg.PaillierPKs[i] == nil || cfg.PaillierPKs[i].N == nil || cfg.NTildej[i] == nil || cfg.H1j[i] == nil || cfg.H2j[i] == nil {
				return nil, errors.New("GG18 invalid roster metadata")
			}
		}
		pub := cfg.ECDSAPub.ToECDSAPubKey()
		if !crypto.S256().IsOnCurve(pub.X, pub.Y) {
			return nil, errors.New("invalid GG18 public point")
		}
		p.config = &cfg
		return pub, nil
	default:
		return nil, errors.New("unknown candidate")
	}
}

type durableIntent struct {
	Version int
	KeyID   string
	Tenant  string
	Epoch   uint64
	Chain   uint64
	Session string
	Nonce   uint64
	Digest  string
	Expires int64
}
type signedIntent struct {
	Intent    durableIntent
	Signature []byte
}

func approvalMessage(i durableIntent) []byte {
	b, _ := json.Marshal(i)
	return append([]byte("MPC-EOA-LAB-APPROVAL-v1\x00"), b...)
}
func (a signedIntent) verify(p durableProfile, now time.Time) ([]byte, error) {
	i := a.Intent
	session, err := hex.DecodeString(i.Session)
	if err != nil || len(session) != 32 || hex.EncodeToString(session) != i.Session || i.Version != 1 || i.KeyID != p.id() || i.Tenant != p.Tenant || i.Epoch != p.Epoch || i.Chain != p.Chain || i.Expires <= now.Unix() || i.Expires > now.Add(5*time.Minute).Unix() || len(p.Authority) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(p.Authority), approvalMessage(i), a.Signature) {
		return nil, errors.New("approval rejected")
	}
	_, digest, err := approvedTxFor(i.Nonce, localEVM)
	if err != nil || hex.EncodeToString(digest) != i.Digest {
		return nil, errors.New("approved digest mismatch")
	}
	return digest, nil
}
func freshID() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func makeIntent(t *testing.T, p durableProfile, key ed25519.PrivateKey, nonce uint64) signedIntent {
	t.Helper()
	_, digest, err := approvedTxFor(nonce, localEVM)
	if err != nil {
		t.Fatal(err)
	}
	i := durableIntent{1, p.id(), p.Tenant, p.Epoch, p.Chain, freshID(), nonce, hex.EncodeToString(digest), time.Now().Add(4 * time.Minute).Unix()}
	return signedIntent{i, ed25519.Sign(key, approvalMessage(i))}
}

func durableTLS(idx int) (*tls.Conn, error) {
	cert, key, ca := os.Getenv("EOA_LAB_CERT"), os.Getenv("EOA_LAB_TLS_KEY"), os.Getenv("EOA_LAB_CA")
	peer := fmt.Sprintf("spiffe://standalone-mpc/participant/%d", 2-idx)
	check := func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 || len(s.PeerCertificates[0].URIs) != 1 || s.PeerCertificates[0].URIs[0].String() != peer {
			return errors.New("peer identity mismatch")
		}
		return nil
	}
	var conn *tls.Conn
	if idx == 0 {
		cfg, err := transport.LoadServerTLS(cert, key, ca)
		if err != nil {
			return nil, err
		}
		cfg.VerifyConnection = check
		f := os.NewFile(3, "inherited listener")
		if f == nil {
			return nil, errors.New("missing listener")
		}
		ln, err := net.FileListener(f)
		f.Close()
		if err != nil {
			return nil, err
		}
		defer ln.Close()
		tcp, ok := ln.(*net.TCPListener)
		if !ok {
			return nil, errors.New("invalid listener")
		}
		if err = tcp.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
			return nil, err
		}
		raw, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		conn = tls.Server(raw, cfg)
	} else {
		cfg, err := transport.LoadClientTLS(cert, key, ca, "localhost")
		if err != nil {
			return nil, err
		}
		cfg.VerifyConnection = check
		raw, err := net.DialTimeout("tcp", os.Getenv("EOA_LAB_ADDR"), 15*time.Second)
		if err != nil {
			return nil, err
		}
		conn = tls.Client(raw, cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(4 * time.Minute)); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
func durableBarrier(l *link, phase string) error {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	return l.barrier(phase, false, timer.C)
}

type durableResult struct {
	Public     []byte
	KeyID      string
	Signed     [][]byte
	DKGMS      int64
	SignMS     []int64
	SignBytes  []uint64
	CPUms      int64
	MaxRSS     uint64
	SignFrames uint64
}

func TestDurableWorker(t *testing.T) {
	stage := os.Getenv("EOA_LAB_DURABLE_STAGE")
	if stage == "" {
		t.Skip("subprocess only")
	}
	idx, err := strconv.Atoi(os.Getenv("EOA_LAB_PARTY"))
	if err != nil || idx < 0 || idx > 1 {
		t.Fatal("invalid party")
	}
	kind, dir, run := os.Getenv("EOA_LAB_CANDIDATE"), os.Getenv("EOA_LAB_STATE"), os.Getenv("EOA_LAB_SESSION")
	authority, err := hex.DecodeString(os.Getenv("EOA_LAB_AUTHORITY"))
	if err != nil || len(authority) != ed25519.PublicKeySize {
		t.Fatal("invalid authority")
	}
	wrapping, err := hex.DecodeString(os.Getenv("EOA_LAB_WRAP"))
	if err != nil || len(wrapping) != 32 {
		t.Fatal("invalid synthetic wrapping key")
	}
	defer clear(wrapping)
	lock, err := store.LockParticipantDir(dir)
	if err != nil {
		t.Fatal("state lock rejected")
	}
	defer lock.Close()
	journal, err := store.OpenJournal(filepath.Join(dir, "operations.json"))
	if err != nil {
		t.Fatal("journal rejected")
	}
	dkgJournal, err := store.OpenJournal(filepath.Join(dir, "dkg.json"))
	if err != nil {
		t.Fatal("DKG journal rejected")
	}
	logger, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal("audit rejected")
	}
	makeEvent := func(name, session, op, key, digest, status string) audit.Event {
		return audit.Event{Event: name, SessionID: session, OperationID: op, KeyID: key, PartyIDs: []uint16{uint16(idx + 1), uint16(2 - idx)}, Purpose: "local-eoa-transfer", Digest: digest, Result: status}
	}
	record := func(eventName, session, op, key, digest, status string) {
		t.Helper()
		if err := logger.Record(makeEvent(eventName, session, op, key, digest, status)); err != nil {
			t.Fatalf("mandatory audit failed: %v", err)
		}
	}
	recordOnce := func(name, session, op, key, digest, status string) {
		t.Helper()
		if err := logger.RecordOnce(makeEvent(name, session, op, key, digest, status)); err != nil {
			t.Fatalf("mandatory idempotent audit failed: %v", err)
		}
	}
	recoverJournal := func(journal *store.Journal, recoveryEvent string) {
		t.Helper()
		for _, r := range journal.Records() {
			switch r.Status {
			case "reserved":
				if err := journal.BeginAbort(r.SessionID); err != nil {
					t.Fatalf("persist recovery abort intent: %v", err)
				}
				fallthrough
			case "aborting":
				recordOnce(recoveryEvent, r.SessionID, r.OperationID, "", r.Digest, "aborted")
				if err := journal.CompleteAbort(r.SessionID); err != nil {
					t.Fatalf("complete recovery abort: %v", err)
				}
			case "completing":
				if r.KeyID == "" || r.Purpose == "" {
					t.Fatal("signing completion record is missing audit metadata")
				}
				recordOnce("sign", r.SessionID, r.OperationID, r.KeyID, r.Digest, "signed")
				if err := journal.CompleteSign(r.SessionID); err != nil {
					t.Fatalf("complete recovered signing journal: %v", err)
				}
			case "signed":
				if r.Purpose != "" {
					recordOnce("sign", r.SessionID, r.OperationID, r.KeyID, r.Digest, "signed")
				}
			case "aborted":
				if r.Purpose != "" {
					recordOnce(recoveryEvent, r.SessionID, r.OperationID, "", r.Digest, "aborted")
				}
			}
		}
	}
	recoverJournal(journal, "recovery")
	recoverJournal(dkgJournal, "dkg-recovery")
	conn, err := durableTLS(idx)
	if err != nil {
		t.Fatal("mTLS peer rejected")
	}
	defer conn.Close()
	var writer io.Writer = conn
	var probe *signFrameProbe
	if os.Getenv("EOA_LAB_PROBE") == "1" {
		probe = &signFrameProbe{out: conn}
		if raw := os.Getenv("EOA_LAB_KILL_STAGE"); strings.HasPrefix(raw, "frame-") {
			n, err := strconv.ParseUint(strings.TrimPrefix(raw, "frame-"), 10, 64)
			if err != nil || n == 0 || n > 32 {
				t.Fatal("invalid frame fault index")
			}
			probe.killAfter = n
		}
		writer = probe
	}
	l := newLink(conn, writer)
	var p candidate
	switch kind {
	case "CMP":
		p = newCMP(l, idx)
	case "GG18":
		p = newBNB(l, idx)
	default:
		t.Fatal("unknown candidate")
	}
	path := filepath.Join(dir, "share.json")
	activePath := filepath.Join(dir, "active.json")
	var res durableResult
	killAt := func(stage string) {
		if os.Getenv("EOA_LAB_KILL_STAGE") == stage {
			killLabWorker()
		}
	}
	recoverFinalizingDKG := func() {
		for _, r := range dkgJournal.Records() {
			switch r.Status {
			case "finalizing", "completed":
				raw, readErr := store.ReadPrivateFile(path)
				if readErr != nil {
					if r.Status == "finalizing" && errors.Is(readErr, os.ErrNotExist) {
						if err := dkgJournal.BeginAbort(r.SessionID); err != nil {
							t.Fatalf("persist incomplete DKG abort intent: %v", err)
						}
						recordOnce("dkg-recovery", r.SessionID, r.OperationID, "", r.Digest, "aborted")
						if err := dkgJournal.CompleteAbort(r.SessionID); err != nil {
							t.Fatalf("complete incomplete DKG abort: %v", err)
						}
						continue
					}
					t.Fatalf("committed DKG share is unavailable: %v", readErr)
				}
				if len(raw) > 2*maxFrame {
					t.Fatal("committed DKG share exceeds the size limit")
				}
				var env durableEnvelope
				if err := json.Unmarshal(raw, &env); err != nil || env.Profile.id() != r.KeyID {
					t.Fatalf("committed DKG envelope does not match journal key ID: %v", err)
				}
				plain, err := openShare(env, kind, idx, authority, wrapping)
				if err != nil {
					t.Fatalf("committed DKG share authentication failed: %v", err)
				}
				clear(plain)
				// A local share file is not enough to finish a pending DKG commit.
				// Both workers must re-confirm the same persisted key after restart.
				// This prevents one participant from activating a share when its peer
				// crashed before publishing its own local share.
				if err = durableBarrier(l, r.SessionID+"/dkg-recovery/"+r.KeyID); err != nil {
					if r.Status == "finalizing" {
						if err = dkgJournal.BeginAbort(r.SessionID); err != nil {
							t.Fatalf("persist unconfirmed DKG abort intent: %v", err)
						}
						recordOnce("dkg-recovery", r.SessionID, r.OperationID, "", r.Digest, "aborted")
						if err = dkgJournal.CompleteAbort(r.SessionID); err != nil {
							t.Fatalf("complete unconfirmed DKG abort: %v", err)
						}
						if err = removeOrphanShare(path, dir, r.KeyID); err != nil {
							t.Fatalf("remove unconfirmed DKG share: %v", err)
						}
						continue
					}
					t.Fatalf("committed DKG peer state could not be confirmed: %v", err)
				}
				recordOnce("dkg_completed", r.SessionID, r.OperationID, r.KeyID, r.Transcript, "persisted")
				if r.Status == "finalizing" {
					if err = dkgJournal.CompleteFinalize(r.SessionID); err != nil {
						t.Fatalf("complete recovered DKG journal: %v", err)
					}
				}
				activeRaw, activeErr := store.ReadPrivateFile(activePath)
				if errors.Is(activeErr, os.ErrNotExist) {
					if err = store.WriteJSONAtomic(activePath, r.KeyID, 0o600); err != nil {
						t.Fatalf("restore DKG activation marker: %v", err)
					}
				} else if activeErr != nil {
					t.Fatalf("read DKG activation marker: %v", activeErr)
				} else {
					var activeID string
					if json.Unmarshal(activeRaw, &activeID) != nil || activeID != r.KeyID {
						t.Fatal("activation marker conflicts with committed DKG key")
					}
				}
			case "aborted":
				recordOnce("dkg-recovery", r.SessionID, r.OperationID, "", r.Digest, "aborted")
				if err := removeOrphanShare(path, dir, r.KeyID); err != nil {
					t.Fatalf("remove orphaned aborted DKG share: %v", err)
				}
			}
		}
	}
	recoverFinalizingDKG()
	if stage == "dkg" {
		if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("share already exists or unavailable")
		}
		if _, err = os.Lstat(activePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("activation already exists or unavailable")
		}
		profileID := profileFor(kind, nil, authority).id()
		operationID := "dkg:" + run
		if err = dkgJournal.Reserve(run, operationID, profileID); err != nil {
			record("dkg-reserve", run, run, "", profileID, "rejected")
			t.Fatal("DKG reservation rejected")
		}
		record("dkg_reserved", run, operationID, "", profileID, "reserved")
		if err = durableBarrier(l, run+"/dkg-reserved/"+profileID); err != nil {
			t.Fatal("DKG peer reservation failed")
		}
		killAt("dkg-reserved")
		fmt.Println("EOA_LAB_STAGE dkg-start")
		start := time.Now()
		pub, err := p.keygen(run + "/dkg")
		if err != nil {
			t.Fatal("DKG rejected")
		}
		fmt.Println("EOA_LAB_STAGE dkg-done")
		killAt("dkg-keygen")
		res.DKGMS = time.Since(start).Milliseconds()
		res.Public = crypto.CompressPubkey(pub)
		profile := profileFor(kind, res.Public, authority)
		res.KeyID = profile.id()
		transcriptMaterial := append([]byte("MPC-EOA-LAB-DKG-RESULT-v1\x00"+run+"\x00"), res.Public...)
		transcriptHash := sha256.Sum256(transcriptMaterial)
		clear(transcriptMaterial)
		transcriptDigest := hex.EncodeToString(transcriptHash[:])
		if err = dkgJournal.BeginFinalize(run, res.KeyID, transcriptDigest); err != nil {
			t.Fatal("DKG finalization intent failed")
		}
		killAt("dkg-finalizing")
		if err = durableBarrier(l, run+"/dkg-finalizing/"+res.KeyID); err != nil {
			t.Fatal("DKG finalization agreement failed")
		}
		plain, err := serializeCandidate(p)
		if err != nil {
			t.Fatal("share serialization failed")
		}
		defer clear(plain)
		env, err := sealShare(profile, idx, wrapping, plain)
		if err != nil {
			t.Fatal("share encryption failed")
		}
		if err = store.WriteJSONAtomic(path, env, 0o600); err != nil {
			t.Fatal("share persist failed")
		}
		killAt("dkg-keystore")
		if err = durableBarrier(l, run+"/persisted/"+res.KeyID); err != nil {
			t.Fatal("peer activation agreement failed")
		}
		killAt("dkg-peer-persisted")
		recordOnce("dkg_completed", run, operationID, res.KeyID, transcriptDigest, "persisted")
		killAt("dkg-audited")
		if err = dkgJournal.CompleteFinalize(run); err != nil {
			t.Fatal("DKG durable commit failed")
		}
		killAt("dkg-persisted")
		if err = store.WriteJSONAtomic(activePath, res.KeyID, 0o600); err != nil {
			t.Fatal("activation persist failed")
		}
		killAt("dkg-active")
		if err = durableBarrier(l, run+"/active/"+res.KeyID); err != nil {
			t.Fatal("peer activation failed")
		}
	} else if stage == "sign" {
		raw, err := store.ReadPrivateFile(path)
		if err != nil || len(raw) > 2*maxFrame {
			t.Fatal("share read rejected")
		}
		var env durableEnvelope
		if err = json.Unmarshal(raw, &env); err != nil {
			t.Fatal("share envelope rejected")
		}
		plain, err := openShare(env, kind, idx, authority, wrapping)
		if err != nil {
			t.Fatal("share authentication rejected")
		}
		defer clear(plain)
		pub, err := restoreCandidate(p, plain)
		if err != nil {
			t.Fatal("share restore rejected")
		}
		profile := env.Profile
		res.Public = crypto.CompressPubkey(pub)
		res.KeyID = profile.id()
		if !bytes.Equal(res.Public, profile.Public) {
			t.Fatal("restored public key mismatch")
		}
		active, err := store.ReadPrivateFile(activePath)
		var id string
		if err != nil || json.Unmarshal(active, &id) != nil || id != res.KeyID {
			t.Fatal("key not activated")
		}
		var requests []signedIntent
		if err = json.Unmarshal([]byte(os.Getenv("EOA_LAB_INTENTS")), &requests); err != nil || len(requests) == 0 || len(requests) > 50 {
			t.Fatal("invalid intent batch")
		}
		if err = durableBarrier(l, run+"/loaded/"+res.KeyID); err != nil {
			t.Fatal("peer key mismatch")
		}
		for index, a := range requests {
			digest, err := a.verify(profile, time.Now())
			if err != nil {
				record("approval", "", "", res.KeyID, "", "rejected")
				t.Fatal("approval rejected")
			}
			op := res.KeyID + "/" + strconv.FormatUint(a.Intent.Nonce, 10)
			session := a.Intent.Session
			digestHex := hex.EncodeToString(digest)
			if err = journal.ReserveWithContext(session, op, digestHex, res.KeyID, "local-eoa-transfer"); err != nil {
				record("reserve", session, op, res.KeyID, digestHex, "rejected")
				t.Fatal("reservation rejected")
			}
			record("reserve", session, op, res.KeyID, digestHex, "reserved")
			phase := session + "/sign/" + res.KeyID + "/" + digestHex
			if err = durableBarrier(l, phase+"/reserved"); err != nil {
				t.Fatal("peer reservation failed")
			}
			killAt("sign-reserved")
			fmt.Printf("EOA_LAB_STAGE sign-start %d\n", index)
			start, before := time.Now(), l.bytes
			r, s, err := p.sign(phase, digest)
			if err != nil {
				t.Fatal("sign rejected")
			}
			tx, _, err := approvedTxFor(a.Intent.Nonce, localEVM)
			if err != nil {
				t.Fatal("tx rejected")
			}
			signed, err := signedTx(tx, pub, r, s)
			if err != nil || verifySigned(signed, tx, pub) != nil {
				t.Fatal("signature verification rejected")
			}
			if _, err = a.verify(profile, time.Now()); err != nil {
				t.Fatal("approval expired before output")
			}
			if err = journal.BeginSign(session); err != nil {
				t.Fatal("durable signature completion intent failed")
			}
			killAt("sign-completing")
			recordOnce("sign", session, op, res.KeyID, digestHex, "signed")
			if err = journal.CompleteSign(session); err != nil {
				t.Fatal("durable signature commit failed")
			}
			if err = durableBarrier(l, phase+"/ready-output"); err != nil {
				t.Fatal("peer durable commit failed")
			}
			killAt("sign-committed")
			if err = durableBarrier(l, phase+"/committed"); err != nil {
				t.Fatal("peer commit failed")
			}
			fmt.Printf("EOA_LAB_STAGE sign-done %d\n", index)
			res.Signed = append(res.Signed, signed)
			res.SignMS = append(res.SignMS, time.Since(start).Milliseconds())
			res.SignBytes = append(res.SignBytes, l.bytes-before)
		}
	} else if stage == "recover" {
		// Startup recovery above is the complete operation for this test stage.
	} else {
		t.Fatal("unknown durable stage")
	}
	if probe != nil {
		res.SignFrames = probe.count
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal("public result encode failed")
	}
	fmt.Printf("%s%s\n", durablePrefix, b)
}

type durableHarness struct {
	t         *testing.T
	kind      string
	dir       string
	pki       transport.DemoPKI
	authority ed25519.PublicKey
	signer    ed25519.PrivateKey
	wrap      [2][32]byte
}

func newDurableHarness(t *testing.T, kind string) *durableHarness {
	t.Helper()
	dir := t.TempDir()
	pki, err := transport.GenerateDemoPKI(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := &durableHarness{t: t, kind: kind, dir: dir, pki: pki, authority: pub, signer: key}
	for i := range 2 {
		if _, err = rand.Read(h.wrap[i][:]); err != nil {
			t.Fatal(err)
		}
	}
	return h
}
func (h *durableHarness) state(i int) string { return filepath.Join(h.dir, fmt.Sprintf("party-%d", i)) }

// Each call launches fresh OS processes and uses a new direct TLS connection.
// The listener FD is handed to party A; the parent never accepts peer traffic.
func (h *durableHarness) run(stage string, requests []signedIntent, kill int, badIdentity bool) ([2]durableResult, [2]int, [2]string) {
	return h.runWithFault(stage, requests, kill, badIdentity, "sign-reserved", freshID())
}
func (h *durableHarness) runWithFault(stage string, requests []signedIntent, kill int, badIdentity bool, fault, run string) ([2]durableResult, [2]int, [2]string) {
	var faults [2]string
	if kill >= 0 {
		faults[kill] = fault
	}
	probe := fault == "probe" || strings.HasPrefix(fault, "frame-")
	return h.runWithFaults(stage, requests, faults, badIdentity, run, probe)
}

func (h *durableHarness) runWithFaults(stage string, requests []signedIntent, faults [2]string, badIdentity bool, run string, probe bool) ([2]durableResult, [2]int, [2]string) {
	t := h.t
	t.Helper()
	var result [2]durableResult
	var exits [2]int
	var logs [2]bytes.Buffer
	var messages [2]string
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fd, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	req, err := json.Marshal(requests)
	if err != nil {
		t.Fatal(err)
	}
	cert := [2]string{h.pki.Party1Cert, h.pki.Party2Cert}
	keys := [2]string{h.pki.Party1Key, h.pki.Party2Key}
	if badIdentity {
		cert[1] = cert[0]
		keys[1] = keys[0]
	}
	var cmds [2]*exec.Cmd
	for i := range 2 {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestDurableWorker$", "-test.v", "-test.timeout=4m")
		var env []string
		for _, v := range os.Environ() {
			if !strings.HasPrefix(v, "EOA_LAB_") {
				env = append(env, v)
			}
		}
		cmd.Env = append(env, "GOMAXPROCS=2", "EOA_LAB_DURABLE_STAGE="+stage, "EOA_LAB_CANDIDATE="+h.kind, "EOA_LAB_PARTY="+strconv.Itoa(i), "EOA_LAB_SESSION="+run, "EOA_LAB_STATE="+h.state(i), "EOA_LAB_AUTHORITY="+hex.EncodeToString(h.authority), "EOA_LAB_WRAP="+hex.EncodeToString(h.wrap[i][:]), "EOA_LAB_CERT="+cert[i], "EOA_LAB_TLS_KEY="+keys[i], "EOA_LAB_CA="+h.pki.CAFile, "EOA_LAB_ADDR="+ln.Addr().String(), "EOA_LAB_INTENTS="+string(req))
		if i == 0 {
			cmd.ExtraFiles = []*os.File{fd}
		}
		if probe {
			cmd.Env = append(cmd.Env, "EOA_LAB_PROBE=1")
		}
		if faults[i] != "" {
			cmd.Env = append(cmd.Env, "EOA_LAB_KILL_STAGE="+faults[i])
		}
		cmd.Stdout = &logs[i]
		cmd.Stderr = &logs[i]
		if err = cmd.Start(); err != nil {
			for _, prev := range cmds {
				if prev != nil {
					_ = prev.Process.Kill()
					_ = prev.Wait()
				}
			}
			t.Fatal(err)
		}
		cmds[i] = cmd
	}
	ln.Close()
	fd.Close()
	done := make(chan int, 2)
	for i, cmd := range cmds {
		go func(i int, c *exec.Cmd) { _ = c.Wait(); done <- i }(i, cmd)
	}
	for range 2 {
		i := <-done
		exits[i] = cmds[i].ProcessState.ExitCode()
	}
	if ctx.Err() != nil {
		// Do not print raw worker logs (they include public test results). Report
		// only our fixed stage markers to distinguish crypto, storage and TLS.
		for i := range 2 {
			for _, line := range strings.Split(logs[i].String(), "\n") {
				if strings.HasPrefix(line, "EOA_LAB_STAGE ") {
					t.Logf("party %d: %s", i, line)
				}
			}
		}
		t.Fatalf("durable worker timeout: profile=%s stage=%s batch=%d exits=%v", h.kind, stage, len(requests), exits)
	}
	for i := range 2 {
		if faults[i] != "" {
			if exits[i] != -1 {
				t.Fatalf("injected party %d did not reach fault stage %q: exit=%d", i, faults[i], exits[i])
			}
			status, ok := cmds[i].ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatalf("injected party %d did not terminate with SIGKILL at %q", i, faults[i])
			}
		}
	}
	for i := range 2 {
		count := 0
		for _, line := range strings.Split(logs[i].String(), "\n") {
			if strings.HasPrefix(line, durablePrefix) {
				count++
				if err = json.Unmarshal([]byte(strings.TrimPrefix(line, durablePrefix)), &result[i]); err != nil {
					t.Fatal("invalid public result")
				}
			}
		}
		if count > 1 || (exits[i] == 0 && count != 1) || (exits[i] != 0 && count != 0) {
			t.Fatal("unexpected public result lifecycle")
		}
		if exits[i] == 0 {
			result[i].CPUms = (cmds[i].ProcessState.UserTime() + cmds[i].ProcessState.SystemTime()).Milliseconds()
			if ru, ok := cmds[i].ProcessState.SysUsage().(*syscall.Rusage); ok && ru.Maxrss > 0 {
				result[i].MaxRSS = uint64(ru.Maxrss)
				if runtime.GOOS == "linux" {
					result[i].MaxRSS *= 1024
				}
			}
		}
		messages[i] = logs[i].String()
	}
	return result, exits, messages
}
func (h *durableHarness) success(stage string, requests []signedIntent) [2]durableResult {
	h.t.Helper()
	res, exits, logs := h.run(stage, requests, -1, false)
	if exits != [2]int{0, 0} {
		for i := range 2 {
			for _, line := range strings.Split(logs[i], "\n") {
				if strings.Contains(line, "durable_test.go:") {
					h.t.Logf("party %d: %s", i, line)
				}
			}
		}
		h.t.Fatalf("%s exits=%v", stage, exits)
	}
	if res[0].KeyID == "" || res[0].KeyID != res[1].KeyID || !bytes.Equal(res[0].Public, res[1].Public) {
		h.t.Fatal("party key mismatch")
	}
	return res
}

func TestDurableEnvelopeAndApproval(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	profile := profileFor("CMP", make([]byte, 33), pub)
	wrap := make([]byte, 32)
	if _, err = rand.Read(wrap); err != nil {
		t.Fatal(err)
	}
	plain := []byte("synthetic share payload")
	e, err := sealShare(profile, 0, wrap, plain)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openShare(e, "CMP", 0, pub, wrap)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("roundtrip failed")
	}
	for _, kind := range []string{"GG18", "unknown"} {
		if _, err = openShare(e, kind, 0, pub, wrap); err == nil {
			t.Fatal("cross-profile share accepted")
		}
	}
	if _, err = openShare(e, "CMP", 1, pub, wrap); err == nil {
		t.Fatal("cross-party share accepted")
	}
	wrong := append([]byte(nil), wrap...)
	wrong[0] ^= 1
	if _, err = openShare(e, "CMP", 0, pub, wrong); err == nil {
		t.Fatal("wrong wrapping key accepted")
	}
	e.Ciphertext[0] ^= 1
	if _, err = openShare(e, "CMP", 0, pub, wrap); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	a := makeIntent(t, profile, key, 0)
	if _, err = a.verify(profile, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, mut := range []func(*durableIntent){func(i *durableIntent) { i.Nonce++ }, func(i *durableIntent) { i.Tenant = "other" }, func(i *durableIntent) { i.Epoch++ }, func(i *durableIntent) { i.Chain++ }, func(i *durableIntent) { i.KeyID = "other" }, func(i *durableIntent) { i.Session = freshID() }, func(i *durableIntent) { i.Digest = "other" }, func(i *durableIntent) { i.Expires = time.Now().Add(-time.Minute).Unix() }} {
		bad := a
		mut(&bad.Intent)
		if _, err = bad.verify(profile, time.Now()); err == nil {
			t.Fatal("changed signed intent accepted")
		}
	}
	for _, expiry := range []int64{time.Now().Add(-time.Second).Unix(), time.Now().Add(6 * time.Minute).Unix()} {
		bad := a
		bad.Intent.Expires = expiry
		bad.Signature = ed25519.Sign(key, approvalMessage(bad.Intent))
		if _, err = bad.verify(profile, time.Now()); err == nil {
			t.Fatal("validly signed but invalid expiry accepted")
		}
	}
}

func TestDurableEOAPipeline(t *testing.T) {
	// Race instrumentation makes CMP signing substantially slower. Keep the
	// same ten signatures and all fault cases, but re-exec the workers after
	// five operations so the four-minute session/authorization bounds remain
	// intact. Do not extend an expired approval to make a test pass.
	if labRaceEnabled {
		runDurablePipeline(t, 5, 2, true)
		return
	}
	runDurablePipeline(t, 10, 1, true)
}
func TestDurableEOAStress(t *testing.T) {
	if os.Getenv("EOA_LAB_STRESS") != "1" {
		t.Skip("enable with EOA_LAB_STRESS=1")
	}
	runDurablePipeline(t, 50, 2, false)
}
func runDurablePipeline(t *testing.T, batch, rounds int, fullFaults bool) {
	for _, kind := range []string{"CMP", "GG18"} {
		t.Run(kind, func(t *testing.T) {
			h := newDurableHarness(t, kind)
			if fullFaults {
				for party := range 2 {
					run := freshID()
					_, exits, _ := h.runWithFault("dkg", nil, party, false, "dkg-reserved", run)
					if exits[party] != -1 || exits[1-party] != 1 {
						t.Fatalf("DKG SIGKILL exits=%v", exits)
					}
					_, exits, logs := h.runWithFault("dkg", nil, -1, false, "", run)
					if exits != [2]int{1, 1} || !strings.Contains(logs[0], "DKG reservation rejected") || !strings.Contains(logs[1], "DKG reservation rejected") {
						t.Fatal("interrupted DKG replay accepted")
					}
					for i := range 2 {
						j, err := store.OpenJournal(filepath.Join(h.state(i), "dkg.json"))
						if err != nil {
							t.Fatal(err)
						}
						r, ok := j.Record(run)
						if !ok || r.Status != "aborted" {
							t.Fatal("interrupted DKG not terminalized")
						}
					}
				}
			}
			dkg := h.success("dkg", nil)
			profile := profileFor(kind, dkg[0].Public, h.authority)
			if profile.id() != dkg[0].KeyID {
				t.Fatal("wrong key profile")
			}
			pub, err := crypto.DecompressPubkey(dkg[0].Public)
			if err != nil {
				t.Fatal(err)
			}
			first := makeIntent(t, profile, h.signer, 0)
			signed := h.success("sign", []signedIntent{first})
			if signed[0].KeyID != profile.id() || len(signed[0].Signed) != 1 || !bytes.Equal(signed[0].Signed[0], signed[1].Signed[0]) {
				t.Fatal("restart signing mismatch")
			}
			raw := [][]byte{signed[0].Signed[0]}
			// Replaying the same chain nonce with a fresh authenticated session must fail.
			replay := makeIntent(t, profile, h.signer, 0)
			_, exits, logs := h.run("sign", []signedIntent{replay}, -1, false)
			if exits != [2]int{1, 1} || !strings.Contains(logs[0], "reservation rejected") || !strings.Contains(logs[1], "reservation rejected") {
				t.Fatal("replay not rejected")
			}
			bad := makeIntent(t, profile, h.signer, 1)
			bad.Intent.Nonce = 2
			_, exits, logs = h.run("sign", []signedIntent{bad}, -1, false)
			if exits != [2]int{1, 1} || !strings.Contains(logs[0], "approval rejected") || !strings.Contains(logs[1], "approval rejected") {
				t.Fatal("invalid approval not rejected")
			}
			_, exits, logs = h.run("sign", []signedIntent{makeIntent(t, profile, h.signer, 1)}, -1, true)
			if exits != [2]int{1, 1} || !strings.Contains(logs[0], "mTLS peer rejected") {
				t.Fatal("wrong mTLS identity not rejected")
			}
			for party := range 2 {
				burned := makeIntent(t, profile, h.signer, uint64(1000+party))
				_, exits, logs = h.run("sign", []signedIntent{burned}, party, false)
				if exits[party] != -1 || exits[1-party] != 1 {
					t.Fatalf("SIGKILL exits=%v", exits)
				}
				for i := range 2 {
					j, err := store.OpenJournal(filepath.Join(h.state(i), "operations.json"))
					if err != nil {
						t.Fatal(err)
					}
					r, ok := j.Record(burned.Intent.Session)
					if !ok || r.Status != "reserved" {
						t.Fatal("missing pre-crash durable reservation")
					}
				}
				retry := makeIntent(t, profile, h.signer, burned.Intent.Nonce)
				_, exits, logs = h.run("sign", []signedIntent{retry}, -1, false)
				if exits != [2]int{1, 1} || !strings.Contains(logs[0], "reservation rejected") || !strings.Contains(logs[1], "reservation rejected") {
					t.Fatal("crash replay not rejected")
				}
				for i := range 2 {
					j, err := store.OpenJournal(filepath.Join(h.state(i), "operations.json"))
					if err != nil {
						t.Fatal(err)
					}
					r, ok := j.Record(burned.Intent.Session)
					if !ok || r.Status != "aborted" {
						t.Fatal("uncertain reservation not terminalized")
					}
				}
			}
			if fullFaults {
				for party := range 2 {
					burned := makeIntent(t, profile, h.signer, uint64(1500+party))
					_, exits, _ = h.runWithFault("sign", []signedIntent{burned}, party, false, "sign-completing", freshID())
					if exits[party] != -1 || exits[1-party] != 1 {
						t.Fatalf("pre-audit completion SIGKILL exits=%v", exits)
					}
					_, exits, logs = h.run("sign", []signedIntent{burned}, -1, false)
					if exits != [2]int{1, 1} || !strings.Contains(logs[0], "reservation rejected") || !strings.Contains(logs[1], "reservation rejected") {
						t.Fatal("completion-intent replay accepted")
					}
					for i := range 2 {
						j, err := store.OpenJournal(filepath.Join(h.state(i), "operations.json"))
						if err != nil {
							t.Fatal(err)
						}
						r, ok := j.Record(burned.Intent.Session)
						if !ok || r.Status == "reserved" || r.Status == "aborting" || r.Status == "completing" {
							t.Fatalf("completion recovery left a nonterminal operation: %+v exists=%v", r, ok)
						}
						if _, err = audit.Verify(filepath.Join(h.state(i), "audit.jsonl")); err != nil {
							t.Fatalf("audit invalid after completion recovery: %v", err)
						}
					}
				}
			}
			if fullFaults {
				for party := range 2 {
					burned := makeIntent(t, profile, h.signer, uint64(2000+party))
					_, exits, _ = h.runWithFault("sign", []signedIntent{burned}, party, false, "sign-committed", freshID())
					if exits[party] != -1 || exits[1-party] != 1 {
						t.Fatalf("post-commit SIGKILL exits=%v", exits)
					}
					for i := range 2 {
						j, err := store.OpenJournal(filepath.Join(h.state(i), "operations.json"))
						if err != nil {
							t.Fatal(err)
						}
						r, ok := j.Record(burned.Intent.Session)
						if !ok || r.Status != "signed" {
							t.Fatal("signed terminal marker lost")
						}
					}
					_, exits, logs = h.run("sign", []signedIntent{burned}, -1, false)
					if exits != [2]int{1, 1} || !strings.Contains(logs[0], "reservation rejected") || !strings.Contains(logs[1], "reservation rejected") {
						t.Fatal("signed operation replay accepted")
					}
				}
			}
			// Consecutive real threshold signatures on the same persisted local EOA,
			// after process kills and fresh process starts; no new DKG.
			var requests []signedIntent
			var samples []int64
			var wire, rss uint64
			var cpu int64
			var wall time.Duration
			for round := range rounds {
				req := make([]signedIntent, batch)
				for i := range req {
					req[i] = makeIntent(t, profile, h.signer, uint64(1+round*batch+i))
				}
				requests = append(requests, req...)
				start := time.Now()
				res := h.success("sign", req)
				wall += time.Since(start)
				if len(res[0].Signed) != batch || len(res[1].Signed) != batch || res[0].KeyID != profile.id() {
					t.Fatal("incomplete or mismatched batch")
				}
				cpu += res[0].CPUms + res[1].CPUms
				rss = max(rss, res[0].MaxRSS, res[1].MaxRSS)
				for i, b := range res[0].Signed {
					if !bytes.Equal(b, res[1].Signed[i]) {
						t.Fatal("signatures differ")
					}
					raw = append(raw, b)
					samples = append(samples, max(res[0].SignMS[i], res[1].SignMS[i]))
					wire += res[0].SignBytes[i] + res[1].SignBytes[i]
				}
			}

			executeLocalSequence(t, raw, pub)
			for i := range 2 {
				head, err := audit.Verify(filepath.Join(h.state(i), "audit.jsonl"))
				if err != nil || head.Sequence < uint64(2+2*(batch*rounds+1)) {
					t.Fatal("missing or invalid audit")
				}
				j, err := store.OpenJournal(filepath.Join(h.state(i), "operations.json"))
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range append([]signedIntent{first}, requests...) {
					r, ok := j.Record(a.Intent.Session)
					if !ok || r.Status != "signed" {
						t.Fatal("missing committed operation")
					}
				}
			}
			t.Logf("DURABLE %s dkg_ms=%d verified_local_transfers=%d batch_n=%d batches=%d batch_wall_ms=%d sign_p50/p95/p99_ms=%d/%d/%d mean_wire_bytes=%d worker_cpu_ms=%d max_worker_rss_bytes=%d", kind, max(dkg[0].DKGMS, dkg[1].DKGMS), len(raw), len(samples), rounds, wall.Milliseconds(), percentile(samples, .5), percentile(samples, .95), percentile(samples, .99), wire/uint64(len(samples)), cpu, rss)
			if fullFaults {
				// Alter an encrypted test fixture, never a plaintext share. The honest
				// peer must not release a result while the other cannot authenticate it.
				path := filepath.Join(h.state(0), "share.json")
				b, err := store.ReadPrivateFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var env durableEnvelope
				if err = json.Unmarshal(b, &env); err != nil {
					t.Fatal(err)
				}
				env.Ciphertext[0] ^= 1
				if err = store.WriteJSONAtomic(path, env, 0o600); err != nil {
					t.Fatal(err)
				}
				_, exits, logs = h.run("sign", []signedIntent{makeIntent(t, profile, h.signer, 3000)}, -1, false)
				if exits != [2]int{1, 1} || !strings.Contains(logs[0], "committed DKG share authentication failed") {
					t.Fatalf("tampered persisted share was not rejected during startup recovery: exits=%v", exits)
				}
				// Corrupt both audit chains to exercise mandatory startup rejection.
				for i := range 2 {
					path := filepath.Join(h.state(i), "audit.jsonl")
					f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
					if err != nil {
						t.Fatal(err)
					}
					_, err = f.WriteString("invalid audit record\n")
					closeErr := f.Close()
					if err != nil || closeErr != nil {
						t.Fatal("audit fault injection failed")
					}
				}
				_, exits, logs = h.run("sign", []signedIntent{makeIntent(t, profile, h.signer, 3001)}, -1, false)
				if exits != [2]int{1, 1} || !strings.Contains(logs[0], "audit rejected") || !strings.Contains(logs[1], "audit rejected") {
					t.Fatal("corrupt audit accepted")
				}
			}
		})
	}
}
