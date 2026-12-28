package eoa

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/taurusgroup/multi-party-sig/pkg/math/curve"
	"github.com/taurusgroup/multi-party-sig/pkg/party"
	"github.com/taurusgroup/multi-party-sig/pkg/protocol"
	"github.com/taurusgroup/multi-party-sig/protocols/cmp"
)

const resultPrefix = "EOA_LAB_RESULT "
const signSamples = 3

type result struct {
	Pub            []byte
	Signed         [][]byte
	LocalSigned    []byte
	LocalPub       []byte
	DKGMS          int64
	SignMS         []int64
	DKGBytes       uint64
	SignBytes      []uint64
	HeapPeakSample uint64
	CPUms          int64
	MaxRSS         uint64
}

func TestLabWorker(t *testing.T) {
	kind := os.Getenv("EOA_LAB_CANDIDATE")
	if kind == "" {
		t.Skip("child process only")
	}
	idx, err := strconv.Atoi(os.Getenv("EOA_LAB_PARTY"))
	if err != nil || idx < 0 || idx > 1 {
		t.Fatal("invalid party")
	}
	session := os.Getenv("EOA_LAB_SESSION")
	if len(session) != 64 {
		t.Fatal("invalid session")
	}
	r, w := os.NewFile(3, "peer-read"), os.NewFile(4, "peer-write")
	if r == nil || w == nil {
		t.Fatal("missing peer pipes")
	}
	defer r.Close()
	defer w.Close()
	l := newLink(r, w)
	l.crashPhase = os.Getenv("EOA_LAB_CRASH_PHASE")
	l.fault = os.Getenv("EOA_LAB_FAULT")
	hello := time.NewTimer(10 * time.Second)
	defer hello.Stop()
	if err := l.barrier(session+"/hello", false, hello.C); err != nil {
		t.Fatalf("peer unavailable before DKG: %v", err)
	}
	var p candidate
	switch kind {
	case "CMP":
		p = newCMP(l, idx)
	case "GG18":
		p = newBNB(l, idx)
	default:
		t.Fatal("unknown candidate")
	}
	samples, err := strconv.Atoi(os.Getenv("EOA_LAB_SAMPLES"))
	if err != nil || samples < 1 || samples > 50 {
		t.Fatal("invalid lab sample count")
	}
	var res result
	sample := func() {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		if m.HeapAlloc > res.HeapPeakSample {
			res.HeapPeakSample = m.HeapAlloc
		}
	}
	if os.Getenv("EOA_LAB_LOCAL_ONLY") != "1" {
		fmt.Println("EOA_LAB_STAGE dkg-start")
		start := time.Now()
		beforeDKG := l.bytes
		pub, err := p.keygen(session + "/dkg")
		if err != nil {
			t.Fatalf("DKG failed: %v", err)
		}
		fmt.Println("EOA_LAB_STAGE dkg-done")
		res.DKGMS = time.Since(start).Milliseconds()
		res.DKGBytes = l.bytes - beforeDKG
		res.Pub = crypto.CompressPubkey(&ecdsa.PublicKey{Curve: crypto.S256(), X: pub.X, Y: pub.Y})
		sample()
		for i := 0; i < samples; i++ {
			fmt.Printf("EOA_LAB_STAGE sign-start %d\n", i)
			tx, digest, err := approvedTx(uint64(i))
			if err != nil {
				t.Fatal(err)
			}
			before := l.bytes
			start = time.Now()
			r, s, err := p.sign(session+"/sign/"+strconv.Itoa(i)+"/"+hex.EncodeToString(digest), digest)
			if err != nil {
				t.Fatalf("sign failed: %v", err)
			}
			raw, err := signedTx(tx, pub, r, s)
			if err != nil {
				t.Fatal(err)
			}
			res.SignMS = append(res.SignMS, time.Since(start).Milliseconds())
			res.SignBytes = append(res.SignBytes, l.bytes-before)
			res.Signed = append(res.Signed, raw)
			fmt.Printf("EOA_LAB_STAGE sign-done %d\n", i)
			sample()
		}
	}
	// Separate local-chain profile with a separate dealerless key. The benchmark
	// intentionally measures only the Sepolia-profile DKG and signing workload.
	if os.Getenv("EOA_LAB_SKIP_LOCAL") != "1" {
		fmt.Println("EOA_LAB_STAGE local-dkg-start")
		localPub, err := p.keygen(session + "/local/dkg")
		if err != nil {
			t.Fatalf("local DKG failed: %v", err)
		}
		fmt.Println("EOA_LAB_STAGE local-dkg-done")
		res.LocalPub = crypto.CompressPubkey(localPub)
		if bytes.Equal(res.Pub, res.LocalPub) {
			t.Fatal("cross-profile key reuse")
		}
		tx, digest, err := approvedTxFor(0, localEVM)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("EOA_LAB_STAGE local-sign-start")
		rSig, sSig, err := p.sign(session+"/local/sign/"+hex.EncodeToString(digest), digest)
		if err != nil {
			t.Fatalf("local sign failed: %v", err)
		}
		res.LocalSigned, err = signedTx(tx, localPub, rSig, sSig)
		if err != nil {
			t.Fatal(err)
		}
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("%s%s\n", resultPrefix, b)
}

type pairOptions struct {
	missing         int
	crashParty      int
	crashPhase      string
	wrongNoncePhase string
	fault           string
	samples         int
	skipLocal       bool
	localOnly       bool
}

func runPair(t *testing.T, kind string, opts pairOptions) ([2]result, error) {
	t.Helper()
	var results [2]result
	if opts.samples == 0 {
		opts.samples = signSamples
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	aR, aW, err := os.Pipe()
	if err != nil {
		return results, err
	}
	defer aR.Close()
	defer aW.Close()
	bR, bW, err := os.Pipe()
	if err != nil {
		return results, err
	}
	defer bR.Close()
	defer bW.Close()
	var id [32]byte
	if _, err = rand.Read(id[:]); err != nil {
		return results, err
	}
	exe, err := os.Executable()
	if err != nil {
		return results, err
	}
	var cmds [2]*exec.Cmd
	var logs [2]bytes.Buffer
	files := [][]*os.File{{aR, bW}, {bR, aW}}
	for i := range cmds {
		if i == opts.missing {
			continue
		}
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestLabWorker$", "-test.v", "-test.timeout=4m")
		wrongNoncePhase := ""
		if i == 0 {
			wrongNoncePhase = opts.wrongNoncePhase
		}
		cmd.Env = append(os.Environ(), "EOA_LAB_CANDIDATE="+kind, "EOA_LAB_PARTY="+strconv.Itoa(i), "EOA_LAB_SESSION="+hex.EncodeToString(id[:]), "GOMAXPROCS=2", "EOA_LAB_SAMPLES="+strconv.Itoa(opts.samples), "EOA_LAB_CRASH_PHASE=", "EOA_LAB_WRONG_NONCE_PHASE="+wrongNoncePhase, "EOA_LAB_SKIP_LOCAL=0", "EOA_LAB_LOCAL_ONLY=0", "EOA_LAB_FAULT=")
		if opts.localOnly {
			if opts.skipLocal {
				return results, fmt.Errorf("invalid local-only options")
			}
			cmd.Env = append(cmd.Env, "EOA_LAB_LOCAL_ONLY=1")
		}
		if opts.skipLocal {
			cmd.Env = append(cmd.Env, "EOA_LAB_SKIP_LOCAL=1")
		}
		if opts.fault != "" && i == 0 {
			cmd.Env = append(cmd.Env, "EOA_LAB_FAULT="+opts.fault)
		}
		if i == opts.crashParty && opts.crashPhase != "" {
			cmd.Env = append(cmd.Env, "EOA_LAB_CRASH_PHASE="+opts.crashPhase)
		}
		cmd.ExtraFiles = files[i]
		cmd.Stdout = &logs[i]
		cmd.Stderr = &logs[i]
		if err := cmd.Start(); err != nil {
			for _, prev := range cmds {
				if prev != nil {
					_ = prev.Process.Kill()
					_ = prev.Wait()
				}
			}
			return results, err
		}
		cmds[i] = cmd
	}
	// The test coordinator retains no reader or writer for protocol frames.
	aR.Close()
	aW.Close()
	bR.Close()
	bW.Close()
	type done struct {
		idx int
		err error
	}
	finished := make(chan done, 2)
	n := 0
	for i, cmd := range cmds {
		if cmd != nil {
			n++
			go func(i int, cmd *exec.Cmd) { finished <- done{i, cmd.Wait()} }(i, cmd)
		}
	}
	var failure error
	var exits [2]int
	for j := 0; j < n; j++ {
		d := <-finished
		exits[d.idx] = cmds[d.idx].ProcessState.ExitCode()
		if d.err != nil {
			if failure == nil {
				failure = fmt.Errorf("party %d exited unsuccessfully: %w", d.idx, d.err)
			}
			if opts.missing < 0 && opts.crashPhase == "" && opts.wrongNoncePhase == "" && opts.fault == "" {
				cancel()
			}
		}
	}
	for i, cmd := range cmds {
		if cmd == nil {
			continue
		}
		found := false
		for _, line := range strings.Split(logs[i].String(), "\n") {
			if strings.HasPrefix(line, resultPrefix) {
				if found {
					return results, fmt.Errorf("duplicate public result")
				}
				found = true
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, resultPrefix)), &results[i]); err != nil {
					return results, err
				}
			}
		}
		if found {
			results[i].CPUms = (cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()).Milliseconds()
			if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok && ru.Maxrss > 0 {
				results[i].MaxRSS = uint64(ru.Maxrss)
				if runtime.GOOS == "linux" {
					results[i].MaxRSS *= 1024
				}
			}
		}
		if !found && failure == nil {
			return results, fmt.Errorf("missing public result from party %d", i)
		}
		if failure != nil && opts.missing < 0 && opts.crashPhase == "" && opts.wrongNoncePhase == "" && opts.fault == "" { // no raw logs or protocol payload in report; worker errors are generic
			for _, line := range strings.Split(logs[i].String(), "\n") {
				if strings.HasPrefix(line, "EOA_LAB_STAGE ") || strings.Contains(line, "DKG failed:") || strings.Contains(line, "sign failed:") || strings.Contains(line, "transaction outside lab policy") || strings.Contains(line, "ECDSA verification failed") {
					t.Logf("party %d: %s", i, line)
				}
			}
		}
	}
	if opts.missing >= 0 || opts.crashPhase != "" || opts.wrongNoncePhase != "" || opts.fault != "" {
		if ctx.Err() != nil {
			return results, fmt.Errorf("fault run exceeded deadline: %w", ctx.Err())
		}
		if len(results[0].Signed) != 0 || len(results[1].Signed) != 0 || len(results[0].LocalSigned) != 0 || len(results[1].LocalSigned) != 0 {
			return results, fmt.Errorf("public result escaped faulted session")
		}
		if opts.missing >= 0 {
			if exits[1-opts.missing] != 1 {
				return results, fmt.Errorf("survivor exit=%d, expected clean test rejection", exits[1-opts.missing])
			}
		} else if opts.fault != "" {
			// A negative case must reach the intended injection and the receiving
			// participant's protocol rejection; arbitrary crashes/timeouts are failures.
			expected := "GG18 message rejected"
			if kind == "CMP" {
				expected = "CMP message rejected"
			}
			if exits != [2]int{1, 1} || !strings.Contains(logs[0].String(), "injected lab fault: "+opts.fault) || !strings.Contains(logs[1].String(), expected) {
				t.Logf("fault %s exits=%v; receiver reported expected rejection=%t", opts.fault, exits, strings.Contains(logs[1].String(), expected))
				return results, fmt.Errorf("fault was not cleanly rejected by the receiving participant")
			}
			t.Logf("%s %s: injected, receiving participant rejected, no public signature", kind, opts.fault)
		} else if opts.wrongNoncePhase != "" {
			if exits != [2]int{1, 1} || (!strings.Contains(logs[0].String(), "GG18 message rejected") && !strings.Contains(logs[1].String(), "GG18 message rejected")) {
				return results, fmt.Errorf("%s nonce mismatch not rejected by library; exits=%v", opts.wrongNoncePhase, exits)
			}
			t.Logf("BNB v4: differing internal nonces in %s phase rejected by library", opts.wrongNoncePhase)
			return results, nil
		} else if exits[opts.crashParty] != 42 || exits[1-opts.crashParty] != 1 {
			return results, fmt.Errorf("unexpected exits %v, wanted injected crash and peer rejection", exits)
		}
		t.Logf("%s missing=%d crash_party=%d phase=%q exits=%v: no public signature", kind, opts.missing, opts.crashParty, opts.crashPhase, exits)
		return results, nil
	}
	if ctx.Err() == context.DeadlineExceeded {
		return results, fmt.Errorf("candidate worker deadline: %w", ctx.Err())
	}
	return results, failure
}

func TestCandidates(t *testing.T) {
	for _, kind := range []string{"CMP", "GG18"} {
		t.Run(kind, func(t *testing.T) {
			// Under race instrumentation, keep both profile workloads but use
			// independent bounded workers, rather than combining two DKGs and
			// four signatures in one four-minute process lifetime.
			split := labRaceEnabled && kind == "CMP"
			res, err := runPair(t, kind, pairOptions{missing: -1, crashParty: -1, skipLocal: split})
			if err != nil {
				t.Fatal(err)
			}
			if split {
				local, err := runPair(t, kind, pairOptions{missing: -1, crashParty: -1, localOnly: true})
				if err != nil {
					t.Fatal(err)
				}
				for i := range 2 {
					if len(res[i].LocalPub)+len(res[i].LocalSigned)+len(local[i].Pub)+len(local[i].Signed) != 0 {
						t.Fatal("profile-only worker returned cross-profile result")
					}
					res[i].LocalPub, res[i].LocalSigned = local[i].LocalPub, local[i].LocalSigned
				}
			}
			if !bytes.Equal(res[0].Pub, res[1].Pub) {
				t.Fatal("DKG public keys differ")
			}
			pub, err := crypto.DecompressPubkey(res[0].Pub)
			if err != nil {
				t.Fatal(err)
			}
			if len(res[0].Signed) != signSamples || len(res[1].Signed) != signSamples {
				t.Fatal("wrong signature count")
			}
			for i := 0; i < 2; i++ {
				for j, raw := range res[i].Signed {
					tx, _, err := approvedTx(uint64(j))
					if err != nil {
						t.Fatal(err)
					}
					if err = verifySigned(raw, tx, pub); err != nil {
						t.Fatal(err)
					}
					altered, _, err := approvedTx(uint64(j) + 100)
					if err != nil {
						t.Fatal(err)
					}
					if verifySigned(raw, altered, pub) == nil {
						t.Fatal("accepted signature for altered transaction")
					}
					damaged := append([]byte(nil), raw...)
					damaged[len(damaged)-1] ^= 1
					if verifySigned(damaged, tx, pub) == nil {
						t.Fatal("accepted altered signature")
					}
					if !bytes.Equal(raw, res[1-i].Signed[j]) {
						t.Fatal("parties disagree on signature")
					}
				}
			}
			if !bytes.Equal(res[0].LocalSigned, res[1].LocalSigned) {
				t.Fatal("parties disagree on local signature")
			}
			if !bytes.Equal(res[0].LocalPub, res[1].LocalPub) || bytes.Equal(res[0].Pub, res[0].LocalPub) {
				t.Fatal("local profile must agree on a distinct key")
			}
			localPub, err := crypto.DecompressPubkey(res[0].LocalPub)
			if err != nil {
				t.Fatal(err)
			}
			localTx, _, err := approvedTxFor(0, localEVM)
			if err != nil {
				t.Fatal(err)
			}
			if verifySigned(res[0].LocalSigned, localTx, pub) == nil {
				t.Fatal("local signature accepted with Sepolia key")
			}
			executeLocal(t, res[0].LocalSigned, localPub)
			for i, r := range res {
				t.Logf("%s party=%d dkg_ms=%d sign_ms=%v dkg_wire_bytes=%d sign_wire_bytes=%v sampled_heap_bytes=%d cpu_ms=%d max_rss_bytes=%d", kind, i, r.DKGMS, r.SignMS, r.DKGBytes, r.SignBytes, r.HeapPeakSample, r.CPUms, r.MaxRSS)
			}
			t.Logf("%s DKG and %d EIP-1559 signatures independently verified", kind, signSamples)
		})
	}
}

func TestCMPDecoderAndSession(t *testing.T) {
	for _, b := range [][]byte{nil, {0xff}, {0xa0}} {
		if _, err := decodeCMP(b); err == nil {
			t.Fatal("accepted malformed CMP message")
		}
	}
	// First-round output must not cross session boundary even with same party set.
	ids := []party.ID{"A", "B"}
	a, err := protocol.NewMultiHandler(cmp.Keygen(curve.Secp256k1{}, ids[0], ids, 1, nil), []byte("lab-a"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := protocol.NewMultiHandler(cmp.Keygen(curve.Secp256k1{}, ids[1], ids, 1, nil), []byte("lab-b"))
	if err != nil {
		t.Fatal(err)
	}
	msg := <-a.Listen()
	if msg == nil {
		t.Fatal("missing first-round message")
	}
	if b.CanAccept(msg) {
		t.Fatal("cross-session CMP frame accepted")
	}
	raw, err := msg.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeCMP(raw)
	if err != nil || !bytes.Equal(decoded.SSID, msg.SSID) {
		t.Fatal("CMP decoding failed")
	}
	if _, err = b.Result(); err == nil {
		t.Fatal("unexpected signature or DKG result")
	}
}

func TestFrameReplay(t *testing.T) {
	l := &link{}
	f := frame{Phase: "a", Seq: 1, Kind: "protocol", Payload: []byte{1}}
	if _, err := l.accept(readResult{f: f}, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.accept(readResult{f: f}, "a"); err == nil {
		t.Fatal("replayed frame accepted")
	}
	f.Seq++
	if _, err := l.accept(readResult{f: f}, "b"); err == nil {
		t.Fatal("cross-session frame accepted")
	}
}

func TestCandidateFaults(t *testing.T) {
	for _, kind := range []string{"CMP", "GG18"} {
		for idx := 0; idx < 2; idx++ {
			t.Run(fmt.Sprintf("%s/missing-%d", kind, idx), func(t *testing.T) {
				if _, err := runPair(t, kind, pairOptions{missing: idx, crashParty: -1}); err != nil {
					t.Fatal(err)
				}
			})
			for _, phase := range []string{"dkg", "sign"} {
				t.Run(fmt.Sprintf("%s/crash-%s-%d", kind, phase, idx), func(t *testing.T) {
					if _, err := runPair(t, kind, pairOptions{missing: -1, crashParty: idx, crashPhase: phase}); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}

func TestBNBNonceMismatch(t *testing.T) {
	for _, phase := range []string{"dkg", "sign"} {
		t.Run(phase, func(t *testing.T) {
			if _, err := runPair(t, "GG18", pairOptions{missing: -1, crashParty: -1, wrongNoncePhase: phase}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func percentile(samples []int64, p float64) int64 {
	cp := append([]int64(nil), samples...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return cp[int(math.Ceil(p*float64(len(cp))))-1]
}

// Deliberately opt-in: fresh expensive dealerless DKG, sequential pairs,
// independent verification of every signature, and no timing assertions.
func TestCandidateBenchmark(t *testing.T) {
	if os.Getenv("EOA_LAB_BENCH") != "1" {
		t.Skip("set EOA_LAB_BENCH=1")
	}
	const runs = 3
	const samples = 10
	for _, kind := range []string{"CMP", "GG18"} {
		t.Run(kind, func(t *testing.T) {
			var dkgs, signs []int64
			var dkgBytes, signBytes, cpu int64
			var rss uint64
			for i := 0; i < runs; i++ {
				res, err := runPair(t, kind, pairOptions{missing: -1, crashParty: -1, samples: samples, skipLocal: true})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(res[0].Pub, res[1].Pub) {
					t.Fatal("DKG mismatch")
				}
				pub, err := crypto.DecompressPubkey(res[0].Pub)
				if err != nil {
					t.Fatal(err)
				}
				if len(res[0].Signed) != samples || len(res[1].Signed) != samples || len(res[0].SignMS) != samples || len(res[1].SignMS) != samples || len(res[0].SignBytes) != samples || len(res[1].SignBytes) != samples {
					t.Fatal("incomplete metrics")
				}
				dkgs = append(dkgs, max(res[0].DKGMS, res[1].DKGMS))
				dkgBytes += int64(res[0].DKGBytes + res[1].DKGBytes)
				cpu += res[0].CPUms + res[1].CPUms
				rss = max(rss, res[0].MaxRSS, res[1].MaxRSS)
				for j, raw := range res[0].Signed {
					tx, _, err := approvedTx(uint64(j))
					if err != nil {
						t.Fatal(err)
					}
					if err = verifySigned(raw, tx, pub); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(raw, res[1].Signed[j]) {
						t.Fatal("signed result mismatch")
					}
					signs = append(signs, max(res[0].SignMS[j], res[1].SignMS[j]))
					signBytes += int64(res[0].SignBytes[j] + res[1].SignBytes[j])
				}
				if len(res[0].LocalPub)+len(res[1].LocalPub)+len(res[0].LocalSigned)+len(res[1].LocalSigned) != 0 {
					t.Fatal("benchmark unexpectedly executed local profile")
				}
				t.Logf("%s run=%d dkg_ms=%d signs_ms=%v/%v cpu_ms_pair=%d peak_worker_rss_bytes=%d", kind, i+1, dkgs[len(dkgs)-1], res[0].SignMS, res[1].SignMS, res[0].CPUms+res[1].CPUms, max(res[0].MaxRSS, res[1].MaxRSS))
			}
			t.Logf("SUMMARY %s dkg_n=%d dkg_p50/p95/p99_ms=%d/%d/%d sign_n=%d sign_p50/p95/p99_ms=%d/%d/%d dkg_mean_wire_bytes_pair=%d sign_mean_wire_bytes_pair=%d total_worker_cpu_ms=%d max_worker_rss_bytes=%d", kind, len(dkgs), percentile(dkgs, .50), percentile(dkgs, .95), percentile(dkgs, .99), len(signs), percentile(signs, .50), percentile(signs, .95), percentile(signs, .99), dkgBytes/int64(len(dkgs)), signBytes/int64(len(signs)), cpu, rss)
		})
	}
}
