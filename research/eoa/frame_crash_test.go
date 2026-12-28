package eoa

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/store"
	"github.com/ethereum/go-ethereum/crypto"
)

// Probe only the lab's own outbound length-prefixed frames; no payloads are
// retained or printed. Each injected SIGKILL occurs after a successful write.
// This covers every observed outbound signing frame, not internal steps which
// never emit a protocol message.
type signFrameProbe struct {
	out              io.Writer
	count, killAfter uint64
}

func (p *signFrameProbe) Write(b []byte) (int, error) {
	n, err := p.out.Write(b)
	if err == nil && n == len(b) && len(b) > 4 && b[0] == '{' {
		var f frame
		if json.Unmarshal(b, &f) == nil && f.Kind == "protocol" && strings.Contains(f.Phase, "/sign/") {
			p.count++
			if p.killAfter == p.count {
				killLabWorker()
			}
		}
	}
	return n, err
}

// SIGKILL delivery is asynchronous. Once requested, never execute a further
// protocol or durable-state transition on this goroutine. The parent checks
// the actual termination signal, not just a synthetic nonzero exit code.
func killLabWorker() {
	if syscall.Kill(os.Getpid(), syscall.SIGKILL) != nil {
		os.Exit(43)
	}
	select {}
}

func TestDurableSigningFrameCrashes(t *testing.T) {
	for _, kind := range []string{"CMP", "GG18"} {
		t.Run(kind, func(t *testing.T) {
			h := newDurableHarness(t, kind)
			key := h.success("dkg", nil)
			profile := profileFor(kind, key[0].Public, h.authority)
			pub, err := crypto.DecompressPubkey(profile.Public)
			if err != nil {
				t.Fatal(err)
			}
			first := makeIntent(t, profile, h.signer, 0)
			base, exits, _ := h.runWithFault("sign", []signedIntent{first}, -1, false, "probe", freshID())
			if exits != [2]int{0, 0} || len(base[0].Signed) != 1 || len(base[1].Signed) != 1 || !bytes.Equal(base[0].Signed[0], base[1].Signed[0]) {
				t.Fatal("baseline probe failed")
			}
			total, passed := 0, 0
			for party := range 2 {
				frames := base[party].SignFrames
				if frames == 0 || frames > 32 {
					t.Fatalf("unexpected signing frame count %d", frames)
				}
				for n := uint64(1); n <= frames; n++ {
					total++
					t.Run(fmt.Sprintf("party-%d-frame-%d", party, n), func(t *testing.T) {
						local := *h
						local.t = t
						h := &local
						// High fixture nonces are independent of the two successful chain transfers.
						a := makeIntent(t, profile, h.signer, uint64(4000+total))
						res, exits, _ := h.runWithFault("sign", []signedIntent{a}, party, false, fmt.Sprintf("frame-%d", n), freshID())
						if exits[party] != -1 || exits[1-party] != 1 || len(res[0].Signed) != 0 || len(res[1].Signed) != 0 {
							t.Fatalf("unexpected fault result exits=%v", exits)
						}
						for i := range 2 {
							j, err := store.OpenJournal(filepath.Join(h.state(i), "operations.json"))
							if err != nil {
								t.Fatal(err)
							}
							r, ok := j.Record(a.Intent.Session)
							if !ok || r.Status != "reserved" {
								t.Fatalf("party %d: missing pre-output reservation (present=%t status=%q)", i, ok, r.Status)
							}
						}
						retry := makeIntent(t, profile, h.signer, a.Intent.Nonce)
						_, exits, logs := h.run("sign", []signedIntent{retry}, -1, false)
						if exits != [2]int{1, 1} || !strings.Contains(logs[0], "reservation rejected") || !strings.Contains(logs[1], "reservation rejected") {
							t.Fatal("uncertain operation replay accepted")
						}
						for i := range 2 {
							j, err := store.OpenJournal(filepath.Join(h.state(i), "operations.json"))
							if err != nil {
								t.Fatal(err)
							}
							r, ok := j.Record(a.Intent.Session)
							if !ok || r.Status != "aborted" {
								t.Fatal("uncertain operation not terminalized")
							}
						}
						passed++
					})
				}
			}
			last := h.success("sign", []signedIntent{makeIntent(t, profile, h.signer, 1)})
			if len(last[0].Signed) != 1 || len(last[1].Signed) != 1 || !bytes.Equal(last[0].Signed[0], last[1].Signed[0]) {
				t.Fatal("post-crash signing failed")
			}
			executeLocalSequence(t, [][]byte{base[0].Signed[0], last[0].Signed[0]}, pub)
			for i := range 2 {
				if _, err = audit.Verify(filepath.Join(h.state(i), "audit.jsonl")); err != nil {
					t.Fatal("audit after frame crashes invalid")
				}
			}
			t.Logf("FRAME_CRASH %s party0_frames=%d party1_frames=%d SIGKILL_cases=%d verified_replay_rejections=%d post_recovery_local_receipts=2", kind, base[0].SignFrames, base[1].SignFrames, total, passed)
		})
	}
}
