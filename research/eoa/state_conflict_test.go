package eoa

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/store"
	"github.com/ethereum/go-ethereum/crypto"
)

// Real subprocess contention and a one-sided journal rollback. This does not
// claim protection when BOTH trust domains and their audit anchors roll back.
func TestDurableStateConflict(t *testing.T) {
	for _, kind := range []string{"CMP", "GG18"} {
		t.Run(kind, func(t *testing.T) {
			h := newDurableHarness(t, kind)
			key := h.success("dkg", nil)
			profile := profileFor(kind, key[0].Public, h.authority)
			pub, err := crypto.DecompressPubkey(profile.Public)
			if err != nil {
				t.Fatal(err)
			}
			sign := func(n uint64) []byte {
				t.Helper()
				r := h.success("sign", []signedIntent{makeIntent(t, profile, h.signer, n)})
				if len(r[0].Signed) != 1 || len(r[1].Signed) != 1 || !bytes.Equal(r[0].Signed[0], r[1].Signed[0]) {
					t.Fatal("signature mismatch")
				}
				return r[0].Signed[0]
			}
			first := sign(0)
			path := filepath.Join(h.state(0), "operations.json")
			snapshot, err := store.ReadPrivateFile(path)
			if err != nil {
				t.Fatal(err)
			}
			second := sign(1)
			anchor, err := audit.Verify(filepath.Join(h.state(0), "audit.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			// Restore only the old synthetic operation journal. The peer has not lost
			// its terminal record. The previously emitted signature must remain unique.
			if err = store.WriteJSONAtomic(path, json.RawMessage(snapshot), 0o600); err != nil {
				t.Fatal(err)
			}
			replay := makeIntent(t, profile, h.signer, 1)
			res, exits, logs := h.run("sign", []signedIntent{replay}, -1, false)
			if exits != [2]int{1, 1} || len(res[0].Signed) != 0 || len(res[1].Signed) != 0 || !strings.Contains(logs[1], "reservation rejected") {
				t.Fatal("one-sided journal rollback replay accepted")
			}
			head, err := audit.Verify(filepath.Join(h.state(0), "audit.jsonl"))
			if err != nil || head.Sequence < anchor.Sequence {
				t.Fatal("rollback test damaged audit history")
			}
			// Two independent pairs race for the same operation and directory locks.
			// Either one succeeds or both fail closed if each obtains a different lock.
			// No test relies on a particular scheduling interleaving.
			duplicate := makeIntent(t, profile, h.signer, 100)
			type attempt struct {
				result [2]durableResult
				exits  [2]int
			}
			var results [2]attempt
			t.Run("concurrent-duplicate", func(t *testing.T) {
				for i := range 2 {
					t.Run(fmt.Sprintf("pair-%d", i), func(t *testing.T) {
						t.Parallel()
						local := *h
						local.t = t
						results[i].result, results[i].exits, _ = local.run("sign", []signedIntent{duplicate}, -1, false)
					})
				}
			})
			successes := 0
			for _, a := range results {
				if a.exits == [2]int{0, 0} {
					successes++
					if len(a.result[0].Signed) != 1 || len(a.result[1].Signed) != 1 || !bytes.Equal(a.result[0].Signed[0], a.result[1].Signed[0]) {
						t.Fatal("duplicate pair output mismatch")
					}
				} else if a.exits != [2]int{1, 1} || len(a.result[0].Signed) != 0 || len(a.result[1].Signed) != 0 {
					t.Fatalf("unexpected contention outcome %v", a.exits)
				}
			}
			if successes > 1 {
				t.Fatal("concurrent duplicate produced two signatures")
			}
			if successes == 1 {
				res, exits, _ = h.run("sign", []signedIntent{makeIntent(t, profile, h.signer, 100)}, -1, false)
				if exits != [2]int{1, 1} || len(res[0].Signed) != 0 || len(res[1].Signed) != 0 {
					t.Fatal("committed duplicate was replayed")
				}
			}
			last := sign(2)
			executeLocalSequence(t, [][]byte{first, second, last}, pub)
			for i := range 2 {
				if _, err = audit.Verify(filepath.Join(h.state(i), "audit.jsonl")); err != nil {
					t.Fatal("audit invalid after state contention")
				}
			}
			t.Logf("STATE_CONFLICT %s one_sided_rollback_rejected=1 concurrent_pairs=2 successful_pairs=%d verified_local_receipts=3", kind, successes)
		})
	}
}
