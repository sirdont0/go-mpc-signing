package eoa

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"example.com/standalone-mpc/internal/audit"
	"example.com/standalone-mpc/internal/store"
)

func countAuditEvent(t *testing.T, path, name, session string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	count := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var event audit.Event
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.Event == name && event.SessionID == session {
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return count
}

func dkgRecord(t *testing.T, h *durableHarness, party int, session string) store.OperationRecord {
	t.Helper()
	j, err := store.OpenJournal(filepath.Join(h.state(party), "dkg.json"))
	if err != nil {
		t.Fatal(err)
	}
	r, ok := j.Record(session)
	if !ok {
		t.Fatalf("party %d: DKG journal record %q missing", party, session)
	}
	return r
}

func fileExists(t *testing.T, path string) bool {
	t.Helper()
	_, err := store.ReadPrivateFile(path)
	if err == nil {
		return true
	}
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	t.Fatalf("inspect private file %s: %v", filepath.Base(path), err)
	return false
}

func TestDurableDKGCheckpointCrashes(t *testing.T) {
	checkpoints := []string{
		"dkg-reserved",
		"dkg-keygen",
		"dkg-finalizing",
		"dkg-keystore",
		"dkg-peer-persisted",
		"dkg-audited",
		"dkg-persisted",
		"dkg-active",
	}
	for _, kind := range []string{"CMP", "GG18"} {
		for index, checkpoint := range checkpoints {
			kind, checkpoint, party := kind, checkpoint, index%2
			t.Run(kind+"/"+checkpoint, func(t *testing.T) {
				h := newDurableHarness(t, kind)
				session := freshID()
				_, exits, _ := h.runWithFault("dkg", nil, party, false, checkpoint, session)
				if exits[party] != -1 || exits[1-party] != 1 {
					t.Fatalf("checkpoint %s party %d: unexpected crash exits %v", checkpoint, party, exits)
				}

				_, recoveryExits, recoveryLogs := h.runWithFault("recover", nil, -1, false, "", session)
				if recoveryExits != [2]int{0, 0} {
					t.Fatalf("checkpoint %s: recovery exits=%v; party logs lengths=%d/%d", checkpoint, recoveryExits, len(recoveryLogs[0]), len(recoveryLogs[1]))
				}

				statuses := [2]string{}
				for i := range 2 {
					r := dkgRecord(t, h, i, session)
					statuses[i] = r.Status
					share := filepath.Join(h.state(i), "share.json")
					active := filepath.Join(h.state(i), "active.json")
					if r.Status == "completed" {
						if !fileExists(t, share) || !fileExists(t, active) {
							t.Fatalf("checkpoint %s party %d: completed DKG lacks share or activation marker", checkpoint, i)
						}
						var env durableEnvelope
						raw, err := store.ReadPrivateFile(share)
						if err != nil || json.Unmarshal(raw, &env) != nil || env.Profile.id() != r.KeyID {
							t.Fatalf("checkpoint %s party %d: recovered share does not match journal key ID", checkpoint, i)
						}
						activeRaw, err := store.ReadPrivateFile(active)
						var activeID string
						if err != nil || json.Unmarshal(activeRaw, &activeID) != nil || activeID != r.KeyID {
							t.Fatalf("checkpoint %s party %d: recovered activation marker mismatch", checkpoint, i)
						}
						if countAuditEvent(t, filepath.Join(h.state(i), "audit.jsonl"), "dkg_completed", session) != 1 {
							t.Fatalf("checkpoint %s party %d: DKG completion audit is not exactly once", checkpoint, i)
						}
					} else if r.Status == "aborted" {
						if fileExists(t, share) || fileExists(t, active) {
							t.Fatalf("checkpoint %s party %d: aborted DKG left an active or orphaned share", checkpoint, i)
						}
						if countAuditEvent(t, filepath.Join(h.state(i), "audit.jsonl"), "dkg-recovery", session) != 1 {
							t.Fatalf("checkpoint %s party %d: DKG recovery audit is not exactly once", checkpoint, i)
						}
					} else {
						t.Fatalf("checkpoint %s party %d: DKG recovery left nonterminal status %q", checkpoint, i, r.Status)
					}
					if _, err := audit.Verify(filepath.Join(h.state(i), "audit.jsonl")); err != nil {
						t.Fatalf("checkpoint %s party %d: audit chain invalid: %v", checkpoint, i, err)
					}
				}
				if statuses[0] != statuses[1] {
					t.Fatalf("checkpoint %s: participants recovered to different states: %v", checkpoint, statuses)
				}
				if checkpoint != "dkg-keystore" && checkpoint != "dkg-reserved" && checkpoint != "dkg-keygen" && checkpoint != "dkg-finalizing" && statuses != [2]string{"completed", "completed"} {
					t.Fatalf("checkpoint %s: expected both DKG records completed, got %v", checkpoint, statuses)
				}
				if checkpoint != "dkg-keystore" && (checkpoint == "dkg-reserved" || checkpoint == "dkg-keygen" || checkpoint == "dkg-finalizing") && statuses != [2]string{"aborted", "aborted"} {
					t.Fatalf("checkpoint %s: expected both DKG records aborted, got %v", checkpoint, statuses)
				}
				if statuses == [2]string{"completed", "completed"} {
					raw, err := store.ReadPrivateFile(filepath.Join(h.state(0), "share.json"))
					if err != nil {
						t.Fatal(err)
					}
					var env durableEnvelope
					if err = json.Unmarshal(raw, &env); err != nil {
						t.Fatal(err)
					}
					signed := h.success("sign", []signedIntent{makeIntent(t, env.Profile, h.signer, 0)})
					if len(signed[0].Signed) != 1 || !bytes.Equal(signed[0].Signed[0], signed[1].Signed[0]) {
						t.Fatalf("checkpoint %s: recovered key could not sign consistently", checkpoint)
					}
				}
			})
		}
	}
}

func TestDurableDKGRecoveryRequiresBothShares(t *testing.T) {
	for _, kind := range []string{"CMP", "GG18"} {
		t.Run(kind, func(t *testing.T) {
			h := newDurableHarness(t, kind)
			session := freshID()
			_, exits, _ := h.runWithFault("dkg", nil, 0, false, "dkg-keystore", session)
			if exits != [2]int{-1, 1} {
				t.Fatalf("keystore crash exits=%v", exits)
			}
			// Model loss of the peer's local file after the crash. A surviving
			// participant must not activate its own share without peer confirmation.
			peerShare := filepath.Join(h.state(1), "share.json")
			if fileExists(t, peerShare) {
				if err := os.Remove(peerShare); err != nil {
					t.Fatal(err)
				}
				d, err := os.Open(h.state(1))
				if err != nil {
					t.Fatal(err)
				}
				if err = d.Sync(); err != nil {
					_ = d.Close()
					t.Fatal(err)
				}
				if err = d.Close(); err != nil {
					t.Fatal(err)
				}
			}
			_, recoveryExits, _ := h.runWithFault("recover", nil, -1, false, "", session)
			if recoveryExits != [2]int{0, 0} {
				t.Fatalf("missing-peer-share recovery exits=%v", recoveryExits)
			}
			for i := range 2 {
				if r := dkgRecord(t, h, i, session); r.Status != "aborted" {
					t.Fatalf("party %d activated a DKG without both shares: status=%s", i, r.Status)
				}
				if fileExists(t, filepath.Join(h.state(i), "share.json")) || fileExists(t, filepath.Join(h.state(i), "active.json")) {
					t.Fatalf("party %d retained a partial DKG key", i)
				}
			}
			// The aborted partial key is cleaned durably; a new ceremony can start.
			h.success("dkg", nil)
		})
	}
}
