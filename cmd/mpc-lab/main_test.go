package main

import (
	"strings"
	"testing"

	"example.com/standalone-mpc/pkg/mpcprofile"
)

func TestSelection(t *testing.T) {
	for _, raw := range []string{"", "auto", "frost-ed25519,frost-ed25519", "all,bnb-gg18", "bnb-gg18,unknown"} {
		if _, err := selectProfiles(raw); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	if ps, err := selectProfiles("all"); err != nil || len(ps) != 3 {
		t.Fatalf("all: %v %v", ps, err)
	}
	if ps, err := selectProfiles("bnb-gg18,taurus-cmp"); err != nil || len(ps) != 2 || ps[0].ID != mpcprofile.BNBGG18 {
		t.Fatalf("selection: %v %v", ps, err)
	}
}

func TestPlanIsolation(t *testing.T) {
	for _, id := range []mpcprofile.ID{mpcprofile.FROST, mpcprofile.TaurusCMP, mpcprofile.BNBGG18} {
		for _, suite := range []string{"check", "race", "stress", "faults", "fault-race"} {
			steps, err := plan(id, suite)
			if err != nil || len(steps) == 0 {
				t.Fatal(id, suite, err)
			}
			for _, s := range steps {
				if (s.dir == ".") != (id == mpcprofile.FROST) {
					t.Fatalf("module mixup: %s %+v", id, s)
				}
				if (suite == "race" || suite == "fault-race") && !strings.Contains(strings.Join(s.args, " "), "-race") {
					t.Fatalf("missing race: %+v", s)
				}
			}
		}
	}
	for _, id := range []mpcprofile.ID{mpcprofile.TaurusCMP, mpcprofile.BNBGG18} {
		if steps, err := plan(id, "anvil"); err != nil || len(steps) != 1 || steps[0].name != "anvil-e2e" {
			t.Fatal("Anvil plan", id, steps, err)
		}
	}
	if _, err := plan(mpcprofile.FROST, "anvil"); err == nil {
		t.Fatal("FROST Anvil accepted")
	}
	if _, err := plan(mpcprofile.FROST, "benchmark"); err == nil {
		t.Fatal("mixed incompatible benchmark")
	}
	if _, err := plan("unknown", "check"); err == nil {
		t.Fatal("unknown backend")
	}
}

func TestVerifyEventsRejectsMissingOrSkipped(t *testing.T) {
	const pass = `{"Action":"pass","Test":"TestCandidates/CMP"}`
	for _, body := range []string{"", `{"Action":"skip","Test":"TestCandidates/CMP"}`, `{"Action":"pass","Test":"TestCandidates/GG18"}`} {
		if verifyEvents(strings.NewReader(body), []string{"TestCandidates/CMP"}) == nil {
			t.Fatal("missing test accepted")
		}
	}
	if err := verifyEvents(strings.NewReader(pass), []string{"TestCandidates/CMP"}); err != nil {
		t.Fatal(err)
	}
}

func TestCleanEnv(t *testing.T) {
	got := cleanEnv([]string{"PATH=/bin", "EOA_LAB_CANDIDATE=CMP", "EOA_LAB_SKIP_LOCAL=1", "MPC_LAB_STRESS=1", "GOFLAGS=-run=^$", "MPC_PASSPHRASE=x", "HOME=/tmp"})
	if strings.Join(got, ",") != "PATH=/bin,HOME=/tmp" {
		t.Fatal(got)
	}
}
