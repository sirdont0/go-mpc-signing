// mpc-lab is a local synthetic-key evaluation runner, not a signing service.
// Run from the project root. Candidate test binaries remain separate modules.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"example.com/standalone-mpc/pkg/mpcprofile"
)

type step struct {
	name     string
	dir      string
	args     []string
	env      []string
	expected []string
}

type outcome struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Log        string `json:"log"`
	Error      string `json:"error,omitempty"`
}

type backendResult struct {
	Backend mpcprofile.ID `json:"backend"`
	Status  string        `json:"status"`
	Steps   []outcome     `json:"steps"`
}

type report struct {
	Suite     string          `json:"suite"`
	Jobs      int             `json:"jobs"`
	StartedAt time.Time       `json:"started_at"`
	Results   []backendResult `json:"results"`
	Status    string          `json:"status"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "mpc-lab:", err)
		os.Exit(1)
	}
}

func selectProfiles(raw string) ([]mpcprofile.Profile, error) {
	if raw == "all" {
		return mpcprofile.List(), nil
	}
	var selected []mpcprofile.Profile
	seen := map[mpcprofile.ID]bool{}
	for _, name := range strings.Split(raw, ",") {
		p, err := mpcprofile.Lookup(mpcprofile.ID(strings.TrimSpace(name)))
		if err != nil {
			return nil, err
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("duplicate backend %q", p.ID)
		}
		seen[p.ID] = true
		selected = append(selected, p)
	}
	return selected, nil
}

func testStep(name, dir string, race bool, pattern string, expected ...string) step {
	args := []string{"test", "-json", "-count=1", "-timeout=30m"}
	if race {
		args = append(args, "-race")
	}
	if pattern != "" {
		args = append(args, "-run", pattern)
	}
	return step{name: name, dir: dir, args: append(args, "./..."), expected: expected}
}

func plan(id mpcprofile.ID, suite string) ([]step, error) {
	if _, err := mpcprofile.Lookup(id); err != nil {
		return nil, err
	}
	if suite != "check" && suite != "race" && suite != "benchmark" && suite != "stress" && suite != "faults" && suite != "fault-race" && suite != "anvil" {
		return nil, fmt.Errorf("unknown suite %q", suite)
	}
	race := suite == "race" || suite == "fault-race"
	if id == mpcprofile.FROST {
		if suite == "anvil" {
			return nil, errors.New("Anvil requires an ECDSA EOA profile")
		}
		if suite == "faults" || suite == "fault-race" {
			return []step{testStep("faults", ".", race, "^(TestProcessRestartRejectsReplay|TestDelayedAndResetTransport)$", "TestProcessRestartRejectsReplay", "TestDelayedAndResetTransport")}, nil
		}
		if suite == "stress" {
			s := testStep("stress", ".", false, "^TestProcessStress$", "TestProcessStress")
			s.env = []string{"MPC_LAB_STRESS=1"}
			return []step{s}, nil
		}
		if suite == "benchmark" {
			return nil, errors.New("FROST signs a different message profile; EOA benchmark is only for CMP/GG18")
		}
		steps := []step{testStep("tests", ".", race, "", "TestContextSubstitutionReplayAndIndependentLocalPolicy", "TestMissingParticipantProducesNoSignature", "TestProfilesFailClosed", "TestProcessRestartRejectsReplay", "TestDKGRejectsOwnRound1Substitution", "TestDKGRejectsPeerTranscriptSubstitution", "TestAuditChainAndTamperDetection", "TestParticipantDirLockExclusive", "TestAtomicExclusivePublish", "TestJournalFailsClosedAfterWriteFailure", "TestAuthorizationBindsKeyAndRequest", "TestIndependentSignedAuthorization", "TestConcurrentSigningAndReplay", "TestSigningSessionLimit", "TestDelayedAndResetTransport")}
		if !race {
			steps = append(steps, step{name: "vet", dir: ".", args: []string{"vet", "./..."}}, step{name: "modules", dir: ".", args: []string{"mod", "verify"}}, step{name: "process-demo", dir: ".", args: []string{"run", "./cmd/mpc", "demo"}})
		}
		return steps, nil
	}
	kind, adapterTest := "CMP", "TestCMPDecoderAndSession"
	if id == mpcprofile.BNBGG18 {
		kind, adapterTest = "GG18", "TestBNBNonceMismatch"
	}
	dir := "research/eoa"
	if suite == "anvil" {
		s := testStep("anvil-e2e", dir, false, "^TestDurableAnvilPipeline$/^"+kind+"$", "TestDurableAnvilPipeline/"+kind)
		s.env = []string{"EOA_LAB_ANVIL=1"}
		return []step{s}, nil
	}
	if suite == "faults" || suite == "fault-race" {
		steps := []step{testStep("frame-crashes", dir, race, "^TestDurableSigningFrameCrashes$/^"+kind+"$", "TestDurableSigningFrameCrashes/"+kind), testStep("state-conflicts", dir, race, "^TestDurableStateConflict$/^"+kind+"$", "TestDurableStateConflict/"+kind)}
		if suite == "faults" {
			steps = append([]step{testStep("dkg-checkpoints", dir, false, "^TestDurableDKGCheckpointCrashes$", "TestDurableDKGCheckpointCrashes")}, steps...)
		}
		return steps, nil
	}
	if suite == "stress" {
		s := testStep("stress", dir, false, "^TestDurableEOAStress$/^"+kind+"$", "TestDurableEOAStress/"+kind)
		s.env = []string{"EOA_LAB_STRESS=1"}
		return []step{s}, nil
	}
	if suite == "benchmark" {
		s := testStep("benchmark", dir, false, "^TestCandidateBenchmark$/^"+kind+"$", "TestCandidateBenchmark/"+kind)
		s.env = []string{"EOA_LAB_BENCH=1"}
		return []step{s}, nil
	}
	required := []string{"TestCandidates/" + kind}
	if id == mpcprofile.TaurusCMP {
		required = append(required, "TestMaliciousPeer/CMP/cmp-broadcast")
	} else {
		for _, fault := range []string{"bnb-broadcast", "bnb-short-modulus", "bnb-bad-dln-proof", "bnb-bad-sign-proof"} {
			required = append(required, "TestMaliciousPeer/GG18/"+fault)
		}
	}
	for _, fault := range []string{"missing-0", "missing-1", "crash-dkg-0", "crash-dkg-1", "crash-sign-0", "crash-sign-1"} {
		required = append(required, "TestCandidateFaults/"+kind+"/"+fault)
	}
	steps := []step{
		testStep("durable-e2e", dir, race, "^TestDurableEOAPipeline$/^"+kind+"$", "TestDurableEOAPipeline/"+kind),
		testStep("durable-policy", dir, race, "^TestDurableEnvelopeAndApproval$", "TestDurableEnvelopeAndApproval"),
		testStep("protocol", dir, race, "^(TestCandidates|TestCandidateFaults|TestMaliciousPeer)$/^"+kind+"$", required...),
		testStep("policy-and-adapter", dir, race, "^(TestProfileIsolation|TestFrameReplay|TestUnsignedPolicy|"+adapterTest+"|FuzzFrameDecode|FuzzCMPDecode|FuzzBNBDecode|FuzzUnsignedTx)$", "TestProfileIsolation", "TestFrameReplay", "TestUnsignedPolicy", adapterTest, "FuzzFrameDecode", "FuzzCMPDecode", "FuzzBNBDecode", "FuzzUnsignedTx"),
	}
	if !race {
		steps = append(steps, step{name: "vet", dir: dir, args: []string{"vet", "./..."}}, step{name: "modules", dir: dir, args: []string{"mod", "verify"}})
	}
	return steps, nil
}

func cleanEnv(env []string) []string {
	var clean []string
	for _, v := range env {
		if strings.HasPrefix(v, "EOA_LAB_") || strings.HasPrefix(v, "MPC_LAB_") || strings.HasPrefix(v, "GOFLAGS=") || strings.HasPrefix(v, "MPC_PASSPHRASE=") {
			continue
		}
		clean = append(clean, v)
	}
	return clean
}

// Test filters must not turn a zero-tests run or skipped case into a PASS.
func verifyEvents(r io.Reader, expected []string) error {
	if len(expected) == 0 {
		return nil
	}
	passed := map[string]bool{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	for scanner.Scan() {
		var event struct {
			Action string
			Test   string
		}
		if json.Unmarshal(scanner.Bytes(), &event) == nil && event.Action == "pass" && event.Test != "" {
			passed[event.Test] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	for _, name := range expected {
		if !passed[name] {
			return fmt.Errorf("required test did not pass: %s", name)
		}
	}
	return nil
}

func runStep(root, out string, id mpcprofile.ID, s step) outcome {
	start := time.Now()
	logName := string(id) + "-" + s.name + ".jsonl"
	result := outcome{Name: s.name, Status: "FAIL", Log: logName}
	err := func() error {
		// #nosec G304 -- out is a newly created private directory and logName is formed from catalog constants.
		f, err := os.OpenFile(filepath.Join(out, logName), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		// #nosec G204 -- plan() constructs all arguments from fixed test names and an allowlisted profile; no shell or arbitrary command.
		cmd := exec.Command("go", s.args...)
		cmd.Dir = filepath.Join(root, s.dir)
		cmd.Env = append(cleanEnv(os.Environ()), s.env...)
		cmd.Stdout = f
		cmd.Stderr = f
		if err = cmd.Run(); err != nil {
			return err
		}
		if _, err = f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		return verifyEvents(f, s.expected)
	}()
	result.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		result.Error = err.Error()
	} else {
		result.Status = "PASS"
	}
	return result
}

func run(args []string, output io.Writer) error {
	fs := flag.NewFlagSet("mpc-lab", flag.ContinueOnError)
	list := fs.Bool("list", false, "list implemented evaluation profiles")
	backends := fs.String("backends", "all", "all or comma-separated backend IDs")
	suite := fs.String("suite", "check", "check, race, benchmark, stress, faults, fault-race or anvil")
	jobs := fs.Int("jobs", 1, "number of independent backend jobs (1-3)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	if *list {
		return json.NewEncoder(output).Encode(mpcprofile.List())
	}
	selected, err := selectProfiles(*backends)
	if err != nil {
		return err
	}
	if *jobs < 1 || *jobs > 3 {
		return errors.New("jobs must be 1..3")
	}
	if (*suite == "benchmark" || *suite == "stress") && *jobs != 1 {
		return errors.New("benchmark and stress require jobs=1 to avoid cross-backend contention")
	}
	plans := make([][]step, len(selected))
	for i, p := range selected {
		plans[i], err = plan(p.ID, *suite)
		if err != nil {
			return err
		}
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	for _, path := range []string{"go.mod", "research/eoa/go.mod"} {
		if _, err = os.Stat(filepath.Join(root, path)); err != nil {
			return errors.New("run mpc-lab from task-2-mpc root")
		}
	}
	started := time.Now().UTC()
	base := filepath.Join(root, "data", "lab")
	if err = os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	out, err := os.MkdirTemp(base, started.Format("20060102T150405Z")+"-")
	if err != nil {
		return err
	}
	fmt.Fprintln(output, "Evidence:", out)
	r := report{Suite: *suite, Jobs: *jobs, StartedAt: started, Results: make([]backendResult, len(selected)), Status: "PASS"}
	var wg sync.WaitGroup
	slots := make(chan struct{}, *jobs)
	for i, p := range selected {
		wg.Add(1)
		go func(i int, p mpcprofile.Profile) {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			b := backendResult{Backend: p.ID, Status: "PASS"}
			for _, s := range plans[i] {
				o := runStep(root, out, p.ID, s)
				b.Steps = append(b.Steps, o)
				if o.Status != "PASS" {
					b.Status = "FAIL"
				}
			}
			r.Results[i] = b
		}(i, p)
	}
	wg.Wait()
	for _, b := range r.Results {
		fmt.Fprintf(output, "%s: %s\n", b.Backend, b.Status)
		if b.Status != "PASS" {
			r.Status = "FAIL"
		}
	}
	body, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(out, "summary.json"), append(body, '\n'), 0o600); err != nil {
		return err
	}
	if r.Status != "PASS" {
		return errors.New("one or more backend checks failed; inspect summary.json")
	}
	return nil
}
