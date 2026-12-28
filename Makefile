GO ?= go

.PHONY: run check verify fmt-check test race vet process-check build fuzz vuln gosec dependency-check

run:
	$(GO) run ./cmd/mpc demo

check: fmt-check test race vet dependency-check process-check

fmt-check:
	@unformatted="$$(gofmt -l $$(find . -type f -name '*.go' -not -path './vendor/*'))"; \
	if [ -n "$$unformatted" ]; then printf 'Run gofmt on:\n%s\n' "$$unformatted"; exit 1; fi

test:
	$(GO) test ./... -count=1

race:
	$(GO) test -race ./... -count=1

vet:
	$(GO) vet ./...

process-check:
	$(GO) run ./cmd/mpc demo

dependency-check:
	cd third_party/bytemare-dkg && $(GO) test ./... -count=1 && $(GO) vet ./... && $(GO) mod verify

build:
	$(GO) build ./...

fuzz:
	$(GO) test ./internal/protocol -run=^$$ -fuzz=FuzzSigningRequest -fuzztime=5s
	$(GO) test ./security/fuzz -run=^$$ -fuzz=FuzzDKGRound1Decode -fuzztime=5s
	$(GO) test ./security/fuzz -run=^$$ -fuzz=FuzzDKGRound2Decode -fuzztime=5s
	$(GO) test ./security/fuzz -run=^$$ -fuzz=FuzzFROSTCommitmentListDecode -fuzztime=5s

vuln:
	@command -v govulncheck >/dev/null 2>&1 || { echo 'Install govulncheck: go install golang.org/x/vuln/cmd/govulncheck@latest' >&2; exit 127; }
	govulncheck ./...
	cd third_party/bytemare-dkg && govulncheck ./...

gosec:
	@command -v gosec >/dev/null 2>&1 || { echo 'Install gosec: go install github.com/securego/gosec/v2/cmd/gosec@latest' >&2; exit 127; }
	gosec ./...
	cd third_party/bytemare-dkg && gosec ./...


.PHONY: lab-check lab-race lab-bench lab-stress lab-faults lab-fault-race lab-anvil
lab-check:
	$(GO) run ./cmd/mpc-lab -backends all -suite check -jobs 3

lab-race:
	$(GO) run ./cmd/mpc-lab -backends all -suite race -jobs 3

lab-bench:
	$(GO) run ./cmd/mpc-lab -backends taurus-cmp,bnb-gg18 -suite benchmark -jobs 1

lab-stress:
	$(GO) run ./cmd/mpc-lab -backends all -suite stress -jobs 1

lab-faults:
	$(GO) run ./cmd/mpc-lab -backends all -suite faults -jobs 3

lab-fault-race:
	$(GO) run ./cmd/mpc-lab -backends all -suite fault-race -jobs 3

lab-anvil:
	$(GO) run ./cmd/mpc-lab -backends taurus-cmp,bnb-gg18 -suite anvil -jobs 1

# Full sequential acceptance suite for all three registered profiles.
# Extended stress, benchmark and Docker/Anvil suites remain opt-in.
verify:
	$(MAKE) check
	$(MAKE) lab-check
	$(MAKE) lab-race
	$(MAKE) lab-faults
	$(MAKE) lab-fault-race
