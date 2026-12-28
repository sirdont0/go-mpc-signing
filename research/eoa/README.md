# EOA research lab — 2-of-2 threshold ECDSA / secp256k1

Isolated Go module. Only synthetic DKG keys. The original process benchmark is ephemeral; the durable lab persists authenticated encrypted shares and local journals across actual process restarts in temporary test directories. No public RPC, real funds, share export, generic signing endpoint, or production vault. The root FROST module has no dependency on these libraries.

## Reproduce

Run from this directory (`research/eoa`), on Darwin/Linux, Go 1.26.12:

```sh
go mod verify
go test -v -count=1 -timeout=25m ./...
go test -race -v -count=1 -timeout=30m ./...
go vet ./...
for target in FuzzFrameDecode FuzzCMPDecode FuzzBNBDecode FuzzUnsignedTx; do
  go test -run '^$' -fuzz "^${target}$" -fuzztime=10s -parallel=2 || exit 1
done
# Run without other CPU-heavy jobs; 3 fresh DKGs × 10 signatures per candidate.
EOA_LAB_BENCH=1 go test -run '^TestCandidateBenchmark$' -v -count=1 -timeout=25m
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 -test ./...
go run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.12.0 mod -test -std -json -output evidence/sbom.cdx.json
```

`TestCandidates` launches two actual child processes over inherited anonymous peer pipes (not mTLS or separate hosts). The parent closes both pipe endpoints after spawn and sees public results only. Each child generates a share, independently constructs an approved unsigned EIP-1559 transaction, computes its exact chain digest, and verifies the final signature. The separate local-chain DKG generates a different key. The local go-ethereum simulated backend funds only the public local address in genesis and executes the signed transaction on chain 1337, checking receipt, nonce and exact balances. The Sepolia profile (11155111) never broadcasts. Local and Sepolia profiles cannot substitute transaction bytes; tests also reject use of the wrong public key. The benchmark measures only Sepolia-profile DKG and signing and excludes the EVM workload.

## Files

- `candidates_test.go`: adapters for CMP and BNB GG18, library session binding and mandatory protocol proofs (no handwritten threshold crypto).
- `process_test.go`, `transport_test.go`: two processes, bounded frames, peer sequence and session checks, missing/crashed participants, nonce mismatch, benchmark.
- `transaction_test.go`, `evm_test.go`: canonical unsigned type-2 encoding, approval equality, low-s/recovery and local EVM verification.
- `fuzz_test.go`: frame, CMP message and unsigned transaction parsers.
- `malicious_test.go`: strict GG18 phase/broadcast/type decoder, BNB decoder fuzz, synthetic malicious peer proof and routing rejection tests.
- `durable_test.go`: immutable local key profile, per-party encrypted state, signed local authorization, TLS 1.3 mTLS/SPIFFE, operation reservation and commit, recovery, local EVM receipts, corruption and stress scenarios.
- `frame_crash_test.go`: real SIGKILL after each observed outgoing signing frame on each party; replay rejection and fresh signing after restart.
- `dkg_crash_test.go`: SIGKILL at eight DKG persistence/activation checkpoints for both CMP and GG18; restart recovery, exactly-once audit, peer-share agreement and fail-closed cleanup when the peer share is missing.
- `state_conflict_test.go`: one-sided journal rollback and competing subprocesses for the same operation; no second public result.
- `anvil_test.go`: separate pinned Docker Anvil with a generated loopback port, no fork URL or unlocked accounts; five local transfers per key with fresh workers.
- `race_enabled_test.go`, `race_disabled_test.go`: preserve ten successful durable batch signatures while splitting them into 2 × 5 under instrumentation; keep the same approval/session expiry.
- `go.mod`, `go.sum`: pinned dependencies; `evidence/`: public metrics and scanner outputs.

See [EOA selection report](../../EOA_RESEARCH_REPORT.md) for acceptance status and limitations. Do not use the lab as a custody backend. Ephemeral keys disappear from the original test process; durable encrypted shares survive child exits but the enclosing test directory is removed at cleanup. Neither is evidence of secure erasure, independent administrative domains, or protection against a fully compromised host. Both parties rolling back requires an independently retained monotonic anchor. No presign inventory or production signing API is enabled.


From the project root, run `make lab-check`, `make lab-race`, `make lab-faults`, `make lab-fault-race`, `make lab-stress` or `make lab-bench`. `lab-faults` includes DKG crash checkpoints, signing-frame SIGKILL and state-conflict/replay tests; `lab-fault-race` runs signing-frame and state-conflict tests with the race detector (DKG checkpoint crash injection remains in the non-race suite). Stress and benchmark run sequentially; do not overlap CPU-heavy jobs when measuring latency. The pinned Taurus alpha pool can strand workers on unbuffered notifications, independently reproduced by a bounded probe; CMP uses the documented nil pool (serial computation within each party, concurrent independent parties). The old parallel-pool benchmarks are historical, not directly interchangeable with the new results.

### Independent Anvil local chain

The optional suite requires Docker and the already-pulled exact Foundry v1.11.0 image. Select only your engine architecture:

```sh
# arm64
docker pull ghcr.io/foundry-rs/foundry@sha256:b8990eb9d5245ac98aa96769c9fb673d80d29b94cbd6474ea93535a80a942d81
# amd64
docker pull ghcr.io/foundry-rs/foundry@sha256:31f52859173539e66d63e1d025fd5f0920103303c2dfe60e99cddd7816866b0b
# from task-2-mpc root
make lab-anvil
```

The test uses `--pull=never`, a unique disposable container, no host mounts, no fork URL, no unlocked accounts, chain 1337, and only the synthetic DKG public address funded through local RPC. It rejects non-loopback or redirected RPC. Verify receipt hash/status, recovered address, chain, nonce, gas, and exact sender/recipient balances using the same acceptance function as simulated go-ethereum. It never uses Sepolia or mainnet RPC. FROST is not an Ethereum EOA signature and is excluded from this suite.

See [the durable lab report](../../DURABLE_EOA_REPORT.md) and [the backend report](../../MULTI_BACKEND_REPORT.md) for evidence and remaining gates.
