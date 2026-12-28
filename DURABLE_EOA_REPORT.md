# Durable EOA lab — 28.12.2026

## Scope and implementation

Two independent Go worker processes implement each synthetic 2-of-2 ECDSA profile (CMP, GG18). They keep local encrypted shares in separate private test directories; a common immutable authenticated key profile binds protocol implementation, tenant, epoch, chain, roster, threshold and public key. AES-GCM uses random nonces and per-party wrapping keys; no secret share is sent to the parent as a result. The test parent provisions wrapping keys/approval key/PKI and is **not** an independent production trust domain.

`research/eoa/durable_test.go`: real TLS 1.3 peer connection with exact SPIFFE identity, signed local intent and expiry verified independently, durable operation/nonce reservation before signing, terminal commit before public result, fail-closed recovery of outstanding reservations, and chained audit. Each run re-execs both workers. Only exact synthetic local EIP-1559 transactions are allowed. The original in-memory Sepolia-format lab remains offline and distinct from local keys. No real funds or public RPC are used.

`research/eoa/frame_crash_test.go`: SIGKILL after each observed outgoing protocol frame in signing, both parties; the injecting goroutine does not proceed after requesting SIGKILL. Parent checks actual signal and no public result. Crash recovery rejects retry even with fresh session ID for the same reserved operation. A separate reserved/committed-state suite checks both parties, DKG reservation, tampered encrypted state and corrupt audit. This is coverage of observed messages and specified state transitions, not every internal cryptographic instruction.

`research/eoa/dkg_crash_test.go`: SIGKILL at eight DKG durability checkpoints (`dkg-reserved`, `dkg-keygen`, `dkg-finalizing`, `dkg-keystore`, `dkg-peer-persisted`, `dkg-audited`, `dkg-persisted`, `dkg-active`) for both CMP and GG18, alternating the crashed participant. A fresh pair performs startup recovery; tests check matching terminal journal states, encrypted share/key-ID consistency, activation markers, exactly-one completion/recovery audit event, valid audit chains and the ability to sign with a recovered completed key. A separate negative case removes the peer's persisted share after a keystore crash and verifies both sides abort without leaving an active/partial key; a new ceremony then succeeds. This is deterministic local process fault injection, not power-loss testing or independent-host disaster recovery.

`research/eoa/state_conflict_test.go`: actual competing process pairs and one-sided journal rollback. One successful pair at most; cross-locking may cause both to fail closed. The surviving peer's terminal reservation blocks a replay after one side restores an older journal. This is **not** protection if both trust domains and audit history roll back.

`research/eoa/anvil_test.go`: independent Foundry Anvil v1.11.0 in a disposable Docker container, pinned image manifests; synthetic DKG address funded through local-only RPC, no fork or unlocked accounts. Five EIP-1559 transfers per profile on the same key across fresh worker pairs, with receipt hash/status, nonce, sender/recipient balances and actual fees checked by the same verifier as go-ethereum. `docker ps` confirmed no lab container remained after the run. The downloaded image is left cached for repeatability.

## CMP upstream pool finding

Pinned `github.com/taurusgroup/multi-party-sig@v0.7.0-alpha-2025-01-28` pool uses atomic counter updates and unbuffered completion notifications. The caller can observe zero and return before consuming a worker's notification; a stranded worker can later cause a hang. Independent bounded synthetic probe using the library directly (`data/lab/cmp-pool-probe-20261228/`) observed 1,430 of 100,000 trivial operations before a 5s timeout under `-race`; the documented nil-pool mode completed 100,000. The CMP lab adapter now uses that serial mode within each independent party, without modifying crypto algorithms or module dependencies. This is a conservative availability mitigation, not an upstream security audit or performance optimization. Do not mix pre/post-mitigation benchmarks.

The first expanded frame-fault test failed at CMP party-0 frame 7; deterministic SIGKILL handoff and precise exit/status checks were added; subsequent fault suites passed the ordinary frame test. The first expanded `lab-race` failed CMP on worker deadline; the post-pool-mitigation run showed seven completed signatures and the eighth in flight in a ten-item batch at 4 minutes. This is a separate instrumented batch-budget issue. The race build runs 2 × 5 signatures instead of 1 × 10, retaining the ten operations and all fault cases; session and approval expiry are unchanged. Normal stress still uses 2 × 50.

## Verified evidence

| Suite | Result and evidence |
| --- | --- |
| Initial durable check before pool mitigation | All three PASS, `data/lab/20261227T231000Z-1030388966/summary.json`; 11 receipts per ECDSA profile |
| `make lab-faults` after new state-conflict tests | All three PASS, `data/lab/20261227T234234Z-2349512486/summary.json`; CMP 14/14 and GG18 20/20 SIGKILL + replay rejections; two post-recovery receipts each; one-sided rollback rejected each; CMP one successful competing pair, GG18 zero, neither double signed; 3 more local receipts each |
| `make lab-fault-race` | All three PASS, `data/lab/20261227T234404Z-2158362251/summary.json`; CMP/GG18 frame-crash and state-conflict scenarios passed under Go race detector |
| `make lab-stress` | All three PASS, `data/lab/20261227T235014Z-502545125/summary.json`; FROST 240 signatures at concurrency 12 (p50/p95/p99 628/884/1055 ms); CMP and GG18 each 101 verified local receipts. CMP sign p50/p95/p99 1178/1610/1971 ms; GG18 565/839/915 ms. Synthetic local benchmark only, not WAN/SLA evidence |
| `make lab-race` | All three PASS, `data/lab/20261228T001725Z-847596088/summary.json`; includes durable E2E, policy, protocol and adapter suites under race detector |
| `make lab-check` (28 Dec, renewed) | All three PASS, `data/lab/20261228T145836Z-1762186660/summary.json`; durable E2E, policy, protocol, adapters, vet and module checks |
| `make lab-race` (28 Dec, renewed) | All three PASS, `data/lab/20261228T150155Z-3895004569/summary.json` and `data/lab/20261228T161017Z-1362811042/summary.json`; durable E2E, policy, protocol and adapter suites under race detector |
| `make lab-faults` (28 Dec, renewed) | All three PASS, `data/lab/20261228T155532Z-2443785080/summary.json`; CMP and GG18 each passed all eight DKG crash checkpoints, signing-frame crashes and state-conflict tests |
| `make lab-fault-race` (28 Dec, renewed) | All three PASS, `data/lab/20261228T160017Z-3707011777/summary.json`; signing-frame crash and state-conflict tests under race detector. DKG checkpoint injection is run by `lab-faults` without race instrumentation |
| `TestDurableDKGCheckpointCrashes` + `TestDurableDKGRecoveryRequiresBothShares` | PASS, `go test -run 'TestDurableDKG(CheckpointCrashes\|RecoveryRequiresBothShares)$' -count=1 -timeout=15m` in `research/eoa`; 169.603s. Covers both CMP and GG18 |
| Root `make check` (28 Dec, renewed) | PASS: formatting, root unit tests, root `-race`, `go vet`, nested bytemare DKG tests/vet/module verification and two-process demo |
| Post-rebase all-profile `make lab-race` | PASS, `data/lab/20261228T164320Z-4219476676/summary.json`; FROST/CMP/GG18. CMP durable E2E 577.169 s and protocol suite 348.286 s under race instrumentation |
| Post-rebase all-profile `make lab-faults` | PASS, `data/lab/20261228T165900Z-84033938/summary.json`; both CMP and GG18 passed all eight DKG durability checkpoints, signing-frame crashes and state-conflict cases |
| Post-rebase all-profile `make lab-fault-race` | PASS, `data/lab/20261228T170306Z-4007630607/summary.json`; both ECDSA backends passed signing-frame SIGKILL and state-conflict suites under race detector |
| Post-rebase `make verify` | PASS; complete sequential `make check`, `lab-check`, `lab-race`, `lab-faults` and `lab-fault-race` suite for all three profiles |
| Post-rebase full `research/eoa` module | PASS: `go test ./... -count=1` in 547.223 s, followed by `go vet ./...` and `go mod verify` |
| `make lab-anvil` | CMP and GG18 PASS, `data/lab/20261227T233907Z-4044595303/summary.json`; 5+5 receipts, five worker-pair restarts per key. Engine v1.11.0 (arm64 digest `sha256:b8990eb9d5245ac98aa96769c9fb673d80d29b94cbd6474ea93535a80a942d81`) |
| Build and initial renewed SCA/fuzz | PASS, `data/lab/security-durable-20261228/status.txt`; root and EOA govulncheck no known vulnerabilities, root gosec 0 issues; SBOM 127 components; four EOA fuzz targets 385,387 executions total, four root targets PASS. These runs precede the final lab-only test adjustments; no module versions changed. |

## Fresh verification — 28.12.2026

После исправления устаревшего assertion в startup-recovery negative test:

| Проверка | Результат |
| --- | --- |
| `TestDurableEOAPipeline/CMP` | **PASS** — 11 local receipts, 10 signatures; tampered persisted share отклонена при startup recovery |
| `TestDurableEOAPipeline/GG18` | **PASS** — 11 local receipts, 10 signatures; tampered persisted share отклонена при startup recovery |
| `make lab-check` | **PASS** — FROST Ed25519, Taurus CMP и BNB GG18; run ID `20261228T145836Z-1762186660` |
| Root `make check` | **PASS** — unit/integration, race detector, vet, DKG dependency и process demo |
| Full `make verify` after rebase | **PASS** — all-profile check/race/fault/fault-race; run IDs `163939Z-179170412`, `164320Z-4219476676`, `165900Z-84033938`, `170306Z-4007630607` |
| Full nested `research/eoa` module after rebase | **PASS** — `go test ./... -count=1` (547.223 s), `go vet ./...`, `go mod verify` |

Для отдельного EOA E2E запуска CMP: DKG 3,230 ms; batch из 10 подписей — 13,618 ms; sign p50/p95/p99 — 1,289/1,566/1,566 ms. GG18: DKG 13,467 ms; batch — 5,170 ms; sign p50/p95/p99 — 449/717/717 ms. Это локальные измерения на одном хосте, не WAN benchmark и не SLA. Начальный FAIL был вызван несовпадающей ожидаемой строкой ошибки в тесте; тест теперь проверяет реальное сообщение startup recovery и ненулевые exit codes обоих процессов. Остальные исторические прогоны ниже сохраняют собственные даты и run IDs.

## EOA_SPEC acceptance boundaries

| ID | Laboratory evidence | Remaining gap |
| --- | --- | --- |
| EOA-01 | Separate DKG workers; immutable public profile, encrypted local shares restored after restart; eight selected DKG crash checkpoints and missing-peer-share abort verified for CMP/GG18 | Independent hosts/admin domains, actual operational key ceremonies and power-loss/storage-controller testing |
| EOA-02 | EIP-1559 exact digest, low-s, independent recovery/verification, local receipts | No authorized production Ethereum signing endpoint |
| EOA-03 | Canonical transaction policy, signed approval, tenant/epoch/key/session/digest/expiry, nonce reservation | General production policy/authorization service and live chain policy not implemented |
| EOA-04 | Missing/stopped participants, eight selected DKG crash checkpoints, missing-peer-share recovery, and all observed outgoing signing frames killed | Unobserved internal steps, broader network chaos, production SLA |
| EOA-05 | Frame sequence/context, selected malformed/proof/broadcast cases, replay and competing pairs | Full malicious-peer/proof/point and network adversarial matrix; independent library audit |
| EOA-06 | Durable reservation, crash/restart, commit before release, one-sided journal rollback | Independent monotonic rollback anchor, simultaneous restore, signed-result reconciliation, rotation/resharing |
| EOA-07 | Chained local audit, corrupt log rejected, DKG completion/recovery event asserted exactly once at tested checkpoints | Independent append-only sink/checkpoint, cross-store crash atomicity, production retention |
| EOA-08 | Two local EVM engines (go-ethereum and Anvil), verified receipts and balances | Public testnet transfer not authorized and not executed; no mainnet |
| EOA-09 | Pinned dependency versions, negative tests, SCA/SBOM, local fuzz/race and performance evidence | Exact-commit independent audit, complete malicious matrix, WAN and sustained production workload |

**C3 remains BLOCKED for custody-service activation.** The three profiles remain individually selectable by the lab. FROST is not interchangeable with EOA ECDSA. The lab has no independent HSM/СКЗИ, production key storage, anti-rollback service, or external certification. Selected evidence is included with the source. Full local run directories are excluded from Git.
