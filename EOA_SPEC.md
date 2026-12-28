# Ethereum EOA threshold signing profile — proposed implementation contract

26.12.2026. Status: DURABLE RESEARCH LAB IMPLEMENTED; C3 integration BLOCKED, see [DURABLE_EOA_REPORT.md](DURABLE_EOA_REPORT.md) and [EOA_RESEARCH_REPORT.md](EOA_RESEARCH_REPORT.md). Separate from the existing FROST implementation. See the [protocol comparison](PROTOCOL_COMPARISON.md). Do not overwrite the working FROST profile or mistake lab tests for integrated signing-service acceptance.

## Selection and constraints

Target is independently generated 2-of-2 ECDSA secp256k1 for Sepolia EOA, with a standard recoverable signature. Candidate A: Taurus Go CMP (online four-round mode documented); candidate B: BNB Go GG18. Evaluate exact audited commits, security advisories/fixes, license, maintenance, session binding, Paillier/proof validation, broadcast semantics, DKG/refresh, persistent state, side-channel assumptions, and bounded inputs. Prefer online signing initially over presign inventory to reduce crash/reuse complexity. The Taurus README warns it needs further testing/auditing; it is a candidate, not approved library. Fireblocks C++ GPL and Rust Lockness are reference alternatives; no CGO/FFI until justified. Compare two or three protocols as required by assignment; no implementation of crypto primitives from scratch.

Selection gate: build isolated two-party harness with synthetic keys for both Go candidates; record exact module/version/checksums/advisories and audit scope, run same positive/negative test suite, measure DKG/sign latency p50/p95/p99 and bytes/CPU/RAM with documented environment, both parties present and each missing. Reject any unresolved critical security gap, disabled ZK validation, lack of DKG, or unbound protocol context. If no eligible library, mark BLOCKED rather than shipping insecure ECDSA. RFC9591 FROST is independently useful but cannot substitute for Ethereum signing.

## Immutable key profile

key_id, algorithm=ECDSA, curve=secp256k1, protocol/version, threshold=2, party_ids, key_epoch, canonical public key, EOA address, chain=Sepolia, permitted purpose=ETH_NATIVE_TRANSFER. DKG locally generates shares, verifies all required proofs and agreed public key; persist local state only, activate only with unanimous confirmation. No dealer, export, reconstruct, or arbitrary key import. Derive address using audited go-ethereum crypto API (last 20 bytes Keccak of uncompressed public key coordinates); verify address independently. Different profiles cannot share key material. HSM adapters require actual protocol operations and security review.

## Exact signing contract

Only strictly decoded canonical type-2 transaction, nonzero recipient (no contract creation), positive value, empty data/access list for this profile, bounded gas/fees, chain ID 11155111. Distinguish transfer to address from guarantee of no code execution; builder/signer apply recipient-code policy and explicit gas policy, recognizing code can change and execution depends on network state. Do not claim checking eth_getCode alone guarantees recipient is an EOA. Reject unsupported transaction types, EIP-7702 authorization, arbitrary calldata, unknown fields. Builder freezes exact canonical unsigned transaction and approval binding. Every party validates authorized intent and computes chain signing hash using pinned go-ethereum signer; EIP-1559 type byte + unsigned RLP, Keccak-256. **Do not hash again, prefix an EIP-191 personal-sign string or append session ID to chain digest**. Authenticate protocol context separately with library-supported session/transcript binding plus application envelope, not merely an unauthenticated request parameter.

Envelope fields: version, session_id, operation_id, tenant, key_id, epoch, parties, sender/receiver, round/message type/sequence, approved intent fingerprint, exact signing digest, expiry. Broadcast consistency and private channel confidentiality per protocol; mTLS identity bound to party; no redirect or arbitrary peer URL. Treat coordinator as potentially malicious. Per-party independently verify approval authenticity, scope/freshness, policy, tx bytes, key epoch, nonce reservation and own session state. No coordinator access to private shares or private peer messages.

ECDSA signature conversion: library yields r/s and recovery information or requires safe recovery from expected public key. Enforce scalar bounds, EIP-2 low-s; if normalizing high-s, adjust recovery parity accordingly with vetted library routines. Recover expected address and compare full public key when available. If no valid Ethereum parity matches, reject. Use go-ethereum WithSignature and Sender on final transaction bytes; verify all approved fields and chain ID. Independently verify ECDSA against expected key; recoverable signature does not authorize a transaction if intent mismatches. Return public result only. No implicit broadcast by MPC.

## State, failure and recovery

Per-party durable operation state: NEW -> RESERVED -> ROUND[n] -> FINALIZED / ABORTED; reserve one-time secret state before any outgoing message, never regenerate/reuse after uncertainty. Authenticated duplicate input may receive identical cached **public** response only if exact transcript and policy allow; never recompute a fresh signature with old state. Reject different payload under same ID and stale/terminal rounds. Store atomic durable markers and key epochs, fail on corruption. Do not resume uncertain crypto state unless library and storage prove it safe; quarantine and fresh session. A backup must not restore consumed one-time material; rollback detection/independent state anchoring or rekey required. No presign until single-use durable inventory lifecycle is independently validated.

Abort if either participant unavailable, peer/proof mismatch, authorization stale, round out-of-order, network/DB/audit failure. Aborted sessions never produce new public signature. A signature already released cannot be cryptographically recalled: broadcaster and ledger must track it durably. Document no liveness under 2-of-2 missing party and no protection against both shares/hosts compromised. Recovery via per-party backups or planned resharing, never reconstruct private key centrally. Separate host and admin domains are future operational gate.

## Acceptance matrix

| ID | Test |
|---|---|
| EOA-01 | Dealerless DKG, two separate Go processes agree public key/address, no export |
| EOA-02 | Two parties sign canonical unsigned type-2 transaction; go-ethereum and independent ECDSA verify; correct chain, low-s, recovered EOA |
| EOA-03 | Wrong recipient, amount, nonce, fee, chain, calldata, key/epoch, approval, tenant and expiry each reject |
| EOA-04 | Each participant separately stopped during DKG and every signing round; no new signature; bounded timeout |
| EOA-05 | Replay, concurrent duplicate, round/session mixup, malformed points/proofs, invalid broadcast, stale party ID; no new signature |
| EOA-06 | Crash/kill around durable reservation/output/commit, restart and backup rollback; never reuse ephemeral material |
| EOA-07 | Audit records key/session/operation/party/result/decision identifiers; no secrets, bounded attacker-controlled text, mandatory audit fail closed |
| EOA-08 | Local Anvil chain first with matching local test profile (not bypass Sepolia check), then separately authorized Sepolia test transfer with synthetic keys, receipt and independent address/amount verification; no mainnet |
| EOA-09 | Same test matrix for eligible candidate libraries, race/fuzz/vet/SCA/SBOM, pinned dependency evidence; documented threat and audit gaps |

C3 gate requires EOA-01–07 and EOA-09 plus local EVM test; real Sepolia signing/broadcast is separate optional integration scenario, not original assignment. Never send transaction with real funds. Current profile status is RESEARCH LAB IMPLEMENTED / C3 integration BLOCKED; see the separate EOA evidence report. FROST report is historical evidence for its own profile only.

## Remaining C3 work

- Complete the evidence for worker restarts during DKG activation and signing commits. Track which boundaries are exercised by actual process stops, check audit idempotency on restart, and investigate the earlier durable E2E failure.
- Define recovery for ambiguous signing results, independent rollback detection across both participants, and key rotation with explicit epochs.
- Integrate the authorized signing API with the transaction builder and ledger, and validate the workflow on independently administered hosts. Confirm exact-version library review and the operational key and audit storage requirements before C3 activation.
