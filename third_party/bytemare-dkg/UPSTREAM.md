# Local upstream patch

- Upstream module: `github.com/bytemare/dkg`
- Pinned upstream version: `v0.0.0-20260615011009-183ce3f7e6d0`
- Upstream license: MIT (`LICENSE`)
- Local delta: adds `Participant.Clear()` to zeroize the participant secret share and polynomial and clear intermediary commitments; successful `Finalize()` invokes it after `keys.NewKeyShare` has made defensive copies. `Finalize()` also zeroizes its temporary aggregate secret scalar.
- Local delta: adds `NewParticipantWithContext` and context-aware proof helpers. The optional, length-bounded proof context is included in the Fiat–Shamir challenge with a versioned label and length prefix; legacy `NewParticipant` and proof helpers retain the upstream challenge format. Round-1 wire encoding is unchanged.
- No proof equations, scalar/point encodings, or protocol round ordering are changed. Context-aware deployments must use the same non-empty proof context for every participant in a DKG session and a fresh context for each new session.

When updating the upstream dependency, rebase this small patch onto the new pinned source, rerun the nested module tests and the full parent-module security suite, and independently review any upstream cryptographic changes before accepting them.
