module example.com/standalone-mpc

go 1.26.3

require (
	github.com/bytemare/dkg v0.0.0-20260615011009-183ce3f7e6d0
	github.com/bytemare/ecc v0.10.0
	github.com/bytemare/frost v0.0.0-20260616005703-316cadd937fd
	github.com/bytemare/secret-sharing v0.8.1-0.20260608010144-f8126702fd4d
	golang.org/x/crypto v0.62.0
	golang.org/x/sys v0.51.0
)

// Local, narrowly scoped forks add explicit zeroization for DKG and key-share state.
replace github.com/bytemare/dkg => ./third_party/bytemare-dkg
replace github.com/bytemare/secret-sharing => ./third_party/bytemare-secret-sharing

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	filippo.io/nistec v0.0.4 // indirect
	github.com/bytemare/hash v0.6.3 // indirect
	github.com/bytemare/secp256k1 v0.5.0 // indirect
	github.com/gtank/ristretto255 v0.2.0 // indirect
)
