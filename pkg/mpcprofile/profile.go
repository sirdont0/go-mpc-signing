// Package mpcprofile catalogs explicitly selectable protocol implementations.
// A catalog entry is not a security approval. Experimental ECDSA adapters
// live in a separate module and cannot be instantiated by the signing API.
package mpcprofile

import "fmt"

type ID string

const (
	FROST     ID = "frost-ed25519"
	TaurusCMP ID = "taurus-cmp"
	BNBGG18   ID = "bnb-gg18"
)

type Profile struct {
	ID             ID     `json:"id"`
	Algorithm      string `json:"algorithm"`
	Curve          string `json:"curve"`
	Threshold      string `json:"threshold"`
	Implementation string `json:"implementation"`
	Scope          string `json:"scope"`
	Status         string `json:"status"`
}

// List returns a fresh slice. No profile is approved for production custody.
func List() []Profile {
	return []Profile{
		{FROST, "FROST EdDSA", "Ed25519", "2-of-2", "bytemare/frost + bytemare/dkg", "standalone message signing", "baseline-not-production"},
		{TaurusCMP, "CMP threshold ECDSA", "secp256k1", "2-of-2", "taurusgroup/multi-party-sig", "Ethereum EOA lab", "research-only"},
		{BNBGG18, "GG18 threshold ECDSA", "secp256k1", "2-of-2", "bnb-chain/tss-lib/v4", "Ethereum EOA lab", "research-only"},
	}
}

func Lookup(id ID) (Profile, error) {
	for _, p := range List() {
		if p.ID == id {
			return p, nil
		}
	}
	return Profile{}, fmt.Errorf("unknown MPC backend %q", id)
}

// RequireStandalone rejects an unknown or research-only backend before any
// service configuration is used. It never silently falls back to FROST.
func RequireStandalone(id ID) error {
	if _, err := Lookup(id); err != nil {
		return err
	}
	if id != FROST {
		return fmt.Errorf("backend %q is research-only; use mpc-lab (custody activation blocked)", id)
	}
	return nil
}
