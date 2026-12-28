// SPDX-License-Identifier: MIT
//
// Copyright (C) 2024 Daniel Bourdrez. All Rights Reserved.
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree or at
// https://spdx.org/licenses/MIT.html

package keys

import (
	"testing"

	"github.com/bytemare/ecc"
)

func TestKeyShareClearZeroizesStoredSecret(t *testing.T) {
	secret := ecc.Edwards25519Sha512.NewScalar().SetUInt64(42)
	verificationKey := ecc.Edwards25519Sha512.Base().Multiply(secret)
	share, err := NewKeyShare(ecc.Edwards25519Sha512, 1, secret, verificationKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	stored := share.secret
	if stored.IsZero() {
		t.Fatal("test key share unexpectedly has a zero secret")
	}

	share.Clear()
	if !stored.IsZero() {
		t.Fatal("Clear did not zeroize the stored secret scalar")
	}
	if share.secret != nil || share.SecretKey() != nil {
		t.Fatal("Clear did not detach the secret scalar")
	}
	if err = share.Validate(); err == nil {
		t.Fatal("cleared key share remained valid")
	}
	share.Clear()
}
