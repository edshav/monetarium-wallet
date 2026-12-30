// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package udb

import (
	"context"
	"testing"

	"github.com/monetarium/monetarium-node/chaincfg"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// noHashAddress is an address without a hash160.
type noHashAddress struct{ stdaddr.Address }

func (noHashAddress) String() string { return "no hash" }

// TestAddressWithoutHash checks that an address the manager has no way to look
// up is unknown, and is not taken for the other kind of a known hash.
func TestAddressWithoutHash(t *testing.T) {
	ctx := context.Background()
	db, teardown := tempDB(t)
	defer teardown()
	params := chaincfg.SimNetParams()
	if err := Initialize(ctx, db, params, seed, pubPass, privPassphrase); err != nil {
		t.Fatal(err)
	}
	m, _, err := Open(ctx, db, params, pubPass)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	err = walletdb.View(ctx, db, func(dbtx walletdb.ReadTx) error {
		ns := dbtx.ReadBucket(waddrmgrBucketKey)
		if m.ExistsAddress(ns, noHashAddress{}) {
			t.Error("address without a hash exists")
		}
		if hashOfOtherKind(ns, noHashAddress{}) {
			t.Error("address without a hash is of the other kind")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
