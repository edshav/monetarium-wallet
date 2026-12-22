// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/monetarium/monetarium-node/hdkeychain"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// TestNextAccountDuringAccounts ensures, under the race detector, that caching
// a created account does not race with Accounts.  A single creation can miss
// the race, so it creates twenty.
func TestNextAccountDuringAccounts(t *testing.T) {
	ctx := context.Background()
	cfg := basicWalletConfig
	cfg.AccountGapLimit = 100
	w, teardown := testWallet(ctx, t, &cfg, nil)
	defer teardown()
	if err := w.Unlock(ctx, testPrivPass, nil); err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := w.Accounts(ctx); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for i := range 20 {
		if _, err := w.NextAccount(ctx, fmt.Sprint("account-", i)); err != nil {
			t.Error(err)
			break
		}
	}
	close(stop)
	<-stopped
}

// overlapDB makes read transactions overlap: none of them is used before all
// of the expected ones are open.  Otherwise the locks bbolt takes to open and
// close a transaction could order the reads and hide a race.
type overlapDB struct {
	walletdb.DB
	opened sync.WaitGroup
}

func (db *overlapDB) BeginReadTx() (walletdb.ReadTx, error) {
	tx, err := db.DB.BeginReadTx()
	db.opened.Done()
	db.opened.Wait()
	return tx, err
}

// TestImportedAccountConcurrentReads ensures, under the race detector, that
// the first two reads of an imported account, which cache it, do not race.
func TestImportedAccountConcurrentReads(t *testing.T) {
	ctx := context.Background()
	cfg := basicWalletConfig
	w, teardown := testWallet(ctx, t, &cfg, nil)
	defer teardown()

	accounts := func(uint32) error {
		_, err := w.Accounts(ctx)
		return err
	}
	notVoting := func(account uint32) error {
		return w.notVotingAcct(ctx, "", nil, account)
	}
	hasPassphrase := func(account uint32) error {
		_, err := w.AccountHasPassphrase(ctx, account)
		return err
	}
	for i, reads := range [][2]func(uint32) error{
		{accounts, notVoting},
		{hasPassphrase, hasPassphrase},
	} {
		seed := make([]byte, hdkeychain.RecommendedSeedLen)
		seed[0] = byte(i)
		key, err := hdkeychain.NewMaster(seed, w.chainParams)
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprint("xpub-", i)
		if err := w.ImportXpubAccount(ctx, name, key.Neuter()); err != nil {
			t.Fatal(err)
		}
		account, err := w.AccountNumber(ctx, name)
		if err != nil {
			t.Fatal(err)
		}

		db := w.db
		overlap := &overlapDB{DB: db}
		overlap.opened.Add(len(reads))
		w.db = overlap
		var wg sync.WaitGroup
		for _, read := range reads {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := read(account); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		w.db = db
	}
}
