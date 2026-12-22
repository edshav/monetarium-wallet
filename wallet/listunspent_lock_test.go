// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/cointype"
	blockcf2 "github.com/monetarium/monetarium-node/gcs/blockcf2"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// readTxDB calls opened after opening each read transaction and closing before
// ending it.
type readTxDB struct {
	walletdb.DB
	opened, closing func()
}

func (db readTxDB) BeginReadTx() (walletdb.ReadTx, error) {
	tx, err := db.DB.BeginReadTx()
	db.opened()
	return hookedReadTx{tx, db.closing}, err
}

type hookedReadTx struct {
	walletdb.ReadTx
	closing func()
}

func (tx hookedReadTx) Rollback() error {
	tx.closing()
	return tx.ReadTx.Rollback()
}

// TestListUnspentDuringChainSwitch ensures that ListUnspent does not deadlock
// with a ChainSwitch whose commit grows the database.  Such a commit waits for
// open read transactions while ChainSwitch holds lockedOutpointMu, so
// ListUnspent must not wait for that mutex with a read transaction open.
func TestListUnspentDuringChainSwitch(t *testing.T) {
	ctx := context.Background()
	cfg := basicWalletConfig
	w, teardown := testWallet(ctx, t, &cfg, nil)

	// Each coin type gets one locked and one unlocked output.  The locked
	// index differs, so an outpoint is not told by its index alone.
	want := make(map[string]bool) // txid:vout
	for _, ct := range []cointype.CoinType{cointype.CoinTypeVAR, 1} {
		addr, err := w.NewInternalAddress(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		ver, script := addr.(Address).PaymentScript()
		tx := wire.NewMsgTx()
		tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{byte(ct) + 1}}, 1e8, nil))
		for range 2 {
			out := &wire.TxOut{Value: 1e8, Version: ver, PkScript: script, CoinType: ct}
			if ct.IsSKA() {
				out.Value, out.SKAValue = 0, big.NewInt(1e8)
			}
			tx.AddTxOut(out)
		}
		if err := w.AddTransaction(ctx, tx, nil); err != nil {
			t.Fatal(err)
		}
		hash := tx.TxHash()
		w.LockOutpoint(&hash, uint32(ct))
		want[fmt.Sprintf("%v:%d", hash, 1-ct)] = true
	}

	// Enough blocks for a single commit to outgrow the memory map.
	var chain []*BlockNode
	tip := cfg.Params.GenesisBlock.Header
	for range 500 {
		header := wire.BlockHeader{
			PrevBlock: tip.BlockHash(),
			VoteBits:  1,
			Bits:      cfg.Params.PowLimitBits,
			SBits:     2e8,
			Height:    tip.Height + 1,
			Timestamp: tip.Timestamp.Add(time.Minute),
		}
		filter, err := blockcf2.Regular(&wire.MsgBlock{Header: header}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hash := header.BlockHash()
		chain = append(chain, NewBlockNode(&header, &hash, filter))
		tip = header
	}

	dbSize := func() int64 {
		files, err := filepath.Glob(filepath.Join(filepath.Dir(t.TempDir()), "*", "monwallet.testdb*"))
		if err != nil || len(files) != 1 {
			t.Fatalf("database files %v, err %v", files, err)
		}
		fi, err := os.Stat(files[0])
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	sizeBefore := dbSize()

	// With the read transaction of ListUnspent open, start the ChainSwitch and
	// go on only when one of the two holds the mutex.
	db := w.db
	switched := make(chan error, 1)
	w.db = readTxDB{DB: db, closing: func() {}, opened: sync.OnceFunc(func() {
		go func() {
			var forest SidechainForest
			_, err := w.ChainSwitch(ctx, &forest, chain, nil)
			switched <- err
		}()
		for w.lockedOutpointMu.TryLock() {
			w.lockedOutpointMu.Unlock()
			runtime.Gosched()
		}
	})}

	listed := make(chan error, 1)
	got := make(map[string]bool)
	go func() {
		unspent, err := w.ListUnspent(ctx, 0, 9999999, nil, "", nil)
		for _, u := range unspent {
			got[fmt.Sprintf("%s:%d", u.TxID, u.Vout)] = true
		}
		listed <- err
	}()

	// A deadlocked database cannot be closed, so teardown runs only after both
	// calls return.
	timeout := time.After(30 * time.Second)
	for _, call := range []struct {
		name string
		done chan error
	}{{"ListUnspent", listed}, {"ChainSwitch", switched}} {
		select {
		case err := <-call.done:
			if err != nil {
				t.Errorf("%s: %v", call.name, err)
			}
		case <-timeout:
			t.Fatalf("%s did not return: deadlock", call.name)
		}
	}
	defer teardown()

	if !maps.Equal(got, want) {
		t.Errorf("ListUnspent returned %v, want the unlocked outputs %v", got, want)
	}
	if size := dbSize(); size <= sizeBefore {
		t.Fatalf("database did not grow (%d bytes, then %d): the test needs more blocks", sizeBefore, size)
	}

	// With nothing else running, only ListUnspent can hold the mutex at the end
	// of its read transaction.
	w.db = readTxDB{DB: db, opened: func() {}, closing: func() {
		if w.lockedOutpointMu.TryLock() {
			w.lockedOutpointMu.Unlock()
			t.Error("ListUnspent read the locked outpoints without holding lockedOutpointMu")
		}
	}}
	if _, err := w.ListUnspent(ctx, 0, 9999999, nil, "", nil); err != nil {
		t.Fatal(err)
	}
}
