// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/monetarium/monetarium-node/blockchain/stake"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/cointype"
	"github.com/monetarium/monetarium-node/txscript"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// TestUnminedTransactionsSkipSSFee checks that the wallet never resends an
// unmined SSFee, null-input or augmenting, staker or miner: only the block
// template builds one, from the fees of the block it goes into.  A reorg
// leaves one unmined until a block connects with no rescan point.  The
// wallet's own spends of it, other stake transactions and regular ones are
// still resent, parents first.
func TestUnminedTransactionsSkipSSFee(t *testing.T) {
	for _, ct := range []cointype.CoinType{cointype.CoinTypeVAR, cointype.CoinType(1)} {
		t.Run(ct.String(), func(t *testing.T) {
			testUnminedTransactionsSkipSSFee(t, ct)
		})
	}
}

func testUnminedTransactionsSkipSSFee(t *testing.T, ct cointype.CoinType) {
	ctx := context.Background()
	cfg := basicWalletConfig
	w, teardown := testWallet(ctx, t, &cfg, nil)
	defer teardown()

	addr, err := w.NewExternalAddress(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, p2pkh := addr.PaymentScript()
	tagged := func(op byte) []byte { return append([]byte{op}, p2pkh...) }
	txOut := func(v int64, pkScript []byte) *wire.TxOut {
		if ct.IsSKA() {
			return wire.NewTxOutSKA(big.NewInt(v), ct, pkScript)
		}
		return wire.NewTxOut(v, pkScript)
	}
	newRec := func(version uint16, prev wire.OutPoint, outs ...*wire.TxOut) *udb.TxRecord {
		tx := wire.NewMsgTx()
		tx.Version = version
		tx.AddTxIn(wire.NewTxIn(&prev, 0, nil))
		for _, out := range outs {
			tx.AddTxOut(out)
		}
		rec, err := udb.NewTxRecordFromMsgTx(tx, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	op := func(rec *udb.TxRecord, tree int8) wire.OutPoint {
		return wire.OutPoint{Hash: rec.Hash, Index: 1, Tree: tree}
	}

	nullIn := wire.OutPoint{Index: wire.MaxPrevOutIndex, Tree: wire.TxTreeStake}
	ssfee := newRec(wire.TxVersionTreasury, nullIn,
		txOut(0, stake.CreateStakerSSFeeMarker(5, 0)), txOut(1e8, tagged(txscript.OP_SSGEN)))
	augment := newRec(wire.TxVersionTreasury, op(ssfee, wire.TxTreeStake),
		txOut(0, stake.CreateStakerSSFeeMarker(6, 0)), txOut(3e8, tagged(txscript.OP_SSGEN)))
	spend := newRec(1, op(augment, wire.TxTreeStake), txOut(3e8, p2pkh))
	plain := newRec(1, wire.OutPoint{Hash: chainhash.Hash{0x01}}, txOut(0, p2pkh), txOut(2e8, p2pkh))
	child := newRec(1, op(plain, wire.TxTreeRegular), txOut(2e8, p2pkh))
	revoke := newRec(1, wire.OutPoint{Hash: chainhash.Hash{0x02}, Tree: wire.TxTreeStake},
		wire.NewTxOut(1e8, tagged(txscript.OP_SSRTX)))
	ssfees := []*udb.TxRecord{ssfee, augment}
	if ct.IsSKA() {
		// A miner SSFee carries SKA only.
		minerFee := newRec(wire.TxVersionTreasury, wire.OutPoint{Hash: chainhash.Hash{0x03}, Tree: wire.TxTreeStake},
			txOut(0, stake.CreateMinerSSFeeMarker(5)), txOut(4e8, p2pkh))
		ssfees = append(ssfees, minerFee)
	}
	for _, rec := range ssfees {
		if rec.TxType != stake.TxTypeSSFee {
			t.Fatalf("%v has type %v, want SSFee", &rec.Hash, rec.TxType)
		}
	}
	if revoke.TxType != stake.TxTypeSSRtx {
		t.Fatalf("revocation has type %v", revoke.TxType)
	}

	// The child goes in before its parent, so the dependency sort is what
	// orders them.
	err = walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
		recs := append([]*udb.TxRecord{child, spend, revoke}, ssfees...)
		for _, rec := range append(recs, plain) {
			if err := w.txStore.InsertMemPoolTx(dbtx, rec); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	want := []*udb.TxRecord{spend, plain, child, revoke}
	check := func(path string, txs []*wire.MsgTx) {
		t.Helper()
		pos := make(map[chainhash.Hash]int)
		for i, tx := range txs {
			pos[tx.TxHash()] = i
		}
		for _, rec := range ssfees {
			if _, ok := pos[rec.Hash]; ok {
				t.Errorf("%s: SSFee %v sent", path, &rec.Hash)
			}
		}
		for _, rec := range want {
			if _, ok := pos[rec.Hash]; !ok {
				t.Errorf("%s: %v not sent", path, &rec.Hash)
			}
		}
		if len(txs) != len(want) {
			t.Errorf("%s: sent %d transactions, want %d", path, len(txs), len(want))
		}
		if pos[plain.Hash] > pos[child.Hash] {
			t.Errorf("%s: child sent before its parent", path)
		}
	}

	// The SPV peer push sends UnminedTransactions as is; RPC sync and gRPC
	// go through PublishUnminedTransactions.
	txs, err := w.UnminedTransactions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	check("UnminedTransactions", txs)
	var published []*wire.MsgTx
	if err := w.PublishUnminedTransactions(ctx, publishRecorder{txs: &published}); err != nil {
		t.Fatal(err)
	}
	check("PublishUnminedTransactions", published)
}
