// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package jsonrpc

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/monetarium/monetarium-node/chaincfg"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/dcrutil"
	"github.com/monetarium/monetarium-node/gcs/blockcf2"
	"github.com/monetarium/monetarium-node/txscript/stdscript"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/internal/loader"
	"github.com/monetarium/monetarium-wallet/rpc/jsonrpc/types"
	"github.com/monetarium/monetarium-wallet/wallet"
)

// TestGetUnconfirmedBalanceBareMultisig checks that a mined bare multisig
// output, which is in the total and not in the spendable balance, is not
// reported as unconfirmed, and an unmined output is.
func TestGetUnconfirmedBalanceBareMultisig(t *testing.T) {
	ctx := context.Background()
	params := chaincfg.SimNetParams()
	l := loader.NewLoader(params, filepath.Join(t.TempDir(), "simnet"), false, 20, 0,
		false, 1e5, 0, wallet.DefaultAccountGapLimit, false, false, false, 0, nil)
	w, err := l.CreateNewWallet(ctx, []byte(wallet.InsecurePubPassphrase), []byte("private"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.UnloadWallet()
	addr, err := w.NewExternalAddress(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, p2pkh := addr.PaymentScript()
	known, err := w.KnownAddress(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := known.(wallet.PubKeyHashAddress).PubKey()
	if err != nil {
		t.Fatal(err)
	}
	multisig, err := stdscript.MultiSigScriptV0(1, pubKey)
	if err != nil {
		t.Fatal(err)
	}
	payment := func(parent byte, outs ...*wire.TxOut) *wire.MsgTx {
		tx := wire.NewMsgTx()
		tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{parent}}, 0, nil))
		tx.TxOut = outs
		return tx
	}

	header := wire.BlockHeader{
		PrevBlock: params.GenesisHash,
		Height:    1,
		Bits:      params.PowLimitBits,
		VoteBits:  dcrutil.BlockValid,
	}
	filter, err := blockcf2.Regular(&wire.MsgBlock{Header: header}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hash := header.BlockHash()
	_, err = w.ChainSwitch(ctx, new(wallet.SidechainForest),
		[]*wallet.BlockNode{wallet.NewBlockNode(&header, &hash, filter)},
		map[chainhash.Hash][]*wire.MsgTx{hash: {
			payment(1, wire.NewTxOut(1e8, p2pkh), wire.NewTxOut(2e8, multisig))}})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AddTransaction(ctx, payment(2, wire.NewTxOut(4e8, p2pkh)), nil); err != nil {
		t.Fatal(err)
	}

	bals, err := w.AccountBalance(ctx, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bals.Total != 7e8 || bals.Spendable != 1e8 {
		t.Fatalf("total %v, spendable %v, want 7 and 1 VAR", bals.Total, bals.Spendable)
	}
	s := &Server{walletLoader: l}
	got, err := s.getUnconfirmedBalance(ctx, &types.GetUnconfirmedBalanceCmd{})
	if err != nil {
		t.Fatal(err)
	}
	if got != 4.0 {
		t.Errorf("getunconfirmedbalance = %v, want 4", got)
	}
}
