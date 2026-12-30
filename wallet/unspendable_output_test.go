// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/decred/slog"
	"github.com/monetarium/monetarium-node/blockchain/stake"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/cointype"
	"github.com/monetarium/monetarium-node/dcrec"
	"github.com/monetarium/monetarium-node/dcrec/secp256k1"
	"github.com/monetarium/monetarium-node/dcrutil"
	"github.com/monetarium/monetarium-node/gcs/blockcf2"
	"github.com/monetarium/monetarium-node/txscript"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/txscript/stdscript"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/txauthor"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// milliOut returns an output of ct worth milli thousandths of a coin.
func milliOut(ct cointype.CoinType, milli int64, pkScript []byte) *wire.TxOut {
	if ct.IsSKA() {
		return wire.NewTxOutSKA(new(big.Int).Mul(big.NewInt(milli), big.NewInt(1e15)), ct, pkScript)
	}
	return wire.NewTxOut(milli*1e5, pkScript)
}

// mineToStakeHeight mines txs in block one and empty blocks up to stake
// validation height, where the vote subsidy is no longer zero.
func mineToStakeHeight(ctx context.Context, t *testing.T, w *Wallet, txs ...*wire.MsgTx) *chainhash.Hash {
	t.Helper()
	return mineToHeight(ctx, t, w, w.chainParams.StakeValidationHeight, txs...)
}

// mineToHeight mines txs in block one and empty blocks up to height.
func mineToHeight(ctx context.Context, t *testing.T, w *Wallet, height int64, txs ...*wire.MsgTx) *chainhash.Hash {
	t.Helper()
	blockOne := maketg(t, w.chainParams).createBlockOne("block-one")
	chain := []*BlockNode{blockOne.BlockNode}
	for tip := blockOne.MsgBlock.Header; int64(tip.Height) < height; {
		header := wire.BlockHeader{
			PrevBlock: tip.BlockHash(),
			Height:    tip.Height + 1,
			Bits:      w.chainParams.PowLimitBits,
			SBits:     1e7,
			VoteBits:  dcrutil.BlockValid, // keep block one's txs valid
		}
		filter, err := blockcf2.Regular(&wire.MsgBlock{Header: header}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hash := header.BlockHash()
		chain = append(chain, NewBlockNode(&header, &hash, filter))
		tip = header
	}
	_, err := w.ChainSwitch(ctx, new(SidechainForest), chain,
		map[chainhash.Hash][]*wire.MsgTx{*blockOne.Hash: txs})
	if err != nil {
		t.Fatal(err)
	}
	return blockOne.Hash
}

// testPubKey returns the public key of a key the wallet does not hold.
func testPubKey(b byte) []byte {
	return secp256k1.PrivKeyFromBytes([]byte{b}).PubKey().SerializeCompressed()
}

// outputWallet is an unlocked wallet with a key address of the default account
// and an imported 1-of-1 multisig script of that key.
type outputWallet struct {
	*Wallet
	published []*wire.MsgTx
	addr      stdaddr.Address // key address, as NewExternalAddress returns it
	keyHash   []byte
	pubKey    []byte
	p2pkh     []byte
	script    []byte // the imported script
}

func newOutputWallet(ctx context.Context, t *testing.T) *outputWallet {
	t.Helper()
	cfg := basicWalletConfig
	w, teardown := testWallet(ctx, t, &cfg, nil)
	t.Cleanup(teardown)
	ow := &outputWallet{Wallet: w}
	w.SetNetworkBackend(publishRecorder{txs: &ow.published})
	if err := w.Unlock(ctx, testPrivPass, nil); err != nil {
		t.Fatal(err)
	}
	var err error
	ow.addr, err = w.NewExternalAddress(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, ow.p2pkh = ow.addr.PaymentScript()
	known, err := w.KnownAddress(ctx, ow.addr)
	if err != nil {
		t.Fatal(err)
	}
	pkh := known.(PubKeyHashAddress)
	ow.keyHash = pkh.PubKeyHash()
	ow.pubKey, err = pkh.PubKey()
	if err != nil {
		t.Fatal(err)
	}
	ow.script, err = stdscript.MultiSigScriptV0(1, ow.pubKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ImportScript(ctx, ow.script); err != nil {
		t.Fatal(err)
	}
	return ow
}

// testChange pays change to a fixed script.
type testChange []byte

func (c testChange) Script() ([]byte, uint16, error) { return c, 0, nil }
func (c testChange) ScriptSize() int                 { return len(c) }

// must returns v, and panics on an error no test input can cause.
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func pkScript(addr stdaddr.Address) []byte {
	_, script := addr.PaymentScript()
	return script
}

func p2sh(hash []byte) []byte {
	return pkScript(must(stdaddr.NewAddressScriptHashV0FromHash(hash, basicWalletConfig.Params)))
}

func tagged(op byte, script []byte) []byte { return append([]byte{op}, script...) }

// otherKind returns scripts that pay a hash the wallet knows, but not as the
// kind of hash the wallet knows it as, so the wallet cannot sign for them.
func (ow *outputWallet) otherKind() map[string][]byte {
	params := basicWalletConfig.Params
	keyP2SH := p2sh(ow.keyHash)
	return map[string][]byte{
		"P2SH of a key hash":               keyP2SH,
		"ticket P2SH of a key hash":        tagged(txscript.OP_SSTX, keyP2SH),
		"vote P2SH of a key hash":          tagged(txscript.OP_SSGEN, keyP2SH),
		"revocation P2SH of a key hash":    tagged(txscript.OP_SSRTX, keyP2SH),
		"ticket change P2SH of a key hash": tagged(txscript.OP_SSTXCHANGE, keyP2SH),
		"treasury P2SH of a key hash":      tagged(txscript.OP_TGEN, keyP2SH),
		"P2PKH of a script hash": pkScript(must(stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(
			stdaddr.Hash160(ow.script), params))),
		"vote P2PKH of a script hash": tagged(txscript.OP_SSGEN,
			pkScript(must(stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(stdaddr.Hash160(ow.script), params)))),
		"Ed25519 of a key hash":   pkScript(must(stdaddr.NewAddressPubKeyHashEd25519V0(ow.keyHash, params))),
		"Schnorr of a public key": pkScript(must(stdaddr.NewAddressPubKeySchnorrSecp256k1V0Raw(ow.pubKey, params))),
		"Schnorr of a key hash":   pkScript(must(stdaddr.NewAddressPubKeyHashSchnorrSecp256k1V0(ow.keyHash, params))),
	}
}

// bareMultisig returns bare multisig scripts that name the wallet's key.
func (ow *outputWallet) bareMultisig() map[string][]byte {
	other := testPubKey(7)
	invalid := append([]byte{2}, bytes.Repeat([]byte{0xff}, 32)...) // no such X on the curve
	return map[string][]byte{
		"2-of-2, own key first":        must(stdscript.MultiSigScriptV0(2, ow.pubKey, other)),
		"1-of-2, other key first":      must(stdscript.MultiSigScriptV0(1, other, ow.pubKey)),
		"2-of-2, own key twice":        must(stdscript.MultiSigScriptV0(2, ow.pubKey, ow.pubKey)),
		"1-of-2, own and invalid keys": must(stdscript.MultiSigScriptV0(1, ow.pubKey, invalid)),
	}
}

// addCredit records output index of tx as a credit of account in the store
// alone, as wallets did for scripts of the other kind.
func (ow *outputWallet) addCredit(ctx context.Context, t *testing.T, tx *wire.MsgTx, index, account uint32, block *chainhash.Hash) {
	t.Helper()
	err := walletdb.Update(ctx, ow.db, func(dbtx walletdb.ReadWriteTx) error {
		rec, err := udb.NewTxRecordFromMsgTx(tx, time.Now())
		if err != nil {
			return err
		}
		var meta *udb.BlockMeta
		if block != nil {
			m, err := ow.txStore.GetBlockMetaForHash(dbtx.ReadBucket(wtxmgrNamespaceKey), block)
			if err != nil {
				return err
			}
			meta = &m
		}
		return ow.txStore.AddCredit(dbtx, rec, meta, index, false, account)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestUnspendableOutputs records one transaction with ordinary outputs, an
// output of every script that pays a hash of the other kind, and bare multisig
// outputs.  An output of the other kind is not credited; one that is in the
// database already is left out wherever the wallet lists, sums or selects
// outputs.  A bare multisig output stays in the total and in ListUnspent, but
// is neither selected nor spendable.
func TestUnspendableOutputs(t *testing.T) {
	for _, ct := range []cointype.CoinType{cointype.CoinTypeVAR, 1} {
		for _, mined := range []bool{true, false} {
			for _, credited := range []bool{false, true} {
				name := ct.String() + "/unmined"
				if mined {
					name = ct.String() + "/mined"
				}
				if credited {
					name += "/credited before"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					testUnspendableOutputs(t, ct, mined, credited)
				})
			}
		}
	}
}

func testUnspendableOutputs(t *testing.T, ct cointype.CoinType, mined, credited bool) {
	ctx := context.Background()
	w := newOutputWallet(ctx, t)

	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{1}}, 1e8, nil))
	names := make(map[uint32]string)
	const ordinary, ordinaryMilli = 4, 2000
	for i := range uint32(ordinary) {
		tx.AddTxOut(milliOut(ct, ordinaryMilli, w.p2pkh))
		names[i] = "ordinary"
	}
	// Each amount is a different bit, to tell from a sum what is in it.
	milli := int64(1)
	add := func(scripts map[string][]byte) (indexes []uint32, sum int64) {
		for name, script := range scripts {
			index := uint32(len(tx.TxOut))
			names[index] = name
			indexes = append(indexes, index)
			tx.AddTxOut(milliOut(ct, milli, script))
			sum += milli
			milli *= 2
		}
		return indexes, sum
	}
	otherKind, _ := add(w.otherKind())
	multisig, multisigMilli := add(w.bareMultisig())

	minConf := int32(0)
	var block *chainhash.Hash
	if mined {
		minConf = 1
		block = mineToStakeHeight(ctx, t, w.Wallet, tx)
	} else {
		mineToStakeHeight(ctx, t, w.Wallet)
		if err := w.AddTransaction(ctx, tx, nil); err != nil {
			t.Fatal(err)
		}
	}
	txHash := tx.TxHash()

	for _, i := range otherKind {
		_, err := w.UnspentOutput(ctx, wire.OutPoint{Hash: txHash, Index: i}, true)
		if !errors.Is(err, errors.NotExist) {
			t.Errorf("%s: credited (error %v)", names[i], err)
		}
	}
	for _, i := range multisig {
		if _, err := w.UnspentOutput(ctx, wire.OutPoint{Hash: txHash, Index: i}, true); err != nil {
			t.Errorf("%s: not credited: %v", names[i], err)
		}
	}
	if credited {
		for _, i := range otherKind {
			account := uint32(0)
			if strings.HasSuffix(names[i], "script hash") {
				account = udb.ImportedAddrAccount
			}
			w.addCredit(ctx, t, tx, i, account, block)
		}
	}

	// check compares outputs with the ordinary ones and those also wanted.
	check := func(what string, got []wire.OutPoint, also ...uint32) {
		t.Helper()
		want := make(map[uint32]bool)
		for i := range uint32(ordinary) {
			want[i] = true
		}
		for _, i := range also {
			want[i] = true
		}
		for _, op := range got {
			if op.Hash != txHash || !want[op.Index] {
				t.Errorf("%s: has %v (%s)", what, op, names[op.Index])
			}
			delete(want, op.Index)
		}
		for i := range want {
			t.Errorf("%s: lacks output %d (%s)", what, i, names[i])
		}
	}
	accounts := []uint32{0, udb.ImportedAddrAccount}

	var got []wire.OutPoint
	for _, account := range accounts {
		outputs, err := w.UnspentOutputs(ctx, OutputSelectionPolicy{Account: account,
			RequiredConfirmations: minConf, CoinType: ct})
		if err != nil {
			t.Errorf("UnspentOutputs of account %d: %v", account, err)
		}
		for _, o := range outputs {
			got = append(got, o.OutPoint)
		}
	}
	check("UnspentOutputs", got)

	got = nil
	for _, account := range accounts {
		detail, err := w.SelectInputs(ctx, 0, cointype.Zero(), OutputSelectionPolicy{Account: account,
			RequiredConfirmations: minConf, CoinType: ct})
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range detail.Inputs {
			got = append(got, in.PreviousOutPoint)
		}
	}
	check("SelectInputs", got)

	list, err := w.ListUnspent(ctx, 0, 9999999, nil, "", nil)
	if err != nil {
		t.Errorf("ListUnspent: %v", err)
	}
	got = nil
	for _, u := range list {
		got = append(got, wire.OutPoint{Hash: *must(chainhash.NewHashFromStr(u.TxID)), Index: u.Vout})
	}
	check("ListUnspent", got, multisig...)

	// Selection for tickets, VSP fees, mixing and consolidation, the first
	// three with a random search before the full one.
	target := milliOut(ct, ordinary*ordinaryMilli, nil)
	for range 20 {
		detail, err := w.SelectInputs(ctx, dcrutil.Amount(target.Value), cointype.NewSKAAmount(target.SKAValue),
			OutputSelectionPolicy{Account: 0, RequiredConfirmations: minConf, CoinType: ct})
		if err != nil {
			t.Fatal(err)
		}
		got = nil
		for _, in := range detail.Inputs {
			got = append(got, in.PreviousOutPoint)
		}
		check("SelectInputs with a target", got)

		reserved, err := w.ReserveOutputsForAmount(ctx, 0, dcrutil.Amount(target.Value),
			cointype.NewSKAAmount(target.SKAValue), minConf, ct)
		if err != nil {
			t.Fatal(err)
		}
		got = nil
		for _, in := range reserved {
			got = append(got, in.OutPoint)
			w.UnlockOutpoint(&in.OutPoint.Hash, in.OutPoint.Index)
		}
		check("ReserveOutputsForAmount", got)
	}

	// sum compares an amount of a coin type with thousandths of a coin.
	sum := func(what string, v dcrutil.Amount, ska cointype.SKAAmount, milli int64) {
		t.Helper()
		want := milliOut(ct, milli, nil)
		if ct.IsSKA() {
			if ska.BigInt().Cmp(want.SKAValue) != 0 {
				t.Errorf("%s: %v, want %v", what, ska, want.SKAValue)
			}
		} else if int64(v) != want.Value {
			t.Errorf("%s: %v, want %v", what, v, dcrutil.Amount(want.Value))
		}
	}
	const spendable = ordinary * ordinaryMilli
	for _, account := range accounts {
		wantSpendable, wantTotal := int64(spendable), spendable+multisigMilli
		if account != 0 {
			wantSpendable, wantTotal = 0, 0
		}
		all, err := w.AccountBalance(ctx, account, minConf)
		if err != nil {
			t.Fatal(err)
		}
		b := all.CoinTypeBalances[ct]
		sum("AccountBalance spendable", b.Spendable, b.SKASpendable, wantSpendable)
		sum("AccountBalance total", b.Total, b.SKATotal, wantTotal)
		if !ct.IsSKA() {
			sum("AccountBalance VAR spendable", all.Spendable, cointype.Zero(), wantSpendable)
			sum("AccountBalance VAR total", all.Total, cointype.Zero(), wantTotal)
		}
		if !mined {
			sum("AccountBalance unconfirmed", b.Unconfirmed, b.SKAUnconfirmed, wantTotal-wantSpendable)
		}
		if all.VotingAuthority != 0 || b.ImmatureStakeGeneration != 0 || !b.SKAImmatureStakeGeneration.IsZero() {
			t.Errorf("AccountBalance: %+v, want no stake amounts", b)
		}
		if mined && !ct.IsSKA() {
			sum("AccountBalance bare multisig", all.BareMultisig, cointype.Zero(), wantTotal-wantSpendable)
			unconfirmed, err := w.AccountBalance(ctx, account, 1000)
			if err != nil {
				t.Fatal(err)
			}
			sum("AccountBalance bare multisig below minconf", unconfirmed.BareMultisig, cointype.Zero(), 0)
		}
		b, err = w.AccountBalanceByCoinType(ctx, account, ct, minConf)
		if err != nil {
			t.Fatal(err)
		}
		if mined {
			sum("AccountBalanceByCoinType spendable", b.Spendable, b.SKASpendable, wantSpendable)
		}
		sum("AccountBalanceByCoinType total", b.Total, b.SKATotal, wantTotal)
	}

	// Account totals and summaries go by the first address of a script.
	firstOwn := int64(spendable)
	for _, i := range multisig {
		if names[i] != "1-of-2, other key first" {
			out := tx.TxOut[i]
			if ct.IsSKA() {
				firstOwn += new(big.Int).Div(out.SKAValue, big.NewInt(1e15)).Int64()
			} else {
				firstOwn += out.Value / 1e5
			}
		}
	}
	res, err := w.Accounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range res.Accounts {
		want := int64(0)
		if a.AccountNumber == 0 {
			want = firstOwn
		}
		sum("Accounts, "+a.AccountName, a.TotalBalance, a.SKATotalBalances[ct], want)
	}
	if mined && !ct.IsSKA() {
		received, err := w.TotalReceivedForAccounts(ctx, minConf)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range received {
			want := int64(0)
			if r.AccountNumber == 0 {
				want = firstOwn
			}
			sum("TotalReceivedForAccounts, "+r.AccountName, r.TotalReceived, cointype.Zero(), want)
		}
	}
	got = nil
	err = w.GetTransactions(ctx, func(b *Block) (bool, error) {
		for _, summary := range b.Transactions {
			for _, out := range summary.MyOutputs {
				if out.Address == nil {
					t.Errorf("GetTransactions: no address for %s", names[out.Index])
				}
				got = append(got, wire.OutPoint{Hash: *summary.Hash, Index: out.Index})
			}
		}
		return false, nil
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var shown []uint32
	for _, i := range multisig {
		if names[i] != "1-of-2, other key first" {
			shown = append(shown, i)
		}
	}
	if mined { // GetTransactions leaves out unmined ones here
		check("GetTransactions", got, shown...)
	}

	// Sending everything and consolidating produce fully signed transactions.
	sweep, err := w.NewUnsignedSweepTransactionForCoinType(ctx, ct, w.RelayFeeForCoinType(ctx, ct),
		0, minConf, testChange(w.p2pkh), nil)
	if err != nil {
		t.Fatal(err)
	}
	w.checkSigned(ctx, t, "sweep", sweep)
	if !mined {
		return
	}

	// The history shows every credit, also one of the other kind, which has
	// no account.
	history, err := w.ListTransactionDetails(ctx, &txHash)
	if err != nil {
		t.Fatal(err)
	}
	inHistory := make(map[uint32]string)
	for _, r := range history {
		if r.Category == "receive" {
			inHistory[r.Vout] = r.Account
		}
	}
	for _, i := range otherKind {
		if account, ok := inHistory[i]; ok != credited || account != "" {
			t.Errorf("ListTransactionDetails: %s: %v, account %q, want %v without an account",
				names[i], ok, account, credited)
		}
	}

	if _, err := w.ConsolidateWithCoinType(ctx, 100, 0, nil, ct); err != nil {
		t.Fatalf("consolidate: %v", err)
	}
	got = nil
	for _, in := range w.published[len(w.published)-1].TxIn {
		got = append(got, in.PreviousOutPoint)
	}
	check("consolidate", got)
}

// TestMatureBareMultisigNotSpendable checks the balances of outputs of a
// transaction with an expiry, which mature like those of a coinbase.
func TestMatureBareMultisigNotSpendable(t *testing.T) {
	for _, ct := range []cointype.CoinType{cointype.CoinTypeVAR, 1} {
		for _, mature := range []bool{false, true} {
			name := ct.String() + "/immature"
			if mature {
				name = ct.String() + "/mature"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				w := newOutputWallet(ctx, t)
				tx := wire.NewMsgTx()
				tx.Expiry = 1000
				tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{1}}, 1e8, nil))
				tx.AddTxOut(milliOut(ct, 1000, w.p2pkh))
				tx.AddTxOut(milliOut(ct, 2000, w.bareMultisig()["2-of-2, own key first"]))
				height, wantSpendable, wantImmature, wantMultisig := int64(2), int64(0), int64(3000), int64(0)
				if mature {
					height, wantSpendable, wantImmature = w.chainParams.StakeValidationHeight, 1000, 0
					if !ct.IsSKA() {
						wantMultisig = 2000
					}
				}
				mineToHeight(ctx, t, w.Wallet, height, tx)

				all, err := w.AccountBalance(ctx, 0, 1)
				if err != nil {
					t.Fatal(err)
				}
				byCoinType, err := w.AccountBalanceByCoinType(ctx, 0, ct, 1)
				if err != nil {
					t.Fatal(err)
				}
				for _, b := range []CoinBalance{all.CoinTypeBalances[ct], byCoinType} {
					for _, amount := range []struct {
						name  string
						v     dcrutil.Amount
						ska   cointype.SKAAmount
						milli int64
					}{
						{"spendable", b.Spendable, b.SKASpendable, wantSpendable},
						{"immature", b.ImmatureCoinbaseRewards, b.SKAImmatureCoinbaseRewards, wantImmature},
						{"total", b.Total, b.SKATotal, 3000},
					} {
						want := milliOut(ct, amount.milli, nil)
						if int64(amount.v) != want.Value || ct.IsSKA() && amount.ska.BigInt().Cmp(want.SKAValue) != 0 {
							t.Errorf("%s: %v, %v, want %+v", amount.name, amount.v, amount.ska, want)
						}
					}
				}
				if want := milliOut(0, wantMultisig, nil).Value; int64(all.BareMultisig) != want {
					t.Errorf("bare multisig %v, want %v", all.BareMultisig, dcrutil.Amount(want))
				}
			})
		}
	}
}

// TestTransactionSummaryAddresses checks that a transaction summary leaves out,
// without an error in the log, an output whose first address is not the wallet's:
// a bare multisig output with the key of another party first, and an output of
// the other kind credited before.  An input which spends the latter stays, with
// the account of the hash.
func TestTransactionSummaryAddresses(t *testing.T) {
	ctx := context.Background()
	w := newOutputWallet(ctx, t)
	w.accountGapLimit = 2
	account, err := w.NextAccount(ctx, "second") // 0 is also the zero value
	if err != nil {
		t.Fatal(err)
	}
	addr, err := w.NewExternalAddress(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	known, err := w.KnownAddress(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := must(known.(PubKeyHashAddress).PubKey())
	script := pkScript(addr)
	keyHash := stdaddr.Hash160(pubKey)
	fund := wire.NewMsgTx()
	fund.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{1}}, 1e8, nil))
	fund.AddTxOut(milliOut(0, 1000, must(stdscript.MultiSigScriptV0(1, testPubKey(7), pubKey))))
	fund.AddTxOut(milliOut(0, 2000, p2sh(keyHash)))
	fund.AddTxOut(milliOut(0, 3000, script))
	block := mineToStakeHeight(ctx, t, w.Wallet, fund)
	w.addCredit(ctx, t, fund, 1, account, block)
	fundHash := fund.TxHash()
	spend := wire.NewMsgTx()
	for i, out := range fund.TxOut[1:] {
		spend.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: fundHash, Index: uint32(i + 1)}, out.Value, nil))
	}
	spend.AddTxOut(milliOut(0, 5000, tagged(txscript.OP_NOP, nil)))
	// The signatures do not matter here: record it without validation.
	err = walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
		rec, err := udb.NewTxRecordFromMsgTx(spend, time.Now())
		if err != nil {
			return err
		}
		return w.txStore.InsertMemPoolTx(dbtx, rec)
	})
	if err != nil {
		t.Fatal(err)
	}
	spendHash := spend.TxHash()

	var logged bytes.Buffer
	old := log
	UseLogger(slog.NewBackend(&logged).Logger("WLLT"))
	t.Cleanup(func() { UseLogger(old) })
	received, _, _, err := w.TransactionSummary(ctx, &fundHash)
	if err != nil {
		t.Fatal(err)
	}
	out := received.MyOutputs
	if len(out) != 1 || out[0].Index != 2 || out[0].Account != account || out[0].Amount != 3e8 ||
		out[0].Address == nil || !bytes.Equal(pkScript(out[0].Address), script) {
		t.Errorf("outputs %+v, want output 2 with its amount, account %d and address", out, account)
	}
	spent, _, _, err := w.TransactionSummary(ctx, &spendHash)
	if err != nil {
		t.Fatal(err)
	}
	in := spent.MyInputs
	if len(in) != 2 {
		t.Fatalf("inputs %+v, want 2", in)
	}
	for _, i := range in {
		if i.PreviousAccount != account || int64(i.PreviousAmount) != fund.TxOut[i.Index+1].Value {
			t.Errorf("input %+v, want its amount and account %d", i, account)
		}
	}
	if logged.Len() != 0 {
		t.Errorf("logged %s", &logged)
	}

	// An address record that cannot be read is an error to log.
	err = walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
		key := sha256.Sum256(keyHash)
		return dbtx.ReadWriteBucket(waddrmgrNamespaceKey).NestedReadWriteBucket([]byte("addr")).Put(key[:], []byte{0})
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := w.TransactionSummary(ctx, &fundHash); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "[ERR]") {
		t.Errorf("logged %q for a damaged address record, want an error", &logged)
	}
}

// checkSigned signs atx and checks that every input is signed.
func (ow *outputWallet) checkSigned(ctx context.Context, t *testing.T, what string, atx *txauthor.AuthoredTx) {
	t.Helper()
	sigErrs, complete, err := ow.SignTransaction(ctx, atx.Tx, txscript.SigHashAll, nil, nil, nil)
	if err != nil || !complete {
		t.Errorf("%s: signed %v, error %v, input errors %v", what, complete, err, sigErrs)
	}
}

// TestOwnOutputsStaySpendable checks that outputs of the kinds the wallet can
// sign for are credited, listed, counted, selected and signed: P2PKH, P2PK,
// P2SH of an imported script, and their stake-tagged forms.
func TestOwnOutputsStaySpendable(t *testing.T) {
	for _, ct := range []cointype.CoinType{cointype.CoinTypeVAR, 1} {
		t.Run(ct.String(), func(t *testing.T) {
			ctx := context.Background()
			w := newOutputWallet(ctx, t)
			scriptP2SH := p2sh(stdaddr.Hash160(w.script))
			p2pk := pkScript(must(stdaddr.NewAddressPubKeyEcdsaSecp256k1V0Raw(w.pubKey, w.chainParams)))
			outs := map[uint32][][]byte{
				0:                       {w.p2pkh, p2pk, tagged(txscript.OP_SSGEN, w.p2pkh)},
				udb.ImportedAddrAccount: {scriptP2SH, tagged(txscript.OP_SSGEN, scriptP2SH)},
			}
			tx := wire.NewMsgTx()
			tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{1}}, 1e8, nil))
			for _, scripts := range outs {
				for _, script := range scripts {
					tx.AddTxOut(milliOut(ct, 1000, script))
				}
			}
			mineToStakeHeight(ctx, t, w.Wallet, tx)

			list, err := w.ListUnspent(ctx, 0, 9999999, nil, "", &ct)
			if err != nil {
				t.Fatal(err)
			}
			if len(list) != len(tx.TxOut) {
				t.Errorf("ListUnspent: %d outputs, want %d", len(list), len(tx.TxOut))
			}
			for _, u := range list {
				wantScript := ""
				if u.ScriptPubKey == hex.EncodeToString(scriptP2SH) {
					wantScript = hex.EncodeToString(w.script)
				}
				if !u.Spendable || u.RedeemScript != wantScript {
					t.Errorf("ListUnspent: %+v, want spendable with redeem script %q", u, wantScript)
				}
			}
			for account, scripts := range outs {
				unspent, err := w.UnspentOutputs(ctx, OutputSelectionPolicy{Account: account,
					RequiredConfirmations: 1, CoinType: ct})
				if err != nil || len(unspent) != len(scripts) {
					t.Errorf("account %d: UnspentOutputs: %d, error %v, want %d", account, len(unspent), err, len(scripts))
				}
				b, err := w.AccountBalanceByCoinType(ctx, account, ct, 1)
				if err != nil {
					t.Fatal(err)
				}
				want := milliOut(ct, int64(1000*len(scripts)), nil)
				if int64(b.Spendable) != want.Value || ct.IsSKA() && b.SKASpendable.BigInt().Cmp(want.SKAValue) != 0 {
					t.Errorf("account %d: spendable %v, %v, want %+v", account, b.Spendable, b.SKASpendable, want)
				}
				sweep, err := w.NewUnsignedSweepTransactionForCoinType(ctx, ct, w.RelayFeeForCoinType(ctx, ct),
					account, 1, testChange(w.p2pkh), nil)
				if err != nil {
					t.Fatal(err)
				}
				if len(sweep.Tx.TxIn) != len(scripts) {
					t.Errorf("account %d: sweep of %d outputs, want %d", account, len(sweep.Tx.TxIn), len(scripts))
				}
				w.checkSigned(ctx, t, "sweep", sweep)
			}
		})
	}
}

// TestAddressOfOtherKind checks that an address with a hash the wallet knows as
// the other kind is not the wallet's, for a derived key, an imported key and an
// imported script.
func TestAddressOfOtherKind(t *testing.T) {
	ctx := context.Background()
	w := newOutputWallet(ctx, t)
	params := w.chainParams
	wif, err := dcrutil.NewWIF(bytes.Repeat([]byte{9}, 32), params.PrivateKeyID, dcrec.STEcdsaSecp256k1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.ImportPrivateKey(ctx, wif); err != nil {
		t.Fatal(err)
	}
	importedHash := stdaddr.Hash160(wif.PubKey())
	scriptHash := stdaddr.Hash160(w.script)
	for _, tc := range []struct {
		name string
		addr stdaddr.Address
		want bool
	}{
		{"P2PKH", must(stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(w.keyHash, params)), true},
		{"P2PKH from the wallet", w.addr, true},
		{"P2PK", must(stdaddr.NewAddressPubKeyEcdsaSecp256k1V0Raw(w.pubKey, params)), true},
		{"P2PKH of the imported key", must(stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(importedHash, params)), true},
		{"P2SH of the script", must(stdaddr.NewAddressScriptHashV0(w.script, params)), true},
		{"P2SH of the key hash", must(stdaddr.NewAddressScriptHashV0FromHash(w.keyHash, params)), false},
		{"P2SH of the imported key hash", must(stdaddr.NewAddressScriptHashV0FromHash(importedHash, params)), false},
		{"P2PKH of the script hash", must(stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(scriptHash, params)), false},
		{"Ed25519 of the key hash", must(stdaddr.NewAddressPubKeyHashEd25519V0(w.keyHash, params)), false},
	} {
		have, err := w.HaveAddress(ctx, tc.addr)
		if err != nil || have != tc.want {
			t.Errorf("%s: HaveAddress = %v, %v, want %v", tc.name, have, err, tc.want)
		}
		_, err = w.KnownAddress(ctx, tc.addr)
		if tc.want && err != nil || !tc.want && !errors.Is(err, errors.NotExist) {
			t.Errorf("%s: KnownAddress: error %v, want known %v", tc.name, err, tc.want)
		}
	}
}

// TestPaymentToOtherKind checks that a payment to P2SH of a key hash is not
// recorded as received in a transaction that the wallet sends, consolidates
// with, or publishes for somebody else.
func TestPaymentToOtherKind(t *testing.T) {
	for _, ct := range []cointype.CoinType{cointype.CoinTypeVAR, 1} {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w := newOutputWallet(ctx, t)
			params := w.chainParams
			addr := must(stdaddr.NewAddressScriptHashV0FromHash(w.keyHash, params))
			script := pkScript(addr)
			fund := wire.NewMsgTx()
			fund.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{1}}, 1e8, nil))
			for range 4 {
				fund.AddTxOut(milliOut(ct, 2000, w.p2pkh))
			}
			mineToStakeHeight(ctx, t, w.Wallet, fund)

			// checkLast checks the credits of the last published transaction.
			checkLast := func(what string, wantOutputs int) {
				t.Helper()
				tx := w.published[len(w.published)-1]
				if len(tx.TxOut) != wantOutputs {
					t.Errorf("%s: %d outputs, want %d", what, len(tx.TxOut), wantOutputs)
				}
				for i, out := range tx.TxOut {
					paid := bytes.Equal(out.PkScript, script)
					_, err := w.UnspentOutput(ctx, wire.OutPoint{Hash: tx.TxHash(), Index: uint32(i)}, true)
					if paid != errors.Is(err, errors.NotExist) {
						t.Errorf("%s: output %d, payment %v: error %v", what, i, paid, err)
					}
				}
			}
			if _, err := w.SendOutputs(ctx, []*wire.TxOut{milliOut(ct, 500, script)}, 0, 0, 1, -1); err != nil {
				t.Fatal(err)
			}
			checkLast("sent", 2)
			if _, err := w.ConsolidateWithCoinType(ctx, 100, 0, addr, ct); err != nil {
				t.Fatal(err)
			}
			checkLast("consolidated", 1)

			// Recorded when it pays an address of the wallet by its hash, as a
			// transaction of somebody else.
			for i, tc := range []struct {
				name    string
				scripts [][]byte
				want    bool
			}{
				{"nothing of the wallet", [][]byte{p2sh(make([]byte, 20))}, false},
				{"other kind", [][]byte{script}, false},
				{"public key", [][]byte{pkScript(must(stdaddr.NewAddressPubKeyEcdsaSecp256k1V0Raw(w.pubKey, params)))}, false},
				{"other kind and P2PKH", [][]byte{script, w.p2pkh}, true},
			} {
				tx := wire.NewMsgTx()
				tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{2, byte(i)}}, 1e8, nil))
				for _, script := range tc.scripts {
					tx.AddTxOut(milliOut(ct, 500, script))
				}
				hash, err := w.PublishTransaction(ctx, tx, publishRecorder{txs: &w.published})
				if err != nil {
					t.Fatal(err)
				}
				_, _, err = w.GetTransactionsByHashes(ctx, []*chainhash.Hash{hash})
				if tc.want && err != nil || !tc.want && !errors.Is(err, errors.NotExist) {
					t.Errorf("published, paying %s: recorded transaction: error %v", tc.name, err)
				}
			}
		})
	}
}

// TestRandomSelectionOfOtherKind checks that the random search for outputs to
// reserve leaves out outputs of the other kind credited before.
func TestRandomSelectionOfOtherKind(t *testing.T) {
	for _, ct := range []cointype.CoinType{cointype.CoinTypeVAR, 1} {
		t.Run(ct.String(), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w := newOutputWallet(ctx, t)
			tx := wire.NewMsgTx()
			tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{1}}, 1e8, nil))
			tx.AddTxOut(milliOut(ct, 1000, w.p2pkh))
			const otherKind = 20
			for range otherKind {
				tx.AddTxOut(milliOut(ct, 1000, tagged(txscript.OP_SSGEN, p2sh(w.keyHash))))
			}
			block := mineToStakeHeight(ctx, t, w.Wallet, tx)
			for i := range uint32(otherKind) {
				w.addCredit(ctx, t, tx, i+1, 0, block)
			}
			target := milliOut(ct, 1000, nil)
			for range 10 {
				reserved, err := w.ReserveOutputsForAmount(ctx, 0, dcrutil.Amount(target.Value),
					cointype.NewSKAAmount(target.SKAValue), 1, ct)
				if err != nil {
					t.Fatal(err)
				}
				if len(reserved) != 1 || reserved[0].OutPoint.Index != 0 {
					t.Fatalf("reserved %+v, want output 0", reserved)
				}
				w.UnlockOutpoint(&reserved[0].OutPoint.Hash, 0)
			}
		})
	}
}

// TestConsolidationHashOfOtherKind checks that the fee of a vote goes to the
// address of the account also when the ticket's commitment is P2SH of a key hash
// of that account.
func TestConsolidationHashOfOtherKind(t *testing.T) {
	ctx := context.Background()
	w := newOutputWallet(ctx, t)
	second, err := w.NewExternalAddress(ctx, 0) // not the account's first address
	if err != nil {
		t.Fatal(err)
	}
	hash := second.(stdaddr.Hash160er).Hash160()[:]
	commitment := must(stdaddr.NewAddressScriptHashV0FromHash(hash, w.chainParams))
	err = walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
		got, err := w.ticketConsolidationHash160(dbtx, dbtx.ReadBucket(waddrmgrNamespaceKey),
			&chainhash.Hash{}, commitment, hash)
		if !bytes.Equal(got, w.keyHash) {
			t.Errorf("consolidation hash %x, want the account's %x", got, w.keyHash)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestTicketOfOtherKind records a ticket of the wallet's and two whose voting
// rights and commitment have a hash of the wallet's as the other kind.  Only the
// first counts as the wallet's ticket and as locked funds.
func TestTicketOfOtherKind(t *testing.T) {
	ctx := context.Background()
	w := newOutputWallet(ctx, t)
	ticket := func(id byte, price int64, addr stdaddr.StakeAddress) *wire.MsgTx {
		tx := wire.NewMsgTx()
		tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{id}}, price, nil))
		_, script := addr.VotingRightsScript()
		tx.AddTxOut(wire.NewTxOut(price, script))
		_, script = addr.RewardCommitmentScript(price, 0, 0)
		tx.AddTxOut(wire.NewTxOut(0, script))
		// The change makes the transaction relevant to the wallet.
		_, script = must(stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(w.keyHash, w.chainParams)).StakeChangeScript()
		tx.AddTxOut(wire.NewTxOut(1e6, script))
		if !stake.IsSStx(tx) {
			t.Fatal("not a ticket")
		}
		return tx
	}
	key := must(stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(w.keyHash, w.chainParams))
	mineToStakeHeight(ctx, t, w.Wallet, ticket(1, 1e8, key),
		ticket(2, 2e8, must(stdaddr.NewAddressScriptHashV0FromHash(w.keyHash, w.chainParams))))

	// The commitment to the hash of the imported script, as if to a key.
	scriptHash := must(stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(stdaddr.Hash160(w.script), w.chainParams))
	own, script := ticket(1, 1e8, key).TxHash(), ticket(3, 3e8, scriptHash)
	if err := w.AddTransaction(ctx, script, nil); err != nil {
		t.Fatal(err)
	}
	scriptTicket := script.TxHash()
	committed, _, err := w.CommittedTickets(ctx, []*chainhash.Hash{&own, &scriptTicket})
	if err != nil {
		t.Fatal(err)
	}
	if len(committed) != 1 || *committed[0] != own {
		t.Errorf("CommittedTickets: %v, want %v", committed, own)
	}

	info, err := w.StakeInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Unspent != 1 || info.OwnMempoolTix != 0 {
		t.Errorf("StakeInfo: %d unspent and %d unmined tickets, want 1 and 0", info.Unspent, info.OwnMempoolTix)
	}
	imported, err := w.AccountBalance(ctx, udb.ImportedAddrAccount, 1)
	if err != nil {
		t.Fatal(err)
	}
	if imported.LockedByTickets != 0 || imported.VotingAuthority != 0 {
		t.Errorf("imported account: locked by tickets %v, voting authority %v, want none",
			imported.LockedByTickets, imported.VotingAuthority)
	}
	b, err := w.AccountBalance(ctx, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if b.LockedByTickets != 1e8 || b.VotingAuthority != 1e8 {
		t.Errorf("locked by tickets %v, voting authority %v, want 1 VAR each", b.LockedByTickets, b.VotingAuthority)
	}
}

// TestPurchaseTicketsUnspendableOutputs checks that PurchaseTickets selects only
// ordinary outputs.
func TestPurchaseTicketsUnspendableOutputs(t *testing.T) {
	ctx := context.Background()
	w := newOutputWallet(ctx, t)
	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{1}}, 1e8, nil))
	for range 4 {
		tx.AddTxOut(milliOut(0, 200, w.p2pkh))
	}
	for range 30 {
		tx.AddTxOut(milliOut(0, 200, p2sh(w.keyHash)))
		tx.AddTxOut(milliOut(0, 200, tagged(txscript.OP_SSTXCHANGE, p2sh(w.keyHash))))
		for _, script := range w.bareMultisig() {
			tx.AddTxOut(milliOut(0, 200, script))
		}
	}
	mineToStakeHeight(ctx, t, w.Wallet, tx)

	const count = 3
	resp, err := w.PurchaseTickets(ctx, publishRecorder{txs: &w.published},
		&PurchaseTicketsRequest{Count: count, MinConf: 1})
	if err != nil {
		t.Fatal(err)
	}
	tickets := 0
	for _, tx := range w.published {
		if stake.IsSStx(tx) {
			tickets++
		}
	}
	if len(resp.TicketHashes) != count || tickets != count {
		t.Errorf("%d tickets returned, %d published, want %d", len(resp.TicketHashes), tickets, count)
	}
}
