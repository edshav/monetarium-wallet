// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"encoding/binary"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jrick/bitset"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/cointype"
	"github.com/monetarium/monetarium-node/gcs/blockcf2"
	"github.com/monetarium/monetarium-node/hdkeychain"
	"github.com/monetarium/monetarium-node/txscript"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// addressLockWallet returns an unlocked wallet with three mined outputs of
// each of VAR and SKA1, worth 1000 coins each.
func addressLockWallet(ctx context.Context, t *testing.T) (w *Wallet, teardown func()) {
	t.Helper()
	cfg := basicWalletConfig
	w, teardown = testWallet(ctx, t, &cfg, nil)
	w.SetNetworkBackend(mockNetwork{})
	if err := w.Unlock(ctx, testPrivPass, nil); err != nil {
		t.Fatal(err)
	}
	var txs []*wire.MsgTx
	for i := byte(1); i <= 6; i++ {
		addr, err := w.NewInternalAddress(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		tx := wire.NewMsgTx()
		tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{i}}, 0, nil))
		tx.AddTxOut(coinOutput(addr, cointype.CoinType(i%2), 1000))
		txs = append(txs, tx)
	}
	attachBlock(ctx, t, w, txs...)
	attachBlock(ctx, t, w)
	return w, teardown
}

// attachBlock extends the main chain of w by a block with these transactions.
func attachBlock(ctx context.Context, t *testing.T, w *Wallet, txs ...*wire.MsgTx) {
	t.Helper()
	if err := connectBlock(ctx, w, txs...); err != nil {
		t.Fatal(err)
	}
}

func connectBlock(ctx context.Context, w *Wallet, txs ...*wire.MsgTx) error {
	tip, _ := w.MainChainTip(ctx)
	prev, err := w.BlockHeader(ctx, &tip)
	if err != nil {
		return err
	}
	header := wire.BlockHeader{
		PrevBlock: tip,
		VoteBits:  1,
		Bits:      w.chainParams.PowLimitBits,
		SBits:     2e8,
		Height:    prev.Height + 1,
		Timestamp: prev.Timestamp.Add(time.Minute),
	}
	filter, err := blockcf2.Regular(&wire.MsgBlock{Header: header}, nil)
	if err != nil {
		return err
	}
	hash := header.BlockHash()
	var forest SidechainForest
	chain := []*BlockNode{NewBlockNode(&header, &hash, filter)}
	_, err = w.ChainSwitch(ctx, &forest, chain, map[chainhash.Hash][]*wire.MsgTx{hash: txs})
	return err
}

// coinOutput returns an output paying a whole number of coins to addr.
func coinOutput(addr stdaddr.Address, ct cointype.CoinType, coins int64) *wire.TxOut {
	version, script := addr.PaymentScript()
	out := &wire.TxOut{Version: version, PkScript: script, CoinType: ct}
	if ct.IsSKA() {
		out.SKAValue = new(big.Int).Mul(big.NewInt(coins), big.NewInt(1e18))
	} else {
		out.Value = coins * 1e8
	}
	return out
}

// sendCoins sends a tenth of one output, so that the send has change.
func sendCoins(ctx context.Context, w *Wallet, ct cointype.CoinType) error {
	addr, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(make([]byte, 20), w.chainParams)
	if err != nil {
		return err
	}
	_, err = w.SendOutputs(ctx, []*wire.TxOut{coinOutput(addr, ct, 100)}, 0, 0, 1, -1)
	return err
}

func authorCoins(ctx context.Context, w *Wallet, ct cointype.CoinType) error {
	addr, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(make([]byte, 20), w.chainParams)
	if err != nil {
		return err
	}
	_, err = w.NewUnsignedTransaction(ctx, []*wire.TxOut{coinOutput(addr, ct, 100)},
		cointype.Zero(), 0, 1, OutputSelectionAlgorithmDefault, nil, nil)
	return err
}

func consolidateCoins(ctx context.Context, w *Wallet, ct cointype.CoinType) error {
	return consolidateFrom(ctx, w, ct, 0)
}

func consolidateFrom(ctx context.Context, w *Wallet, ct cointype.CoinType, account uint32) error {
	var hash *chainhash.Hash
	var err error
	if ct == cointype.CoinTypeVAR {
		hash, err = w.Consolidate(ctx, 10, account, nil)
	} else {
		hash, err = w.ConsolidateWithCoinType(ctx, 10, account, nil, ct)
	}
	if err == nil && hash == nil {
		return errors.New("consolidation returned no transaction hash")
	}
	return err
}

func multisigCoins(ctx context.Context, w *Wallet, ct cointype.CoinType) error {
	return multisigFrom(ctx, w, ct, 0)
}

func multisigFrom(ctx context.Context, w *Wallet, ct cointype.CoinType, account uint32) error {
	// The compressed generator point serves as the only key.
	pubKey := []byte{0x02,
		0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
		0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98}
	ska := cointype.NewSKAAmount(new(big.Int).Mul(big.NewInt(100), big.NewInt(1e18)))
	_, _, _, err := w.CreateMultisigTx(ctx, account, 100e8, ska, [][]byte{pubKey}, 1, 1, ct)
	return err
}

func treasuryCoins(ctx context.Context, w *Wallet, _ cointype.CoinType) error {
	_, err := w.SendOutputsToTreasury(ctx, []*wire.TxOut{{
		Value:    100e8,
		PkScript: []byte{txscript.OP_TADD},
	}}, 0, 0, 1)
	return err
}

func mixedOutputs(ctx context.Context, w *Wallet, _ cointype.CoinType) error {
	_, err := w.makeGen(ctx, 0, udb.InternalBranch)(3)
	return err
}

type coinOp struct {
	name string
	run  func(context.Context, *Wallet, cointype.CoinType) error
}

// forEachCoin runs f as a subtest for each operation with VAR and with SKA1.
func forEachCoin(t *testing.T, ops []coinOp, f func(t *testing.T, op coinOp, ct cointype.CoinType)) {
	for _, op := range ops {
		for _, ct := range []cointype.CoinType{cointype.CoinTypeVAR, 1} {
			t.Run(op.name+"/"+ct.String(), func(t *testing.T) {
				t.Parallel()
				f(t, op, ct)
			})
		}
	}
}

// waitBoth waits for both calls to return.  A deadlocked database cannot be
// closed, so the wallet is only torn down when they do.
func waitBoth(t *testing.T, teardown func(), names [2]string, done [2]chan error) {
	t.Helper()
	timeout := time.After(20 * time.Second)
	for i := range done {
		select {
		case err := <-done[i]:
			if err != nil {
				t.Errorf("%s: %v", names[i], err)
			}
		case <-timeout:
			t.Fatalf("%s did not return: deadlock", names[i])
		}
	}
	teardown()
}

// writerFirstDB opens the first write transaction, calls opened, and returns
// the transaction only when a NewExternalAddress call is about to open its own.
type writerFirstDB struct {
	walletdb.DB
	once    sync.Once
	opened  func()
	waiting chan struct{}
}

func (db *writerFirstDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	if inCallers(".(*Wallet).NewExternalAddress") {
		close(db.waiting)
		return db.DB.BeginReadWriteTx()
	}
	tx, err := db.DB.BeginReadWriteTx()
	db.once.Do(func() {
		db.opened()
		<-db.waiting
	})
	return tx, err
}

// TestNewAddressDuringWrite ensures that NewExternalAddress does not deadlock
// with an operation which takes a change address inside of its own write
// transaction.
func TestNewAddressDuringWrite(t *testing.T) {
	forEachCoin(t, []coinOp{
		{"consolidate", consolidateCoins},
		{"multisig", multisigCoins},
	}, func(t *testing.T, op coinOp, ct cointype.CoinType) {
		ctx := context.Background()
		w, teardown := addressLockWallet(ctx, t)
		done := [2]chan error{make(chan error, 1), make(chan error, 1)}
		w.db = &writerFirstDB{DB: w.db, waiting: make(chan struct{}), opened: func() {
			go func() {
				_, err := w.NewExternalAddress(ctx, 0)
				done[1] <- err
			}()
		}}
		go func() { done[0] <- op.run(ctx, w, ct) }()
		waitBoth(t, teardown, [2]string{op.name, "NewExternalAddress"}, done)
	})
}

// growingCommitDB lets a send go on from opening the read transaction it is
// authored in only when a commit which grows the database waits for that
// transaction to end.
type growingCommitDB struct {
	walletdb.DB
	once       sync.Once
	start      func()
	committing chan struct{}
}

type growingCommitTx struct {
	walletdb.ReadWriteTx
	db *growingCommitDB
}

func (db *growingCommitDB) BeginReadTx() (walletdb.ReadTx, error) {
	tx, err := db.DB.BeginReadTx()
	if err == nil && (inCallers(".(*Wallet).authorTx") ||
		inCallers(".(*Wallet).newUnsignedTransactionWithCoinType") ||
		inCallers(".(*Wallet).mixedSplit")) {
		db.once.Do(func() {
			db.start()
			<-db.committing
			for !db.readsBlocked() {
			}
		})
	}
	return tx, err
}

// readsBlocked returns whether a new read transaction has to wait, as it does
// once the commit waits for the open ones to end.
func (db *growingCommitDB) readsBlocked() bool {
	opened := make(chan struct{})
	go func() {
		if tx, err := db.DB.BeginReadTx(); err == nil {
			tx.Rollback()
		}
		close(opened)
	}()
	select {
	case <-opened:
		return false
	case <-time.After(200 * time.Millisecond):
		return true
	}
}

func (db *growingCommitDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	tx, err := db.DB.BeginReadWriteTx()
	if err == nil && inCallers(".(*Wallet).NewExternalAddress") {
		return growingCommitTx{tx, db}, nil
	}
	return tx, err
}

func (tx growingCommitTx) Commit() error {
	b, err := tx.CreateTopLevelBucket([]byte("grow"))
	if err != nil {
		return err
	}
	// Larger than the memory map of the test database.
	if err := b.Put([]byte("grow"), make([]byte, 16<<20)); err != nil {
		return err
	}
	close(tx.db.committing)
	return tx.ReadWriteTx.Commit()
}

// TestSendDuringGrowingCommit ensures that a send does not deadlock with a
// NewExternalAddress call whose commit grows the database.
func TestSendDuringGrowingCommit(t *testing.T) {
	forEachCoin(t, []coinOp{
		{"send", sendCoins},
		{"author", authorCoins},
		{"treasury", treasuryCoins},
	}, func(t *testing.T, op coinOp, ct cointype.CoinType) {
		if op.name == "treasury" && ct.IsSKA() {
			t.Skip("only VAR is sent to the treasury")
		}
		ctx := context.Background()
		w, teardown := addressLockWallet(ctx, t)
		done := [2]chan error{make(chan error, 1), make(chan error, 1)}
		w.db = &growingCommitDB{DB: w.db, committing: make(chan struct{}), start: func() {
			go func() {
				_, err := w.NewExternalAddress(ctx, 0)
				done[1] <- err
			}()
		}}
		go func() { done[0] <- op.run(ctx, w, ct) }()
		waitBoth(t, teardown, [2]string{op.name, "NewExternalAddress"}, done)
	})
}

// lockOrderDB fails the test when a write transaction is opened or committed
// with addressBuffersMu held.  Only one goroutine may use the wallet.
type lockOrderDB struct {
	walletdb.DB
	t         *testing.T
	w         *Wallet
	committed func() // called after each commit, if non-nil
}

type lockOrderTx struct {
	walletdb.ReadWriteTx
	db *lockOrderDB
}

func (db *lockOrderDB) check(what string) {
	if !db.w.addressBuffersMu.TryLock() {
		db.t.Errorf("write transaction %s with addressBuffersMu held", what)
		return
	}
	db.w.addressBuffersMu.Unlock()
}

func (db *lockOrderDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	db.check("opened")
	tx, err := db.DB.BeginReadWriteTx()
	if err != nil {
		return nil, err
	}
	return lockOrderTx{tx, db}, nil
}

func (tx lockOrderTx) Commit() error {
	tx.db.check("committed")
	err := tx.ReadWriteTx.Commit()
	if tx.db.committed != nil {
		tx.db.committed()
	}
	return err
}

// nestedReadDB fails the test when a read transaction is opened inside of
// another transaction.  Inside of a read transaction, it would wait behind a
// commit that waits for the outer one.  Only one goroutine may use the wallet.
type nestedReadDB struct {
	walletdb.DB
	t    *testing.T
	open int // open transactions
}

type nestedReadTx struct {
	walletdb.ReadTx
	db *nestedReadDB
}

type nestedReadWriteTx struct {
	walletdb.ReadWriteTx
	db *nestedReadDB
}

func (db *nestedReadDB) BeginReadTx() (walletdb.ReadTx, error) {
	if db.open != 0 {
		db.t.Error("read transaction opened inside of another transaction")
	}
	tx, err := db.DB.BeginReadTx()
	if err != nil {
		return nil, err
	}
	db.open++
	return nestedReadTx{tx, db}, nil
}

func (db *nestedReadDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	tx, err := db.DB.BeginReadWriteTx()
	if err != nil {
		return nil, err
	}
	db.open++
	return nestedReadWriteTx{tx, db}, nil
}

func (tx nestedReadTx) Rollback() error {
	tx.db.open--
	return tx.ReadTx.Rollback()
}

func (tx nestedReadWriteTx) Rollback() error {
	tx.db.open--
	return tx.ReadWriteTx.Rollback()
}

func (tx nestedReadWriteTx) Commit() error {
	tx.db.open--
	return tx.ReadWriteTx.Commit()
}

// returnedChildren returns the last returned external and internal child
// indexes of the default account, as recorded by the database.
func returnedChildren(ctx context.Context, t *testing.T, w *Wallet) (ext, internal uint32) {
	t.Helper()
	err := walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
		props, err := w.manager.AccountProperties(dbtx.ReadBucket(waddrmgrNamespaceKey), 0)
		if err != nil {
			return err
		}
		ext, internal = props.LastReturnedExternalIndex, props.LastReturnedInternalIndex
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return ext, internal
}

// checkReturned runs f, which must return ext external and internal internal
// addresses, and ensures that the database records each of them as returned.
// An index missing there is returned again after a restart.
func checkReturned(ctx context.Context, t *testing.T, w *Wallet, ext, internal uint32, f func() error) {
	t.Helper()
	extBefore, intBefore := returnedChildren(ctx, t, w)
	if err := f(); err != nil {
		t.Fatal(err)
	}
	extAfter, intAfter := returnedChildren(ctx, t, w)
	if extAfter-extBefore != ext || intAfter-intBefore != internal {
		t.Errorf("database records %d external and %d internal addresses returned, want %d and %d",
			extAfter-extBefore, intAfter-intBefore, ext, internal)
	}
	extNext, intNext, err := w.BIP0044BranchNextIndexes(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if extNext != extAfter+1 || intNext != intAfter+1 {
		t.Errorf("next children %d and %d, but the database records %d and %d as last returned",
			extNext, intNext, extAfter, intAfter)
	}
}

// TestReturnedAddressRecorded ensures that each operation taking an address
// records it as returned, and holds addressBuffersMu neither while it opens nor
// while it commits a write transaction.  None opens a read transaction inside
// of another transaction.
func TestReturnedAddressRecorded(t *testing.T) {
	forEachCoin(t, []coinOp{
		{"send", sendCoins},
		{"author", authorCoins},
		{"consolidate", consolidateCoins},
		{"multisig", multisigCoins},
	}, func(t *testing.T, op coinOp, ct cointype.CoinType) {
		ctx := context.Background()
		w, teardown := addressLockWallet(ctx, t)
		defer teardown()
		w.db = &nestedReadDB{DB: &lockOrderDB{DB: w.db, t: t, w: w}, t: t}
		checkReturned(ctx, t, w, 0, 1, func() error { return op.run(ctx, w, ct) })
	})

	for _, tc := range []struct {
		name          string
		ext, internal uint32
		run           func(context.Context, *Wallet) error
	}{
		{"external", 1, 0, func(ctx context.Context, w *Wallet) error {
			addr, err := w.NewExternalAddress(ctx, 0)
			if err != nil {
				return err
			}
			if name := addr.(KnownAddress).AccountName(); name != "default" {
				return errors.Errorf("address of account %q, want default", name)
			}
			return nil
		}},
		{"internal", 0, 1, func(ctx context.Context, w *Wallet) error {
			_, err := w.NewInternalAddress(ctx, 0)
			return err
		}},
		{"change", 0, 1, func(ctx context.Context, w *Wallet) error {
			_, err := w.NewChangeAddress(ctx, 0)
			return err
		}},
		{"treasury", 0, 1, func(ctx context.Context, w *Wallet) error {
			return treasuryCoins(ctx, w, cointype.CoinTypeVAR)
		}},
		{"mixed outputs", 0, 3, func(ctx context.Context, w *Wallet) error {
			return mixedOutputs(ctx, w, cointype.CoinTypeVAR)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, teardown := addressLockWallet(ctx, t)
			defer teardown()
			w.db = &nestedReadDB{DB: &lockOrderDB{DB: w.db, t: t, w: w}, t: t}
			checkReturned(ctx, t, w, tc.ext, tc.internal, func() error { return tc.run(ctx, w) })
		})
	}
}

// TestChangelessSendRecordsNoAddress ensures that a send or an unsigned
// transaction without change, which takes no address, records none as returned.
func TestChangelessSendRecordsNoAddress(t *testing.T) {
	// A whole wallet output, which also pays the fee.
	outputs := func(w *Wallet, ct cointype.CoinType) ([]*wire.TxOut, error) {
		addr, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(make([]byte, 20), w.chainParams)
		if err != nil {
			return nil, err
		}
		return []*wire.TxOut{coinOutput(addr, ct, 1000)}, nil
	}
	forEachCoin(t, []coinOp{
		{"send", func(ctx context.Context, w *Wallet, ct cointype.CoinType) error {
			outs, err := outputs(w, ct)
			if err != nil {
				return err
			}
			_, err = w.SendOutputs(ctx, outs, 0, 0, 1, 0)
			return err
		}},
		{"author", func(ctx context.Context, w *Wallet, ct cointype.CoinType) error {
			outs, err := outputs(w, ct)
			if err != nil {
				return err
			}
			tx, err := w.NewUnsignedTransactionWithSFFA(ctx, outs, cointype.Zero(), 0, 1,
				OutputSelectionAlgorithmDefault, nil, nil, 0)
			if err == nil && tx.ChangeIndex >= 0 {
				return errors.New("the transaction has change")
			}
			return err
		}},
	}, func(t *testing.T, op coinOp, ct cointype.CoinType) {
		ctx := context.Background()
		w, teardown := addressLockWallet(ctx, t)
		defer teardown()
		checkReturned(ctx, t, w, 0, 0, func() error { return op.run(ctx, w, ct) })
	})
}

// TestMixOutputChangeRecorded is TestReturnedAddressRecorded for the change
// address of a mix.
func TestMixOutputChangeRecorded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := newPurchaseFixture(ctx, t)
	p.pastSVH(ctx, t) // a ticket price above the smaller mixed amounts
	tx := p.fund(ctx, t, true, 1e8)
	p.w.mixSems = newMixSemaphores(1)

	// No mix client runs, so the mix waits until it is cancelled.  The only
	// commit before that records the change address.
	p.w.db = &lockOrderDB{DB: p.w.db, t: t, w: p.w, committed: cancel}
	hash := tx.TxHash()
	checkReturned(context.Background(), t, p.w, 0, 1, func() error {
		err := p.w.MixOutput(ctx, wire.NewOutPoint(&hash, 0, wire.TxTreeRegular), 0, 0, udb.InternalBranch)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("MixOutput: %v, want %v", err, context.Canceled)
		}
		return nil
	})
}

// TestPurchaseAddressesRecorded ensures that a ticket purchase records its
// voting and subsidy addresses as returned, and the external address with the
// child index of the voting address, which signs messages sent to a VSP.
func TestPurchaseAddressesRecorded(t *testing.T) {
	ctx := context.Background()
	p := newPurchaseFixture(ctx, t)
	p.pastSVH(ctx, t)
	p.fund(ctx, t, true, 1e8)

	p.w.db = &lockOrderDB{DB: p.w.db, t: t, w: p.w}
	_, intBefore := returnedChildren(ctx, t, p.w)
	_, err := p.w.PurchaseTickets(ctx, mockNetwork{}, &PurchaseTicketsRequest{Count: 1, MinConf: 1})
	if err != nil {
		t.Fatal(err)
	}
	// The split takes an internal address and a change address before the
	// voting address, and the subsidy address follows it.
	vote := intBefore + 3
	ext, internal := returnedChildren(ctx, t, p.w)
	if ext != vote || internal != vote+1 {
		t.Errorf("last returned children %d and %d, want %d and %d", ext, internal, vote, vote+1)
	}
}

// TestNewAddressErrorClosesTx ensures that an address refused by the gap limit
// policy is not recorded, and leaves no transaction open, which would block
// every later write.
func TestNewAddressErrorClosesTx(t *testing.T) {
	ctx := context.Background()
	w, teardown := addressLockWallet(ctx, t)
	checkReturned(ctx, t, w, w.gapLimit, 0, func() error {
		for range w.gapLimit {
			if _, err := w.NewExternalAddress(ctx, 0, WithGapPolicyError()); err != nil {
				return err
			}
		}
		_, err := w.NewExternalAddress(ctx, 0, WithGapPolicyError())
		if !errors.Is(err, errors.Policy) {
			t.Errorf("address past the gap limit: %v, want %v", err, errors.Policy)
		}
		return nil
	})
	done := [2]chan error{make(chan error, 1), make(chan error, 1)}
	for i := range done {
		go func() {
			_, err := w.NewInternalAddress(ctx, 0)
			done[i] <- err
		}()
	}
	waitBoth(t, teardown, [2]string{"NewInternalAddress", "NewInternalAddress"}, done)
}

// usedAddressNetwork reports the addresses in used as used.
type usedAddressNetwork struct {
	mockNetwork
	used map[string]bool
}

func (n *usedAddressNetwork) UsedAddresses(_ context.Context, addrs []stdaddr.Address) (bitset.Bytes, error) {
	bits := bitset.NewBytes(len(addrs))
	for i, addr := range addrs {
		if n.used[addr.String()] {
			bits.Set(i)
		}
	}
	return bits, nil
}

// The external child of an account that another wallet on the same seed used.
const discoveredAccount, discoveredChild = 2, 4

// discoveryWallet returns an unlocked wallet with only the default account
// recorded, a network reporting that discoveredChild is used, and the
// external branch key of discoveredAccount.
func discoveryWallet(ctx context.Context, t *testing.T) (*Wallet, *usedAddressNetwork, *hdkeychain.ExtendedKey) {
	t.Helper()
	cfg := basicWalletConfig
	cfg.DisableCoinTypeUpgrades = true
	cfg.AccountGapLimit = 10
	w, teardown := testWallet(ctx, t, &cfg, nil)
	t.Cleanup(teardown)
	if err := w.Unlock(ctx, testPrivPass, nil); err != nil {
		t.Fatal(err)
	}

	network := &usedAddressNetwork{used: make(map[string]bool)}
	var extKey *hdkeychain.ExtendedKey
	err := walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
		coinTypeKey, err := w.manager.CoinTypePrivKey(dbtx)
		if err != nil {
			return err
		}
		acctKey, err := coinTypeKey.Child(hdkeychain.HardenedKeyStart + discoveredAccount)
		if err != nil {
			return err
		}
		extKey, _, err = deriveBranches(acctKey.Neuter())
		if err != nil {
			return err
		}
		addr, err := deriveChildAddress(extKey, discoveredChild, w.chainParams)
		if err != nil {
			return err
		}
		network.used[addr.String()] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return w, network, extKey
}

// TestDiscoveryLockOrder ensures that discovering accounts and their addresses
// holds addressBuffersMu neither while it opens nor while it commits a write
// transaction, that no account is recorded without its address buffers, and
// that the discovered account is usable.
func TestDiscoveryLockOrder(t *testing.T) {
	ctx := context.Background()
	w, network, extKey := discoveryWallet(ctx, t)
	w.db = &lockOrderDB{DB: w.db, t: t, w: w, committed: func() {
		var last uint32
		err := walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) (err error) {
			last, err = w.manager.LastAccount(dbtx.ReadBucket(waddrmgrNamespaceKey))
			return err
		})
		if err != nil {
			t.Error(err)
		}
		if !w.addressBuffersMu.TryLock() {
			return // reported before the commit
		}
		defer w.addressBuffersMu.Unlock()
		for acct := range last + 1 {
			if w.addressBuffers[acct] == nil {
				t.Errorf("account %d is recorded without address buffers", acct)
			}
		}
	}}
	err := w.DiscoverActiveAddresses(ctx, network, &w.chainParams.GenesisHash, true, w.GapLimit())
	if err != nil {
		t.Fatal(err)
	}
	for _, acct := range []uint32{1, discoveredAccount} {
		if _, _, err := w.BIP0044BranchNextIndexes(ctx, acct); err != nil {
			t.Errorf("account %d was not discovered: %v", acct, err)
		}
	}
	addr, err := w.NewExternalAddress(ctx, discoveredAccount)
	if err != nil {
		t.Fatal(err)
	}
	want, err := deriveChildAddress(extKey, discoveredChild+1, w.chainParams)
	if err != nil {
		t.Fatal(err)
	}
	if addr.String() != want.String() {
		t.Errorf("next external address %v, want %v", addr, want)
	}
}

// TestAddressBuffersConcurrentReads ensures, under the race detector, that
// taking addresses and discovering accounts change the address buffers with
// addressBuffersMu held.
func TestAddressBuffersConcurrentReads(t *testing.T) {
	ctx := context.Background()
	w, network, _ := discoveryWallet(ctx, t)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			for acct := range uint32(discoveredAccount + 1) {
				// Fails until the account is discovered.
				_, _, _ = w.BIP0044BranchNextIndexes(ctx, acct)
			}
		}
	}()
	err := w.DiscoverActiveAddresses(ctx, network, &w.chainParams.GenesisHash, true, w.GapLimit())
	if err != nil {
		t.Error(err)
	}
	if err := mixedOutputs(ctx, w, cointype.CoinTypeVAR); err != nil {
		t.Error(err)
	}
	close(stop)
	<-stopped
}

// TestOwnOutputsCredited ensures that an operation records the addresses it
// takes, so that the wallet credits the outputs paying to them.  They are
// addresses which the database does not hold beforehand.
func TestOwnOutputsCredited(t *testing.T) {
	forEachCoin(t, []coinOp{
		{"send", func(ctx context.Context, w *Wallet, ct cointype.CoinType) error {
			// The change goes to an imported account.
			seed := make([]byte, hdkeychain.RecommendedSeedLen)
			key, err := hdkeychain.NewMaster(seed, w.chainParams)
			if err != nil {
				return err
			}
			if err := w.ImportXpubAccount(ctx, "xpub", key.Neuter()); err != nil {
				return err
			}
			change, err := w.AccountNumber(ctx, "xpub")
			if err != nil {
				return err
			}
			addr, err := w.NewExternalAddress(ctx, 0)
			if err != nil {
				return err
			}
			_, err = w.SendOutputs(ctx, []*wire.TxOut{coinOutput(addr, ct, 100)}, 0, change, 1, -1)
			return err
		}},
		{"consolidate", func(ctx context.Context, w *Wallet, ct cointype.CoinType) error {
			for range 2 * w.gapLimit {
				if _, err := w.NewInternalAddress(ctx, 0, WithGapPolicyIgnore()); err != nil {
					return err
				}
			}
			return consolidateCoins(ctx, w, ct)
		}},
	}, func(t *testing.T, op coinOp, ct cointype.CoinType) {
		ctx := context.Background()
		w, teardown := addressLockWallet(ctx, t)
		defer teardown()
		if err := op.run(ctx, w, ct); err != nil {
			t.Fatal(err)
		}
		txs := unminedSet(ctx, t, w)
		if len(txs) != 1 {
			t.Fatalf("%d unmined transactions, want 1", len(txs))
		}
		err := walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
			credits, err := w.txStore.UnspentOutputs(dbtx, ct)
			if err != nil {
				return err
			}
			for hash, tx := range txs {
				var credited int
				for _, c := range credits {
					if c.Hash == hash {
						credited++
					}
				}
				if credited != len(tx.TxOut) {
					t.Errorf("%d of %d outputs credited", credited, len(tx.TxOut))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

// TestPurchaseVotingAccountRecorded is TestPurchaseAddressesRecorded for a
// voting account other than the default account.
func TestPurchaseVotingAccountRecorded(t *testing.T) {
	ctx := context.Background()
	p := newPurchaseFixture(ctx, t)
	p.pastSVH(ctx, t)
	p.fund(ctx, t, true, 1e8)
	voting := lockedVotingAccount(ctx, t, p.w)
	_, err := p.w.PurchaseTickets(ctx, mockNetwork{}, &PurchaseTicketsRequest{
		Count: 1, MinConf: 1, VotingAccount: voting,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = walletdb.View(ctx, p.w.db, func(dbtx walletdb.ReadTx) error {
		props, err := p.w.manager.AccountProperties(dbtx.ReadBucket(waddrmgrNamespaceKey), voting)
		if err != nil {
			return err
		}
		ext, internal := props.LastReturnedExternalIndex, props.LastReturnedInternalIndex
		if ext != 0 || internal != 0 {
			t.Errorf("last returned children %d and %d, want 0 and 0", ext, internal)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// failPutDB fails the writes made by UpdateDB for which fail returns true.
type failPutDB struct {
	walletdb.DB
	fail func() bool
}

type failPutTx struct {
	walletdb.ReadWriteTx
	fail func() bool
}

type failPutBucket struct {
	walletdb.ReadWriteBucket
	fail func() bool
}

func (db failPutDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	tx, err := db.DB.BeginReadWriteTx()
	if err != nil {
		return nil, err
	}
	return failPutTx{tx, db.fail}, nil
}

func (tx failPutTx) ReadWriteBucket(key []byte) walletdb.ReadWriteBucket {
	b := tx.ReadWriteTx.ReadWriteBucket(key)
	if inCallers(".accountBranchChildUpdates.UpdateDB") {
		return failPutBucket{b, tx.fail}
	}
	return b
}

func (b failPutBucket) NestedReadWriteBucket(key []byte) walletdb.ReadWriteBucket {
	return failPutBucket{b.ReadWriteBucket.NestedReadWriteBucket(key), b.fail}
}

func (b failPutBucket) Put(key, value []byte) error {
	if b.fail() {
		return errAddressWrite
	}
	return b.ReadWriteBucket.Put(key, value)
}

// TestAddressWriteError ensures that an operation whose returned address cannot
// be recorded fails, and that a transaction paying to it is not recorded.
func TestAddressWriteError(t *testing.T) {
	markFails := func() bool { return inCallers(".(*Manager).MarkReturnedChildIndex") }
	forEachCoin(t, []coinOp{
		{"send", sendCoins},
		{"author", authorCoins},
		{"consolidate", consolidateCoins},
		{"multisig", multisigCoins},
	}, func(t *testing.T, op coinOp, ct cointype.CoinType) {
		ctx := context.Background()
		w, teardown := addressLockWallet(ctx, t)
		defer teardown()
		w.db = failPutDB{w.db, markFails}
		if err := op.run(ctx, w, ct); !errors.Is(err, errAddressWrite) {
			t.Errorf("%s: %v, want %v", op.name, err, errAddressWrite)
		}
		if n := len(unminedSet(ctx, t, w)); n != 0 {
			t.Errorf("%d transactions recorded", n)
		}
	})

	t.Run("mixed outputs", func(t *testing.T) {
		ctx := context.Background()
		w, teardown := addressLockWallet(ctx, t)
		defer teardown()
		w.db = failPutDB{w.db, markFails}
		if err := mixedOutputs(ctx, w, cointype.CoinTypeVAR); !errors.Is(err, errAddressWrite) {
			t.Errorf("mixed outputs: %v, want %v", err, errAddressWrite)
		}
	})

	t.Run("address row", func(t *testing.T) {
		ctx := context.Background()
		w, teardown := addressLockWallet(ctx, t)
		defer teardown()
		w.db = failPutDB{w.db, func() bool { return inCallers(".(*Manager).SyncAccountToAddrIndex") }}
		// The database holds the rows of the first addresses already.
		var err error
		for i := uint32(0); i < 3*w.gapLimit && err == nil; i++ {
			_, err = w.NewInternalAddress(ctx, 0, WithGapPolicyIgnore())
		}
		if !errors.Is(err, errAddressWrite) {
			t.Errorf("NewInternalAddress: %v, want %v", err, errAddressWrite)
		}
	})

	t.Run("signing address", func(t *testing.T) {
		ctx := context.Background()
		p := newPurchaseFixture(ctx, t)
		p.pastSVH(ctx, t)
		p.fund(ctx, t, true, 1e8)
		p.w.db = failPutDB{p.w.db, func() bool { return inCallers(".(*Wallet).signingAddressAtIdx") }}
		_, err := p.w.PurchaseTickets(ctx, mockNetwork{}, &PurchaseTicketsRequest{Count: 1, MinConf: 1})
		if !errors.Is(err, errAddressWrite) {
			t.Errorf("PurchaseTickets: %v, want %v", err, errAddressWrite)
		}
	})
}

// TestMixedOutputsOneTransaction ensures that the addresses of all mixed
// outputs are recorded in a single transaction.
func TestMixedOutputsOneTransaction(t *testing.T) {
	ctx := context.Background()
	w, teardown := addressLockWallet(ctx, t)
	defer teardown()
	var commits int
	w.db = &lockOrderDB{DB: w.db, t: t, w: w, committed: func() { commits++ }}
	if err := mixedOutputs(ctx, w, cointype.CoinTypeVAR); err != nil {
		t.Fatal(err)
	}
	if commits != 1 {
		t.Errorf("%d transactions committed, want 1", commits)
	}
}

// authoredDB calls authored when the read transaction which a mixed split is
// authored in ends, if the split took a change address in it.
type authoredDB struct {
	walletdb.DB
	changeTaken bool
	authored    func()
}

type authoredReadTx struct {
	walletdb.ReadTx
	db *authoredDB
}

func (db *authoredDB) BeginReadTx() (walletdb.ReadTx, error) {
	tx, err := db.DB.BeginReadTx()
	if err != nil || !inCallers(".(*Wallet).mixedSplit") {
		return tx, err
	}
	return authoredReadTx{tx, db}, nil
}

func (tx authoredReadTx) ReadBucket(key []byte) walletdb.ReadBucket {
	if inCallers(".(*p2PKHChangeSource).Script") {
		tx.db.changeTaken = true
	}
	return tx.ReadTx.ReadBucket(key)
}

func (tx authoredReadTx) Rollback() error {
	err := tx.ReadTx.Rollback()
	if tx.db.changeTaken {
		tx.db.authored()
	}
	return err
}

// TestCancelledMixedSplitRecordsNoAddress ensures that a ticket purchase whose
// split is not mixed records no change address: neither inside of the read
// transaction the split is authored in, nor after the mix fails.
func TestCancelledMixedSplitRecordsNoAddress(t *testing.T) {
	// The timeout only ends a mix whose split took no change address.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p := newPurchaseFixture(ctx, t)
	p.pastSVH(ctx, t)
	p.fund(ctx, t, true, 1e8)
	db := &authoredDB{DB: p.w.db, authored: cancel}
	p.w.db = db
	extBefore, intBefore := returnedChildren(context.Background(), t, p.w)
	_, err := p.w.PurchaseTickets(ctx, mockNetwork{}, &PurchaseTicketsRequest{
		Count: 1, MinConf: 1, Mixing: true, MixedAccountBranch: udb.InternalBranch,
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("PurchaseTickets: %v, want %v", err, context.Canceled)
	}
	if !db.changeTaken {
		t.Error("the split took no change address")
	}
	ext, internal := returnedChildren(context.Background(), t, p.w)
	if ext != extBefore || internal != intBefore {
		t.Errorf("last returned children %d and %d, want %d and %d", ext, internal, extBefore, intBefore)
	}
}

// TestMixedSplitDuringGrowingCommit ensures that a mixed ticket split does not
// deadlock with a NewExternalAddress call whose commit grows the database.
func TestMixedSplitDuringGrowingCommit(t *testing.T) {
	ctx := context.Background()
	w, teardown := addressLockWallet(ctx, t)
	done := [2]chan error{make(chan error, 1), make(chan error, 1)}
	mixCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The mix is cancelled once the split is authored.
	w.db = &authoredDB{authored: cancel, DB: &growingCommitDB{
		DB: w.db, committing: make(chan struct{}), start: func() {
			go func() {
				_, err := w.NewExternalAddress(ctx, 0)
				done[1] <- err
			}()
		}}}
	go func() {
		_, _, err := w.mixedSplit(mixCtx, &PurchaseTicketsRequest{
			Count: 1, MinConf: 1, Mixing: true, MixedAccountBranch: udb.InternalBranch,
		}, 1e8)
		if errors.Is(err, context.Canceled) {
			err = nil
		}
		done[0] <- err
	}()
	waitBoth(t, teardown, [2]string{"mixed split", "NewExternalAddress"}, done)
}

// TestVotingAccountGetsNoChange ensures that sends, mixed splits, consolidation
// and multisig sends take no change address of an imported voting account, and
// that a requested address is none of its addresses either.
func TestVotingAccountGetsNoChange(t *testing.T) {
	// The timeout only ends a mix whose split took a change address.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	w, teardown := addressLockWallet(ctx, t)
	defer teardown()
	seed := make([]byte, hdkeychain.RecommendedSeedLen)
	seed[0] = 1
	xpriv, err := hdkeychain.NewMaster(seed, w.chainParams)
	if err != nil {
		t.Fatal(err)
	}
	voting, err := w.ImportVotingAccount(ctx, xpriv, []byte("voting"), "voting")
	if err != nil {
		t.Fatal(err)
	}
	// Consolidation and multisig sends take change for the account they spend
	// from, so it needs two outputs of each coin.
	fund := wire.NewMsgTx()
	fund.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{7}}, 0, nil))
	for i := range cointype.CoinType(4) {
		addr, err := w.nextAddress(ctx, "", nil, nil, "", voting, udb.ExternalBranch)
		if err != nil {
			t.Fatal(err)
		}
		fund.AddTxOut(coinOutput(addr, i%2, 1000))
	}
	attachBlock(ctx, t, w, fund)
	attachBlock(ctx, t, w)
	addr, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(make([]byte, 20), w.chainParams)
	if err != nil {
		t.Fatal(err)
	}
	send := func(ct cointype.CoinType) error {
		_, err := w.SendOutputs(ctx, []*wire.TxOut{coinOutput(addr, ct, 100)}, 0, voting, 1, -1)
		return err
	}
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"send/VAR", func() error { return send(cointype.CoinTypeVAR) }},
		{"send/SKA1", func() error { return send(1) }},
		{"treasury", func() error {
			_, err := w.SendOutputsToTreasury(ctx, []*wire.TxOut{{
				Value:    100e8,
				PkScript: []byte{txscript.OP_TADD},
			}}, 0, voting, 1)
			return err
		}},
		{"mixed split", func() error {
			_, _, err := w.mixedSplit(ctx, &PurchaseTicketsRequest{
				Count: 1, MinConf: 1, Mixing: true, ChangeAccount: voting,
			}, 1e8)
			return err
		}},
		{"consolidate/VAR", func() error { return consolidateFrom(ctx, w, cointype.CoinTypeVAR, voting) }},
		{"consolidate/SKA1", func() error { return consolidateFrom(ctx, w, 1, voting) }},
		{"multisig/VAR", func() error { return multisigFrom(ctx, w, cointype.CoinTypeVAR, voting) }},
		{"multisig/SKA1", func() error { return multisigFrom(ctx, w, 1, voting) }},
		{"change address", func() error {
			_, err := w.NewChangeAddress(ctx, voting)
			return err
		}},
		{"internal address", func() error {
			_, err := w.NewInternalAddress(ctx, voting)
			return err
		}},
		{"external address", func() error {
			_, err := w.NewExternalAddress(ctx, voting)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			if !errors.Is(err, errors.Invalid) || !strings.Contains(err.Error(), "cannot use voting accounts") {
				t.Errorf("got error %v, want a refused voting account", err)
			}
		})
	}
}

// TestUnreadableChangeAccount ensures that no change address is taken of an
// account whose type cannot be read.
func TestUnreadableChangeAccount(t *testing.T) {
	// The timeout only ends a mix whose split took a change address.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	w, teardown := addressLockWallet(ctx, t)
	defer teardown()
	w.accountGapLimit = 1 // allow one account without history
	account, err := w.NextAccount(ctx, "change")
	if err != nil {
		t.Fatal(err)
	}
	err = walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
		accounts := dbtx.ReadWriteBucket(waddrmgrNamespaceKey).NestedReadWriteBucket([]byte("acct"))
		return accounts.Delete(binary.LittleEndian.AppendUint32(nil, account))
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(make([]byte, 20), w.chainParams)
	if err != nil {
		t.Fatal(err)
	}
	send := func(ct cointype.CoinType) error {
		_, err := w.SendOutputs(ctx, []*wire.TxOut{coinOutput(addr, ct, 100)}, 0, account, 1, -1)
		return err
	}
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"send/VAR", func() error { return send(cointype.CoinTypeVAR) }},
		{"send/SKA1", func() error { return send(1) }},
		{"mixed split", func() error {
			_, _, err := w.mixedSplit(ctx, &PurchaseTicketsRequest{
				Count: 1, MinConf: 1, Mixing: true, ChangeAccount: account,
			}, 1e8)
			return err
		}},
		{"change address", func() error {
			_, err := w.NewChangeAddress(ctx, account)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, before, err := w.BIP0044BranchNextIndexes(ctx, account)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.run(); !errors.Is(err, errors.IO) {
				t.Errorf("got error %v, want an I/O error", err)
			}
			_, after, err := w.BIP0044BranchNextIndexes(ctx, account)
			if err != nil {
				t.Fatal(err)
			}
			if after != before {
				t.Errorf("next change child %d, want %d", after, before)
			}
		})
	}
}

// failReadDB opens no read transaction.
type failReadDB struct{ walletdb.DB }

func (failReadDB) BeginReadTx() (walletdb.ReadTx, error) {
	return nil, errors.E(errors.IO, "no read transaction")
}

// TestAddressRequestReadError ensures that the error of an address request
// names the request when the account cannot be checked.
func TestAddressRequestReadError(t *testing.T) {
	ctx := context.Background()
	w, teardown := addressLockWallet(ctx, t)
	defer teardown()
	w.db = failReadDB{w.db}
	_, err := w.NewExternalAddress(ctx, 0)
	var e *errors.Error
	if !errors.As(err, &e) || e.Op != "wallet.NewExternalAddress" || !errors.Is(err, errors.IO) {
		t.Errorf("got error %v, want an I/O error of wallet.NewExternalAddress", err)
	}
}

// failCommitDB rolls back every write transaction in place of its commit.
type failCommitDB struct{ walletdb.DB }

type failCommitTx struct{ walletdb.ReadWriteTx }

func (db failCommitDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	tx, err := db.DB.BeginReadWriteTx()
	if err != nil {
		return nil, err
	}
	return failCommitTx{tx}, nil
}

func (tx failCommitTx) Commit() error {
	if err := tx.ReadWriteTx.Rollback(); err != nil {
		return err
	}
	return errAddressWrite
}

// TestFailedCommitSkipsAddress ensures that an address whose commit failed is
// not returned, neither by the failed request nor by the next one, which
// returns the address after it.
func TestFailedCommitSkipsAddress(t *testing.T) {
	ctx := context.Background()
	w, teardown := addressLockWallet(ctx, t)
	defer teardown()
	next := func() uint32 {
		addr, err := w.NewExternalAddress(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _, child := addr.(BIP0044Address).Path()
		return child
	}
	first := next()
	db := w.db
	w.db = failCommitDB{db}
	if addr, err := w.NewExternalAddress(ctx, 0); !errors.Is(err, errAddressWrite) || addr != nil {
		t.Errorf("failed commit: address %v, error %v, want none and %v", addr, err, errAddressWrite)
	}
	w.db = db
	if got := next(); got != first+2 {
		t.Errorf("child %d follows child %d and a failed commit, want %d", got, first, first+2)
	}
}
