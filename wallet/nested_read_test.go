// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/monetarium/monetarium-node/blockchain/stake"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	mondtypes "github.com/monetarium/monetarium-node/rpc/jsonrpc/types"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// remapDB runs write when reader, a method of Wallet, opens its first read
// transaction, and lets reader go on only once the commit of write, made to
// grow the database, waits for that transaction to end.  Read transactions
// opened from then on wait for the commit.
type remapDB struct {
	walletdb.DB
	reader string
	write  func() error
	once   sync.Once
	wrote  chan error
}

type remapTx struct {
	walletdb.ReadWriteTx
}

func (db *remapDB) BeginReadTx() (walletdb.ReadTx, error) {
	tx, err := db.DB.BeginReadTx()
	if err == nil && viewCaller() == db.reader {
		db.once.Do(func() {
			go db.runWrite()
			for !remapWaits() {
				runtime.Gosched()
			}
		})
	}
	return tx, err
}

// viewCaller returns the name of the method which called walletdb.View.
func viewCaller() string {
	pcs := make([]uintptr, 16)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for {
		f, more := frames.Next()
		if !more {
			return ""
		}
		if strings.HasSuffix(f.Function, "/walletdb.View") {
			f, _ = frames.Next()
			return f.Function[strings.LastIndex(f.Function, ".")+1:]
		}
	}
}

func (db *remapDB) runWrite() { db.wrote <- db.write() }

// remapWaits returns whether the goroutine of runWrite waits, in bbolt's mmap,
// for the open read transactions.
func remapWaits() bool {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	for _, g := range strings.Split(string(buf), "\n\n") {
		state, _, _ := strings.Cut(g, "\n")
		if strings.Contains(state, "[sync.RWMutex.Lock") &&
			strings.Contains(g, "bbolt.(*DB).mmap(") &&
			strings.Contains(g, "(*remapDB).runWrite(") {
			return true
		}
	}
	return false
}

func (db *remapDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	tx, err := db.DB.BeginReadWriteTx()
	if err == nil && inCallers(".(*remapDB).runWrite") {
		return remapTx{tx}, nil
	}
	return tx, err
}

func (tx remapTx) Commit() error {
	b, err := tx.CreateTopLevelBucket([]byte("grow"))
	if err != nil {
		return err
	}
	// Larger than the memory map of the test database.
	if err := b.Put([]byte("grow"), make([]byte, 16<<20)); err != nil {
		return err
	}
	return tx.ReadWriteTx.Commit()
}

// runDuringRemap runs op, and write as remapDB describes, and fails the test
// when one of them does not return.  It then closes the wallet's database,
// which a deadlock makes impossible.
func runDuringRemap(t *testing.T, w *Wallet, teardown func(), reader string, op, write func() error) {
	t.Helper()
	db := &remapDB{DB: w.db, reader: reader, write: write, wrote: make(chan error, 1)}
	w.db = db
	returned := make(chan error, 1)
	go func() { returned <- op() }()
	timeout := time.After(20 * time.Second)
	for _, call := range []struct {
		name string
		done chan error
	}{{"operation", returned}, {"concurrent write", db.wrote}} {
		select {
		case err := <-call.done:
			if err != nil {
				t.Errorf("%s: %v", call.name, err)
			}
		case <-timeout:
			t.Fatalf("%s did not return: deadlock", call.name)
		}
	}
	teardown()
}

// ticketFixture returns an unlocked wallet.  Its database is closed by
// teardown only, not when the test ends, as a deadlocked one cannot be closed.
// height is the height of its chain of empty blocks.
func ticketFixture(ctx context.Context, t *testing.T, voting bool, height int) (f *vspPaymentFixture, teardown func()) {
	t.Helper()
	f = &vspPaymentFixture{cfg: basicWalletConfig}
	f.cfg.VotingEnabled = voting
	f.w, teardown = testWallet(ctx, t, &f.cfg, nil)
	if err := f.w.Unlock(ctx, testPrivPass, nil); err != nil {
		t.Fatal(err)
	}
	f.tip = f.cfg.Params.GenesisBlock.Header
	if height > 0 {
		f.mineEmpty(ctx, t, height)
	}
	return f, teardown
}

// walletTicket returns a ticket which spends a mined output of the wallet and
// is voted by it.
func walletTicket(ctx context.Context, t *testing.T, f *vspPaymentFixture) *wire.MsgTx {
	t.Helper()
	const price = 1e8
	parent := f.fund(ctx, t, true, price)
	addr, err := f.w.NewExternalAddress(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	stakeAddr := addr.(stdaddr.StakeAddress)
	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: parent.TxHash()}, price, nil))
	ver, script := stakeAddr.VotingRightsScript()
	tx.AddTxOut(&wire.TxOut{Value: price, Version: ver, PkScript: script})
	ver, script = stakeAddr.RewardCommitmentScript(price, 0, 0)
	tx.AddTxOut(&wire.TxOut{Version: ver, PkScript: script})
	ver, script = stakeAddr.StakeChangeScript()
	tx.AddTxOut(&wire.TxOut{Version: ver, PkScript: script})
	return tx
}

// scanHeight is past the tip heights from which the scan for unspent and
// unexpired tickets starts at the genesis block.
const scanHeight = 400

// TestTicketScanDuringGrowingCommit ensures that the scans for the tickets a
// VSP does and does not process yet do not deadlock with a commit which grows
// the database, and that each returns its tickets in the order of their blocks.
func TestTicketScanDuringGrowingCommit(t *testing.T) {
	for _, tc := range []struct {
		name string
		scan func(*Wallet, context.Context) ([]*VSPTicket, error)
		want []int
	}{
		{"unprocessed", (*Wallet).UnprocessedTickets, []int{0, 3}},
		{"processed", (*Wallet).ProcessedTickets, []int{1, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f, teardown := ticketFixture(ctx, t, false, scanHeight)
			w := f.w
			var tickets []*wire.MsgTx
			var hashes []chainhash.Hash
			for i, status := range []udb.FeeStatus{
				1: udb.VSPFeeProcessPaid,
				2: udb.VSPFeeProcessConfirmed,
				4: udb.VSPFeeProcessPaid,
			} {
				ticket := walletTicket(ctx, t, f)
				hash := ticket.TxHash()
				tickets = append(tickets, ticket)
				hashes = append(hashes, hash)
				if i == 0 || i == 3 {
					continue // no VSP
				}
				err := walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
					return udb.SetVSPTicket(dbtx, &hash, &udb.VSPTicket{
						FeeHash:     chainhash.Hash{1},
						FeeTxStatus: uint32(status),
						Host:        "https://vsp.example",
						PubKey:      []byte{1},
					})
				})
				if err != nil {
					t.Fatal(err)
				}
			}

			f.mine(ctx, t, tickets[:3]...)
			f.mine(ctx, t, tickets[3:]...)

			var got, want []chainhash.Hash
			for _, i := range tc.want {
				want = append(want, hashes[i])
			}
			runDuringRemap(t, w, teardown, "GetTickets", func() error {
				tickets, err := tc.scan(w, ctx)
				for _, ticket := range tickets {
					got = append(got, *ticket.Hash())
				}
				return err
			}, func() error {
				_, err := w.NewExternalAddress(ctx, 0)
				return err
			})
			if !slices.Equal(got, want) {
				t.Errorf("tickets %v, want %v", got, want)
			}
		})
	}
}

// TestForUnspentUnexpiredTicketsErrors ensures that a ticket the function
// fails for does not keep it from the others, that a failed scan does not keep
// it from the tickets found before, that all errors are returned, and that no
// more tickets are tried once the context is done.
func TestForUnspentUnexpiredTicketsErrors(t *testing.T) {
	ctx := context.Background()
	f, teardown := ticketFixture(ctx, t, false, scanHeight)
	defer teardown()
	w := f.w

	var want []chainhash.Hash
	for range 3 {
		ticket := walletTicket(ctx, t, f)
		f.mine(ctx, t, ticket)
		want = append(want, ticket.TxHash())
	}
	lastBlock := f.tip.BlockHash()
	f.mine(ctx, t)

	errTicket := []error{errors.New("first"), errors.New("second"), errors.New("third")}
	// run cancels the context in call number cancelAt, if not 0.
	run := func(cancelAt int) (called []chainhash.Hash, err error) {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		err = w.ForUnspentUnexpiredTickets(ctx, func(hash *chainhash.Hash) error {
			called = append(called, *hash)
			if len(called) == cancelAt {
				cancel()
			}
			return errTicket[len(called)-1]
		})
		return called, err
	}
	check := func(name string, cancelAt, wantCalls int, wantErrs ...error) {
		t.Helper()
		called, err := run(cancelAt)
		if !slices.Equal(called, want[:wantCalls]) {
			t.Errorf("%s: called for %v, want %v", name, called, want[:wantCalls])
		}
		for _, wantErr := range append(wantErrs, errTicket[:wantCalls]...) {
			if !errors.Is(err, wantErr) {
				t.Errorf("%s: error %v, want it to include %v", name, err, wantErr)
			}
		}
	}

	check("whole scan", 0, 3)
	check("cancelled", 1, 1, context.Canceled)

	// The header of the last ticket's block cannot be read.
	err := walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
		ns := dbtx.ReadWriteBucket(wtxmgrNamespaceKey)
		return ns.NestedReadWriteBucket([]byte("h")).Delete(lastBlock[:])
	})
	if err != nil {
		t.Fatal(err)
	}
	check("failed scan", 0, 2, errors.NotExist)
	check("failed scan, cancelled", 1, 1, errors.NotExist)
}

// TestForUnspentUnexpiredTicketsStartHeight ensures that a ticket below the tip
// is found, once, from its block until it leaves the scan's window, also while
// the chain is shorter than that window.
func TestForUnspentUnexpiredTicketsStartHeight(t *testing.T) {
	ctx := context.Background()
	f, teardown := ticketFixture(ctx, t, false, 0)
	defer teardown()

	ticket := walletTicket(ctx, t, f)
	f.mine(ctx, t, ticket)
	if f.tip.Height != 2 {
		t.Fatalf("ticket mined at height %d, want 2", f.tip.Height)
	}
	found := []chainhash.Hash{ticket.TxHash()}

	// The scan starts window blocks below the tip.
	params := f.cfg.Params
	window := int(params.TicketExpiry) + int(params.TicketMaturity) - 8
	for _, tc := range []struct {
		tip  int
		want []chainhash.Hash
	}{
		{2, found}, // the ticket is in the tip block
		{3, found},
		{window - 1, found},
		{window, found}, // starts at the genesis block
		{window + 1, found},
		{window + 2, found}, // starts at the ticket's block
		{window + 3, nil},
	} {
		if n := tc.tip - int(f.tip.Height); n > 0 {
			f.mineEmpty(ctx, t, n)
		}
		var got []chainhash.Hash
		err := f.w.ForUnspentUnexpiredTickets(ctx, func(hash *chainhash.Hash) error {
			got = append(got, *hash)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("tip %d: got tickets %v, want %v", tc.tip, got, tc.want)
		}
	}
}

// TestForUnspentUnexpiredTicketsVoted ensures that a ticket below the tip of a
// chain shorter than the scan's window is not returned once it has voted.
func TestForUnspentUnexpiredTicketsVoted(t *testing.T) {
	ctx := context.Background()
	f, teardown := ticketFixture(ctx, t, false, 0)
	defer teardown()

	ticket := walletTicket(ctx, t, f)
	f.mine(ctx, t, ticket)
	f.mineEmpty(ctx, t, 1)
	ticketHash, tipHash := ticket.TxHash(), f.tip.BlockHash()

	check := func(name string, want ...chainhash.Hash) {
		t.Helper()
		var got []chainhash.Hash
		err := f.w.ForUnspentUnexpiredTickets(ctx, func(hash *chainhash.Hash) error {
			got = append(got, *hash)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got tickets %v, want %v", name, got, want)
		}
	}
	check("before the vote", ticketHash)

	vote, err := createUnsignedVote(&ticketHash, ticket, int32(f.tip.Height), &tipHash,
		stake.VoteBits{Bits: 1}, f.w.subsidyCache, f.cfg.Params, true, true, make([]byte, 20))
	if err != nil {
		t.Fatal(err)
	}
	f.mine(ctx, t, vote)
	check("after the vote")
}

// votingNetwork reports no agendas and records the votes it is given.
type votingNetwork struct{ publishNetwork }

func (votingNetwork) Deployments(context.Context) (map[string]mondtypes.AgendaInfo, error) {
	return nil, nil
}

// TestVoteTreasuryPolicies ensures that each vote carries the treasury votes
// set for its own ticket, and that voting does not deadlock with a policy
// change whose commit grows the database.  A change which commits after voting
// started does not alter the votes.
func TestVoteTreasuryPolicies(t *testing.T) {
	const (
		inWindow = 242 // the window of this expiry is 96 to 240
		notYet   = 482 // 336 to 480
		yes, no  = stake.TreasuryVoteYes, stake.TreasuryVoteNo
	)
	for _, tc := range []struct {
		name         string
		policyChange string
		height       int32
	}{
		{"no policy change", "", 200},
		{"no tspend in its window", "", 300},
		{"tspend policy change", "tspend", 200},
		{"treasury key policy change", "treasury key", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			f, teardown := ticketFixture(ctx, t, true, 0)
			w := f.w
			var votes []*wire.MsgTx
			w.SetNetworkBackend(votingNetwork{publishNetwork{publish: func(tx *wire.MsgTx) {
				votes = append(votes, tx)
			}}})

			tickets := []*wire.MsgTx{walletTicket(ctx, t, f), walletTicket(ctx, t, f)}
			f.mine(ctx, t, tickets...)
			hashes := []chainhash.Hash{tickets[0].TxHash(), tickets[1].TxHash()}

			addTSpend := func(expiry uint32, key byte) chainhash.Hash {
				t.Helper()
				tx := wire.NewMsgTx()
				tx.Version = wire.TxVersionTreasury
				tx.Expiry = expiry
				tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: wire.MaxPrevOutIndex}, 0,
					bytes.Repeat([]byte{key}, 100)))
				tx.AddTxOut(wire.NewTxOut(int64(key), nil)) // makes the hash distinct
				if err := w.AddTSpend(*tx); err != nil {
					t.Fatal(err)
				}
				return tx.TxHash()
			}
			pikey := func(key byte) []byte { return bytes.Repeat([]byte{key}, 33) }
			byHash := addTSpend(inWindow, 1)
			byKey := addTSpend(inWindow, 2)
			addTSpend(inWindow, 3) // no policy
			later := addTSpend(notYet, 4)
			setTSpend := func(tspend *chainhash.Hash, policy stake.TreasuryVoteT, ticket *chainhash.Hash) {
				t.Helper()
				if err := w.SetTSpendPolicy(ctx, tspend, policy, ticket); err != nil {
					t.Fatal(err)
				}
			}
			setTSpend(&byHash, yes, nil)
			setTSpend(&byHash, no, &hashes[1])
			setTSpend(&later, yes, nil)
			if err := w.SetTreasuryKeyPolicy(ctx, pikey(2), no, nil); err != nil {
				t.Fatal(err)
			}
			want := map[chainhash.Hash]map[chainhash.Hash]stake.TreasuryVoteT{
				hashes[0]: {byHash: yes, byKey: no},
				hashes[1]: {byHash: no, byKey: no},
			}
			if tc.height > inWindow {
				want = map[chainhash.Hash]map[chainhash.Hash]stake.TreasuryVoteT{
					hashes[0]: {}, hashes[1]: {},
				}
			}

			// The first winning ticket is not the wallet's.
			winners := []*chainhash.Hash{{1}, &hashes[0], &hashes[1]}
			vote := func() error {
				return w.VoteOnOwnedTickets(ctx, winners, &chainhash.Hash{2}, tc.height)
			}
			switch tc.policyChange {
			case "":
				if err := vote(); err != nil {
					t.Error(err)
				}
				teardown()
			case "tspend":
				runDuringRemap(t, w, teardown, "VoteOnOwnedTickets", vote, func() error {
					return w.SetTSpendPolicy(ctx, &byHash, no, nil)
				})
			case "treasury key":
				runDuringRemap(t, w, teardown, "VoteOnOwnedTickets", vote, func() error {
					return w.SetTreasuryKeyPolicy(ctx, pikey(2), yes, nil)
				})
			}

			got := make(map[chainhash.Hash]map[chainhash.Hash]stake.TreasuryVoteT)
			for _, tx := range votes {
				ticket := tx.TxIn[1].PreviousOutPoint.Hash
				tspends, err := stake.CheckSSGenVotes(tx)
				if err != nil {
					t.Fatalf("vote of ticket %v: %v", ticket, err)
				}
				got[ticket] = make(map[chainhash.Hash]stake.TreasuryVoteT)
				for _, v := range tspends {
					got[ticket][v.Hash] = v.Vote
				}
			}
			if !maps.EqualFunc(got, want, maps.Equal) {
				t.Errorf("treasury votes %v, want %v", got, want)
			}
		})
	}
}
