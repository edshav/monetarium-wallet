// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/decred/vspd/types/v3"
	"github.com/monetarium/monetarium-node/blockchain/stake"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/dcrutil"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// retryVSP is a VSP that keeps the state of one ticket and checks requests in
// the order the VSP server does.
type retryVSP struct {
	mu       sync.Mutex
	known    bool            // the VSP knows the ticket
	addr     stdaddr.Address // its fee address
	nextAddr stdaddr.Address // given to the ticket when the VSP does not know it
	quote    dcrutil.Amount
	next     dcrutil.Amount // the quote once the current one expires
	expired  bool
	status   string
	feeHash  chainhash.Hash
	refuse   types.ErrorCode   // payfee's answer to the next good fee tx, if not 0
	onPayFee func(*wire.MsgTx) // runs first, if set
	onQuote  func()            // runs first, if set
	payFee   func() (int, any) // payfee's answer to any fee tx, if set
	closed   bool              // feeaddress fails

	requests []string
	sent     []*wire.MsgTx // by payfee
}

func (v *retryVSP) reply(path string, body []byte) (int, any) {
	v.mu.Lock()
	defer v.mu.Unlock()
	path = path[len("/api/v3/"):]
	v.requests = append(v.requests, path)
	holds := func() bool {
		return v.status == "received" || v.status == "broadcast" || v.status == "confirmed"
	}
	switch path {
	case "ticketstatus":
		if !v.known {
			return apiError(types.ErrUnknownTicket)
		}
		return http.StatusOK, types.TicketStatusResponse{
			FeeTxStatus: v.status, FeeTxHash: v.feeHash.String(), Request: body}
	case "feeaddress":
		if v.onQuote != nil {
			v.onQuote()
		}
		switch {
		case v.closed:
			return apiError(types.ErrVspClosed)
		case v.known && holds():
			return apiError(types.ErrFeeAlreadyReceived)
		case !v.known:
			v.known, v.addr, v.status, v.expired = true, v.nextAddr, "none", true
		}
		if v.expired {
			v.quote, v.expired = v.next, false
		}
		return http.StatusOK, types.FeeAddressResponse{
			Timestamp: time.Now().Unix(), FeeAddress: v.addr.String(), FeeAmount: int64(v.quote),
			Expiration: time.Now().Add(time.Hour).Unix(), Request: body}
	case "payfee":
		var req types.PayFeeRequest
		tx := new(wire.MsgTx)
		if json.Unmarshal(body, &req) != nil {
			return apiError(types.ErrBadRequest)
		}
		raw, err := hex.DecodeString(req.FeeTx)
		if err != nil || tx.FromBytes(raw) != nil {
			return apiError(types.ErrInvalidFeeTx)
		}
		v.sent = append(v.sent, tx)
		if v.onPayFee != nil {
			v.onPayFee(tx)
		}
		if v.payFee != nil {
			return v.payFee()
		}
		var paid dcrutil.Amount
		if v.known {
			paid = paidTo(tx, v.addr)
		}
		switch {
		case !v.known:
			return apiError(types.ErrUnknownTicket)
		case holds():
			return apiError(types.ErrFeeAlreadyReceived)
		case v.expired:
			return apiError(types.ErrFeeExpired)
		case paid < 0:
			return apiError(types.ErrInvalidFeeTx)
		case paid < v.quote:
			return apiError(types.ErrFeeTooSmall)
		case v.refuse != 0:
			code := v.refuse
			v.refuse, v.status, v.feeHash = 0, "error", tx.TxHash()
			return apiError(code)
		}
		v.status, v.feeHash = "received", tx.TxHash()
		return http.StatusOK, types.PayFeeResponse{Timestamp: time.Now().Unix(), Request: body}
	}
	return apiError(types.ErrInternalError)
}

// set changes the VSP's state and forgets the requests so far.
func (v *retryVSP) set(f func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	f()
	v.requests, v.sent = nil, nil
}

type syncedNetwork struct{ mockNetwork }

func (syncedNetwork) Synced(context.Context) (bool, int32) { return true, 0 }

// retryFixture is a mined ticket whose fee tx old, spending a 2e7 output, was
// made for a quote of 1e7 and recorded as paid.  The wallet has two more
// outputs.
type retryFixture struct {
	*vspPaymentFixture
	c         *VSPClient
	vsp       *retryVSP
	ticket    *VSPTicket
	old       *wire.MsgTx
	firstAddr stdaddr.Address // the fee address old pays
}

func newRetryFixture(ctx context.Context, t *testing.T) *retryFixture {
	t.Helper()
	f := newUnminedRetryFixture(ctx, t)
	f.mine(ctx, t, f.ticket.rawTx)
	return f
}

// newUnminedRetryFixture is newRetryFixture before the ticket is mined.
func newUnminedRetryFixture(ctx context.Context, t *testing.T) *retryFixture {
	t.Helper()
	v := &retryVSP{known: true, status: "none", quote: 1e7, next: 1e7}
	c := testVSPClient(ctx, t, v.reply)
	w := c.wallet
	// Or a timer may fire during a slow test: simnet has a block per second.
	params := *w.chainParams
	params.TargetTimePerBlock = time.Hour
	w.chainParams = &params
	w.SetNetworkBackend(syncedNetwork{})
	f := &retryFixture{c: c, vsp: v, vspPaymentFixture: &vspPaymentFixture{w: w,
		cfg: basicWalletConfig, tip: basicWalletConfig.Params.GenesisBlock.Header, sbits: 1e8}}
	in := f.fund(ctx, t, true, 2e7)
	f.fund(ctx, t, true, 3e7, 4e7)
	parent := f.fund(ctx, t, true, 1e8)
	f.ticket = testVSPTicketSpending(ctx, t, c, wire.OutPoint{Hash: parent.TxHash()})
	v.addr, v.nextAddr = testFeeAddr(t, w, 1), testFeeAddr(t, w, 2)
	f.firstAddr = v.addr
	f.old = wire.NewMsgTx()
	f.old.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: in.TxHash()}, 2e7, nil))
	if err := w.CreateVspPayment(ctx, f.old, 1e7, v.addr, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := f.ticket.UpdateFeePaid(ctx, f.old.TxHash(), c.URL, c.PubKey); err != nil {
		t.Fatal(err)
	}
	return f
}

// testFeeAddr returns an address the wallet does not own.
func testFeeAddr(t *testing.T, w *Wallet, id byte) stdaddr.Address {
	t.Helper()
	addr, err := stdaddr.NewAddressPubKeyHashEcdsaSecp256k1V0(
		append(make([]byte, 19), id), w.chainParams)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

// job returns the ticket's job as a restart makes it from the record, with its
// timer stopped.
func (f *retryFixture) job(ctx context.Context) *vspFeePayment {
	fp := f.c.feePayment(ctx, f.ticket, true)
	fp.stop()
	return fp
}

// setRecord makes the ticket's record name no fee tx.
func (f *retryFixture) setRecord(ctx context.Context, status udb.FeeStatus) error {
	return walletdb.Update(ctx, f.w.db, func(dbtx walletdb.ReadWriteTx) error {
		return udb.SetVSPTicket(dbtx, f.ticket.Hash(), &udb.VSPTicket{
			FeeTxStatus: uint32(status), Host: f.c.URL, PubKey: f.c.PubKey})
	})
}

// clearRecord makes the ticket's record errored with no fee tx.
func (f *retryFixture) clearRecord(ctx context.Context, t *testing.T) {
	t.Helper()
	if err := f.setRecord(ctx, udb.VSPFeeProcessErrored); err != nil {
		t.Fatal(err)
	}
}

// feeTxs returns the unmined wallet txs other than tickets.
func (f *retryFixture) feeTxs(ctx context.Context, t *testing.T) []*wire.MsgTx {
	t.Helper()
	var txs []*wire.MsgTx
	err := walletdb.View(ctx, f.w.db, func(dbtx walletdb.ReadTx) error {
		recs, err := f.w.txStore.UnminedTxs(dbtx)
		for _, rec := range recs {
			txs = append(txs, &rec.MsgTx)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return txs
}

// check fails unless the wallet holds only the fee tx want, the ticket's record
// names it with the given status, and so does the job.
func (f *retryFixture) check(ctx context.Context, t *testing.T, want chainhash.Hash, status udb.FeeStatus) {
	t.Helper()
	txs := f.feeTxs(ctx, t)
	if len(txs) != 1 || txs[0].TxHash() != want {
		t.Fatalf("wallet holds %d unmined txs, want only the fee tx %v", len(txs), want)
	}
	info, err := f.ticket.VSPTicketInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.FeeHash != want || udb.FeeStatus(info.FeeTxStatus) != status {
		t.Fatalf("recorded fee tx %v, status %v; want %v, %v", info.FeeHash, info.FeeTxStatus, want, status)
	}
}

// lastSent returns the fee tx the VSP was sent last.
func (f *retryFixture) lastSent(t *testing.T) *wire.MsgTx {
	t.Helper()
	if len(f.vsp.sent) == 0 {
		t.Fatal("the VSP was sent no fee tx")
	}
	return f.vsp.sent[len(f.vsp.sent)-1]
}

// checkReplaced fails unless tx spends every input of the fixture's fee tx and
// pays the VSP's quote.
func (f *retryFixture) checkReplaced(t *testing.T, tx *wire.MsgTx) {
	t.Helper()
	if tx.TxHash() == f.old.TxHash() {
		t.Fatal("the VSP was sent the old fee tx again")
	}
	spent := make(map[wire.OutPoint]bool)
	for _, in := range tx.TxIn {
		spent[in.PreviousOutPoint] = true
	}
	for _, in := range f.old.TxIn {
		if !spent[in.PreviousOutPoint] {
			t.Fatalf("new fee tx does not spend %v of the one it replaces", in.PreviousOutPoint)
		}
	}
	checkFeeTx(t, f.w, tx, f.vsp.quote, f.vsp.addr)
}

// TestVSPFailedFeePaidOnce checks a recorded fee that the VSP does not hold: it
// is paid in one attempt, by Process or by the job's timer, with the same fee
// tx if that still pays the quote, and otherwise with one that spends the same
// inputs and takes its place.
func TestVSPFailedFeePaidOnce(t *testing.T) {
	for _, tc := range []struct {
		name     string
		vsp      func(*retryVSP)
		replaced bool
	}{
		{name: "never sent", vsp: func(*retryVSP) {}},
		{name: "quote expired, same price", vsp: func(v *retryVSP) { v.expired = true }},
		{name: "quote expired, price fell", vsp: func(v *retryVSP) { v.expired, v.next = true, 5e6 }},
		{name: "quote expired, price rose", vsp: func(v *retryVSP) { v.expired, v.next = true, 12e6 }, replaced: true},
		// More than the old fee tx's input.
		{name: "price rose above the input", vsp: func(v *retryVSP) { v.expired, v.next = true, 25e6 }, replaced: true},
		{name: "quote renewed by another call, price rose", vsp: func(v *retryVSP) { v.quote = 12e6 }, replaced: true},
		{name: "ticket forgotten, same address", vsp: func(v *retryVSP) { v.known, v.nextAddr = false, v.addr }},
		{name: "ticket forgotten, new address", vsp: func(v *retryVSP) { v.known = false }, replaced: true},
		{name: "ticket forgotten, new address, no fee", vsp: func(v *retryVSP) { v.known, v.next = false, 0 }, replaced: true},
		{name: "error, accepted again", vsp: func(v *retryVSP) { v.status = "error" }},
		{name: "error, quote expired, price rose", vsp: func(v *retryVSP) {
			v.status, v.expired, v.next = "error", true, 12e6
		}, replaced: true},
		{name: "error, invalid", vsp: func(v *retryVSP) {
			v.status, v.refuse = "error", types.ErrInvalidFeeTx
		}},
		{name: "error, cannot broadcast", vsp: func(v *retryVSP) {
			v.status, v.refuse = "error", types.ErrCannotBroadcastFee
		}},
		{name: "error, unknown outputs", vsp: func(v *retryVSP) {
			v.status, v.refuse = "error", types.ErrCannotBroadcastFeeUnknownOutputs
		}},
	} {
		for _, timer := range []bool{false, true} {
			name := tc.name + ", Process"
			if timer {
				name = tc.name + ", timer"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				f := newRetryFixture(ctx, t)
				f.vsp.set(func() { tc.vsp(f.vsp) })
				removed := testRemovedTxs(t, f.w)

				if timer {
					fp := f.job(ctx)
					if err := fp.confirmPayment(); err != nil {
						t.Fatal(err)
					}
					if n := len(f.vsp.sent); n != 0 {
						t.Fatalf("the status check sent %d fee txs", n)
					}
					if err := testRunScheduled(t, fp); err != nil {
						t.Fatal(err)
					}
				} else if err := f.c.Process(ctx, f.ticket, nil); err != nil {
					t.Fatal(err)
				}

				paid := f.lastSent(t)
				if tc.replaced {
					f.checkReplaced(t, paid)
				} else if paid.TxHash() != f.old.TxHash() {
					t.Fatal("a second fee tx was made though the first one pays the quote")
				}
				f.check(ctx, t, paid.TxHash(), udb.VSPFeeProcessPaid)
				if f.vsp.status != "received" || f.vsp.feeHash != paid.TxHash() {
					t.Fatalf("VSP has status %q, fee tx %v", f.vsp.status, f.vsp.feeHash)
				}
				if got := removed()[f.old.TxHash()]; got != tc.replaced {
					t.Fatalf("removal of the old fee tx notified = %v, want %v", got, tc.replaced)
				}
				if !timerSet(testJob(f.c, f.ticket)) {
					t.Fatal("nothing scheduled to confirm the fee")
				}
			})
		}
	}
}

// TestVSPFeeTxOnNetworkNotReplaced checks that no second fee tx is made while
// the network may have the first one.  The fee tx is found by the record, or by
// the fee address when the record was cleared.
func TestVSPFeeTxOnNetworkNotReplaced(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mined   bool // or published
		cleared bool // the record names no fee tx
		vsp     func(*retryVSP)
	}{
		{name: "published, price rose", vsp: func(v *retryVSP) { v.expired, v.next = true, 12e6 }},
		{name: "mined, price rose", mined: true, vsp: func(v *retryVSP) { v.expired, v.next = true, 12e6 }},
		{name: "mined, record cleared, price rose", mined: true, cleared: true,
			vsp: func(v *retryVSP) { v.expired, v.next = true, 12e6 }},
		{name: "published, record cleared, price rose", cleared: true,
			vsp: func(v *retryVSP) { v.expired, v.next = true, 12e6 }},
		{name: "mined, ticket forgotten", mined: true, vsp: func(v *retryVSP) { v.known = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			f.vsp.set(func() { f.vsp.status = "error"; tc.vsp(f.vsp) })
			hash := f.old.TxHash()
			if tc.cleared {
				f.clearRecord(ctx, t)
			}
			if tc.mined {
				f.mine(ctx, t, f.old)
			} else if err := f.w.SetPublished(ctx, &hash, true); err != nil {
				t.Fatal(err)
			}

			for range 2 { // the second time with the job's own state
				if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) {
					t.Fatalf("Process: want errFeeTxSettled, got %v", err)
				}
			}
			for _, tx := range f.vsp.sent {
				if tx.TxHash() != hash {
					t.Fatal("a second fee tx was sent")
				}
			}
			for _, tx := range f.feeTxs(ctx, t) {
				if tx.TxHash() != hash {
					t.Fatal("a second fee tx was made")
				}
			}
			info, err := f.ticket.VSPTicketInfo(ctx)
			if err != nil || info.FeeHash != hash || info.FeeTxStatus != uint32(udb.VSPFeeProcessErrored) {
				t.Fatalf("record %+v, %v; want errored with %v", info, err, hash)
			}
			fp := testJob(f.c, f.ticket)
			if !timerSet(fp) {
				t.Fatal("no attempt scheduled")
			}

			// Once the VSP accepts the fee tx again, it is paid.
			f.vsp.set(func() { f.vsp.addr, f.vsp.quote, f.vsp.refuse = f.firstAddr, 1e7, 0 })
			if err := testRunScheduled(t, fp); err != nil {
				t.Fatal(err)
			}
			if f.vsp.status != "received" || f.vsp.feeHash != hash {
				t.Fatalf("VSP has status %q, fee tx %v", f.vsp.status, f.vsp.feeHash)
			}
		})
	}
}

// TestVSPFailedReplacementKeepsFeeTx checks that when the new fee tx cannot be
// made, or the write that puts it in place fails, the wallet and the record
// keep the old one.  A wallet locked at the time sends nothing.  The next
// attempt pays the fee, and a caller that lists unprocessed tickets still gets
// this one.
func TestVSPFailedReplacementKeepsFeeTx(t *testing.T) {
	for _, tc := range []struct {
		name       string
		closed     bool // the VSP gives no new quote
		noCoin     bool // the wallet cannot fund the new fee
		tooHigh    bool // the new quote is above the cap
		failWrites bool
		locked     bool
		status     udb.FeeStatus
	}{
		{name: "no new quote", closed: true, status: udb.VSPFeeProcessErrored},
		{name: "not enough coin", noCoin: true, status: udb.VSPFeeProcessErrored},
		{name: "quote above the cap", tooHigh: true, status: udb.VSPFeeProcessErrored},
		{name: "write fails", failWrites: true, status: udb.VSPFeeProcessErrored},
		{name: "wallet locked", locked: true, status: udb.VSPFeeProcessPaid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			f.vsp.set(func() {
				f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6
				f.vsp.closed = tc.closed
				if tc.noCoin {
					f.vsp.next = 95e6
				}
				if tc.tooHigh {
					f.vsp.next = 2e8
				}
			})
			d := &failViewsDB{DB: f.w.db, under: ".addTransaction", writes: true}
			d.fail.Store(tc.failWrites)
			f.w.db = d
			if tc.locked {
				f.w.Lock()
			}

			fp := f.job(ctx)
			err := fp.reconcilePayment()
			if err == nil {
				t.Fatal("the fee was paid")
			}
			if errors.Is(err, errFeeTooHigh) != tc.tooHigh || errors.Is(err, errors.InsufficientBalance) != tc.noCoin ||
				errors.Is(err, errors.Locked) != tc.locked {
				t.Fatalf("reconcilePayment: %v", err)
			}
			if tc.locked && len(f.vsp.requests) != 0 {
				t.Fatalf("a locked wallet sent %v", f.vsp.requests)
			}
			f.check(ctx, t, f.old.TxHash(), tc.status)
			unprocessed, err := f.w.UnprocessedTickets(ctx)
			if !tc.locked && err != nil {
				t.Fatal(err)
			}
			if got := len(unprocessed) == 1; !tc.locked && got != (tc.status == udb.VSPFeeProcessErrored) {
				t.Fatalf("ticket listed as unprocessed = %v", got)
			}
			// A quote above the cap waits for another Process call.
			if timerSet(fp) == tc.tooHigh {
				t.Fatalf("attempt scheduled = %v", !tc.tooHigh)
			}

			d.fail.Store(false)
			if tc.locked {
				if err := f.w.Unlock(ctx, testPrivPass, nil); err != nil {
					t.Fatal(err)
				}
			}
			f.vsp.set(func() { f.vsp.closed, f.vsp.expired, f.vsp.next = false, true, 12e6 })
			if tc.tooHigh {
				err = f.c.Process(ctx, f.ticket, nil)
			} else {
				err = testRunScheduled(t, fp)
			}
			if err != nil {
				t.Fatal(err)
			}
			paid := f.lastSent(t)
			f.checkReplaced(t, paid)
			f.check(ctx, t, paid.TxHash(), udb.VSPFeeProcessPaid)
		})
	}
}

// beforeWriteDB runs f once, between the last read of a new fee tx's making and
// the write that adds it, or that records an earlier one used again.
type beforeWriteDB struct {
	walletdb.DB
	f func()
}

func (d *beforeWriteDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	if f := d.f; f != nil && inCallers(".newFeeTx") &&
		inCallers(".SetPublished") == inCallers(".createVspPayment") {
		d.f = nil
		f()
	}
	return d.DB.BeginReadWriteTx()
}

// TestVSPFeeTxAddedMeanwhile checks that a fee tx another job recorded, or a
// block mined, while an attempt was making its own is found in the write that
// would add the second one.  The next attempt goes on from it.
func TestVSPFeeTxAddedMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name  string
		first bool // the ticket had no fee tx yet
		mined bool // the old fee tx is mined, not replaced by another job
	}{
		{name: "first fee, another job pays", first: true},
		{name: "another job replaces the fee tx"},
		{name: "the fee tx is mined", mined: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			if tc.first {
				hash := f.old.TxHash()
				if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
					t.Fatal(err)
				}
				if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
					t.Fatal(err)
				}
			}
			f.vsp.set(func() { f.vsp.expired, f.vsp.next = true, 12e6 })
			other, err := f.w.NewVSPClient(VSPClientConfig{URL: f.c.URL, PubKey: base64.StdEncoding.EncodeToString(f.c.PubKey),
				Policy: &VSPPolicy{MaxFee: 1e8}}, f.c.log, nil)
			if err != nil {
				t.Fatal(err)
			}
			d := &beforeWriteDB{DB: f.w.db}
			d.f = func() {
				if tc.mined {
					f.mine(ctx, t, f.old)
				} else if err := other.Process(ctx, f.ticket, nil); err != nil {
					t.Error(err)
				}
			}
			f.w.db = d
			t.Cleanup(func() {
				if fp := testJob(other, f.ticket); fp != nil {
					fp.stop()
				}
			})

			fp := f.job(ctx)
			if err := fp.reconcilePayment(); err == nil {
				t.Fatal("the attempt added its fee tx beside the other")
			}
			if d.f != nil {
				t.Fatal("test setup: nothing happened before the write")
			}
			err = testRunScheduled(t, fp)
			if tc.mined {
				if !errors.Is(err, errFeeTxSettled) || len(f.feeTxs(ctx, t)) != 0 {
					t.Fatalf("after the fee tx was mined: %v, %d fee txs", err, len(f.feeTxs(ctx, t)))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			f.check(ctx, t, f.vsp.feeHash, udb.VSPFeeProcessPaid)
		})
	}
}

// TestVSPFeeWaitsForSync checks that no fee tx is made from scratch for a mined
// ticket while an earlier one may be in a block the wallet has not recorded.
func TestVSPFeeWaitsForSync(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backend NetworkBackend
		rescan  bool
	}{
		{name: "no backend"},
		{name: "backend not synced", backend: mockNetwork{}},
		{name: "blocks to rescan", backend: syncedNetwork{}, rescan: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			hash := f.old.TxHash()
			if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
				t.Fatal(err)
			}
			f.vsp.set(func() { f.vsp.status = "error" })
			f.w.SetNetworkBackend(tc.backend)
			if tc.rescan {
				f.mineEmpty(ctx, t, 1)
			}
			changeIndex := func() uint32 {
				_, internal, err := f.w.BIP0044BranchNextIndexes(ctx, 0)
				if err != nil {
					t.Fatal(err)
				}
				return internal
			}
			before := changeIndex()
			if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errCatchingUp) {
				t.Fatalf("Process: want errCatchingUp, got %v", err)
			}
			if n := len(f.feeTxs(ctx, t)); n != 0 || changeIndex() != before {
				t.Fatalf("%d fee txs made, change index %d, want 0 and %d", n, changeIndex(), before)
			}
			f.w.SetNetworkBackend(syncedNetwork{})
			if tc.rescan {
				err := walletdb.Update(ctx, f.w.db, func(dbtx walletdb.ReadWriteTx) error {
					tip, _ := f.w.txStore.MainChainTip(dbtx)
					return f.w.txStore.UpdateProcessedTxsBlockMarker(dbtx, &tip)
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := testRunScheduled(t, testJob(f.c, f.ticket)); err != nil {
				t.Fatal(err)
			}
			f.check(ctx, t, f.vsp.feeHash, udb.VSPFeeProcessPaid)
		})
	}
}

// TestVSPFeeTxOfOtherVSP checks a payment to this VSP of an errored fee whose
// fee tx was made for another one: it is replaced, unless the network may have
// it.  The record then keeps naming the other VSP.
func TestVSPFeeTxOfOtherVSP(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(map[bool]string{false: "unpublished", true: "published"}[published], func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			const host = "https://other.vsp.example"
			hash := f.old.TxHash()
			f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: hash, Host: host,
				PubKey: f.c.PubKey, FeeTxStatus: uint32(udb.VSPFeeProcessErrored)})
			if err := f.w.SetPublished(ctx, &hash, published); err != nil {
				t.Fatal(err)
			}
			f.vsp.set(func() { f.vsp.known = false })
			err := f.c.Process(ctx, f.ticket, nil)
			if !published {
				if err != nil {
					t.Fatal(err)
				}
				f.checkReplaced(t, f.lastSent(t))
				f.check(ctx, t, f.vsp.feeHash, udb.VSPFeeProcessPaid)
				return
			}
			if !errors.Is(err, errOtherVSP) {
				t.Fatalf("Process: want errOtherVSP, got %v", err)
			}
			if len(f.vsp.requests) != 0 {
				t.Fatalf("VSP requests %v", f.vsp.requests)
			}
			f.check(ctx, t, hash, udb.VSPFeeProcessErrored)
			if info, err := f.ticket.VSPTicketInfo(ctx); err != nil || info.Host != host {
				t.Fatalf("record %+v, %v; want host %v", info, err, host)
			}
		})
	}
}

// TestVSPManagedTicketOfOtherVSP checks that ProcessManagedTickets leaves a
// ticket recorded at another VSP alone, with a fee tx or without.
func TestVSPManagedTicketOfOtherVSP(t *testing.T) {
	for _, status := range []string{"confirmed", "received"} {
		for _, hasTx := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, fee tx recorded %v", status, hasTx), func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				f := newRetryFixture(ctx, t)
				hash := f.old.TxHash()
				if !hasTx {
					if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
						t.Fatal(err)
					}
					hash = chainhash.Hash{}
				}
				f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: hash, Host: "https://other.vsp.example",
					PubKey: f.c.PubKey, FeeTxStatus: uint32(udb.VSPFeeProcessErrored)})
				want, err := f.ticket.VSPTicketInfo(ctx)
				if err != nil {
					t.Fatal(err)
				}
				f.vsp.set(func() { f.vsp.status, f.vsp.feeHash = status, chainhash.Hash{0xfe} })
				if err := f.c.ProcessManagedTickets(ctx, []*VSPTicket{f.ticket}); err != nil {
					t.Fatal(err)
				}
				got, err := f.ticket.VSPTicketInfo(ctx)
				if err != nil || got.FeeHash != want.FeeHash || got.FeeTxStatus != want.FeeTxStatus || got.Host != want.Host {
					t.Fatalf("record %+v, %v; want %+v", got, err, want)
				}
				if testJob(f.c, f.ticket) != nil || len(f.vsp.requests) != 0 {
					t.Fatalf("job listed, or VSP requests %v", f.vsp.requests)
				}
			})
		}
	}
}

// TestVSPManagedTicketResumesFailedFee checks which tickets
// ProcessManagedTickets goes on paying after a restart: one the VSP lost, if
// the wallet recorded a fee tx for it at this VSP, and one whose fee errored,
// from the fee tx the wallet recorded rather than the one the VSP names.
func TestVSPManagedTicketResumesFailedFee(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record func(ctx context.Context, f *retryFixture) error
		vsp    func(*retryVSP)
		want   bool
	}{
		{name: "ticket forgotten", vsp: func(v *retryVSP) { v.known = false }, want: true},
		{name: "ticket unknown, other VSP's fee", vsp: func(v *retryVSP) { v.known = false },
			record: func(ctx context.Context, f *retryFixture) error {
				return f.ticket.UpdateFeePaid(ctx, f.old.TxHash(), "https://other.vsp.example", f.c.PubKey)
			}},
		{name: "ticket unknown, no fee tx recorded", vsp: func(v *retryVSP) { v.known = false },
			record: func(ctx context.Context, f *retryFixture) error {
				return f.setRecord(ctx, udb.VSPFeeProcessPaid)
			}},
		{name: "error names another fee tx", vsp: func(v *retryVSP) {
			v.status, v.feeHash = "error", chainhash.Hash{0xfe}
		}, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			f.vsp.set(func() { tc.vsp(f.vsp) })
			if tc.record != nil {
				if err := tc.record(ctx, f); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.c.ProcessManagedTickets(ctx, []*VSPTicket{f.ticket}); err != nil {
				t.Fatal(err)
			}
			fp := testJob(f.c, f.ticket)
			if (fp != nil) != tc.want {
				t.Fatalf("payment resumed = %v, want %v", fp != nil, tc.want)
			}
			if !tc.want {
				return
			}
			if err := testRunScheduled(t, fp); err != nil {
				t.Fatal(err)
			}
			paid := f.lastSent(t)
			if f.vsp.addr == f.firstAddr && paid.TxHash() != f.old.TxHash() {
				t.Fatal("the recorded fee tx was not sent")
			}
			if f.vsp.addr != f.firstAddr {
				f.checkReplaced(t, paid)
			}
			f.check(ctx, t, paid.TxHash(), udb.VSPFeeProcessPaid)
		})
	}
}

// TestVSPFeeTxReleasedAfterTicket checks that an unpublished fee tx leaves the
// wallet once its ticket has been spent or expired for as many blocks as a
// coinbase matures in, not earlier.
func TestVSPFeeTxReleasedAfterTicket(t *testing.T) {
	for _, tc := range []struct {
		name    string
		errored bool
		over    string // how the ticket ended
		want    bool   // released
	}{
		{name: "errored, ticket live", errored: true},
		{name: "errored, ticket expired", errored: true, over: "expired", want: true},
		{name: "errored, ticket spent", errored: true, over: "spent", want: true},
		{name: "paid, ticket live"},
		{name: "paid, ticket expired", over: "expired", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			if tc.errored {
				if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
					t.Fatal(err)
				}
			}
			params := *f.w.chainParams
			params.TicketExpiry, params.TicketMaturity, params.CoinbaseMaturity = 3, 1, 2
			f.w.chainParams = &params
			blocks := 4
			switch tc.over {
			case "spent":
				spend := wire.NewMsgTx()
				spend.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: *f.ticket.Hash(), Tree: 1}, 1e8, nil))
				spend.AddTxOut(wire.NewTxOut(1e8, []byte{0x51}))
				f.mine(ctx, t, spend)
				blocks = 2
			case "expired":
				blocks = 5 + 2 // live after 2 blocks, expired 3 later
			}
			for range blocks - 1 {
				f.mine(ctx, t)
			}
			if !testHoldsUnmined(ctx, t, f.w, f.old.TxHash()) {
				t.Fatal("fee tx released too early")
			}
			f.mine(ctx, t)
			if held := testHoldsUnmined(ctx, t, f.w, f.old.TxHash()); held == tc.want {
				t.Fatalf("wallet holds the fee tx = %v, want %v", held, !tc.want)
			}
		})
	}
}

// TestVSPUnknownFeeStatusAskedAgain checks that a fee status the wallet does not
// know neither pays again nor ends the job.
func TestVSPUnknownFeeStatusAskedAgain(t *testing.T) {
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status = "new status" })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	fp := testJob(f.c, f.ticket)
	if len(f.vsp.sent) != 0 || !timerSet(fp) {
		t.Fatalf("%d fee txs sent, scheduled %v; want 0, true", len(f.vsp.sent), timerSet(fp))
	}
	f.vsp.set(func() { f.vsp.status = "confirmed" })
	if err := testRunScheduled(t, fp); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessConfirmed)
}

// TestVSPFeePaidOnceAsStatusChanges checks that the wallet's fee txs for a ticket
// go on conflicting with each other while the VSP's answers change, and that
// the record ends up naming the one that was mined.
func TestVSPFeePaidOnceAsStatusChanges(t *testing.T) {
	// replace makes the VSP refuse the recorded fee tx, and returns the one
	// that is sent instead.
	replace := func(ctx context.Context, t *testing.T, f *retryFixture, price dcrutil.Amount) *wire.MsgTx {
		t.Helper()
		f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, price })
		if err := f.c.Process(ctx, f.ticket, nil); err != nil {
			t.Fatal(err)
		}
		tx := f.lastSent(t)
		f.checkReplaced(t, tx)
		return tx
	}

	t.Run("fee tx back to broadcast as another is sent", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newRetryFixture(ctx, t)
		oldHash := f.old.TxHash()
		f.vsp.onPayFee = func(tx *wire.MsgTx) {
			if tx.TxHash() != oldHash {
				f.vsp.status, f.vsp.feeHash = "broadcast", oldHash
			}
		}
		tx := replace(ctx, t, f, 12e6)
		f.check(ctx, t, tx.TxHash(), udb.VSPFeeProcessPaid)

		f.mine(ctx, t, f.old)
		f.vsp.set(func() { f.vsp.status = "confirmed" })
		if err := testRunScheduled(t, testJob(f.c, f.ticket)); err != nil {
			t.Fatal(err)
		}
		if n := len(f.feeTxs(ctx, t)); n != 0 {
			t.Fatalf("%d unmined fee txs, want 0", n)
		}
		info, err := f.ticket.VSPTicketInfo(ctx)
		if err != nil || info.FeeHash != oldHash || info.FeeTxStatus != uint32(udb.VSPFeeProcessConfirmed) {
			t.Fatalf("record %+v, %v; want confirmed with %v", info, err, oldHash)
		}
	})

	t.Run("another fee tx received, then an error", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newRetryFixture(ctx, t)
		for _, restart := range []bool{false, true} {
			f.vsp.set(func() { f.vsp.status, f.vsp.feeHash = "received", chainhash.Hash{0xfe} })
			var err error
			if restart {
				testJob(f.c, f.ticket).remove("restarted")
				err = f.c.ProcessManagedTickets(ctx, []*VSPTicket{f.ticket})
				testJob(f.c, f.ticket).stop()
			} else {
				if err = f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
					t.Fatal(err)
				}
				err = f.c.Process(ctx, f.ticket, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			f.old = replace(ctx, t, f, f.vsp.quote+2e6)
		}
	})

	for _, inWallet := range []bool{false, true} {
		t.Run(fmt.Sprintf("mined fee tx stays recorded, VSP's in the wallet %v", inWallet), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			vspHash := replace(ctx, t, f, 12e6).TxHash()
			f.mine(ctx, t, f.old)
			if inWallet {
				vspHash = f.fund(ctx, t, false, 1e6).TxHash()
			}
			f.vsp.set(func() { f.vsp.status, f.vsp.feeHash = "received", vspHash })
			if err := testRunScheduled(t, testJob(f.c, f.ticket)); err != nil {
				t.Fatal(err)
			}
			if err := testJob(f.c, f.ticket).reconcilePayment(); err != nil {
				t.Fatal(err)
			}
			info, err := f.ticket.VSPTicketInfo(ctx)
			if err != nil || info.FeeHash != f.old.TxHash() {
				t.Fatalf("record %+v, %v; want the mined fee tx %v", info, err, f.old.TxHash())
			}
		})
	}

	t.Run("another tx pays the new address", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newRetryFixture(ctx, t)
		// Not made by the wallet, which only gets its second output.
		other := f.fund(ctx, t, false, 1e6)
		vers, script := f.vsp.nextAddr.PaymentScript()
		tx := wire.NewMsgTx()
		tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{0xaa}}, 5e7, nil))
		tx.AddTxOut(&wire.TxOut{Value: 2e7, Version: vers, PkScript: script})
		tx.AddTxOut(other.TxOut[0])
		if err := f.w.AddTransaction(ctx, tx, nil); err != nil {
			t.Fatal(err)
		}
		f.vsp.set(func() { f.vsp.known = false })
		if err := f.c.Process(ctx, f.ticket, nil); err != nil {
			t.Fatal(err)
		}
		f.checkReplaced(t, f.lastSent(t))
	})

	t.Run("confirmed while it is paid again", func(t *testing.T) {
		for _, process := range []bool{false, true} {
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			vspHash := chainhash.Hash{0xfe}
			f.vsp.set(func() { f.vsp.status, f.vsp.expired = "error", true })
			f.vsp.onQuote = func() { f.vsp.status, f.vsp.feeHash = "confirmed", vspHash }
			var err error
			if process {
				err = f.c.Process(ctx, f.ticket, nil)
			} else {
				err = f.job(ctx).reconcilePayment()
			}
			if err != nil {
				t.Fatal(err)
			}
			info, err := f.ticket.VSPTicketInfo(ctx)
			if err != nil || info.FeeHash != f.old.TxHash() || info.FeeTxStatus != uint32(udb.VSPFeeProcessConfirmed) {
				t.Fatalf("record %+v, %v; want confirmed with %v", info, err, f.old.TxHash())
			}
			if testJob(f.c, f.ticket) != nil {
				t.Fatal("the job of a confirmed fee is still listed")
			}
		}
	})

	// The job of another client for the same VSP, or of the VSP the ticket
	// was with before, ends without a request.
	for _, otherVSP := range []bool{false, true} {
		name := "confirmed at another client"
		if otherVSP {
			name = "paid to another VSP"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			fp := f.job(ctx)
			var err error
			if otherVSP {
				err = f.ticket.UpdateFeePaid(ctx, f.old.TxHash(), "https://other.vsp.example", f.c.PubKey)
			} else {
				err = f.ticket.UpdateFeeConfirmed(ctx, chainhash.Hash{0xfe}, f.c.URL, f.c.PubKey)
			}
			if err != nil {
				t.Fatal(err)
			}
			want, err := f.ticket.VSPTicketInfo(ctx)
			if err != nil {
				t.Fatal(err)
			}
			f.vsp.set(func() { f.vsp.status = "error" })
			if err := fp.reconcilePayment(); !errors.Is(err, errStopped) {
				t.Fatalf("reconcilePayment: want errStopped, got %v", err)
			}
			if len(f.vsp.requests) != 0 || testJob(f.c, f.ticket) != nil {
				t.Fatalf("requests %v, job listed %v", f.vsp.requests, testJob(f.c, f.ticket) != nil)
			}
			got, err := f.ticket.VSPTicketInfo(ctx)
			if err != nil || got.FeeHash != want.FeeHash || got.FeeTxStatus != want.FeeTxStatus || got.Host != want.Host {
				t.Fatalf("record %+v, %v; want %+v", got, err, want)
			}
		})
	}

	t.Run("confirmed at another client meanwhile", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newRetryFixture(ctx, t)
		f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
		f.vsp.onQuote = func() {
			if err := f.ticket.UpdateFeeConfirmed(ctx, chainhash.Hash{0xfe}, f.c.URL, f.c.PubKey); err != nil {
				t.Error(err)
			}
			hash := f.old.TxHash()
			if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
				t.Error(err)
			}
		}
		if err := f.job(ctx).reconcilePayment(); !errors.Is(err, errStopped) {
			t.Fatalf("reconcilePayment: want errStopped, got %v", err)
		}
		if n := len(f.feeTxs(ctx, t)); n != 0 || len(f.vsp.sent) != 1 {
			t.Fatalf("%d fee txs made, %d sent; want 0 and the first one", n, len(f.vsp.sent))
		}
	})

	t.Run("replaced fee tx mined, new address", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		f := newRetryFixture(ctx, t)
		f.vsp.set(func() { f.vsp.known = false })
		replace(ctx, t, f, 12e6)
		f.mine(ctx, t, f.old)
		f.vsp.set(func() { f.vsp.known, f.vsp.nextAddr = false, testFeeAddr(t, f.w, 3) })
		for _, restart := range []bool{false, true} {
			if restart {
				testJob(f.c, f.ticket).remove("restarted")
			}
			if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) {
				t.Fatalf("Process: want errFeeTxSettled, got %v", err)
			}
			if n := len(f.feeTxs(ctx, t)); n != 0 {
				t.Fatalf("%d fee txs made after one was mined", n)
			}
		}
		info, err := f.ticket.VSPTicketInfo(ctx)
		if err != nil || info.FeeHash != f.old.TxHash() || info.Host != f.c.URL {
			t.Fatalf("record %+v, %v; want the mined fee tx %v", info, err, f.old.TxHash())
		}
	})
}

// TestVSPFeeTxMinedBeforeTicket checks that a fee tx mined before its ticket is
// found, by the record or by the fee address, and no other one is made.
func TestVSPFeeTxMinedBeforeTicket(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cleared bool // the record names no fee tx
		mined   bool // the ticket is mined later, or not at all
	}{
		{name: "ticket unmined"},
		{name: "ticket mined later", mined: true},
		{name: "ticket unmined, record cleared", cleared: true},
		{name: "ticket mined later, record cleared", mined: true, cleared: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newUnminedRetryFixture(ctx, t)
			f.mine(ctx, t, f.old)
			if tc.mined {
				f.mine(ctx, t, f.ticket.rawTx)
			}
			if tc.cleared {
				f.clearRecord(ctx, t)
			}
			f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
			if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) {
				t.Errorf("Process: want errFeeTxSettled, got %v", err)
			}
			for _, tx := range f.feeTxs(ctx, t) {
				if tx.TxHash() != *f.ticket.Hash() {
					t.Fatal("a second fee tx was made")
				}
			}
		})
	}
}

// TestVSPFeeTxsSpendSameInput checks that every fee tx sent for a ticket spends
// the inputs of the first one, whatever the VSP answers to it, as the fee
// address and the quote change and the wallet restarts, so that at most one of
// them can be mined.
func TestVSPFeeTxsSpendSameInput(t *testing.T) {
	answers := map[string]func() (int, any){
		"accepted": nil,
		"no error code": func() (int, any) {
			return http.StatusBadGateway, "no answer"
		},
	}
	for code := types.ErrBadRequest; code <= types.ErrInvalidTimestamp; code++ {
		answers[code.DefaultMessage()] = func() (int, any) { return apiError(code) }
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			id := byte(10)
			f.vsp.set(func() { f.vsp.payFee = answer })
			f.vsp.onQuote = func() {
				id++
				f.vsp.known, f.vsp.addr = true, testFeeAddr(t, f.w, id)
				f.vsp.quote += 1e6
			}
			var sent []*wire.MsgTx
			for i, status := range []string{"error", "none", "error", "error", "none", "error"} {
				// A client that knows only what the wallet recorded.
				c, err := f.w.NewVSPClient(VSPClientConfig{URL: f.c.URL,
					PubKey: base64.StdEncoding.EncodeToString(f.c.PubKey),
					Policy: &VSPPolicy{MaxFee: 1e8}}, f.c.log, nil)
				if err != nil {
					t.Fatal(err)
				}
				f.vsp.set(func() { f.vsp.status, f.vsp.known = status, i%3 != 2 })
				if i%2 == 0 {
					_ = c.Process(ctx, f.ticket, nil)
				} else {
					fp := c.feePayment(ctx, f.ticket, true)
					fp.stop()
					fp.procMu.Lock()
					_ = fp.reconcilePayment()
					fp.procMu.Unlock()
				}
				if fp := testJob(c, f.ticket); fp != nil {
					fp.stop()
				}
				f.vsp.set(func() { sent = append(sent, f.vsp.sent...) })
			}
			if len(sent) < 6 {
				t.Fatalf("%d fee txs sent, want one or more by each attempt", len(sent))
			}
			for _, tx := range sent {
				spends := false
				for _, in := range tx.TxIn {
					spends = spends || in.PreviousOutPoint == f.old.TxIn[0].PreviousOutPoint
				}
				if !spends {
					t.Fatalf("fee tx %v does not spend the input of the first one", tx.TxHash())
				}
			}
		})
	}
}

// TestVSPRefusedFeeTxWithoutChange checks that a fee tx without a change output,
// as a ticket purchase makes, stays the ticket's unpublished fee tx while the
// VSP refuses it.
func TestVSPRefusedFeeTxWithoutChange(t *testing.T) {
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	op := f.old.TxIn[0].PreviousOutPoint
	hash := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
		t.Fatal(err)
	}
	f.vsp.quote = 2e7 - 5000
	f.old = wire.NewMsgTx()
	f.old.AddTxIn(wire.NewTxIn(&op, 2e7, nil))
	if err := f.w.CreateVspPayment(ctx, f.old, f.vsp.quote, f.vsp.addr, 0, 0); err != nil {
		t.Fatal(err)
	}
	if len(f.old.TxOut) != 1 {
		t.Fatalf("fee tx has %d outputs, want no change", len(f.old.TxOut))
	}
	hash = f.old.TxHash()
	if err := f.ticket.UpdateFeePaid(ctx, hash, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() {
		f.vsp.status = "error"
		f.vsp.payFee = func() (int, any) { return apiError(types.ErrInvalidFeeTx) }
	})
	for range 2 {
		var apiErr types.ErrorResponse
		err := f.c.Process(ctx, f.ticket, nil)
		if !errors.As(err, &apiErr) || apiErr.Code != types.ErrInvalidFeeTx {
			t.Fatalf("Process: want ErrInvalidFeeTx, got %v", err)
		}
		f.check(ctx, t, hash, udb.VSPFeeProcessErrored)
		unpublished := false
		err = walletdb.View(ctx, f.w.db, func(dbtx walletdb.ReadTx) error {
			hashes, err := udb.UnpublishedHashes(dbtx.ReadBucket(wtxmgrNamespaceKey))
			unpublished = slices.Contains(hashes, hash)
			return err
		})
		if err != nil || !unpublished {
			t.Fatalf("fee tx unpublished = %v, %v; want true", unpublished, err)
		}
	}
}

// TestVSPNegativeQuote checks that no fee tx is made for a quote below zero, and
// that the recorded one stays.
func TestVSPNegativeQuote(t *testing.T) {
	for _, quote := range []dcrutil.Amount{-1, -1e15} {
		for _, first := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d, first fee %v", int64(quote), first), func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				f := newRetryFixture(ctx, t)
				want := 1
				if first {
					hash := f.old.TxHash()
					if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
						t.Fatal(err)
					}
					f.clearRecord(ctx, t)
					want = 0
				}
				f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, quote })
				err := f.c.Process(ctx, f.ticket, nil)
				if err == nil || !strings.Contains(err.Error(), "is negative") {
					t.Fatalf("Process: want a refused quote, got %v", err)
				}
				if n := len(f.feeTxs(ctx, t)); n != want {
					t.Fatalf("wallet holds %d fee txs, want %d", n, want)
				}
			})
		}
	}
}

// TestVSPFeeTxReorgedToReplacement checks a fee tx that was replaced and then
// mined, and whose block a reorg swaps for one with the replacement: the record
// names the replacement, and no other fee tx is made.  The coin only the
// replacement spends may be spent again meanwhile, also by the fee tx of another
// ticket, whose record stays as it is.
func TestVSPFeeTxReorgedToReplacement(t *testing.T) {
	for _, respent := range []bool{false, true} {
		t.Run(fmt.Sprintf("other coin spent %v", respent), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			// More than the old fee tx's input.
			f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 25e6 })
			if err := f.c.Process(ctx, f.ticket, nil); err != nil {
				t.Fatal(err)
			}
			tx := f.lastSent(t)
			f.checkReplaced(t, tx)
			if len(tx.TxIn) != 2 {
				t.Fatalf("replacement has %d inputs, want 2", len(tx.TxIn))
			}

			before := f.tip
			f.mine(ctx, t, f.old)
			other := testVSPTicket(ctx, t, f.c, 7)
			var otherHash chainhash.Hash
			if respent {
				fee := wire.NewMsgTx()
				in := tx.TxIn[1]
				fee.AddTxIn(wire.NewTxIn(&in.PreviousOutPoint, in.ValueIn, nil))
				if err := f.w.CreateVspPayment(ctx, fee, 1e7, testFeeAddr(t, f.w, 8), 0, 0); err != nil {
					t.Fatal(err)
				}
				otherHash = fee.TxHash()
				if err := other.UpdateFeePaid(ctx, otherHash, f.c.URL, f.c.PubKey); err != nil {
					t.Fatal(err)
				}
			}
			err := walletdb.Update(ctx, f.w.db, func(dbtx walletdb.ReadWriteTx) error {
				if err := f.w.txStore.Rollback(dbtx, int32(f.tip.Height)); err != nil {
					return err
				}
				tip, _ := f.w.txStore.MainChainTip(dbtx)
				return f.w.txStore.UpdateProcessedTxsBlockMarker(dbtx, &tip)
			})
			if err != nil {
				t.Fatal(err)
			}
			f.tip = before
			f.poolSize++ // another block at the same height
			f.mine(ctx, t, tx)

			f.vsp.set(func() { f.vsp.known = false })
			if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) {
				t.Fatalf("Process: want errFeeTxSettled, got %v", err)
			}
			info, err := f.ticket.VSPTicketInfo(ctx)
			if err != nil || info.FeeHash != tx.TxHash() {
				t.Fatalf("record %+v, %v; want the mined fee tx %v", info, err, tx.TxHash())
			}
			if respent {
				info, err := other.VSPTicketInfo(ctx)
				if err != nil || info.FeeHash != otherHash {
					t.Fatalf("other ticket's record %+v, %v; want %v", info, err, otherHash)
				}
			}
		})
	}
}

// TestVSPMinedFeeTxNamedTwice checks that a ticket's record follows its mined fee
// tx also when the record of another ticket names that one, or the fee tx that
// replaced it.  The other record stays as it is.
func TestVSPMinedFeeTxNamedTwice(t *testing.T) {
	for _, mined := range []bool{false, true} {
		t.Run(fmt.Sprintf("other record names the mined one %v", mined), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
			if err := f.c.Process(ctx, f.ticket, nil); err != nil {
				t.Fatal(err)
			}
			tx := f.lastSent(t)
			f.checkReplaced(t, tx)
			named := tx.TxHash()
			if mined {
				named = f.old.TxHash()
			}
			// Records before and after the ticket's in key order.
			var others []*VSPTicket
			for _, b := range []byte{0x00, 0xff} {
				hash := chainhash.Hash(bytes.Repeat([]byte{b}, chainhash.HashSize))
				other := &VSPTicket{hash: &hash, wallet: f.w}
				if err := other.UpdateFeePaid(ctx, named, f.c.URL, f.c.PubKey); err != nil {
					t.Fatal(err)
				}
				others = append(others, other)
			}
			f.mine(ctx, t, f.old)
			for _, ticket := range append(others, f.ticket) {
				want := named
				if ticket == f.ticket {
					want = f.old.TxHash()
				}
				info, err := ticket.VSPTicketInfo(ctx)
				if err != nil || info.FeeHash != want {
					t.Fatalf("record %+v, %v; want %v", info, err, want)
				}
			}
			f.vsp.set(func() { f.vsp.known = false })
			if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) {
				t.Fatalf("Process: want errFeeTxSettled, got %v", err)
			}
		})
	}
}

// TestVSPFeeCoinSpentByStakerFee checks a fee tx whose coin a miner's staker fee
// tx spends, as it does with the last such output of an address: the record does
// not take that one for the fee tx, and the fee is paid from another coin.
func TestVSPFeeCoinSpentByStakerFee(t *testing.T) {
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	addr, err := f.w.NewExternalAddress(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	ver, script := addr.(stdaddr.StakeAddress).PayVoteCommitmentScript()
	in := f.old.TxIn[0]
	fee := wire.NewMsgTx()
	fee.Version = 3
	fee.AddTxIn(wire.NewTxIn(&in.PreviousOutPoint, in.ValueIn, nil))
	fee.AddTxOut(wire.NewTxOut(0, stake.CreateStakerSSFeeMarker(int64(f.tip.Height)+1, 0)))
	fee.AddTxOut(&wire.TxOut{Value: in.ValueIn + 1e6, Version: ver, PkScript: script})
	if err := stake.CheckSSFee(fee); err != nil {
		t.Fatal(err)
	}
	f.mine(ctx, t, fee)

	f.vsp.set(func() { f.vsp.status, f.vsp.expired = "error", true })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.vsp.sent) != 1 {
		t.Fatalf("VSP was sent %d fee txs, want 1", len(f.vsp.sent))
	}
	tx := f.vsp.sent[0]
	if hash := tx.TxHash(); hash == fee.TxHash() || hash == f.old.TxHash() {
		t.Fatalf("VSP was sent %v, not a new fee tx", hash)
	}
	f.check(ctx, t, tx.TxHash(), udb.VSPFeeProcessPaid)
}
