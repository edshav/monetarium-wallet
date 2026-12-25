package wallet

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/decred/slog"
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

// testUnpublished reports whether the wallet holds tx h as unpublished.
func testUnpublished(ctx context.Context, t *testing.T, w *Wallet, h chainhash.Hash) (un bool) {
	if err := walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
		un = udb.ExistsUnpublished(dbtx.ReadBucket(wtxmgrNamespaceKey), &h)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return un
}

// TestVSPFeeThirdFeeTxMined checks a ticket with three fee txs, the later two
// of two inputs: each new one spends all inputs of the one before, and the
// record follows an earlier one that is mined.
func TestVSPFeeThirdFeeTxMined(t *testing.T) {
	for i, name := range []string{"first mined", "second mined"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			txs := []*wire.MsgTx{f.old}
			for _, price := range []dcrutil.Amount{25e6, 26e6} {
				f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, price })
				if err := f.c.Process(ctx, f.ticket, nil); err != nil {
					t.Fatal(err)
				}
				tx := f.lastSent(t)
				f.checkReplaced(t, tx)
				f.old = tx
				txs = append(txs, tx)
			}
			mined := txs[i]
			f.mine(ctx, t, mined)
			info, err := f.ticket.VSPTicketInfo(ctx)
			if err != nil || info.FeeHash != mined.TxHash() {
				t.Errorf("record %+v, %v; want %v", info, err, mined.TxHash())
			}
			f.vsp.set(func() { f.vsp.known = false })
			if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) || len(f.feeTxs(ctx, t)) != 0 {
				t.Errorf("Process: %v, %d fee txs made beside the mined one", err, len(f.feeTxs(ctx, t)))
			}
		})
	}
}

// TestVSPFeeCoinSpentByOtherTx checks that the record does not name a mined tx
// that spends the first coin of a two-input fee tx, but not the second one.
func TestVSPFeeCoinSpentByOtherTx(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 25e6 })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	tx := f.lastSent(t)
	if len(tx.TxIn) < 2 {
		t.Fatal("fixture: want two inputs")
	}
	in := f.fund(ctx, t, true, 6e7)
	h := in.TxHash()
	other := wire.NewMsgTx()
	first := tx.TxIn[0]
	other.AddTxIn(wire.NewTxIn(&first.PreviousOutPoint, first.ValueIn, nil))
	other.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: h}, 6e7, nil))
	other.AddTxOut(in.TxOut[0])
	f.mine(ctx, t, other)
	got, err := f.ticket.FeeHash(ctx)
	if err != nil || got == other.TxHash() {
		t.Errorf("record names %v, %v; the mined tx is not the fee tx", got, err)
	}
}

// TestVSPFeeCoinSpentDuringAttempt checks an attempt during which a mined tx
// spends the coin of the fee tx: the new fee tx spends another one.
func TestVSPFeeCoinSpentDuringAttempt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	in := f.old.TxIn[0]
	fee := wire.NewMsgTx()
	fee.Version = 3
	fee.AddTxIn(wire.NewTxIn(&in.PreviousOutPoint, in.ValueIn, nil))
	fee.AddTxOut(wire.NewTxOut(0, stake.CreateStakerSSFeeMarker(int64(f.tip.Height)+1, 0)))
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	f.vsp.onQuote = func() { f.mine(ctx, t, fee); f.vsp.onQuote = nil }
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	tx := f.lastSent(t)
	for _, i := range tx.TxIn {
		if i.PreviousOutPoint == in.PreviousOutPoint {
			t.Error("the new fee tx spends the coin a mined tx spent")
		}
	}
	f.check(ctx, t, tx.TxHash(), udb.VSPFeeProcessPaid)
}

// TestVSPFeeConfirmedDuringPayFee checks that a fee another client records as
// confirmed during the payfee request stays confirmed.
func TestVSPFeeConfirmedDuringPayFee(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status = "error" })
	f.vsp.onPayFee = func(*wire.MsgTx) {
		if err := f.ticket.UpdateFeeConfirmed(ctx, f.old.TxHash(), f.c.URL, f.c.PubKey); err != nil {
			t.Error(err)
		}
	}
	if err := f.job(ctx).reconcilePayment(); !errors.Is(err, errStopped) {
		t.Fatalf("want errStopped, got %v", err)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessConfirmed)
}

// TestVSPFeeAddressPaidByOthers checks that a tx that pays the fee address, but
// is not the wallet's, is not taken for the fee tx.
func TestVSPFeeAddressPaidByOthers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	h := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &h); err != nil {
		t.Fatal(err)
	}
	f.clearRecord(ctx, t)
	other := f.fund(ctx, t, false, 1e6)
	vers, script := f.vsp.addr.PaymentScript()
	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: h}, 5e7, nil))
	tx.AddTxOut(&wire.TxOut{Value: 2e7, Version: vers, PkScript: script})
	tx.AddTxOut(other.TxOut[0])
	if err := f.w.AddTransaction(ctx, tx, nil); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() {})
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	if f.lastSent(t).TxHash() == tx.TxHash() {
		t.Error("another's tx was sent as the fee tx")
	}
}

// mineStakerFee mines a staker fee tx that spends the fee tx's coin.
func mineStakerFee(ctx context.Context, t *testing.T, f *retryFixture) {
	in := f.old.TxIn[0]
	fee := wire.NewMsgTx()
	fee.Version = 3
	fee.AddTxIn(wire.NewTxIn(&in.PreviousOutPoint, in.ValueIn, nil))
	fee.AddTxOut(wire.NewTxOut(0, stake.CreateStakerSSFeeMarker(int64(f.tip.Height)+1, 0)))
	f.mine(ctx, t, fee)
}

// TestVSPFeeTxGoneFromJob checks that a job does not send the fee tx it holds
// once the wallet has dropped it.
func TestVSPFeeTxGoneFromJob(t *testing.T) {
	for _, process := range []bool{false, true} {
		t.Run(map[bool]string{false: "timer", true: "Process"}[process], func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			fp := f.job(ctx)
			if process {
				if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
					t.Fatal(err)
				}
			}
			mineStakerFee(ctx, t, f)
			f.vsp.set(func() { f.vsp.status = "error" })
			var err error
			if process {
				err = f.c.Process(ctx, f.ticket, nil)
			} else {
				err = fp.reconcilePayment()
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, tx := range f.vsp.sent {
				if tx.TxHash() == f.old.TxHash() {
					t.Fatal("the VSP was sent a fee tx the wallet no longer has")
				}
			}
			f.check(ctx, t, f.vsp.feeHash, udb.VSPFeeProcessPaid)
		})
	}
}

// TestVSPFeePaidElsewhereDuringAttempt checks a fee that is paid to another VSP
// during an attempt: it stays recorded there, and the job ends.
func TestVSPFeePaidElsewhereDuringAttempt(t *testing.T) {
	for _, at := range []string{"feeaddress", "payfee", "write", "reuse", "settled"} {
		for _, process := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, Process %v", at, process), func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				f := newRetryFixture(ctx, t)
				if process && at != "payfee" {
					f.clearRecord(ctx, t) // so that Process looks for a fee tx
				} else if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
					t.Fatal(err)
				}
				if hash := f.old.TxHash(); at == "settled" { // it no longer pays the quote
					if err := f.w.SetPublished(ctx, &hash, true); err != nil {
						t.Fatal(err)
					}
				}
				const host = "https://other.vsp.example"
				paid := false
				pay := func() {
					if paid {
						return
					}
					paid = true
					if err := f.ticket.UpdateFeePaid(ctx, f.old.TxHash(), host, f.c.PubKey); err != nil {
						t.Error(err)
					}
				}
				f.vsp.set(func() {
					f.vsp.status = "error"
					if at != "reuse" { // the fee tx still pays the quote
						f.vsp.expired, f.vsp.next = true, 12e6
					}
				})
				switch at {
				case "feeaddress":
					f.vsp.onQuote = pay
				case "payfee":
					f.vsp.onPayFee = func(*wire.MsgTx) { pay() }
				case "write", "reuse", "settled":
					d := &beforeWriteDB{DB: f.w.db}
					f.vsp.onQuote = func() { d.f = pay }
					f.w.db = d
				}
				fp := f.job(ctx)
				var err error
				if process {
					err = f.c.Process(ctx, f.ticket, nil)
				} else {
					if at != "payfee" {
						fp.mu.Lock()
						fp.feeTx, fp.fee = nil, 0 // ask for the quote again
						fp.mu.Unlock()
					}
					err = fp.reconcilePayment()
				}
				if !paid || !errors.Is(err, errStopped) {
					t.Fatalf("paid elsewhere %v; want errStopped, got %v", paid, err)
				}
				if n := len(f.vsp.sent); at != "payfee" && n != 0 {
					t.Errorf("this VSP was sent %d fee txs", n)
				}
				if testJob(f.c, f.ticket) != nil {
					t.Error("the job is still listed")
				}
				info, err := f.ticket.VSPTicketInfo(ctx)
				if err != nil || info.Host != host || udb.FeeStatus(info.FeeTxStatus) != udb.VSPFeeProcessPaid {
					t.Fatalf("record %+v, %v; want paid to %v", info, err, host)
				}
			})
		}
	}
}

// TestVSPFeeReusedIsRecorded checks that an earlier fee tx which the record does not
// name is recorded as paid before it is sent again, so also if sending it fails.
func TestVSPFeeReusedIsRecorded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.clearRecord(ctx, t)
	f.vsp.set(func() {
		f.vsp.status = "error"
		f.vsp.payFee = func() (int, any) { return apiError(types.ErrInternalError) }
	})
	if err := f.c.Process(ctx, f.ticket, nil); err == nil {
		t.Fatal("want an error from payfee")
	}
	if got := f.lastSent(t).TxHash(); got != f.old.TxHash() {
		t.Fatalf("sent %v, want the earlier fee tx", got)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessPaid)
}

// TestVSPFeeSyncLostDuringAttempt checks that an attempt leaves the record
// alone when the fee tx leaves the wallet and the wallet is no longer synced.
func TestVSPFeeSyncLostDuringAttempt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired = "error", true })
	hash := f.old.TxHash()
	f.vsp.onQuote = func() {
		if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
			t.Error(err)
		}
		f.w.SetNetworkBackend(mockNetwork{})
	}
	if err := f.job(ctx).reconcilePayment(); !errors.Is(err, errCatchingUp) {
		t.Fatalf("want errCatchingUp, got %v", err)
	}
	info, err := f.ticket.VSPTicketInfo(ctx)
	if err != nil || info.FeeHash != hash || udb.FeeStatus(info.FeeTxStatus) != udb.VSPFeeProcessPaid {
		t.Fatalf("record %+v, %v; want paid with %v", info, err, hash)
	}
}

// TestVSPFeeOtherTxNamedByVSP checks that another tx of the wallet, which the
// VSP names as the fee tx, stays unpublished, and the job keeps the ticket's
// own.
func TestVSPFeeOtherTxNamedByVSP(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	other := wire.NewMsgTx()
	if err := f.w.CreateVspPayment(ctx, other, 1e6, testFeeAddr(t, f.w, 9), 0, 0); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() { f.vsp.status, f.vsp.feeHash = "broadcast", other.TxHash() })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	if !testUnpublished(ctx, t, f.w, other.TxHash()) {
		t.Error("another tx of the wallet was marked published")
	}
	if got := testJob(f.c, f.ticket).feeHash; got != f.old.TxHash() {
		t.Error("job names", got)
	}
}

// TestVSPFeeReceivedAtPayFee checks a VSP that has received the fee tx by the
// time of the payfee request: the fee is recorded as paid.
func TestVSPFeeReceivedAtPayFee(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() { f.vsp.status = "error" })
	f.vsp.onPayFee = func(tx *wire.MsgTx) { f.vsp.status, f.vsp.feeHash = "received", tx.TxHash() }
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessPaid)
}

// TestVSPFeeUnknownStatusRetried checks that the job goes on after a status it
// does not know.
func TestVSPFeeUnknownStatusRetried(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	fp := f.job(ctx)
	f.vsp.set(func() { f.vsp.status = "new status" })
	if err := fp.confirmPayment(); err != nil {
		t.Fatal(err)
	}
	if !timerSet(fp) {
		t.Error("nothing scheduled")
	}
}

func (f *retryFixture) putRecord(ctx context.Context, t *testing.T, r *udb.VSPTicket) {
	if err := walletdb.Update(ctx, f.w.db, func(dbtx walletdb.ReadWriteTx) error {
		return udb.SetVSPTicket(dbtx, f.ticket.Hash(), r)
	}); err != nil {
		t.Fatal(err)
	}
}

// TestVSPFeeErroredAtOtherVSP checks that a job goes on when the record says
// that the fee failed at another VSP.
func TestVSPFeeErroredAtOtherVSP(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	fp := f.job(ctx)
	f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: f.old.TxHash(), Host: "https://other.vsp.example",
		PubKey: f.c.PubKey, FeeTxStatus: uint32(udb.VSPFeeProcessErrored)})
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := fp.reconcilePayment(); err != nil {
		t.Fatal(err)
	}
	tx := f.lastSent(t)
	f.checkReplaced(t, tx)
	f.check(ctx, t, tx.TxHash(), udb.VSPFeeProcessPaid)
}

// TestVSPFeeUnknownTicketWithoutHost checks that ProcessManagedTickets does not
// resume a ticket that the VSP does not know and whose record names no VSP.
func TestVSPFeeUnknownTicketWithoutHost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.blankHost(ctx, t)
	f.vsp.set(func() { f.vsp.known = false })
	if err := f.c.ProcessManagedTickets(ctx, []*VSPTicket{f.ticket}); err != nil {
		t.Fatal(err)
	}
	if testJob(f.c, f.ticket) != nil {
		t.Error("payment resumed at a VSP that does not know the ticket")
	}
}

// TestVSPFeeCallerInputsAndEarlierTx checks Process with a tx that has an
// input, for a ticket with an earlier fee tx: the new one spends that one's
// input first.
func TestVSPFeeCallerInputsAndEarlierTx(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.clearRecord(ctx, t)
	in := f.fund(ctx, t, true, 3e7)
	h := in.TxHash()
	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: h}, 3e7, nil))
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := f.c.Process(ctx, f.ticket, tx); err != nil {
		t.Fatal(err)
	}
	sent := f.lastSent(t)
	if sent.TxIn[0].PreviousOutPoint != f.old.TxIn[0].PreviousOutPoint {
		t.Error("the replacement does not spend the earlier fee tx's input first")
	}
	f.mine(ctx, t, f.old)
	if h, err := f.ticket.FeeHash(ctx); err != nil || h != f.old.TxHash() {
		t.Errorf("record names %v, %v; want the mined fee tx", h, err)
	}
}

// TestVSPFeeManagedErrored checks that ProcessManagedTickets keeps the record
// of a failed fee and its fee tx, whichever one the VSP names.
func TestVSPFeeManagedErrored(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	other := wire.NewMsgTx()
	f.vsp.set(func() { f.vsp.status, f.vsp.feeHash = "error", other.TxHash() })
	if err := f.c.ProcessManagedTickets(ctx, []*VSPTicket{f.ticket}); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessErrored)
}

// TestVSPFeeManagedTxGone checks that the record takes the fee tx the VSP names
// when the wallet no longer has the recorded one.
func TestVSPFeeManagedTxGone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	h := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &h); err != nil {
		t.Fatal(err)
	}
	other := wire.NewMsgTx()
	f.vsp.set(func() { f.vsp.status, f.vsp.feeHash = "received", other.TxHash() })
	if err := f.c.ProcessManagedTickets(ctx, []*VSPTicket{f.ticket}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ticket.FeeHash(ctx); err != nil || got != other.TxHash() {
		t.Errorf("record names %v, %v; want %v", got, err, other.TxHash())
	}
}

// TestVSPFeeReceivedAtNewQuote checks a VSP that has received the fee by the
// time it is asked for a new quote, but names no fee tx: the fee is recorded as
// paid.
func TestVSPFeeReceivedAtNewQuote(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.clearRecord(ctx, t)
	f.vsp.set(func() { f.vsp.status = "error" })
	f.vsp.onPayFee = func(*wire.MsgTx) {
		f.vsp.expired = true
		f.vsp.onQuote = func() { f.vsp.status = "received" }
	}
	if err := f.c.Process(ctx, f.ticket, nil); err == nil {
		t.Fatal("want an error: the VSP names no fee tx")
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessPaid)
}

// blankHost makes the ticket's record name no VSP.
func (f *retryFixture) blankHost(ctx context.Context, t *testing.T) {
	if err := walletdb.Update(ctx, f.w.db, func(dbtx walletdb.ReadWriteTx) error {
		rec, err := udb.GetVSPTicket(dbtx, *f.ticket.Hash())
		if err != nil {
			return err
		}
		return udb.SetVSPHost(dbtx, rec.VSPHostID, &udb.VSPHost{})
	}); err != nil {
		t.Fatal(err)
	}
}

// TestVSPFeePaidWithoutHost checks that a paid record that names no VSP is
// taken for one of this VSP.
func TestVSPFeePaidWithoutHost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.blankHost(ctx, t)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	f.checkReplaced(t, f.lastSent(t))
}

// TestVSPFeeTxOfTwoTickets checks that a fee tx is not replaced while another
// ticket's record names it too.
func TestVSPFeeTxOfTwoTickets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := walletdb.Update(ctx, f.w.db, func(dbtx walletdb.ReadWriteTx) error {
		return udb.SetVSPTicket(dbtx, &chainhash.Hash{0xee}, &udb.VSPTicket{FeeHash: f.old.TxHash(),
			Host: f.c.URL, PubKey: f.c.PubKey, FeeTxStatus: uint32(udb.VSPFeeProcessPaid)})
	}); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) {
		t.Errorf("Process: want errFeeTxSettled, got %v", err)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessErrored)
}

// TestVSPFeeTxInParentBlock checks that a fee tx mined in the block of the tx
// the ticket spends is found.
func TestVSPFeeTxInParentBlock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.clearRecord(ctx, t)
	parent := f.fund(ctx, t, false, 1e8)
	f.ticket = testVSPTicketSpending(ctx, t, f.c, wire.OutPoint{Hash: parent.TxHash()})
	f.clearRecord(ctx, t)
	f.mine(ctx, t, parent, f.old)
	f.mine(ctx, t, f.ticket.rawTx)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) {
		t.Errorf("Process: want errFeeTxSettled, got %v", err)
	}
}

// payAddr makes a wallet tx that pays the ticket's fee address.
func (f *retryFixture) payAddr(ctx context.Context, t *testing.T, amount dcrutil.Amount) *wire.MsgTx {
	tx := wire.NewMsgTx()
	if err := f.w.CreateVspPayment(ctx, tx, amount, f.vsp.addr, 0, 0); err != nil {
		t.Fatal(err)
	}
	return tx
}

// TestVSPFeeRecordBeforeSearch checks that the recorded fee tx is the ticket's,
// though a mined one pays the same address.
func TestVSPFeeRecordBeforeSearch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	other := f.payAddr(ctx, t, 5e6)
	f.mine(ctx, t, other)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	f.checkReplaced(t, f.lastSent(t))
}

// TestVSPFeeTxOfZeroQuote checks that a fee tx made for a quote of zero is
// found and replaced.
func TestVSPFeeTxOfZeroQuote(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	h := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &h); err != nil {
		t.Fatal(err)
	}
	f.old = f.payAddr(ctx, t, 0)
	f.clearRecord(ctx, t)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	f.checkReplaced(t, f.lastSent(t))
}

// TestVSPFeeMinedTxPreferred checks that, with no fee tx recorded, a mined one
// goes before an unpublished one.
func TestVSPFeeMinedTxPreferred(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.clearRecord(ctx, t)
	f.mine(ctx, t, f.old)
	f.payAddr(ctx, t, 5e6)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) {
		t.Errorf("Process: want errFeeTxSettled, got %v", err)
	}
}

// TestVSPFeeMinedKeepsStatus checks that following a mined fee tx keeps the
// status of the record.
func TestVSPFeeMinedKeepsStatus(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	f.mine(ctx, t, f.old)
	info, err := f.ticket.VSPTicketInfo(ctx)
	if err != nil || info.FeeHash != f.old.TxHash() || udb.FeeStatus(info.FeeTxStatus) != udb.VSPFeeProcessPaid {
		t.Errorf("record %+v, %v", info, err)
	}
}

// TestVSPFeeCoinSpentByTicket checks that a mined ticket that spends the fee
// tx's coin is not taken for the fee tx.
func TestVSPFeeCoinSpentByTicket(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	addr, err := f.w.NewExternalAddress(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	sa := addr.(stdaddr.StakeAddress)
	in := f.old.TxIn[0]
	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&in.PreviousOutPoint, in.ValueIn, nil))
	ver, script := sa.VotingRightsScript()
	tx.AddTxOut(&wire.TxOut{Value: in.ValueIn, Version: ver, PkScript: script})
	ver, script = sa.RewardCommitmentScript(in.ValueIn, 0, 0)
	tx.AddTxOut(&wire.TxOut{Version: ver, PkScript: script})
	ver, script = sa.StakeChangeScript()
	tx.AddTxOut(&wire.TxOut{Version: ver, PkScript: script})
	f.mine(ctx, t, tx)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired = "error", true })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	if h, err := f.ticket.FeeHash(ctx); err != nil || h == tx.TxHash() {
		t.Errorf("record names the ticket %v, %v", h, err)
	}
}

// TestVSPFeeUnminedTicketWaits checks that an unmined ticket whose recorded fee
// tx the wallet lacks waits until the wallet is synced.
func TestVSPFeeUnminedTicketWaits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newUnminedRetryFixture(ctx, t)
	h := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &h); err != nil {
		t.Fatal(err)
	}
	f.w.SetNetworkBackend(mockNetwork{})
	f.vsp.set(func() { f.vsp.status = "error" })
	if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errCatchingUp) || len(f.vsp.sent) != 0 {
		t.Errorf("Process: %v, %d fee txs sent; want errCatchingUp", err, len(f.vsp.sent))
	}
}

// TestVSPFeeTxKeptWhileUnmined checks that an unmined ticket, or an unmined
// spend of the ticket, does not release the fee tx.
func TestVSPFeeTxKeptWhileUnmined(t *testing.T) {
	for _, unminedTicket := range []bool{false, true} {
		t.Run(map[bool]string{false: "spend unmined", true: "ticket unmined"}[unminedTicket], func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newUnminedRetryFixture(ctx, t)
			params := *f.w.chainParams
			params.TicketExpiry, params.TicketMaturity, params.CoinbaseMaturity = 3, 1, 2
			blocks := 8
			if !unminedTicket {
				params.TicketExpiry = 1000
				f.mine(ctx, t, f.ticket.rawTx)
				spend := wire.NewMsgTx()
				spend.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: *f.ticket.Hash(), Tree: 1}, 1e8, nil))
				spend.AddTxOut(wire.NewTxOut(1e8, []byte{0x51}))
				if err := walletdb.Update(ctx, f.w.db, func(dbtx walletdb.ReadWriteTx) error {
					rec, err := udb.NewTxRecordFromMsgTx(spend, time.Now())
					if err != nil {
						return err
					}
					return f.w.txStore.InsertMemPoolTx(dbtx, rec)
				}); err != nil {
					t.Fatal(err)
				}
			}
			f.w.chainParams = &params
			for range blocks {
				f.mine(ctx, t)
			}
			if !testHoldsUnmined(ctx, t, f.w, f.old.TxHash()) {
				t.Error("fee tx released")
			}
		})
	}
}

// TestVSPFeeUnprocessedWithoutTx checks which records that name no fee tx are
// listed as unprocessed: all but confirmed ones.
func TestVSPFeeUnprocessedWithoutTx(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for status, want := range map[udb.FeeStatus]bool{
		udb.VSPFeeProcessConfirmed: false, udb.VSPFeeProcessPaid: true, udb.VSPFeeProcessStarted: true,
	} {
		f := newRetryFixture(ctx, t)
		if err := f.setRecord(ctx, status); err != nil {
			t.Fatal(err)
		}
		tickets, err := f.w.UnprocessedTickets(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(tickets) != 0; got != want {
			t.Errorf("status %v: listed %v, want %v", status, got, want)
		}
	}
}

// TestVSPFeeChangedBeforeWrite checks that no fee tx is made when, right before
// the write, the fee is confirmed or a block arrives whose txs are not recorded
// yet.
func TestVSPFeeChangedBeforeWrite(t *testing.T) {
	for _, confirmed := range []bool{true, false} {
		t.Run(map[bool]string{true: "confirmed", false: "rescan"}[confirmed], func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			hash := f.old.TxHash()
			if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
				t.Fatal(err)
			}
			if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
				t.Fatal(err)
			}
			f.vsp.set(func() { f.vsp.status = "error" })
			d := &beforeWriteDB{DB: f.w.db}
			d.f = func() {
				if !confirmed {
					f.mineEmpty(ctx, t, 1)
				} else if err := f.ticket.UpdateFeeConfirmed(ctx, chainhash.Hash{0xfe}, f.c.URL, f.c.PubKey); err != nil {
					t.Error(err)
				}
			}
			f.w.db = d
			err := f.job(ctx).reconcilePayment()
			if d.f != nil {
				t.Fatal("test setup: nothing happened before the write")
			}
			if want := map[bool]error{true: errStopped, false: errCatchingUp}[confirmed]; !errors.Is(err, want) {
				t.Errorf("want %v, got %v", want, err)
			}
			if n := len(f.feeTxs(ctx, t)); n != 0 {
				t.Errorf("%d fee txs made", n)
			}
		})
	}
}

// TestVSPFeeCallerTxFilled checks that Process fills the caller's tx with the
// earlier fee tx it sends.
func TestVSPFeeCallerTxFilled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.clearRecord(ctx, t)
	f.vsp.set(func() {})
	tx := wire.NewMsgTx()
	if err := f.c.Process(ctx, f.ticket, tx); err != nil {
		t.Fatal(err)
	}
	if h := f.lastSent(t).TxHash(); tx.TxHash() != h {
		t.Fatalf("the caller has %v, the VSP %v", tx.TxHash(), h)
	}
}

// TestVSPFeeStopIsNoError checks that a payment that ends because another client
// did it, or that belongs to another VSP, logs no error.
func TestVSPFeeStopIsNoError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	var log bytes.Buffer
	f.c.log = slog.NewBackend(&log).Logger("VSPC")

	fp := f.job(ctx)
	if err := f.ticket.UpdateFeeConfirmed(ctx, f.old.TxHash(), f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	fp.task("reconcile payment", fp.reconcilePayment)()
	if !errors.Is(fp.err, errStopped) {
		t.Fatalf("want errStopped, got %v", fp.err)
	}

	f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: f.old.TxHash(), Host: "https://other.vsp.example",
		PubKey: f.c.PubKey, FeeTxStatus: uint32(udb.VSPFeeProcessPaid)})
	if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errOtherVSP) {
		t.Fatalf("want errOtherVSP, got %v", err)
	}
	f.c.ProcessUnprocessedTickets(ctx, []*VSPTicket{f.ticket})
	if strings.Contains(log.String(), "[ERR]") {
		t.Fatalf("logged %s", &log)
	}
}

// TestVSPFeeUnprocessedErrorLogged checks that ProcessUnprocessedTickets logs why
// a ticket could not be paid as an error, unless the ticket is spent.
func TestVSPFeeUnprocessedErrorLogged(t *testing.T) {
	for _, spent := range []bool{false, true} {
		t.Run(fmt.Sprintf("spent %v", spent), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
				t.Fatal(err)
			}
			var log bytes.Buffer
			f.c.log = slog.NewBackend(&log).Logger("VSPC")
			if spent {
				spend := wire.NewMsgTx()
				spend.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: *f.ticket.Hash(), Tree: 1}, 1e8, nil))
				spend.AddTxOut(wire.NewTxOut(1e8, []byte{0x51}))
				f.mine(ctx, t, spend)
			} else {
				f.vsp.set(func() { f.vsp.closed = true })
			}
			f.c.ProcessUnprocessedTickets(ctx, []*VSPTicket{f.ticket})
			if logged := strings.Contains(log.String(), "[ERR]"); logged == spent {
				t.Fatalf("error logged %v: %s", logged, &log)
			}
		})
	}
}

// TestVSPFeeTicketSpentDuringPayFee checks a ticket that is spent during the
// payfee request: the attempt ends, and the fee stays recorded as paid.
func TestVSPFeeTicketSpentDuringPayFee(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired = "error", true })
	f.vsp.onPayFee = func(*wire.MsgTx) {
		spend := wire.NewMsgTx()
		spend.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: *f.ticket.Hash(), Tree: 1}, 1e8, nil))
		spend.AddTxOut(wire.NewTxOut(1e8, []byte{0x51}))
		f.mine(ctx, t, spend)
	}
	if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errStopped) {
		t.Fatalf("want errStopped, got %v", err)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessPaid)
}

// TestVSPFeePaidElsewhereAtSecondRefusal checks a fee that is paid to another VSP
// while this one refuses the second fee tx of an attempt: that record stays, no
// failure to change it is logged, and the next attempt ends the job.
func TestVSPFeePaidElsewhereAtSecondRefusal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	var log bytes.Buffer
	f.c.log = slog.NewBackend(&log).Logger("VSPC")
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	n := 0
	f.vsp.onPayFee = func(*wire.MsgTx) {
		if n++; n == 2 {
			f.vsp.refuse = types.ErrInvalidFeeTx
			if err := f.ticket.UpdateFeePaid(ctx, f.old.TxHash(), "https://other.vsp.example", f.c.PubKey); err != nil {
				t.Error(err)
			}
		}
	}
	err := f.c.Process(ctx, f.ticket, nil)
	info, infoErr := f.ticket.VSPTicketInfo(ctx)
	if infoErr != nil {
		t.Fatal(infoErr)
	}
	if n != 2 || err == nil || info.Host != "https://other.vsp.example" || info.FeeTxStatus != uint32(udb.VSPFeeProcessPaid) {
		t.Fatalf("n %d, err %v, record %+v", n, err, info)
	}
	if strings.Contains(log.String(), "mark fee errored") {
		t.Fatalf("logged %s", &log)
	}
	if err := testRunScheduled(t, testJob(f.c, f.ticket)); !errors.Is(err, errStopped) || testJob(f.c, f.ticket) != nil {
		t.Fatalf("next attempt: %v, listed %v", err, testJob(f.c, f.ticket) != nil)
	}
}

// feeCoinFixture is a retryFixture whose fee tx old was replaced by one that
// spends another output too.
func feeCoinFixture(ctx context.Context, t *testing.T) (f *retryFixture, replacement *wire.MsgTx) {
	t.Helper()
	f = newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 25e6 })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	replacement = f.lastSent(t)
	f.checkReplaced(t, replacement)
	if len(replacement.TxIn) != 2 {
		t.Fatalf("replacement has %d inputs, want 2", len(replacement.TxIn))
	}
	return f, replacement
}

// spend returns a tx that spends in and pays nothing to the wallet.
func spend(in *wire.TxIn) *wire.MsgTx {
	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&in.PreviousOutPoint, in.ValueIn, nil))
	tx.AddTxOut(wire.NewTxOut(in.ValueIn-1e5, []byte{0x51}))
	return tx
}

// TestVSPFeeCoinSpentAgain checks a ticket whose fee tx left the wallet, while
// the one it replaced may still be mined.  The next fee tx spends the first coin
// of both, unless a mined tx did; an unmined one is waited for.
func TestVSPFeeCoinSpentAgain(t *testing.T) {
	for _, tc := range []struct {
		name string
		// lose makes the wallet drop the replacement.
		lose  func(context.Context, *testing.T, *retryFixture, *wire.MsgTx)
		wait  bool // nothing may be sent yet
		other bool // the next fee tx may spend any coin
	}{
		{name: "added coin spent by a mined tx", lose: func(ctx context.Context, t *testing.T, f *retryFixture, tx *wire.MsgTx) {
			f.mine(ctx, t, spend(tx.TxIn[1]))
		}},
		{name: "abandoned", lose: func(ctx context.Context, t *testing.T, f *retryFixture, tx *wire.MsgTx) {
			hash := tx.TxHash()
			if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "first coin spent by an unmined tx", wait: true, lose: func(ctx context.Context, t *testing.T, f *retryFixture, tx *wire.MsgTx) {
			hash := tx.TxHash()
			if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
				t.Fatal(err)
			}
			insertUnmined(ctx, t, f.w, spend(tx.TxIn[0]), false)
		}},
		{name: "first coin spent by a mined tx", other: true, lose: func(ctx context.Context, t *testing.T, f *retryFixture, tx *wire.MsgTx) {
			f.mine(ctx, t, spend(tx.TxIn[0]))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f, tx := feeCoinFixture(ctx, t)
			tc.lose(ctx, t, f, tx)
			hash, coin := tx.TxHash(), tx.TxIn[0].PreviousOutPoint
			if f.w.holdsTx(ctx, &hash) {
				t.Fatal("the wallet still has the replacement")
			}
			// Coin selection would take another output.
			f.w.LockOutpoint(&coin.Hash, coin.Index)
			// Keeps the coin though the record changes.
			if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
				t.Fatal(err)
			}
			f.vsp.set(func() { f.vsp.known, f.vsp.next = false, 5e6 })
			// The caller's inputs do not replace the coin.
			in := f.fund(ctx, t, true, 6e7)
			inHash := in.TxHash()
			callerTx := wire.NewMsgTx()
			callerTx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: inHash}, 6e7, nil))
			err := f.c.Process(ctx, f.ticket, callerTx)
			if tc.wait {
				if err == nil || !strings.Contains(err.Error(), "unmined tx") || len(f.vsp.sent) != 0 {
					t.Fatalf("%d fee txs sent, %v; want an error about an unmined tx", len(f.vsp.sent), err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := f.lastSent(t)
			if first := got.TxIn[0].PreviousOutPoint; (first == coin) == tc.other {
				t.Fatalf("new fee tx spends %v first; the coin is %v", first, coin)
			}
			checkFeeTx(t, f.w, got, f.vsp.quote, f.vsp.addr)
		})
	}
}

// TestVSPFeeReplacedTxMinedLate checks a fee tx that is mined after the wallet
// dropped the one that replaced it: the record names it, also if it names no VSP,
// and no other fee tx is made.
func TestVSPFeeReplacedTxMinedLate(t *testing.T) {
	for _, noHost := range []bool{false, true} {
		t.Run(fmt.Sprintf("no host %v", noHost), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f, tx := feeCoinFixture(ctx, t)
			if noHost {
				f.blankHost(ctx, t)
			}
			f.mine(ctx, t, spend(tx.TxIn[1]))
			f.mine(ctx, t, f.old)
			info, err := f.ticket.VSPTicketInfo(ctx)
			if err != nil || info.FeeHash != f.old.TxHash() {
				t.Fatalf("record %+v, %v; want the mined fee tx %v", info, err, f.old.TxHash())
			}
			f.vsp.set(func() { f.vsp.known = false })
			if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) || len(f.vsp.sent) != 0 {
				t.Fatalf("Process: %v, %d fee txs sent; want errFeeTxSettled", err, len(f.vsp.sent))
			}
		})
	}
}

// TestVSPFeeCoinRecordedMeanwhile checks that a fee tx is not added if another
// client made one, now gone from the wallet, since the attempt looked for it.
func TestVSPFeeCoinRecordedMeanwhile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	hash := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
		t.Fatal(err)
	}
	f.clearRecord(ctx, t)
	f.vsp.set(func() {})
	d := &beforeWriteDB{DB: f.w.db, f: func() {
		f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: hash, FeeTxStatus: uint32(udb.VSPFeeProcessErrored),
			Host: f.c.URL, PubKey: f.c.PubKey, FeeCoin: f.old.TxIn[0].PreviousOutPoint})
	}}
	f.w.db = d
	if err := f.c.Process(ctx, f.ticket, nil); err == nil || !strings.Contains(err.Error(), "changed meanwhile") {
		t.Fatalf("want an error about the change, got %v", err)
	}
	if n := len(f.feeTxs(ctx, t)); n != 0 || len(f.vsp.sent) != 0 {
		t.Fatalf("%d fee txs made, %d sent", n, len(f.vsp.sent))
	}
}

// TestVSPFeePaidElsewhereStays checks a fee that is paid to another VSP while an
// attempt at this one starts or waits for its quote: it stays recorded there and is
// not paid here too, whether or not the wallet has the fee tx.  Only a fee that this
// VSP holds as well is recorded in its place.
func TestVSPFeePaidElsewhereStays(t *testing.T) {
	const host = "https://other.vsp.example"
	there, here := chainhash.Hash{0xaa}, chainhash.Hash{0xbb}
	for _, tc := range []struct {
		name    string
		started bool // paid just before the attempt is recorded as started
		held    bool // the wallet has the fee tx paid there
		closed  bool // this VSP gives no quote
		holds   bool // this VSP has a fee tx too
	}{
		{name: "no quote", closed: true},
		{name: "quote"},
		{name: "this VSP holds a fee too", holds: true},
		{name: "started", started: true},
		{name: "started, fee tx in the wallet", started: true, held: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			old, want := f.old.TxHash(), there
			if tc.held {
				want = old
			}
			paid := false
			pay := func() {
				paid = true
				if tc.started && !tc.held {
					if err := f.w.AbandonTransaction(ctx, &old); err != nil {
						t.Error(err)
					}
				}
				if err := f.ticket.UpdateFeePaid(ctx, want, host, f.c.PubKey); err != nil {
					t.Error(err)
				}
			}
			if tc.started {
				if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
					t.Fatal(err)
				}
				f.w.db = &startedDB{DB: f.w.db, f: pay}
			} else {
				if err := f.w.AbandonTransaction(ctx, &old); err != nil {
					t.Fatal(err)
				}
				f.clearRecord(ctx, t)
				f.vsp.onQuote = func() {
					f.vsp.onQuote = nil
					pay()
				}
			}
			f.vsp.set(func() {
				f.vsp.status, f.vsp.closed = "error", tc.closed
				if tc.holds {
					f.vsp.status, f.vsp.feeHash = "received", here
				}
			})
			recorded := func(hash chainhash.Hash, host string) {
				t.Helper()
				info, err := f.ticket.VSPTicketInfo(ctx)
				if err != nil || info.FeeHash != hash || info.Host != host ||
					udb.FeeStatus(info.FeeTxStatus) != udb.VSPFeeProcessPaid {
					t.Fatalf("record %+v, %v; want %v paid to %v", info, err, hash, host)
				}
			}

			err := f.c.Process(ctx, f.ticket, nil)
			if !paid {
				t.Fatalf("not paid elsewhere during the attempt: %v", err)
			}
			if tc.holds {
				if err != nil {
					t.Fatal(err)
				}
				recorded(here, f.c.URL)
				return
			}
			if err == nil {
				t.Fatal("want an error from the attempt")
			}
			recorded(want, host)
			if len(f.vsp.sent) != 0 {
				t.Fatalf("this VSP was sent %d fee txs", len(f.vsp.sent))
			}

			// Neither the job's next attempt nor another call pays here.
			f.vsp.set(func() { f.vsp.closed = false })
			if fp := testJob(f.c, f.ticket); fp != nil {
				if err := testRunScheduled(t, fp); !errors.Is(err, errStopped) {
					t.Fatalf("scheduled attempt: want errStopped, got %v", err)
				}
			}
			if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errOtherVSP) {
				t.Fatalf("want errOtherVSP, got %v", err)
			}
			if len(f.vsp.sent) != 0 {
				t.Fatalf("this VSP was sent %d fee txs", len(f.vsp.sent))
			}
			recorded(want, host)
		})
	}
}

// TestVSPFeeCoinSelectedOnce checks a fee tx that needs more than the coin it must
// spend: that coin is not selected a second time.  If the fee tx cannot be made,
// the coin stays locked only if it was before.
func TestVSPFeeCoinSelectedOnce(t *testing.T) {
	for _, locked := range []bool{false, true} {
		t.Run(fmt.Sprintf("locked %v", locked), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f, tx := feeCoinFixture(ctx, t)
			coin, added := tx.TxIn[0].PreviousOutPoint, tx.TxIn[1].PreviousOutPoint
			hash := tx.TxHash()
			for range 5 { // selection is random
				if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
					t.Fatal(err)
				}
				for op := range testUnspentOutputs(ctx, t, f.w) {
					if op != added && (op != coin || locked) {
						f.w.LockOutpoint(&op.Hash, op.Index)
					}
				}

				// More than both outputs.
				f.vsp.set(func() { f.vsp.known, f.vsp.next = false, 20e8 })
				if err := f.c.Process(ctx, f.ticket, nil); err == nil {
					t.Fatal("want an error for want of funds")
				}
				if f.w.LockedOutpoint(&coin.Hash, coin.Index) != locked {
					t.Fatalf("coin locked %v, want %v", !locked, locked)
				}

				f.vsp.set(func() { f.vsp.known, f.vsp.next = false, 25e6 })
				if err := f.c.Process(ctx, f.ticket, nil); err != nil {
					t.Fatal(err)
				}
				got := f.lastSent(t)
				if len(got.TxIn) != 2 || got.TxIn[0].PreviousOutPoint != coin || got.TxIn[1].PreviousOutPoint != added {
					t.Fatalf("fee tx has %d inputs, the first %v; want %v and %v", len(got.TxIn),
						got.TxIn[0].PreviousOutPoint, coin, added)
				}
				hash = got.TxHash()
			}
		})
	}
}

// TestVSPFeeOtherTxNamedIsKept checks a ticket whose fee tx left the wallet, and
// for which the VSP names another unpublished tx of the wallet: the next fee tx
// spends the ticket's coin, not that tx's, and does not replace that tx.
func TestVSPFeeOtherTxNamedIsKept(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, tx := feeCoinFixture(ctx, t)
	f.fund(ctx, t, true, 6e7)
	f.mine(ctx, t, spend(tx.TxIn[1]))
	coin := tx.TxIn[0].PreviousOutPoint
	f.w.LockOutpoint(&coin.Hash, coin.Index)
	other := wire.NewMsgTx()
	if err := f.w.CreateVspPayment(ctx, other, 1e7, testFeeAddr(t, f.w, 7), 0, 0); err != nil {
		t.Fatal(err)
	}
	named := other.TxHash()
	// It was made for other tickets, before and after this one in key order.
	for _, h := range []chainhash.Hash{{0x01}, {0xff, 31: 0xff}} {
		putTestRecord(ctx, t, f.w, h, &udb.VSPTicket{Host: f.c.URL, PubKey: f.c.PubKey,
			FeeCoin: other.TxIn[0].PreviousOutPoint, FeeTxs: []chainhash.Hash{named}})
	}
	if err := f.ticket.UpdateFeePaid(ctx, named, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() { f.vsp.known = false })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	got := f.lastSent(t)
	if got.TxIn[0].PreviousOutPoint != coin {
		t.Fatalf("new fee tx spends %v first; want the coin %v", got.TxIn[0].PreviousOutPoint, coin)
	}
	if !f.w.holdsTx(ctx, &named) {
		t.Error("the other tx was replaced")
	}
	if hash, err := f.ticket.FeeHash(ctx); err != nil || hash != got.TxHash() {
		t.Errorf("record names %v, %v; want %v", hash, err, got.TxHash())
	}
}

func putTestRecord(ctx context.Context, t *testing.T, w *Wallet, ticket chainhash.Hash, rec *udb.VSPTicket) {
	t.Helper()
	err := walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
		return udb.SetVSPTicket(dbtx, &ticket, rec)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestVSPFeeCoinOfOlderRecord checks a fee tx that an earlier version made, whose
// record does not have its input: once it is sent again, a later one spends the
// same input even if the wallet has lost it.
func TestVSPFeeCoinOfOlderRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status = "error" })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	hash, coin := f.old.TxHash(), f.old.TxIn[0].PreviousOutPoint
	if f.lastSent(t).TxHash() != hash {
		t.Fatal("the earlier fee tx was not sent again")
	}
	if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
		t.Fatal(err)
	}
	f.w.LockOutpoint(&coin.Hash, coin.Index) // selection would take another
	f.vsp.set(func() { f.vsp.known = false })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.lastSent(t).TxIn[0].PreviousOutPoint; got != coin {
		t.Fatalf("new fee tx spends %v first; want %v", got, coin)
	}
}

// TestVSPFeeOtherMinedTxNamed checks that a mined tx of the wallet which the VSP
// names counts as the fee, though the wallet did not make it for the ticket.
func TestVSPFeeOtherMinedTxNamed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, tx := feeCoinFixture(ctx, t)
	f.mine(ctx, t, spend(tx.TxIn[1]))
	other := f.payAddr(ctx, t, 1e7)
	f.mine(ctx, t, other)
	if err := f.ticket.UpdateFeePaid(ctx, other.TxHash(), f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() { f.vsp.known = false })
	if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, errFeeTxSettled) || len(f.vsp.sent) != 0 {
		t.Fatalf("Process: %v, %d fee txs sent; want errFeeTxSettled and none", err, len(f.vsp.sent))
	}
}

// TestVSPFeeCoinNotInWallet checks that the fee is paid from another output if the
// wallet does not have the recorded one.
func TestVSPFeeCoinNotInWallet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	hash := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
		t.Fatal(err)
	}
	f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: hash, FeeTxStatus: uint32(udb.VSPFeeProcessErrored),
		Host: f.c.URL, PubKey: f.c.PubKey, FeeCoin: wire.OutPoint{Hash: chainhash.Hash{0xcc}}})
	f.vsp.set(func() { f.vsp.known = false })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, t, f.lastSent(t).TxHash(), udb.VSPFeeProcessPaid)
}

// TestVSPFeeCoinSecondOutput checks the value of a recorded output that is not the
// first of its tx.
func TestVSPFeeCoinSecondOutput(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	hash := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
		t.Fatal(err)
	}
	f.clearRecord(ctx, t)
	in := f.fund(ctx, t, true, 6e7, 8e7)
	coin := wire.OutPoint{Hash: in.TxHash(), Index: 1}
	callerTx := wire.NewMsgTx()
	callerTx.AddTxIn(wire.NewTxIn(&coin, 8e7, nil))
	for _, tx := range []*wire.MsgTx{callerTx, nil} {
		f.vsp.set(func() { f.vsp.known = false })
		if err := f.c.Process(ctx, f.ticket, tx); err != nil {
			t.Fatal(err)
		}
		got := f.lastSent(t)
		if got.TxIn[0].PreviousOutPoint != coin || got.TxIn[0].ValueIn != 8e7 {
			t.Fatalf("fee tx spends %v of %d first; want %v of 8e7", got.TxIn[0].PreviousOutPoint, got.TxIn[0].ValueIn, coin)
		}
		checkFeeTx(t, f.w, got, f.vsp.quote, f.vsp.addr)
		hash := got.TxHash()
		if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
			t.Fatal(err)
		}
	}
}

// TestVSPFeeMinedTxFollowed checks that a mined fee tx changes only the hash, in
// every record that lists it.
func TestVSPFeeMinedTxFollowed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, _ := feeCoinFixture(ctx, t)
	want := storedRecord(ctx, t, f.w, *f.ticket.Hash())
	tickets := []chainhash.Hash{{0x01}, *f.ticket.Hash(), {0xff, 31: 0xff}}
	for _, h := range tickets {
		rec := *want
		putTestRecord(ctx, t, f.w, h, &rec)
	}
	want = storedRecord(ctx, t, f.w, *f.ticket.Hash())
	want.FeeHash = f.old.TxHash()
	f.mine(ctx, t, f.old)
	for _, h := range tickets {
		if got := storedRecord(ctx, t, f.w, h); !reflect.DeepEqual(got, want) {
			t.Errorf("record %+v; want %+v", got, want)
		}
	}
}

func storedRecord(ctx context.Context, t *testing.T, w *Wallet, ticket chainhash.Hash) (rec *udb.VSPTicket) {
	t.Helper()
	err := walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) (err error) {
		rec, err = udb.GetVSPTicket(dbtx, ticket)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// sentDB runs f before the write that records a fee tx about to be sent, and fails
// that write if f does.
type sentDB struct {
	walletdb.DB
	f func() error
}

func (d *sentDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	if f := d.f; f != nil && inCallers(".recordSentFeeTx") {
		d.f = nil
		if err := f(); err != nil {
			return nil, err
		}
	}
	return d.DB.BeginReadWriteTx()
}

// TestVSPFeeOlderTxReplyLost checks that the input of an older fee tx is recorded
// though the VSP's reply to it is lost.
func TestVSPFeeOlderTxReplyLost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() {
		f.vsp.status = "error"
		f.vsp.payFee = func() (int, any) { return apiError(types.ErrInternalError) }
	})
	if err := f.c.Process(ctx, f.ticket, nil); err == nil || len(f.vsp.sent) != 1 {
		t.Fatalf("Process: %v, %d fee txs sent; want an error and one", err, len(f.vsp.sent))
	}
	if r := storedRecord(ctx, t, f.w, *f.ticket.Hash()); r.FeeCoin != f.old.TxIn[0].PreviousOutPoint {
		t.Fatalf("record %+v does not have the input of the fee tx that was sent", r)
	}
}

// TestVSPFeeOlderTxNotRecorded checks that an older fee tx is not sent if its input
// cannot be recorded, and that the payment is tried again.
func TestVSPFeeOlderTxNotRecorded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status = "error" })
	want := errors.New("write fails")
	d := &sentDB{DB: f.w.db, f: func() error { return want }}
	f.w.db = d
	if err := f.c.Process(ctx, f.ticket, nil); !errors.Is(err, want) || len(f.vsp.sent) != 0 {
		t.Fatalf("Process: %v, %d fee txs sent; want the write's error and none", err, len(f.vsp.sent))
	}
	if testJob(f.c, f.ticket) == nil {
		t.Fatal("the job is gone")
	}
}

// TestVSPFeeOlderRecordChanged checks a record that names another tx by the time the
// input of an older fee tx is recorded: it stays as it is.
func TestVSPFeeOlderRecordChanged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status = "error" })
	d := &sentDB{DB: f.w.db}
	d.f = func() error {
		f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: chainhash.Hash{0xaa}, FeeTxStatus: uint32(udb.VSPFeeProcessPaid),
			Host: f.c.URL, PubKey: f.c.PubKey})
		return nil
	}
	f.w.db = d
	_ = f.c.Process(ctx, f.ticket, nil)
	if d.f != nil {
		t.Fatal("setup: no write before payfee")
	}
	if r := storedRecord(ctx, t, f.w, *f.ticket.Hash()); len(r.FeeTxs) != 0 {
		t.Fatalf("record %+v lists a tx that was not sent", r)
	}
}

// TestVSPFeeOlderTxOfTwoInputs checks that the first input of an older fee tx is the
// one recorded, with its hash.
func TestVSPFeeOlderTxOfTwoInputs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	hash := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
		t.Fatal(err)
	}
	in := f.fund(ctx, t, true, 6e6, 8e6)
	f.old = wire.NewMsgTx()
	for i, v := range []int64{6e6, 8e6} {
		f.old.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: in.TxHash(), Index: uint32(i)}, v, nil))
	}
	if err := f.w.CreateVspPayment(ctx, f.old, 1e7, f.vsp.addr, 0, 0); err != nil {
		t.Fatal(err)
	}
	f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: f.old.TxHash(), FeeTxStatus: uint32(udb.VSPFeeProcessPaid),
		Host: f.c.URL, PubKey: f.c.PubKey})
	f.vsp.set(func() { f.vsp.status = "error" })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	r := storedRecord(ctx, t, f.w, *f.ticket.Hash())
	if r.FeeCoin != f.old.TxIn[0].PreviousOutPoint || len(r.FeeTxs) != 1 || r.FeeTxs[0] != f.old.TxHash() {
		t.Fatalf("record %+v; want the first input and the hash of %v", r, f.old.TxHash())
	}
}

// TestVSPFeeCallerInputsSelectedOnce checks a caller's fee tx whose unlocked inputs
// fall short: none of them is selected a second time.
func TestVSPFeeCallerInputsSelectedOnce(t *testing.T) {
	t.Parallel()
	for range 5 { // selection is random
		ctx := context.Background()
		f := newRetryFixture(ctx, t)
		hash := f.old.TxHash()
		if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
			t.Fatal(err)
		}
		f.clearRecord(ctx, t)
		in := f.fund(ctx, t, true, 6e6, 7e6, 8e6, 9e6)
		for op := range testUnspentOutputs(ctx, t, f.w) {
			if op.Hash != in.TxHash() {
				f.w.LockOutpoint(&op.Hash, op.Index)
			}
		}
		caller := wire.NewMsgTx()
		for i, v := range []int64{6e6, 7e6} {
			caller.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: in.TxHash(), Index: uint32(i)}, v, nil))
		}
		f.vsp.set(func() { f.vsp.known, f.vsp.next = false, 28e6 })
		if err := f.c.Process(ctx, f.ticket, caller); err != nil {
			t.Fatal(err)
		}
		got := f.lastSent(t)
		if len(got.TxIn) != 4 {
			t.Fatalf("fee tx has %d inputs, want 4", len(got.TxIn))
		}
		checkFeeTx(t, f.w, got, f.vsp.quote, f.vsp.addr)
	}
}

// TestVSPFeeTxsListed checks that a record lists each fee tx of the ticket once, in order.
func TestVSPFeeTxsListed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, tx := feeCoinFixture(ctx, t)
	want := []chainhash.Hash{f.old.TxHash(), tx.TxHash()}
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 26e6 })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	want = append(want, f.lastSent(t).TxHash())
	r := storedRecord(ctx, t, f.w, *f.ticket.Hash())
	if len(r.FeeTxs) != 3 || r.FeeTxs[0] != want[0] || r.FeeTxs[1] != want[1] || r.FeeTxs[2] != want[2] {
		t.Errorf("fee txs %v, want %v", r.FeeTxs, want)
	}
}

// TestVSPFeeCoinOfLastTx checks that the recorded input is that of the last fee tx, once
// a mined tx spends the first one's.
func TestVSPFeeCoinOfLastTx(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f, tx := feeCoinFixture(ctx, t)
	f.mine(ctx, t, spend(tx.TxIn[0]))
	f.vsp.set(func() { f.vsp.known, f.vsp.next = false, 5e6 })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	second := f.lastSent(t)
	hash := second.TxHash()
	if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
		t.Fatal(err)
	}
	coin := second.TxIn[0].PreviousOutPoint
	f.w.LockOutpoint(&coin.Hash, coin.Index) // selection would take another
	f.vsp.set(func() { f.vsp.known = false })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.lastSent(t).TxIn[0].PreviousOutPoint; got != coin {
		t.Fatalf("new fee tx spends %v first; want the coin of the last one, %v", got, coin)
	}
}

// TestVSPFeeFinishedTxWithoutRecord checks that a caller's finished fee tx is sent
// for a ticket without a record.
func TestVSPFeeFinishedTxWithoutRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := walletdb.Update(ctx, f.w.db, func(dbtx walletdb.ReadWriteTx) error {
		return dbtx.ReadWriteBucket([]byte("vsp")).Delete(f.ticket.Hash()[:])
	}); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() { f.vsp.status = "error" })
	if err := f.c.Process(ctx, f.ticket, f.old.Copy()); err != nil || len(f.vsp.sent) != 1 {
		t.Fatalf("Process: %v, %d fee txs sent", err, len(f.vsp.sent))
	}
}

// TestVSPFeeOtherVSPWarned checks that a ticket skipped because its fee was paid at
// another VSP is logged as a warning that names it.
func TestVSPFeeOtherVSPWarned(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	var log bytes.Buffer
	f.c.log = slog.NewBackend(&log).Logger("VSPC")
	f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: f.old.TxHash(), Host: "https://other.vsp.example",
		PubKey: f.c.PubKey, FeeTxStatus: uint32(udb.VSPFeeProcessPaid)})
	f.c.ProcessUnprocessedTickets(ctx, []*VSPTicket{f.ticket})
	want := "[WRN] VSPC: Ticket " + f.ticket.Hash().String() + ": " + errOtherVSP.Error()
	if !strings.Contains(log.String(), want) {
		t.Fatalf("logged %q; want %q", &log, want)
	}
}

// TestVSPFeeFirstInputStaysFirst checks that the recorded input is still that of
// the first fee tx after it was replaced twice: the next one spends it even if the
// wallet has lost the last one.
func TestVSPFeeFirstInputStaysFirst(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	coin := f.old.TxIn[0].PreviousOutPoint
	for _, quote := range []dcrutil.Amount{25e6, 26e6} {
		f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, quote })
		if err := f.c.Process(ctx, f.ticket, nil); err != nil {
			t.Fatal(err)
		}
	}
	hash := f.lastSent(t).TxHash()
	if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() { f.vsp.known = false })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	if got := f.lastSent(t).TxIn[0].PreviousOutPoint; got != coin {
		t.Fatalf("new fee tx spends %v first; want %v, the first fee tx's input", got, coin)
	}
}

// TestVSPFeeTxAbandonedDuringAttempt checks that an attempt fails, to be tried
// again, if the fee tx it replaces leaves the wallet meanwhile.
func TestVSPFeeTxAbandonedDuringAttempt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 12e6 })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	last := f.lastSent(t)
	if len(last.TxIn) != 1 {
		t.Fatalf("fee tx has %d inputs, want 1", len(last.TxIn))
	}
	hash := last.TxHash()
	f.vsp.set(func() { f.vsp.status, f.vsp.expired, f.vsp.next = "error", true, 13e6 })
	fp := f.job(ctx)
	d := &beforeWriteDB{DB: f.w.db, f: func() {
		if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
			t.Error(err)
		}
	}}
	f.w.db = d
	err := fp.reconcilePayment()
	if err == nil || !strings.Contains(err.Error(), "changed meanwhile") {
		t.Fatalf("want an error about the change, got %v", err)
	}
	if f.w.holdsTx(ctx, &hash) {
		t.Fatal("the fee tx was not abandoned")
	}
}

// TestVSPFeeAddressPaidInSKA checks that an SKA tx of the wallet that pays the fee
// address is not taken for the fee tx.
func TestVSPFeeAddressPaidInSKA(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	hash := f.old.TxHash()
	if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
		t.Fatal(err)
	}
	f.clearRecord(ctx, t)
	in := f.fundCoin(ctx, t, true, 1, 5e7)
	ska := in.TxOut[0].SKAValue
	txIn := wire.NewTxIn(&wire.OutPoint{Hash: in.TxHash()}, 0, nil)
	txIn.SKAValueIn = ska
	vers, script := f.vsp.addr.PaymentScript()
	tx := wire.NewMsgTx()
	tx.AddTxIn(txIn)
	tx.AddTxOut(&wire.TxOut{Version: vers, PkScript: script, CoinType: 1, SKAValue: ska})
	f.mine(ctx, t, tx)
	f.vsp.set(func() { f.vsp.known, f.vsp.nextAddr = false, f.vsp.addr })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	checkFeeTx(t, f.w, f.lastSent(t), f.vsp.quote, f.vsp.addr)
}

// TestVSPFeeErroredUntilPaid checks that a failed fee stays errored, and its ticket
// unprocessed, when the attempt to pay it again is cut off.
func TestVSPFeeErroredUntilPaid(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() {
		f.vsp.status = "error"
		f.vsp.payFee = func() (int, any) { return apiError(types.ErrInternalError) }
	})
	if err := f.c.Process(ctx, f.ticket, nil); err == nil || len(f.vsp.sent) != 1 {
		t.Fatalf("Process: %v, %d fee txs sent; want an error and one", err, len(f.vsp.sent))
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessErrored)
	tickets, err := f.w.UnprocessedTickets(ctx)
	if err != nil || len(tickets) != 1 {
		t.Fatalf("%d unprocessed tickets, %v; want one", len(tickets), err)
	}
}

// TestVSPFeePaidAfterRetry checks that a failed fee is recorded as paid, and its
// ticket no longer unprocessed, once the VSP takes the fee tx it is sent again.
func TestVSPFeePaidAfterRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() { f.vsp.status = "error" })
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	if hash := f.lastSent(t).TxHash(); hash != f.old.TxHash() {
		t.Fatalf("sent %v; want the earlier fee tx again", hash)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessPaid)
	tickets, err := f.w.UnprocessedTickets(ctx)
	if err != nil || len(tickets) != 0 {
		t.Fatalf("%d unprocessed tickets, %v; want none", len(tickets), err)
	}
}

// TestVSPFeePaidNotRecorded checks a failed fee that the VSP takes again while the
// wallet cannot record it as paid: Process fails, and the job tries again.
func TestVSPFeePaidNotRecorded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() { f.vsp.status = "error" })
	d := &failViewsDB{DB: f.w.db, under: ".UpdateFeePaid", writes: true}
	d.fail.Store(true)
	f.w.db = d
	if err := f.c.Process(ctx, f.ticket, nil); err == nil || err.Error() != "update fails" {
		t.Fatalf("want the failed write, got %v", err)
	}
	if f.lastSent(t).TxHash() != f.old.TxHash() {
		t.Fatal("the earlier fee tx was not sent again")
	}
	d.fail.Store(false)
	if err := testRunScheduled(t, testJob(f.c, f.ticket)); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessPaid)
}

// TestVSPFeePaidTxGoneMeanwhile checks that the record still names a fee tx that
// leaves the wallet while the VSP takes it.
func TestVSPFeePaidTxGoneMeanwhile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	hash := f.old.TxHash()
	f.vsp.set(func() { f.vsp.status = "error" })
	f.vsp.onPayFee = func(*wire.MsgTx) {
		if err := f.w.AbandonTransaction(ctx, &hash); err != nil {
			t.Error(err)
		}
	}
	if err := f.c.Process(ctx, f.ticket, nil); err != nil {
		t.Fatal(err)
	}
	info, err := f.ticket.VSPTicketInfo(ctx)
	if err != nil || info.FeeHash != hash || info.FeeTxStatus != uint32(udb.VSPFeeProcessPaid) {
		t.Fatalf("record %+v, %v; want paid with %v", info, err, hash)
	}
}

// TestVSPFeeNewTxRecordedPaid checks that a fee tx that replaces a refused one is
// recorded as paid when it is made, though the VSP fails to take it.
func TestVSPFeeNewTxRecordedPaid(t *testing.T) {
	for _, status := range []udb.FeeStatus{udb.VSPFeeProcessStarted, udb.VSPFeeProcessErrored} {
		t.Run(fmt.Sprintf("status %d", status), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f := newRetryFixture(ctx, t)
			f.putRecord(ctx, t, &udb.VSPTicket{FeeHash: f.old.TxHash(), FeeTxStatus: uint32(status),
				Host: f.c.URL, PubKey: f.c.PubKey})
			f.vsp.set(func() {
				f.vsp.status, f.vsp.quote = "error", 2e7
				f.vsp.payFee = func() (int, any) {
					if len(f.vsp.sent) == 1 {
						return apiError(types.ErrFeeTooSmall)
					}
					return apiError(types.ErrInternalError)
				}
			})
			err := f.c.Process(ctx, f.ticket, nil)
			if err == nil || len(f.vsp.sent) != 2 {
				t.Fatalf("Process: %v, %d fee txs sent; want an error and two", err, len(f.vsp.sent))
			}
			paid := f.lastSent(t)
			f.checkReplaced(t, paid)
			f.check(ctx, t, paid.TxHash(), udb.VSPFeeProcessPaid)
		})
	}
}

// startedDB runs f before the write that records a payment as started.
type startedDB struct {
	walletdb.DB
	f func()
}

func (d *startedDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	if f := d.f; f != nil && inCallers(".UpdateFeeStarted") {
		d.f = nil
		f()
	}
	return d.DB.BeginReadWriteTx()
}

// TestVSPFeeStartedAfterPaid checks that a fee recorded as paid to the same VSP
// just before an attempt starts becomes started.
func TestVSPFeeStartedAfterPaid(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetryFixture(ctx, t)
	if err := f.ticket.UpdateFeeErrored(ctx, f.c.URL, f.c.PubKey); err != nil {
		t.Fatal(err)
	}
	f.vsp.set(func() {
		f.vsp.status = "error"
		f.vsp.payFee = func() (int, any) { return apiError(types.ErrInternalError) }
	})
	d := &startedDB{DB: f.w.db, f: func() {
		if err := f.ticket.UpdateFeePaid(ctx, f.old.TxHash(), f.c.URL, f.c.PubKey); err != nil {
			t.Error(err)
		}
	}}
	f.w.db = d
	if err := f.c.Process(ctx, f.ticket, nil); err == nil || d.f != nil {
		t.Fatalf("Process: %v, paid meanwhile %v; want an error and true", err, d.f == nil)
	}
	f.check(ctx, t, f.old.TxHash(), udb.VSPFeeProcessStarted)
}
