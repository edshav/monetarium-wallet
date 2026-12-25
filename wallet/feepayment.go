// Copyright (c) 2023-2024 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/chaincfg"
	"github.com/monetarium/monetarium-node/crypto/rand"
	"github.com/monetarium/monetarium-node/cointype"
	"github.com/monetarium/monetarium-node/dcrutil"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/decred/vspd/types/v3"
	werrors "github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

var (
	errStopped    = errors.New("fee processing stopped")
	errCatchingUp = errors.New("the wallet may miss the ticket or its fee tx while it catches up; retrying later")
	errFeeTooHigh = errors.New("server fee amount too high")
	errOtherVSP   = errors.New("ticket already paid or confirmed with another vsp")

	errFeeTxSettled = errors.New("fee tx the VSP does not accept may be on the " +
		"network, not paying again")
)

// A random amount of delay (between zero and these jitter constants) is added
// before performing some background action with the VSP.  The delay is reduced
// when a ticket is currently live, as it may be called to vote any time.
const (
	immatureJitter = time.Hour
	liveJitter     = 5 * time.Minute
	unminedJitter  = 2 * time.Minute
)

type vspFeePayment struct {
	client *VSPClient
	ctx    context.Context

	// Set at feePayment creation and never changes
	ticket *VSPTicket
	policy *VSPPolicy

	// procMu serializes fee processing: a scheduled attempt and a Process
	// call for the same ticket must not build or submit fee txs at once.
	procMu sync.Mutex

	// Requires locking for all access outside of Client.feePayment
	mu      sync.Mutex
	fee     dcrutil.Amount
	feeAddr stdaddr.Address
	feeHash chainhash.Hash
	feeTx   *wire.MsgTx
	state   State
	err     error

	timerMu sync.Mutex
	timer   *time.Timer
	// timerTask is what timer runs; tests run it in the timer's place.
	timerTask func()

	params *chaincfg.Params
}

type State uint32

const (
	_ State = iota
	Unprocessed
	FeePublished
	_ // ...
	TicketSpent
)

func (fp *vspFeePayment) removedExpiredOrSpent(retryName string, retry func() error) error {
	gone, caughtUp := fp.ticketGone()
	if gone {
		if !caughtUp {
			// While a rescan point remains, a ticket mined in a block
			// the rescan has not recorded yet is missing too.  The
			// attempt waits, with nothing sent to the VSP, and the
			// first one after the rescan decides.
			fp.schedule(retryName, retry)
			return errCatchingUp
		}
		// Checked first: the expiry of a ticket the wallet no longer has
		// cannot be computed.  The VSP record stays: a ticket pruned by
		// mistake can still be mined, and a later Process call
		// (processunmanagedticket) or ProcessManagedTickets (a restart
		// with VSP sync) then resumes its payment; nothing resumes it by
		// itself.
		fp.remove("pruned")
		// The fee tx spends the split or another output, not the
		// ticket, so it still holds those inputs.
		fp.mu.Lock()
		feeHash := fp.feeHash
		fp.mu.Unlock()
		fp.client.abandonFeeTx(fp.ctx, fp.ticket, feeHash)
		// nothing scheduled
		return errStopped
	}
	var reason string
	switch {
	case fp.ticket.Expired(fp.ctx):
		reason = "expired"
	case fp.ticket.Spent(fp.ctx):
		reason = "spent"
	default:
		_ = walletdb.View(fp.ctx, fp.client.wallet.db, func(dbtx walletdb.ReadTx) error {
			if fp.ticket.feeDone(dbtx, fp.client.URL) {
				reason = "confirmed, or paid to another VSP"
			}
			return nil
		})
	}
	if reason == "" {
		return nil
	}
	fp.remove(reason)
	// nothing scheduled
	return errStopped
}

// ticketGone reports whether the wallet no longer has the ticket, and
// whether it has recorded the txs of every main chain block, so that a
// missing ticket is not one mined meanwhile.  Both come from one view.
func (fp *vspFeePayment) ticketGone() (gone, caughtUp bool) {
	w := fp.client.wallet
	// A view that fails to open leaves both false.
	_ = walletdb.View(fp.ctx, w.db, func(dbtx walletdb.ReadTx) error {
		ns := dbtx.ReadBucket(wtxmgrNamespaceKey)
		gone = !w.txStore.ExistsTx(ns, fp.ticket.Hash())
		rp, err := w.rescanPoint(dbtx)
		caughtUp = err == nil && rp == nil
		return nil
	})
	return gone, caughtUp
}

// abandonFeeTx removes the ticket's unpublished fee tx feeHash from the wallet
// so its inputs can be spent again.  A tx that is not held unpublished is left
// alone: the hash may come from the VSP, and a tx the network may have must
// not be forgotten.  So is one another ticket's record names: a hash the VSP
// named may be the fee tx of another of the wallet's tickets.
func (c *VSPClient) abandonFeeTx(ctx context.Context, ticket *VSPTicket, feeHash chainhash.Hash) {
	if feeHash == (chainhash.Hash{}) {
		return
	}
	w := c.wallet
	var unpublished, otherTicket bool
	err := walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
		recs, err := w.txStore.UnminedTxs(dbtx)
		if err != nil {
			return err
		}
		for _, rec := range recs {
			if rec.Hash == feeHash {
				unpublished = rec.Unpublished
				break
			}
		}
		if !unpublished {
			return nil
		}
		return udb.ForEachVSPTicket(dbtx, func(h chainhash.Hash, t *udb.VSPTicket) error {
			if h != *ticket.Hash() && t.FeeHash == feeHash {
				otherTicket = true
			}
			return nil
		})
	})
	if err != nil || !unpublished || otherTicket {
		c.log.Warnf("Ticket %v: not abandoning fee tx %v: unpublished %v, "+
			"another ticket's %v, err %v", ticket, feeHash, unpublished, otherTicket, err)
		return
	}
	err = w.AbandonTransaction(ctx, &feeHash)
	if errors.Is(err, werrors.NotExist) {
		// Removed meanwhile, as by the pass over VSP ticket records
		// when a block connects.
		c.log.Debugf("Ticket %v: fee tx %v already removed", ticket, feeHash)
		return
	}
	if err != nil {
		c.log.Errorf("Ticket %v: abandon fee tx %v: %v", ticket, feeHash, err)
		return
	}
	c.log.Infof("Ticket %v: abandoned fee tx %v", ticket, feeHash)
}

func (fp *vspFeePayment) remove(reason string) {
	fp.stop()
	fp.client.mu.Lock()
	// A newer job may have taken this ticket's entry meanwhile.
	removed := fp.client.jobs[*fp.ticket.Hash()] == fp
	if removed {
		delete(fp.client.jobs, *fp.ticket.Hash())
	}
	fp.client.mu.Unlock()
	if removed {
		fp.client.log.Infof("Ticket %v is %s; removing from VSP client", fp.ticket, reason)
	}
}

// listed reports whether fp is still the client's job for its ticket.
func (fp *vspFeePayment) listed() bool {
	fp.client.mu.Lock()
	defer fp.client.mu.Unlock()
	return fp.client.jobs[*fp.ticket.Hash()] == fp
}

// feePayment returns an existing managed fee payment, or creates and begins
// processing a fee payment for a ticket.
func (c *VSPClient) feePayment(ctx context.Context, ticket *VSPTicket, paidConfirmed bool) (fp *vspFeePayment) {
	ticketHash := ticket.Hash()
	c.mu.Lock()
	fp = c.jobs[*ticketHash]
	c.mu.Unlock()
	if fp != nil {
		return fp
	}

	defer func() {
		if fp == nil {
			return
		}
		var schedule bool
		c.mu.Lock()
		fp2 := c.jobs[*ticketHash]
		if fp2 != nil {
			fp.stop()
			fp = fp2
		} else {
			c.jobs[*ticketHash] = fp
			schedule = true
		}
		c.mu.Unlock()
		if schedule {
			fp.schedule("reconcile payment", fp.reconcilePayment)
		}
	}()

	fp = &vspFeePayment{
		client: c,
		ctx:    c.lifetimeCtx(),
		ticket: ticket,
		policy: c.policy,
		params: c.wallet.chainParams,
	}

	// No VSP interaction is required for spent tickets.
	if fp.ticket.Spent(ctx) {
		fp.state = TicketSpent
		return fp
	}

	feeHash, err := ticket.FeeHash(ctx)
	if err != nil {
		// caller must schedule next method, as paying the fee may
		// require using provided transaction inputs.
		return fp
	}

	// Confirming a fee the VSP holds needs its hash even when the wallet
	// lacks the fee tx, e.g. one paid before a restore from seed.
	fp.feeHash = feeHash
	fee, err := ticket.FeeTx(ctx)
	if err != nil {
		// A fee hash is recorded for this ticket, but was not found in
		// the wallet.  newFeeTx makes a new fee tx if the VSP needs one.
		fp.err = fmt.Errorf("fee transaction not found in wallet: %w", err)
		return fp
	}

	fp.feeTx = fee

	// If database has been updated to paid or confirmed status, we can forgo
	// this step.
	if !paidConfirmed {
		err = fp.ticket.UpdateFeeStarted(ctx, feeHash, c.Client.URL, c.Client.PubKey)
		if err != nil {
			return fp
		}

		fp.state = Unprocessed
		fp.fee = 0
	}
	return fp
}

// Schedule a method to be executed.
// Any currently-scheduled method is replaced.
func (fp *vspFeePayment) schedule(name string, method func() error) {
	var delay time.Duration
	if method != nil {
		delay = fp.next()
	}

	fp.timerMu.Lock()
	defer fp.timerMu.Unlock()
	if fp.timer != nil {
		fp.timer.Stop()
		fp.timer = nil
		fp.timerTask = nil
	}
	if method != nil {
		fp.client.log.Debugf("Scheduling %q for ticket %s in %v", name, fp.ticket, delay)
		fp.timerTask = fp.task(name, method)
		fp.timer = time.AfterFunc(delay, fp.timerTask)
	}
}

func (fp *vspFeePayment) next() time.Duration {
	w := fp.client.wallet
	_, tipHeight := w.MainChainTip(fp.ctx)

	ticketLive := fp.ticket.LiveHeight(fp.ctx)
	ticketExpires := fp.ticket.ExpiryHeight(fp.ctx)

	var jitter time.Duration
	switch {
	case tipHeight < ticketLive: // immature, mined ticket
		blocksUntilLive := ticketLive - tipHeight
		jitter = min(fp.params.TargetTimePerBlock*time.Duration(blocksUntilLive), immatureJitter)
	case tipHeight < ticketExpires: // live ticket
		jitter = liveJitter
	default: // unmined ticket
		jitter = unminedJitter
	}

	return rand.Duration(jitter)
}

// task returns a function running a feePayment method.
// If the method errors, the error is logged, and the payment is put
// in an errored state and may require manual processing.
func (fp *vspFeePayment) task(name string, method func() error) func() {
	return func() {
		fp.procMu.Lock()
		if !fp.listed() {
			// Removed while this attempt waited, or after its timer
			// fired: the ticket's current job, if any, does the work.
			fp.procMu.Unlock()
			return
		}
		err := method()
		fp.procMu.Unlock()
		fp.mu.Lock()
		fp.err = err
		fp.mu.Unlock()
		switch {
		case errors.Is(err, errCatchingUp), errors.Is(err, errStopped):
			fp.client.log.Debugf("Ticket %v: %v: %v", fp.ticket, name, err)
		case err != nil:
			fp.client.log.Errorf("Ticket %v: %v: %v", fp.ticket, name, err)
		}
	}
}

func (fp *vspFeePayment) stop() {
	fp.schedule("", nil)
}

func (fp *vspFeePayment) receiveFeeAddress() error {
	ctx := fp.ctx

	// stop processing if ticket is expired, spent or pruned, or wait
	// for the rescan
	if err := fp.removedExpiredOrSpent("reconcile payment", fp.reconcilePayment); err != nil {
		return err
	}

	// Fetch ticket and its parent transaction (typically, a split
	// transaction).
	ticketHex, err := marshalTx(fp.ticket.RawTx())
	if err != nil {
		return err
	}
	parentHex, err := marshalTx(fp.ticket.ParentTx())
	if err != nil {
		return err
	}

	req := types.FeeAddressRequest{
		Timestamp:  time.Now().Unix(),
		TicketHash: fp.ticket.Hash().String(),
		TicketHex:  ticketHex,
		ParentHex:  parentHex,
	}

	resp, err := fp.client.FeeAddress(ctx, req, fp.ticket.CommitmentAddr())
	if err != nil {
		return err
	}

	feeAmount := dcrutil.Amount(resp.FeeAmount)
	feeAddr, err := stdaddr.DecodeAddress(resp.FeeAddress, fp.params)
	if err != nil {
		return fmt.Errorf("server fee address invalid: %w", err)
	}

	fp.client.log.Infof("VSP requires fee %v", feeAmount)
	if feeAmount < 0 {
		return fmt.Errorf("server fee amount %v is negative", feeAmount)
	}
	if maxFee := fp.client.maxFee(); feeAmount > maxFee {
		return fmt.Errorf("%w: %v > %v", errFeeTooHigh,
			feeAmount, maxFee)
	}

	// TODO: validate server timestamp.

	fp.mu.Lock()
	fp.fee = feeAmount
	fp.feeAddr = feeAddr
	fp.mu.Unlock()

	return nil
}

// makeFeeTx adds outputs to tx to pay a VSP fee, optionally adding inputs as
// well to fund the transaction if no input value is already provided in the
// transaction.
//
// If tx is nil, fp.feeTx may be assigned or modified, but the pointer will not
// be dereferenced.
func (fp *vspFeePayment) makeFeeTx(tx *wire.MsgTx) error {
	fp.mu.Lock()
	fee := fp.fee
	fpFeeTx := fp.feeTx
	fp.mu.Unlock()

	// The rest of this function will operate on the tx pointer, with fp.feeTx
	// assigned to the result on success.
	// Update tx to use the partially created fpFeeTx if any has been started.
	// The transaction pointed to by the caller will be dereferenced and modified
	// when non-nil.
	if fpFeeTx != nil {
		if tx != nil {
			*tx = *fpFeeTx
		} else {
			tx = fpFeeTx
		}
	}
	// Fee transaction with outputs is already finished.
	if fpFeeTx != nil && len(fpFeeTx.TxOut) != 0 {
		return nil
	}
	// When both transactions are nil, create a new empty transaction.
	if tx == nil {
		tx = wire.NewMsgTx()
	}

	if fee == 0 {
		err := fp.receiveFeeAddress()
		if err != nil {
			return err
		}
	}

	return fp.newFeeTx(tx)
}

// newFeeTx gives the job a finished fee tx for the VSP's current quote,
// assigning it to tx if not nil, and records it as the ticket's.  tx may have
// inputs to spend.
//
// So that a ticket's fee is not paid twice, an earlier fee tx that pays the quote
// is used again.  Otherwise the new one spends all of its inputs and takes its
// place in the wallet.  One that is mined or published is not replaced: the job
// keeps it, and errFeeTxSettled is returned if it does not pay the quote.  If the
// wallet no longer has the earlier one, the new one spends its first input.
func (fp *vspFeePayment) newFeeTx(tx *wire.MsgTx) error {
	ctx := fp.ctx
	w := fp.client.wallet

	fp.mu.Lock()
	fee := fp.fee
	feeAddr := fp.feeAddr
	fp.mu.Unlock()

	synced := false
	if n, err := w.NetworkBackend(); err == nil {
		synced, _ = n.Synced(ctx)
	}
	// find looks for the earlier fee tx and the inputs a new one must spend.
	find := func(dbtx walletdb.ReadTx) (feeTx *udb.TxDetails, settled bool, ins []*wire.TxIn, err error) {
		if fp.ticket.feeDone(dbtx, fp.client.URL) {
			return nil, false, nil, errStopped
		}
		feeTx, settled, err = fp.ticket.earlierFeeTx(ctx, dbtx, feeAddr)
		if err != nil {
			return nil, false, nil, err
		}
		if feeTx != nil {
			return feeTx, settled, feeTx.MsgTx.TxIn, nil
		}
		if err := fp.ticket.checkNoFeeTxMissing(dbtx, synced); err != nil {
			return nil, false, nil, err
		}
		coin, err := fp.ticket.feeCoin(dbtx)
		if coin != nil {
			ins = []*wire.TxIn{coin}
		}
		return nil, false, ins, err
	}
	var prev *udb.TxDetails
	var settled bool
	var ins []*wire.TxIn
	err := walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
		var err error
		prev, settled, ins, err = find(dbtx)
		return err
	})
	if errors.Is(err, werrors.NotExist) || errors.Is(err, errStopped) {
		// The ticket was pruned, or its fee settled, meanwhile.
		if err := fp.removedExpiredOrSpent("reconcile payment", fp.reconcilePayment); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	use := func(feeTx *wire.MsgTx) {
		fp.mu.Lock()
		if tx == nil {
			tx = feeTx
		} else if tx != feeTx {
			*tx = *feeTx
		}
		fp.feeTx = tx
		fp.feeHash = tx.TxHash()
		fp.mu.Unlock()
	}

	if prev != nil {
		again := paidTo(&prev.MsgTx, feeAddr) >= fee
		if again || settled {
			err := walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
				// Another client may have paid another VSP meanwhile.
				if fp.ticket.feeDone(dbtx, fp.client.URL) {
					return errStopped
				}
				return fp.ticket.putFee(dbtx, udb.VSPFeeProcessPaid, prev.Hash, fp.client.URL, fp.client.PubKey)
			})
			if errors.Is(err, errStopped) {
				if err := fp.removedExpiredOrSpent("reconcile payment", fp.reconcilePayment); err != nil {
					return err
				}
			}
			if err != nil {
				return err
			}
			use(&prev.MsgTx)
			if !again {
				return fmt.Errorf("%w: %v", errFeeTxSettled, &prev.Hash)
			}
			return nil
		}
	}

	feeTx := tx
	if feeTx == nil || len(ins) != 0 || len(feeTx.TxOut) != 0 {
		feeTx = wire.NewMsgTx()
	}
	for _, in := range ins {
		feeTx.AddTxIn(wire.NewTxIn(&in.PreviousOutPoint, in.ValueIn, nil))
	}
	err = w.createVspPayment(ctx, feeTx, fee, feeAddr, fp.policy.FeeAcct, fp.policy.ChangeAcct,
		func(dbtx walletdb.ReadWriteTx) error {
			// Another client's job for the ticket, or a block, may
			// have added a fee tx meanwhile.
			now, settled, nowIns, err := find(dbtx)
			switch {
			case err != nil:
				return err
			case settled || (now == nil) != (prev == nil) || now != nil && now.Hash != prev.Hash,
				len(nowIns) != len(ins):
				return errors.New("the ticket's fee tx changed meanwhile")
			case prev != nil:
				ns := dbtx.ReadWriteBucket(wtxmgrNamespaceKey)
				err = w.txStore.RemoveUnconfirmed(ns, &prev.MsgTx, &prev.Hash)
			}
			if err != nil {
				return err
			}
			return fp.ticket.putNewFeeTx(dbtx, feeTx, prev, fp.client.URL, fp.client.PubKey)
		})
	if errors.Is(err, errStopped) {
		if err := fp.removedExpiredOrSpent("reconcile payment", fp.reconcilePayment); err != nil {
			return err
		}
	}
	if err != nil {
		return fmt.Errorf("unable to create VSP fee tx for ticket %v: %w", fp.ticket, err)
	}
	use(feeTx)
	if prev != nil {
		w.NtfnServer.notifyRemovedTransaction(prev.Hash)
		fp.client.log.Infof("Ticket %v: fee tx %v replaced by %v", fp.ticket,
			&prev.Hash, feeTx.TxHash())
	}

	// nothing scheduled
	return nil
}

// forgetReplacedFeeTx makes the job drop a finished fee tx the wallet no longer
// holds: another client's job for the ticket replaced it, or a block did.
// newFeeTx then finds the one in its place.
func (fp *vspFeePayment) forgetReplacedFeeTx() {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if fp.feeTx == nil || len(fp.feeTx.TxOut) == 0 {
		return
	}
	hash := fp.feeTx.TxHash()
	if !fp.client.wallet.holdsTx(fp.ctx, &hash) {
		fp.feeTx = nil
		fp.fee = 0
	}
}

// paidTo returns what the first VAR output of tx paying to addr pays, as the VSP
// counts it, or -1 if none does.
func paidTo(tx *wire.MsgTx, addr stdaddr.Address) dcrutil.Amount {
	vers, script := addr.PaymentScript()
	for _, out := range tx.TxOut {
		if out.CoinType == cointype.CoinTypeVAR && out.Version == vers && bytes.Equal(out.PkScript, script) {
			return dcrutil.Amount(out.Value)
		}
	}
	return -1
}

func (c *VSPClient) status(ctx context.Context, ticket *VSPTicket) (*types.TicketStatusResponse, error) {

	req := types.TicketStatusRequest{
		TicketHash: ticket.Hash().String(),
	}

	resp, err := c.Client.TicketStatus(ctx, req, ticket.CommitmentAddr())
	if err != nil {
		return nil, err
	}

	// TODO: validate server timestamp.

	return resp, nil
}

func (c *VSPClient) setVoteChoices(ctx context.Context, ticket *VSPTicket,
	choices map[string]string, tspendPolicy map[string]string, treasuryPolicy map[string]string) error {

	req := types.SetVoteChoicesRequest{
		Timestamp:      time.Now().Unix(),
		TicketHash:     ticket.Hash().String(),
		VoteChoices:    choices,
		TSpendPolicy:   tspendPolicy,
		TreasuryPolicy: treasuryPolicy,
	}

	_, err := c.Client.SetVoteChoices(ctx, req, ticket.CommitmentAddr())
	if err != nil {
		return err
	}

	// TODO: validate server timestamp.

	return nil
}

func (fp *vspFeePayment) reconcilePayment() error {
	ctx := fp.ctx

	// stop processing if ticket is expired, spent or pruned, or wait
	// for the rescan
	if err := fp.removedExpiredOrSpent("reconcile payment", fp.reconcilePayment); err != nil {
		return err
	}

	// A fee amount and address must have been created by this point.
	// Ensure that the fee transaction can be created, otherwise reschedule
	// this method until it is.
	fp.forgetReplacedFeeTx()
	fp.mu.Lock()
	feeTx := fp.feeTx
	startHash := fp.feeHash
	fp.mu.Unlock()
	if feeTx == nil || len(feeTx.TxOut) == 0 {
		err := fp.makeFeeTx(nil)
		if err != nil {
			var apiErr types.ErrorResponse
			isAPIErr := errors.As(err, &apiErr)
			// A fee tx a concurrent Process call made meanwhile sets a
			// new hash.
			fp.mu.Lock()
			made := fp.feeHash != startHash
			fp.mu.Unlock()
			switch {
			case isAPIErr && apiErr.Code == types.ErrTicketCannotVote:
				fp.remove("ticket cannot vote")
			case isAPIErr && apiErr.Code == types.ErrFeeAlreadyReceived:
				return fp.recordReceivedFee()
			case errors.Is(err, errStopped):
				// Nothing to retry.
			case errors.Is(err, errFeeTooHigh) && !made:
				// Retrying every few minutes is not worth it.  Mark the
				// fee errored so that a later Process call for the
				// ticket retries it.
				if markErr := fp.ticket.UpdateFeeErrored(ctx, fp.client.URL, fp.client.PubKey); markErr != nil {
					fp.client.log.Errorf("Ticket %v: mark fee errored: %v", fp.ticket, markErr)
				}
				fp.remove("VSP fee above the configured maximum")
			default:
				// Try again, as with failures to submit the payment.
				// Unless a concurrent Process call made a fee tx
				// meanwhile, ask the VSP for the fee again, as it may
				// have received one, and start from a new fee tx: the
				// failed one may be half built, or hold inputs a ticket
				// purchase has since unlocked.
				fp.mu.Lock()
				if !made {
					fp.fee = 0
					fp.feeTx = nil
				}
				fp.mu.Unlock()
				fp.schedule("reconcile payment", fp.reconcilePayment)
			}
			return err
		}
	}

	// A fee address has been obtained, and the fee transaction has been
	// created, but it is unknown if the VSP has received the fee and will
	// vote using the ticket.
	//
	// If the fee is mined, then check the status of the ticket and payment
	// with the VSP, to ensure that it has marked the fee payment as paid.
	//
	// If the fee is not mined, an API call with the VSP is used so it may
	// receive and publish the transaction.  A follow up on the ticket
	// status is scheduled for some time in the future.

	err := fp.submitPayment()
	fp.mu.Lock()
	feeHash := fp.feeHash
	fp.mu.Unlock()
	switch {
	case isFeeAlreadyReceived(err):
		// The VSP may still be holding the fee tx unbroadcast, so it
		// stays unpublished until confirmPayment sees it broadcast or,
		// in SPV mode, a peer relays it.
		err = nil
	case errors.Is(err, errFeeTooHigh):
		// As above; submitPayment marked the fee errored.
		fp.remove("VSP fee above the configured maximum")
		return err
	}
	if err != nil {
		// Nothing left to try except trying again.
		fp.schedule("reconcile payment", fp.reconcilePayment)
		return err
	}

	err = fp.ticket.UpdateFeePaid(ctx, feeHash, fp.client.URL, fp.client.PubKey)
	if err != nil {
		// Without a timer the payment would never be retried.
		fp.schedule("reconcile payment", fp.reconcilePayment)
		return err
	}

	return fp.confirmPayment()

	/*
		// TODO: for each input, c.Wallet.UnlockOutpoint(&outpoint.Hash, outpoint.Index)
		// — or let the published tx replace the unpublished one, and unlock
		// outpoints as it is processed.

	*/
}

// isFeeAlreadyReceived reports whether err is the VSP saying it already holds
// a fee tx for the ticket.
func isFeeAlreadyReceived(err error) bool {
	var apiErr types.ErrorResponse
	return errors.As(err, &apiErr) && apiErr.Code == types.ErrFeeAlreadyReceived
}

// recordReceivedFee records as paid the fee of a ticket the VSP already holds a
// fee tx for, and confirms it.  The VSP answers a fee address request with
// ErrFeeAlreadyReceived then, for example for a fee paid before the wallet was
// restored from seed.  The record names the fee tx the VSP names, unless it names
// one the wallet has.  The job stops using its fee quote, so a retry asks the VSP
// again.
func (fp *vspFeePayment) recordReceivedFee() error {
	ctx := fp.ctx

	fp.mu.Lock()
	fp.feeTx = nil
	fp.fee = 0
	fp.mu.Unlock()

	status, err := fp.client.status(ctx, fp.ticket)
	var feeHash *chainhash.Hash
	if err == nil {
		feeHash, err = chainhash.NewHashFromStr(status.FeeTxHash)
	}
	if err == nil && *feeHash == (chainhash.Hash{}) {
		err = fmt.Errorf("VSP reports a received fee but no fee tx hash")
	}
	if err == nil {
		err = fp.ticket.UpdateFeePaid(ctx, *feeHash, fp.client.URL, fp.client.PubKey)
	}
	var recorded chainhash.Hash
	if err == nil {
		recorded, err = fp.ticket.FeeHash(ctx)
	}
	if err != nil {
		fp.schedule("reconcile payment", fp.reconcilePayment)
		return err
	}
	fp.mu.Lock()
	fp.feeHash = recorded
	fp.mu.Unlock()
	return fp.confirmPayment()
}

// submitPayment sends the job's fee tx to the VSP.  If the VSP refuses it, the
// VSP is asked for a new quote, and the same fee tx or one that replaces it is
// sent once more.  If that fails too, the fee is marked errored.
func (fp *vspFeePayment) submitPayment() error {
	err := fp.sendFeeTx()
	if !feeTxRefused(err) {
		return err
	}
	fp.client.log.Warnf("Ticket %v: %v; asking for a new quote", fp.ticket, err)

	err = fp.receiveFeeAddress()
	if isFeeAlreadyReceived(err) {
		return err
	}
	if err == nil {
		fp.mu.Lock()
		feeTx := fp.feeTx
		fp.mu.Unlock()
		err = fp.newFeeTx(feeTx)
	}
	if err == nil {
		err = fp.sendFeeTx()
		if !feeTxRefused(err) {
			return err
		}
	}
	if errors.Is(err, errStopped) || errors.Is(err, errCatchingUp) {
		return err
	}
	// The next attempt sends the fee tx again, or asks for a new quote.
	fp.mu.Lock()
	fp.fee = 0
	fp.mu.Unlock()
	markErr := fp.ticket.UpdateFeeErrored(fp.ctx, fp.client.URL, fp.client.PubKey)
	if markErr != nil {
		fp.client.log.Errorf("Ticket %v: mark fee errored: %v", fp.ticket, markErr)
	}
	return err
}

// feeTxRefused reports whether err is the VSP refusing the fee tx it was sent.
func feeTxRefused(err error) bool {
	var apiErr types.ErrorResponse
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.Code {
	case types.ErrFeeExpired, types.ErrFeeTooSmall, types.ErrUnknownTicket,
		types.ErrInvalidFeeTx, types.ErrCannotBroadcastFee,
		types.ErrCannotBroadcastFeeUnknownOutputs:
		return true
	}
	return false
}

// sendFeeTx makes the fee tx if the job has none yet, and sends it to the VSP.
func (fp *vspFeePayment) sendFeeTx() (err error) {
	ctx := fp.ctx

	// stop processing if ticket is expired, spent or pruned, or wait
	// for the rescan
	if err := fp.removedExpiredOrSpent("reconcile payment", fp.reconcilePayment); err != nil {
		return err
	}

	// submitting a payment requires the fee tx to already be created.
	fp.mu.Lock()
	feeTx := fp.feeTx
	fp.mu.Unlock()
	if feeTx == nil {
		feeTx = new(wire.MsgTx)
	}
	if len(feeTx.TxOut) == 0 {
		err := fp.makeFeeTx(feeTx)
		if err != nil {
			return err
		}
	}

	// Retrieve voting preferences
	voteChoices, err := fp.ticket.AgendaChoices(ctx)
	if err != nil {
		return err
	}

	feeTxHex, err := marshalTx(feeTx)
	if err != nil {
		return err
	}

	if err := fp.ticket.recordSentFeeTx(ctx, feeTx); err != nil {
		return err
	}

	req := types.PayFeeRequest{
		Timestamp:      time.Now().Unix(),
		TicketHash:     fp.ticket.Hash().String(),
		FeeTx:          feeTxHex,
		VotingKey:      fp.ticket.VotingKey(),
		VoteChoices:    voteChoices,
		TSpendPolicy:   fp.ticket.TSpendPolicy(),
		TreasuryPolicy: fp.ticket.TreasuryKeyPolicy(),
	}

	_, err = fp.client.PayFee(ctx, req, fp.ticket.CommitmentAddr())
	if err != nil {
		return fmt.Errorf("payfee: %w", err)
	}

	// TODO - validate server timestamp?

	fp.client.log.Infof("successfully processed %v", fp.ticket)
	return nil
}

// confirmPayment will remove the fee payment processing when the fee has
// reached sufficient confirmations, and reschedule itself if the fee is not
// confirmed yet.  If the VSP does not hold a good fee tx for the ticket, this
// will schedule another reconcile.
func (fp *vspFeePayment) confirmPayment() error {
	unpaid, err := fp.checkPayment()
	if unpaid {
		fp.schedule("reconcile payment", fp.reconcilePayment)
	}
	return err
}

// checkPayment is confirmPayment, except that it schedules nothing when the VSP
// does not hold a good fee tx for the ticket.  It then reports unpaid.
func (fp *vspFeePayment) checkPayment() (unpaid bool, err error) {
	ctx := fp.ctx

	// stop processing if ticket is expired, spent or pruned, or wait
	// for the rescan
	if err := fp.removedExpiredOrSpent("confirm payment", fp.confirmPayment); err != nil {
		return false, err
	}

	defer func() {
		if err != nil && !errors.Is(err, errStopped) {
			fp.schedule("reconcile payment", fp.reconcilePayment)
		}
	}()

	status, err := fp.client.status(ctx, fp.ticket)
	var apiErr types.ErrorResponse
	if errors.As(err, &apiErr) && apiErr.Code == types.ErrUnknownTicket {
		fp.client.log.Warnf("VSP does not know ticket %v -- restarting payment", fp.ticket)
		return true, nil
	}
	if err != nil {
		fp.client.log.Warnf("Rescheduling status check for %v: %v", fp.ticket, err)
		fp.schedule("confirm payment", fp.confirmPayment)
		return false, nil
	}

	fp.mu.Lock()
	feeHash := fp.feeHash
	fp.mu.Unlock()

	switch status.FeeTxStatus {
	case "received":
		// VSP has received the fee tx but has not yet broadcast it.
		// VSP will only broadcast the tx when ticket has 6+ confirmations.
		fp.schedule("confirm payment", fp.confirmPayment)
		return false, nil
	case "broadcast":
		fp.client.log.Infof("VSP has successfully sent the fee tx for %v", fp.ticket)
		// Broadcasted, but not confirmed.  The network knows the fee tx
		// now, so its change may be spent before it is mined.  A fee tx
		// other than the VSP's stays unpublished.
		if status.FeeTxHash == feeHash.String() {
			err = fp.client.wallet.SetPublished(ctx, &feeHash, true)
			if err != nil {
				return false, err
			}
		}
		fp.schedule("confirm payment", fp.confirmPayment)
		return false, nil
	case "confirmed":
		vspHash, err := chainhash.NewHashFromStr(status.FeeTxHash)
		if err == nil && *vspHash != (chainhash.Hash{}) {
			feeHash = *vspHash
		}
		// Removed only once recorded: a removed job's retry does nothing.
		err = fp.ticket.UpdateFeeConfirmed(ctx, feeHash, fp.client.URL, fp.client.PubKey)
		if err != nil {
			return false, err
		}
		fp.remove("confirmed by VSP")
		// nothing scheduled
		return false, nil
	case "error":
		fp.client.log.Warnf("VSP failed to broadcast feetx for %v -- restarting payment",
			fp.ticket)
		return true, nil
	case "none":
		fp.client.log.Warnf("VSP has no feetx for %v -- restarting payment", fp.ticket)
		return true, nil
	default:
		// TODO: transition fp into a dedicated unknown/error state instead
		// of just logging and asking again.
		fp.client.log.Warnf("VSP responded with unknown FeeTxStatus %q for %v",
			status.FeeTxStatus, fp.ticket)
		fp.schedule("confirm payment", fp.confirmPayment)
	}

	return false, nil
}

func marshalTx(tx *wire.MsgTx) (string, error) {
	var buf bytes.Buffer
	buf.Grow(tx.SerializeSize() * 2)
	err := tx.Serialize(hex.NewEncoder(&buf))
	return buf.String(), err
}
