// Copyright (c) 2023-2024 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
	"github.com/monetarium/monetarium-node/blockchain/stake"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/txscript/stdscript"
	"github.com/monetarium/monetarium-node/wire"
)

type VSPTicket struct {
	// Fields set during creation and never change.
	hash           *chainhash.Hash
	rawTx          *wire.MsgTx
	parentTx       *wire.MsgTx
	commitmentAddr stdaddr.StakeAddress
	votingAddr     stdaddr.StakeAddress
	votingKey      string

	// Fields which can change after creation. Protected with a mutex.
	mu     sync.Mutex
	live   int32
	expiry int32

	wallet *Wallet
}

// NewVSPTicket ensures the provided hash refers to a ticket with exactly 3
// outputs. It returns a VSPTicket instance containing all of the information
// necessary to register the ticket with a VSP.
func (w *Wallet) NewVSPTicket(ctx context.Context, hash *chainhash.Hash) (*VSPTicket, error) {
	txs, _, err := w.GetTransactionsByHashes(ctx, []*chainhash.Hash{hash})
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve ticket: %w", err)
	}

	ticketTx := txs[0]

	if !stake.IsSStx(ticketTx) {
		return nil, fmt.Errorf("%v is not a ticket", hash)
	}

	if len(ticketTx.TxOut) != 3 {
		return nil, fmt.Errorf("ticket %v has multiple commitments", hash)
	}

	_, addrs := stdscript.ExtractAddrs(ticketTx.TxOut[0].Version, ticketTx.TxOut[0].PkScript, w.chainParams)
	if len(addrs) != 1 {
		return nil, fmt.Errorf("cannot parse voting addr for ticket %v", hash)
	}

	var votingAddr stdaddr.StakeAddress
	switch addr := addrs[0].(type) {
	case stdaddr.StakeAddress:
		votingAddr = addr
	default:
		return nil, fmt.Errorf("address cannot be used for voting rights: %v", addrs[0])
	}

	commitmentAddr, err := stake.AddrFromSStxPkScrCommitment(ticketTx.TxOut[1].PkScript, w.chainParams)
	if err != nil {
		return nil, fmt.Errorf("cannot parse commitment address: %w", err)
	}

	votingKey, err := w.DumpWIFPrivateKey(ctx, votingAddr)
	if err != nil {
		return nil, err
	}

	parentHash := ticketTx.TxIn[0].PreviousOutPoint.Hash
	txs, _, err = w.GetTransactionsByHashes(ctx, []*chainhash.Hash{&parentHash})
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve parent %v of ticket: %w",
			parentHash, err)
	}
	parentTx := txs[0]

	return &VSPTicket{
		hash:           hash,
		rawTx:          ticketTx,
		parentTx:       parentTx,
		votingAddr:     votingAddr,
		commitmentAddr: commitmentAddr,
		votingKey:      votingKey,

		wallet: w,
	}, nil
}

func (v *VSPTicket) Expired(ctx context.Context) bool {
	_, tipHeight := v.wallet.MainChainTip(ctx)

	expires := v.ExpiryHeight(ctx)

	return expires > 0 && tipHeight >= expires
}

// calcHeights checks if the ticket has been mined, and if so, sets the live
// height and expiry height fields. Should be called with mutex already held.
func (v *VSPTicket) calcHeights(ctx context.Context) {
	minedHeight, err := v.TxBlock(ctx)
	if errors.Is(err, errors.NotExist) {
		// Pruned, or not recorded yet while the wallet catches up.
		return
	}
	if err != nil {
		// This is not expected to ever error, as the ticket has already been
		// fetched from the wallet at least one before this point is reached.
		log.Errorf("Failed to query block which mines ticket: %v", err)
		return
	}

	if minedHeight < 2 {
		return
	}

	// Note the off-by-one; this is correct. Tickets become live one block after
	// the params would indicate.
	v.live = minedHeight + int32(v.wallet.chainParams.TicketMaturity) + 1
	v.expiry = v.live + int32(v.wallet.chainParams.TicketExpiry)
}

// ExpiryHeight returns the height at which the ticket expires. Returns zero if
// the block is not yet mined.
func (v *VSPTicket) ExpiryHeight(ctx context.Context) int32 {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.expiry == 0 {
		v.calcHeights(ctx)
	}

	return v.expiry
}

// LiveHeight returns the height at which the ticket becomes live. Returns zero
// if the block is not yet mined.
func (v *VSPTicket) LiveHeight(ctx context.Context) int32 {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.live == 0 {
		v.calcHeights(ctx)
	}

	return v.live
}

func (v *VSPTicket) String() string {
	return v.hash.String()
}
func (v *VSPTicket) Hash() *chainhash.Hash {
	return v.hash
}
func (v *VSPTicket) RawTx() *wire.MsgTx {
	return v.rawTx
}
func (v *VSPTicket) ParentTx() *wire.MsgTx {
	return v.parentTx
}
func (v *VSPTicket) CommitmentAddr() stdaddr.StakeAddress {
	return v.commitmentAddr
}
func (v *VSPTicket) VotingAddr() stdaddr.StakeAddress {
	return v.votingAddr
}
func (v *VSPTicket) VotingKey() string {
	return v.votingKey
}

func (v *VSPTicket) AgendaChoices(ctx context.Context) (map[string]string, error) {
	choices, _, err := v.wallet.AgendaChoices(ctx, v.hash)
	if err != nil {
		return nil, err
	}

	return choices, nil
}

// TSpendPolicyForTicket returns all of the tspend policies set for a single
// ticket. It does not consider the global wallet setting.
func (v *VSPTicket) TSpendPolicy() map[string]string {
	w := v.wallet
	w.stakeSettingsLock.Lock()
	defer w.stakeSettingsLock.Unlock()

	policies := make(map[string]string)
	for key, value := range w.vspTSpendPolicy {
		if key.Ticket.IsEqual(v.hash) {
			var choice string
			switch value {
			case stake.TreasuryVoteYes:
				choice = "yes"
			case stake.TreasuryVoteNo:
				choice = "no"
			default:
				choice = "abstain"
			}
			policies[key.TSpend.String()] = choice
		}
	}
	return policies
}

// TreasuryKeyPolicy returns all of the treasury key policies set for a single
// ticket. It does not consider the global wallet setting.
func (v *VSPTicket) TreasuryKeyPolicy() map[string]string {
	w := v.wallet
	w.stakeSettingsLock.Lock()
	defer w.stakeSettingsLock.Unlock()

	policies := make(map[string]string)
	for key, value := range w.vspTSpendKeyPolicy {
		if key.Ticket.IsEqual(v.hash) {
			var choice string
			switch value {
			case stake.TreasuryVoteYes:
				choice = "yes"
			case stake.TreasuryVoteNo:
				choice = "no"
			default:
				choice = "abstain"
			}
			policies[key.TreasuryKey] = choice
		}
	}
	return policies
}

func (v *VSPTicket) Spent(ctx context.Context) bool {
	ticketOut := wire.OutPoint{Hash: *v.hash, Index: 0, Tree: 1}
	_, _, err := v.wallet.Spender(ctx, &ticketOut)
	return err == nil
}

// Pruned reports whether the wallet no longer has the ticket, e.g. an unmined
// ticket pruned at its expiry height.
func (v *VSPTicket) Pruned(ctx context.Context) bool {
	_, err := v.TxBlock(ctx)
	return errors.Is(err, errors.NotExist)
}

func (v *VSPTicket) TxBlock(ctx context.Context) (int32, error) {
	_, height, err := v.wallet.TxBlock(ctx, v.hash)
	return height, err
}

func (v *VSPTicket) UpdateFeeConfirmed(ctx context.Context, feeHash chainhash.Hash, host string, pubkey []byte) error {
	return walletdb.Update(ctx, v.wallet.db, func(dbtx walletdb.ReadWriteTx) error {
		return v.putFee(dbtx, udb.VSPFeeProcessConfirmed, feeHash, host, pubkey)
	})
}

func (v *VSPTicket) UpdateFeePaid(ctx context.Context, feeHash chainhash.Hash, host string, pubkey []byte) error {
	return walletdb.Update(ctx, v.wallet.db, func(dbtx walletdb.ReadWriteTx) error {
		return v.putFee(dbtx, udb.VSPFeeProcessPaid, feeHash, host, pubkey)
	})
}

func (v *VSPTicket) UpdateFeeStarted(ctx context.Context, feeHash chainhash.Hash, host string, pubkey []byte) error {
	return walletdb.Update(ctx, v.wallet.db, func(dbtx walletdb.ReadWriteTx) error {
		return v.putFee(dbtx, udb.VSPFeeProcessStarted, feeHash, host, pubkey)
	})
}

// UpdateFeeErrored records that the ticket's fee needs to be paid.
func (v *VSPTicket) UpdateFeeErrored(ctx context.Context, host string, pubkey []byte) error {
	return walletdb.Update(ctx, v.wallet.db, func(dbtx walletdb.ReadWriteTx) error {
		return v.putFee(dbtx, udb.VSPFeeProcessErrored, chainhash.Hash{}, host, pubkey)
	})
}

// putFee records the ticket's fee.  So that a fee is not paid twice, a confirmed
// one stays confirmed, and an attempt at one VSP that starts or fails does not
// change one paid to another, whether or not the wallet has the fee tx.  An errored
// one stays errored until it is paid.  While the wallet has the recorded fee tx,
// the record goes on naming it, not feeHash: the next payment starts from it.
func (v *VSPTicket) putFee(dbtx walletdb.ReadWriteTx, status udb.FeeStatus, feeHash chainhash.Hash,
	host string, pubkey []byte) error {

	rec := &udb.VSPTicket{
		FeeHash:     feeHash,
		FeeTxStatus: uint32(status),
		Host:        host,
		PubKey:      pubkey,
	}
	old, err := udb.GetVSPTicket(dbtx, *v.hash)
	if err != nil && !errors.Is(err, errors.NotExist) {
		return err
	}
	if err == nil {
		if old.FeeTxStatus == uint32(udb.VSPFeeProcessConfirmed) && status != udb.VSPFeeProcessConfirmed {
			return nil
		}
		if (status == udb.VSPFeeProcessStarted || status == udb.VSPFeeProcessErrored) && v.feeDone(dbtx, host) {
			return nil
		}
		if v.wallet.txStore.ExistsTx(dbtx.ReadBucket(wtxmgrNamespaceKey), &old.FeeHash) {
			rec.FeeHash = old.FeeHash
		}
		// Or UnprocessedTickets no longer lists it if the attempt is cut off.
		if status == udb.VSPFeeProcessStarted && old.FeeTxStatus == uint32(udb.VSPFeeProcessErrored) {
			rec.FeeTxStatus = old.FeeTxStatus
		}
		rec.FeeCoin, rec.FeeTxs = old.FeeCoin, old.FeeTxs
	}
	return udb.SetVSPTicket(dbtx, v.hash, rec)
}

// putNewFeeTx records feeTx, which the wallet made to pay the ticket's fee, in
// place of prev, if not nil.
func (v *VSPTicket) putNewFeeTx(dbtx walletdb.ReadWriteTx, feeTx *wire.MsgTx, prev *udb.TxDetails,
	host string, pubkey []byte) error {

	hash := feeTx.TxHash()
	err := v.putFee(dbtx, udb.VSPFeeProcessPaid, hash, host, pubkey)
	if err != nil {
		return err
	}
	rec, err := udb.GetVSPTicket(dbtx, *v.hash)
	if err != nil {
		return err
	}
	rec.FeeHash = hash // whichever tx the VSP named
	rec.FeeCoin = feeTx.TxIn[0].PreviousOutPoint
	// An earlier version may have made prev.
	if prev != nil && !slices.Contains(rec.FeeTxs, prev.Hash) {
		rec.FeeTxs = append(rec.FeeTxs, prev.Hash)
	}
	rec.FeeTxs = append(rec.FeeTxs, hash)
	return udb.UpdateVSPTicket(dbtx, v.hash, rec)
}

// recordSentFeeTx completes a record that names feeTx but was written by an
// earlier version, without the fee txs and their first input.
func (v *VSPTicket) recordSentFeeTx(ctx context.Context, feeTx *wire.MsgTx) error {
	return walletdb.Update(ctx, v.wallet.db, func(dbtx walletdb.ReadWriteTx) error {
		rec, err := udb.GetVSPTicket(dbtx, *v.hash)
		if errors.Is(err, errors.NotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(rec.FeeTxs) != 0 || rec.FeeHash != feeTx.TxHash() {
			return nil
		}
		rec.FeeCoin = feeTx.TxIn[0].PreviousOutPoint
		rec.FeeTxs = []chainhash.Hash{rec.FeeHash}
		return udb.UpdateVSPTicket(dbtx, v.hash, rec)
	})
}

// feeCoin returns the input that a new fee tx must spend when the wallet no longer
// has the last one it made for the ticket: that one, or one it replaced, may still
// be mined.  It is nil if none is recorded, or if none of them can be mined, as a
// mined tx spends the output or the wallet lost it.
func (v *VSPTicket) feeCoin(dbtx walletdb.ReadTx) (*wire.TxIn, error) {
	info, err := udb.GetVSPTicket(dbtx, *v.hash)
	if errors.Is(err, errors.NotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	txStore, coin := v.wallet.txStore, &info.FeeCoin
	spender, _, err := txStore.Spender(dbtx, coin)
	switch {
	case errors.Is(err, errors.Invalid):
		return nil, nil // none recorded, or not in the wallet
	case errors.Is(err, errors.NotExist):
		d, err := txStore.TxDetails(dbtx.ReadBucket(wtxmgrNamespaceKey), &coin.Hash)
		if err != nil {
			return nil, err
		}
		return wire.NewTxIn(coin, d.MsgTx.TxOut[coin.Index].Value, nil), nil
	case err != nil:
		return nil, err
	}
	hash := spender.TxHash()
	height, err := txStore.TxBlockHeight(dbtx, &hash)
	if err == nil && height < 0 {
		err = errors.Errorf("output %v of an earlier fee tx is spent by unmined tx %v", coin, &hash)
	}
	return nil, err
}

// feeDone reports whether a payment to host has nothing left to do: the fee is
// confirmed, or paid to another VSP.
func (v *VSPTicket) feeDone(dbtx walletdb.ReadTx, host string) bool {
	info, err := udb.GetVSPTicket(dbtx, *v.hash)
	if err != nil {
		return false
	}
	switch udb.FeeStatus(info.FeeTxStatus) {
	case udb.VSPFeeProcessConfirmed:
		return true
	case udb.VSPFeeProcessPaid:
		return info.Host != "" && !SameVSPHost(info.Host, host)
	}
	return false
}

func (v *VSPTicket) FeeHash(ctx context.Context) (chainhash.Hash, error) {
	return v.wallet.VSPFeeHashForTicket(ctx, v.hash)
}

func (v *VSPTicket) FeeTx(ctx context.Context) (*wire.MsgTx, error) {
	feeHash, err := v.FeeHash(ctx)
	if err != nil {
		return nil, err
	}

	txs, _, err := v.wallet.GetTransactionsByHashes(ctx, []*chainhash.Hash{&feeHash})
	if err != nil {
		return nil, err
	}
	return txs[0], nil
}

// earlierFeeTx returns the fee tx made for the ticket before, or nil.  It is the
// one the ticket's record names.  If the wallet does not have that one, it is one
// the wallet made that pays feeAddr, if not nil, and that no other ticket's
// record names.  settled reports that it must not be replaced: it is mined or
// published, or another ticket's record names it too.  Otherwise, if the record
// has the fee txs made for the ticket, it is one of them.
func (v *VSPTicket) earlierFeeTx(ctx context.Context, dbtx walletdb.ReadTx, feeAddr stdaddr.Address) (
	feeTx *udb.TxDetails, settled bool, err error) {

	txStore := v.wallet.txStore
	ns := dbtx.ReadBucket(wtxmgrNamespaceKey)
	var recorded chainhash.Hash
	var made []chainhash.Hash
	otherTickets := make(map[chainhash.Hash]bool)
	err = udb.ForEachVSPTicket(dbtx, func(h chainhash.Hash, t *udb.VSPTicket) error {
		if h == *v.hash {
			recorded, made = t.FeeHash, t.FeeTxs
		} else {
			otherTickets[t.FeeHash] = true
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	hashes, err := udb.UnpublishedHashes(ns)
	if err != nil {
		return nil, false, err
	}
	unpublished := make(map[chainhash.Hash]bool, len(hashes))
	for _, h := range hashes {
		unpublished[h] = true
	}
	begin, err := txStore.TxBlockHeight(dbtx, v.hash) // -1 if unmined
	if err != nil {
		return nil, false, err
	}

	// A mined fee tx is preferred, then one the network has.
	best := 0
	consider := func(d udb.TxDetails) {
		rank := 1
		switch {
		case d.Height() >= 0:
			rank = 3
		case !unpublished[d.Hash]:
			rank = 2
		}
		final := rank > 1 || otherTickets[d.Hash]
		if !final && len(made) != 0 && !slices.Contains(made, d.Hash) {
			return
		}
		if rank > best {
			best, feeTx, settled = rank, &d, final
		}
	}
	d, err := txStore.TxDetails(ns, &recorded)
	if err == nil {
		consider(*d)
	} else if !errors.Is(err, errors.NotExist) {
		return nil, false, err
	}
	if feeTx != nil || feeAddr == nil {
		return feeTx, settled, nil
	}

	// The fee tx may be mined before the ticket, but was made after the tx
	// the ticket spends.
	if len(v.rawTx.TxIn) != 0 {
		parent, err := txStore.TxBlockHeight(dbtx, &v.rawTx.TxIn[0].PreviousOutPoint.Hash)
		if err == nil && parent >= 0 {
			begin = parent
		}
	}
	err = txStore.RangeTransactions(ctx, ns, begin, -1, func(ds []udb.TxDetails) (bool, error) {
		for _, d := range ds {
			if len(d.Debits) != 0 && !otherTickets[d.Hash] && paidTo(&d.MsgTx, feeAddr) >= 0 {
				consider(d)
			}
		}
		return false, nil
	})
	if err != nil {
		return nil, false, err
	}
	return feeTx, settled, nil
}

// holdsTx reports whether the wallet has the tx, mined or not.  It reports true
// if the wallet cannot be read.
func (w *Wallet) holdsTx(ctx context.Context, hash *chainhash.Hash) bool {
	held := true
	_ = walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
		held = w.txStore.ExistsTx(dbtx.ReadBucket(wtxmgrNamespaceKey), hash)
		return nil
	})
	return held
}

// followMinedFeeTx makes the record of a VSP ticket name rec, a tx being mined, if
// it is one of the fee txs made for the ticket: the wallet drops the ones that
// replaced it, or that it replaced.
func (w *Wallet) followMinedFeeTx(dbtx walletdb.ReadWriteTx, rec *udb.TxRecord) error {
	var tickets []chainhash.Hash
	err := udb.ForEachVSPTicket(dbtx, func(h chainhash.Hash, t *udb.VSPTicket) error {
		if slices.Contains(t.FeeTxs, rec.Hash) {
			tickets = append(tickets, h)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, h := range tickets {
		t, err := udb.GetVSPTicket(dbtx, h)
		if err != nil {
			return err
		}
		t.FeeHash = rec.Hash
		if err := udb.UpdateVSPTicket(dbtx, &h, t); err != nil {
			return err
		}
	}
	return nil
}

// checkNoFeeTxMissing returns errCatchingUp if the wallet may not have recorded
// yet a fee tx mined for the ticket: the ticket is mined, or its record names a
// fee tx, and the wallet is not synced or has blocks to rescan.
func (v *VSPTicket) checkNoFeeTxMissing(dbtx walletdb.ReadTx, synced bool) error {
	height, err := v.wallet.txStore.TxBlockHeight(dbtx, v.hash)
	if err != nil {
		return err
	}
	if height < 0 {
		info, err := udb.GetVSPTicket(dbtx, *v.hash)
		if errors.Is(err, errors.NotExist) || err == nil && info.FeeHash == (chainhash.Hash{}) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	rescanPoint, err := v.wallet.rescanPoint(dbtx)
	if err != nil {
		return err
	}
	if !synced || rescanPoint != nil {
		return errCatchingUp
	}
	return nil
}

type TicketInfo struct {
	FeeHash     chainhash.Hash
	FeeTxStatus uint32
	VSPHostID   uint32
	Host        string
	PubKey      []byte
}

// VSPTicketInfo returns the various information for a given vsp ticket
func (v *VSPTicket) VSPTicketInfo(ctx context.Context) (*TicketInfo, error) {
	var data *udb.VSPTicket
	err := walletdb.View(ctx, v.wallet.db, func(dbtx walletdb.ReadTx) error {
		var err error
		data, err = udb.GetVSPTicket(dbtx, *v.hash)
		if err != nil {
			return err
		}
		return nil
	})
	if err == nil && data == nil {
		err = errors.E(errors.NotExist)
		return nil, err
	} else if data == nil {
		return nil, err
	}
	convertedData := &TicketInfo{
		FeeHash:     data.FeeHash,
		FeeTxStatus: data.FeeTxStatus,
		VSPHostID:   data.VSPHostID,
		Host:        data.Host,
		PubKey:      data.PubKey,
	}
	return convertedData, err
}
