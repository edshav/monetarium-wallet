// Copyright (c) 2023-2024 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/dcrutil"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/decred/slog"
	"github.com/decred/vspd/types/v3"
	vspd "github.com/decred/vspd/client/v4"
	mondstdaddr "github.com/decred/dcrd/txscript/v4/stdaddr"
)

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// vspSignAdapter wraps our SignMessage to use the original mond stdaddr type
// that vspd expects. This is needed because vspd hasn't been migrated to
// monetarium/node yet.
func vspSignAdapter(w *Wallet) func(ctx context.Context, msg string, addr mondstdaddr.Address) ([]byte, error) {
	return func(ctx context.Context, msg string, addr mondstdaddr.Address) ([]byte, error) {
		// Convert mond's Address to our Address by parsing the string representation
		ourAddr, err := stdaddr.DecodeAddress(addr.String(), w.chainParams)
		if err != nil {
			return nil, fmt.Errorf("failed to convert address: %w", err)
		}
		return w.SignMessage(ctx, msg, ourAddr)
	}
}

type VSPPolicy struct {
	MaxFee     dcrutil.Amount
	ChangeAcct uint32 // to derive fee addresses
	FeeAcct    uint32 // to pay fees from, if inputs are not provided to Process
}

type VSPClient struct {
	wallet *Wallet
	policy *VSPPolicy
	*vspd.Client

	mu   sync.Mutex
	jobs map[chainhash.Hash]*vspFeePayment

	// lifetime is the context of background fee work. It is
	// context.Background until SetLifetime replaces it. Guarded by mu, as is
	// policy.MaxFee.
	lifetime context.Context

	log slog.Logger
}

// SetLifetime sets the context that fee jobs started after this call make
// their VSP requests under, in place of context.Background. Canceling it makes
// those requests fail; it does not remove the jobs. A request context would
// fail them too soon. Jobs already started keep their context.
func (c *VSPClient) SetLifetime(ctx context.Context) {
	if ctx == nil {
		return
	}
	c.mu.Lock()
	c.lifetime = ctx
	c.mu.Unlock()
}

// UpdateMaxFee raises the fee cap to fee if fee is higher. The VSP quotes its
// fee from the current ticket price, so the cap of a long-lived client can fall
// behind it. A job still running uses the new cap from its next quote; a job
// that stopped on a fee above the cap does not restart, and its ticket needs a
// new Process call. The cap is stored in the policy the client was created
// with.
func (c *VSPClient) UpdateMaxFee(fee dcrutil.Amount) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if fee > c.policy.MaxFee {
		c.policy.MaxFee = fee
	}
}

func (c *VSPClient) maxFee() dcrutil.Amount {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.policy.MaxFee
}

func (c *VSPClient) lifetimeCtx() context.Context {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lifetime
}

type VSPClientConfig struct {
	// URL specifies the base URL of the VSP
	URL string

	// PubKey specifies the VSP's base64 encoded public key
	PubKey string

	// Default policy for fee payments unless another is provided by the
	// caller.
	Policy *VSPPolicy
}

// vspRequestTimeout bounds each request to the VSP.  Fee processing for a
// ticket holds its lock across these requests, so a VSP that never answers
// would otherwise block every later attempt for that ticket.
var vspRequestTimeout = 30 * time.Second

// maxVSPReply bounds the part of a VSP's reply that is read.  The VSP repeats the
// request in it, with a ticket and its parent tx in hex.
const maxVSPReply = 4 << 20

// vspTransport refuses a JSON null as the VSP's answer and cuts replies at
// maxVSPReply.
type vspTransport struct{ *http.Transport }

func (t vspTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.Transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVSPReply))
	if err != nil {
		return nil, err
	}
	if string(bytes.TrimSpace(body)) == "null" {
		return nil, errors.New("null reply from the VSP")
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

func (w *Wallet) NewVSPClient(cfg VSPClientConfig, log slog.Logger, dialer DialFunc) (*VSPClient, error) {
	if cfg.URL == "" {
		return nil, errors.New("vsp url can not be null")
	}

	if cfg.PubKey == "" {
		return nil, errors.New("vsp pubkey can not be null")
	}

	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	pubKey, err := base64.StdEncoding.DecodeString(cfg.PubKey)
	if err != nil {
		return nil, err
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return nil, errors.Errorf("vsp pubkey is %d bytes, not %d", len(pubKey), ed25519.PublicKeySize)
	}

	client := &vspd.Client{
		URL:    u.String(),
		PubKey: pubKey,
		Sign:   vspSignAdapter(w),
		Log:    log,
	}
	client.Transport = vspTransport{&http.Transport{
		DialContext: dialer,
	}}
	client.Timeout = vspRequestTimeout

	v := &VSPClient{
		wallet:   w,
		policy:   cfg.Policy,
		Client:   client,
		jobs:     make(map[chainhash.Hash]*vspFeePayment),
		lifetime: context.Background(),
		log:      log,
	}
	return v, nil
}

func (c *VSPClient) FeePercentage(ctx context.Context) (float64, error) {
	resp, err := c.Client.VspInfo(ctx)
	if err != nil {
		return -1, err
	}
	return resp.FeePercentage, nil
}

// ProcessUnprocessedTickets adds the provided tickets to the client. Noop if
// a given ticket is already added.
func (c *VSPClient) ProcessUnprocessedTickets(ctx context.Context, tickets []*VSPTicket) {
	var wg sync.WaitGroup

	for _, ticket := range tickets {
		c.mu.Lock()
		fp := c.jobs[*ticket.Hash()]
		c.mu.Unlock()
		if fp != nil {
			// Already processing this ticket with the VSP.
			continue
		}

		// Start processing in the background.
		wg.Add(1)
		go func(t *VSPTicket) {
			defer wg.Done()
			err := c.Process(ctx, t, nil)
			switch {
			case err == nil, errors.Is(err, errStopped), errors.Is(err, errCatchingUp):
			case errors.Is(err, errOtherVSP):
				c.log.Warnf("Ticket %v: %v", t, err)
			default:
				c.log.Error(err)
			}
		}(ticket)
	}

	wg.Wait()
}

// ProcessManagedTickets adds the provided tickets to the client and resumes
// their fee payment process. Noop if a given ticket is already added, or if the
// ticket is not registered with the VSP, or recorded at another one. This is
// used to recover VSP tracking after seed restores.
func (c *VSPClient) ProcessManagedTickets(ctx context.Context, tickets []*VSPTicket) error {
	var errs []error
	for _, ticket := range tickets {
		hash := ticket.Hash()
		c.mu.Lock()
		_, ok := c.jobs[*hash]
		c.mu.Unlock()
		if ok {
			// Already processing this ticket with the VSP.
			continue
		}

		// A ticket recorded at another VSP is not this one's to say
		// anything about.  As in Process, a record without a host is
		// this VSP's.
		info, err := ticket.VSPTicketInfo(ctx)
		if err == nil && info.Host != "" && !SameVSPHost(info.Host, c.Client.URL) {
			continue
		}
		sentHere := err == nil && info.Host != "" && info.FeeHash != (chainhash.Hash{})
		// The fee tx the wallet recorded for the ticket, if it holds it.
		var ownHash chainhash.Hash
		if err == nil && c.wallet.holdsTx(ctx, &info.FeeHash) {
			ownHash = info.FeeHash
		}

		// Make ticketstatus api call and only continue if ticket is
		// found managed by this vsp.  The rest is the same codepath as
		// for processing a new ticket.
		status, err := c.status(ctx, ticket)
		if err != nil && errors.Is(err, errors.Locked) {
			return errors.Join(append(errs, err)...)
		}
		var apiErr types.ErrorResponse
		unknown := errors.As(err, &apiErr) && apiErr.Code == types.ErrUnknownTicket
		if err != nil && !unknown {
			continue
		}

		// Errors below are per ticket: collect them and keep going, or
		// every later ticket would be skipped.
		switch {
		case unknown:
			// Only a ticket this VSP was sent a fee for, and lost.
			if sentHere {
				_ = c.feePayment(ctx, ticket, true)
			}
		case status.FeeTxStatus == "confirmed":
			feeHash, err := chainhash.NewHashFromStr(status.FeeTxHash)
			if err != nil {
				errs = append(errs, errors.Errorf("ticket %v: bad fee hash %q: %v", hash, status.FeeTxHash, err))
				continue
			}
			err = ticket.UpdateFeeConfirmed(ctx, *feeHash, c.Client.URL, c.Client.PubKey)
			if err != nil {
				errs = append(errs, errors.Errorf("ticket %v: record confirmed fee: %w", hash, err))
				continue
			}
		case ownHash != (chainhash.Hash{}):
			// The payment goes on from the wallet's fee tx, whichever
			// one the VSP names.
			_ = c.feePayment(ctx, ticket, true)
		case status.FeeTxHash != "":
			feeHash, err := chainhash.NewHashFromStr(status.FeeTxHash)
			if err != nil {
				errs = append(errs, errors.Errorf("ticket %v: bad fee hash %q: %v", hash, status.FeeTxHash, err))
				continue
			}
			err = ticket.UpdateFeePaid(ctx, *feeHash, c.Client.URL, c.Client.PubKey)
			if err != nil {
				errs = append(errs, errors.Errorf("ticket %v: record paid fee: %w", hash, err))
				continue
			}
			_ = c.feePayment(ctx, ticket, true)
		default:
			// Fee hasn't been paid at the provided VSP, so this should do that if needed.
			_ = c.feePayment(ctx, ticket, false)
		}
	}

	return errors.Join(errs...)
}

// Process begins processing a VSP fee payment for a ticket.  If feeTx contains
// inputs, is used to pay the VSP fee.  Otherwise, new inputs are selected and
// locked to prevent double spending the fee.
//
// feeTx may be nil or may point to an empty transaction. It is modified with
// the inputs and the fee and change outputs before returning without an error.
// The fee transaction is also recorded as unpublised in the wallet, and the fee
// hash is associated with the ticket.  If getting the fee address or making the
// fee tx fails, the caller should unlock the inputs of feeTx, and the fee
// payment does not keep it.  If only submitting it fails, the wallet keeps the
// fee tx and the fee payment retries it.  feeTx is not always updated to a fee
// tx that replaces it after a refusal.  If the VSP already holds a fee tx for the
// ticket, that one is confirmed, and recorded unless the record names one the
// wallet has, and feeTx is left unused.  If the ticket is missing while the
// wallet catches up, Process returns errCatchingUp: the fee payment keeps any fee
// tx and the record, and retries once the rescan is done.
func (c *VSPClient) Process(ctx context.Context, ticket *VSPTicket, feeTx *wire.MsgTx) error {
	vspTicket, err := ticket.VSPTicketInfo(ctx)
	if err != nil && !errors.Is(err, errors.NotExist) {
		return err
	}
	feeStatus := udb.VSPFeeProcessStarted // Will be used if the ticket isn't registered to the vsp yet.
	if vspTicket != nil {
		feeStatus = udb.FeeStatus(vspTicket.FeeTxStatus)
	}

	switch feeStatus {
	case udb.VSPFeeProcessStarted, udb.VSPFeeProcessErrored:
		// If VSPTicket has been started or errored then attempt to create a new fee
		// transaction, submit it then confirm.
		if vspTicket != nil && len(vspTicket.Host) > 0 && !SameVSPHost(vspTicket.Host, c.Client.URL) {
			// One made for another VSP may still be replaced by one
			// for this VSP, unless the network may have it.
			var settled bool
			err := walletdb.View(ctx, c.wallet.db, func(dbtx walletdb.ReadTx) error {
				var err error
				_, settled, err = ticket.earlierFeeTx(ctx, dbtx, nil)
				return err
			})
			if err != nil && !errors.Is(err, errors.NotExist) {
				return err
			}
			if settled {
				return errOtherVSP
			}
		}
		fp := c.feePayment(ctx, ticket, false)
		if fp == nil {
			err := ticket.UpdateFeeErrored(ctx, c.Client.URL, c.Client.PubKey)
			if err != nil {
				return err
			}
			return fmt.Errorf("fee payment cannot be processed")
		}
		// Read the hash before waiting for a scheduled attempt on this
		// ticket to finish: a fee tx it makes meanwhile is the attempt's.
		fp.mu.Lock()
		startHash := fp.feeHash
		fp.mu.Unlock()
		fp.procMu.Lock()
		if !fp.listed() {
			// A scheduled attempt removed this job while Process waited
			// for it.  Start over with the ticket's current job and
			// status rather than pay a second fee from the removed job.
			fp.procMu.Unlock()
			return c.Process(ctx, ticket, feeTx)
		}
		defer fp.procMu.Unlock()
		fp.forgetReplacedFeeTx()
		fp.mu.Lock()
		if fp.feeTx == nil {
			fp.feeTx = feeTx
		}
		fp.mu.Unlock()
		feeErr := fp.receiveFeeAddress()
		if isFeeAlreadyReceived(feeErr) {
			return fp.recordReceivedFee()
		}
		if feeErr == nil {
			feeErr = fp.makeFeeTx(feeTx)
		}
		if feeErr != nil {
			// On failure the caller unlocks the inputs of feeTx, and a
			// later purchase may spend them; after a failed makeFeeTx it
			// may also have outputs but no signatures, so the job must
			// not keep it.  A scheduled attempt that changed the fee hash
			// while Process waited owns the recorded status, which
			// marking it errored would erase.
			fp.mu.Lock()
			madeMeanwhile := fp.feeHash != startHash
			if fp.feeTx == feeTx {
				fp.feeTx = nil
			}
			fp.mu.Unlock()
			// A wait for the rescan keeps the record: its fee tx may be
			// the one the VSP holds for a ticket mined meanwhile.
			if madeMeanwhile || errors.Is(feeErr, errCatchingUp) {
				return feeErr
			}
			if markErr := ticket.UpdateFeeErrored(ctx, c.Client.URL, c.Client.PubKey); markErr != nil {
				return markErr
			}
			return feeErr
		}
		err = fp.submitPayment()
		if isFeeAlreadyReceived(err) {
			return fp.recordReceivedFee()
		}
		if err != nil {
			return err
		}
		fp.mu.Lock()
		feeHash := fp.feeHash
		fp.mu.Unlock()
		return ticket.UpdateFeePaid(ctx, feeHash, c.Client.URL, c.Client.PubKey)
	case udb.VSPFeeProcessPaid:
		// If a VSP ticket has been paid, but confirm payment.
		if len(vspTicket.Host) > 0 && !SameVSPHost(vspTicket.Host, c.Client.URL) {
			// Cannot confirm a paid ticket that is already with another VSP.
			return errOtherVSP
		}
		fp := c.feePayment(ctx, ticket, true)
		if fp == nil {
			// Don't update VSPStatus to Errored if it was already paid or
			// confirmed.
			return fmt.Errorf("fee payment cannot be processed")
		}

		fp.procMu.Lock()
		if !fp.listed() {
			// Removed while Process waited, as above.
			fp.procMu.Unlock()
			return c.Process(ctx, ticket, feeTx)
		}
		defer fp.procMu.Unlock()
		unpaid, err := fp.checkPayment()
		if unpaid {
			return fp.reconcilePayment()
		}
		return err
	case udb.VSPFeeProcessConfirmed:
		// VSPTicket has already been confirmed, there is nothing to process.
		return nil
	}
	return nil
}

// SetVoteChoice takes the provided consensus, tspend and treasury key voting
// preferences, and checks if they match the status of the specified ticket from
// the connected VSP. The status provides the current voting preferences so we
// can just update from there if need be.
func (c *VSPClient) SetVoteChoice(ctx context.Context, ticket *VSPTicket,
	choices map[string]string, tspendPolicy map[string]string, treasuryPolicy map[string]string) error {

	// Retrieve current voting preferences from VSP.
	status, err := c.status(ctx, ticket)
	if err != nil {
		// A ticket the VSP does not know has no choices there to update.
		// Otherwise the VSP keeps the previous choices, so this is not a
		// success.
		var apiErr types.ErrorResponse
		if errors.As(err, &apiErr) && apiErr.Code == types.ErrUnknownTicket {
			c.log.Warnf("VSP %s does not know ticket %s", c.Client.URL, ticket)
			return nil
		}
		return fmt.Errorf("status of ticket %s at VSP %s: %w", ticket, c.Client.URL, err)
	}

	// Check for any mismatch between the provided voting preferences and the
	// VSP preferences to determine if VSP needs to be updated.
	update := false

	// Check consensus vote choices.
	for newAgenda, newChoice := range choices {
		vspChoice, ok := status.VoteChoices[newAgenda]
		if !ok {
			update = true
			break
		}
		if vspChoice != newChoice {
			update = true
			break
		}
	}

	// Check tspend policies.
	for newTSpend, newChoice := range tspendPolicy {
		vspChoice, ok := status.TSpendPolicy[newTSpend]
		if !ok {
			update = true
			break
		}
		if vspChoice != newChoice {
			update = true
			break
		}
	}

	// Check treasury policies.
	for newKey, newChoice := range treasuryPolicy {
		vspChoice, ok := status.TreasuryPolicy[newKey]
		if !ok {
			update = true
			break
		}
		if vspChoice != newChoice {
			update = true
			break
		}
	}

	if !update {
		c.log.Debugf("VSP already has correct vote choices for ticket %s", ticket)
		return nil
	}

	c.log.Debugf("Updating vote choices on VSP for ticket %s", ticket)
	err = c.setVoteChoices(ctx, ticket, choices, tspendPolicy, treasuryPolicy)
	if err != nil {
		return err
	}
	return nil
}

// VSPTicketInfo stores per-ticket info tracked by a VSP Client instance.
type VSPTicketInfo struct {
	TicketHash     chainhash.Hash
	CommitmentAddr stdaddr.StakeAddress
	VotingAddr     stdaddr.StakeAddress
	State          State
	Fee            dcrutil.Amount
	FeeHash        chainhash.Hash

	// TODO: include stuff returned by the status() call?
}

// TrackedTickets returns information about all outstanding tickets tracked by
// a vsp.Client instance.
//
// Currently this returns only info about tickets which fee hasn't been paid or
// confirmed at enough depth to be considered committed to.
func (c *VSPClient) TrackedTickets() []*VSPTicketInfo {
	// Collect all jobs first, to avoid working under two different locks.
	c.mu.Lock()
	jobs := make([]*vspFeePayment, 0, len(c.jobs))
	for _, job := range c.jobs {
		jobs = append(jobs, job)
	}
	c.mu.Unlock()

	tickets := make([]*VSPTicketInfo, 0, len(jobs))
	for _, job := range jobs {
		job.mu.Lock()
		tickets = append(tickets, &VSPTicketInfo{
			TicketHash:     *job.ticket.Hash(),
			CommitmentAddr: job.ticket.CommitmentAddr(),
			VotingAddr:     job.ticket.VotingAddr(),
			State:          job.state,
			Fee:            job.fee,
			FeeHash:        job.feeHash,
		})
		job.mu.Unlock()
	}

	return tickets
}
