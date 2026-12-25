// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/decred/vspd/types/v3"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/dcrutil"
	"github.com/monetarium/monetarium-node/wire"
)

// TestVSPFeeAlreadyReceivedKeepsOwnFeeTx checks the ticket's recorded fee tx
// when Process learns that the VSP already holds a fee tx for the ticket.  It
// stays in the wallet and in the record, whether the VSP names it, another or
// none, and whether it confirmed that one or not, so that a later payment goes
// on from it.
func TestVSPFeeAlreadyReceivedKeepsOwnFeeTx(t *testing.T) {
	for _, tc := range []struct {
		name        string
		vspNamesOwn bool                         // the VSP's fee tx is the job's
		hashOnly    bool                         // the job holds the tx's hash but not the tx
		received    bool                         // the VSP's fee tx is not confirmed
		status      func(body []byte) (int, any) // nil: the VSP's fee tx
		failWrites  bool                         // writing the record fails
		retry       bool                         // the failed status or write then succeeds on the retry
	}{
		{name: "VSP names another fee tx"},
		{name: "VSP names another fee tx, not confirmed", received: true},
		{name: "VSP names the job's fee tx", vspNamesOwn: true},
		{name: "fee hash without the tx", hashOnly: true},
		{name: "status request fails", status: func([]byte) (int, any) {
			return apiError(types.ErrInternalError)
		}},
		{name: "VSP names no fee tx", status: func(body []byte) (int, any) {
			return http.StatusOK, types.TicketStatusResponse{FeeTxStatus: "received", Request: body}
		}},
		{name: "recording the VSP's hash fails", failWrites: true},
		{name: "status request fails, then names another fee tx", status: func([]byte) (int, any) {
			return apiError(types.ErrInternalError)
		}, retry: true},
		{name: "recording the VSP's hash fails, then succeeds", failWrites: true, retry: true},
		{name: "VSP names no fee tx, then another", status: func(body []byte) (int, any) {
			return http.StatusOK, types.TicketStatusResponse{FeeTxStatus: "received", Request: body}
		}, retry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			vspFeeHash := chainhash.Hash{0xfe}
			var healed atomic.Bool // the retry's status request succeeds
			c := testVSPClient(ctx, t, func(path string, body []byte) (int, any) {
				// failVSPWrites lengthens the URL's path.
				path = path[strings.Index(path, "/api/v3/"):]
				switch path {
				case "/api/v3/feeaddress":
					return apiError(types.ErrFeeAlreadyReceived)
				case "/api/v3/ticketstatus":
					if tc.status != nil && !healed.Load() {
						return tc.status(body)
					}
					status := "confirmed"
					if tc.received {
						status = "received"
					}
					return http.StatusOK, types.TicketStatusResponse{
						FeeTxStatus: status,
						FeeTxHash:   vspFeeHash.String(),
						Request:     body,
					}
				}
				return apiError(types.ErrInternalError)
			})
			w := c.wallet
			ticket := testVSPTicket(ctx, t, c, 1)

			// A fee tx an earlier attempt made and recorded unpublished.
			op := testWalletOutput(ctx, t, w, 2)
			own := wire.NewMsgTx()
			own.AddTxIn(wire.NewTxIn(op, 1e8, nil))
			if err := w.CreateVspPayment(ctx, own, 1e7, ticket.votingAddr, 0, 0); err != nil {
				t.Fatal(err)
			}
			ownHash := own.TxHash()
			if err := ticket.UpdateFeeStarted(ctx, ownHash, c.URL, c.PubKey); err != nil {
				t.Fatal(err)
			}
			if tc.vspNamesOwn {
				vspFeeHash = ownHash
			}
			fp := &vspFeePayment{
				client:  c,
				ctx:     ctx,
				ticket:  ticket,
				policy:  c.policy,
				params:  w.chainParams,
				feeTx:   own,
				feeHash: ownHash,
			}
			if tc.hashOnly {
				fp.feeTx = nil
			}
			c.jobs[*ticket.Hash()] = fp // stopped on cleanup
			url := c.URL
			if tc.failWrites {
				failVSPWrites(c)
			}

			err := c.Process(ctx, ticket, nil)
			if tc.retry {
				if err == nil {
					t.Fatal("Process: want an error")
				}
				// The scheduled retry, run now with the VSP and the
				// wallet's writes working again.  procMu holds off an
				// attempt whose timer fired before the stop.
				fp.stop()
				fp.procMu.Lock()
				healed.Store(true)
				c.URL = url
				err = fp.reconcilePayment()
				fp.procMu.Unlock()
			}
			if fails := (tc.status != nil || tc.failWrites) && !tc.retry; fails != (err != nil) {
				t.Fatalf("Process: %v, want an error %v", err, fails)
			}
			info, err := ticket.VSPTicketInfo(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if info.FeeHash != ownHash {
				t.Fatalf("fee hash %v, want %v", info.FeeHash, ownHash)
			}
			if !testHoldsUnmined(ctx, t, w, ownHash) {
				t.Fatal("the wallet's fee tx is gone")
			}
		})
	}
}

// testSpendable returns account 0's spendable balance at minconf 0, as
// getbalance reports it.
func testSpendable(ctx context.Context, t *testing.T, w *Wallet) dcrutil.Amount {
	t.Helper()
	bal, err := w.AccountBalance(ctx, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return bal.Spendable
}
