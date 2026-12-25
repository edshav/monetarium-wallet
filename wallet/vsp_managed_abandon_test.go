// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/decred/vspd/types/v3"
	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// TestVSPProcessManagedTicketsKeepsOwnFeeTx checks the fee tx the wallet
// recorded for a ticket when ProcessManagedTickets asks the VSP about it.  It
// stays in the wallet and in the record, whichever fee tx the VSP names and
// whatever its status, also when it was sent to another VSP.  A record that
// names no VSP counts as this VSP's, as in Process.
func TestVSPProcessManagedTicketsKeepsOwnFeeTx(t *testing.T) {
	for _, tc := range []struct {
		name        string
		feeStatus   string // the VSP's FeeTxStatus
		vspNamesOwn bool   // the VSP's fee tx is the wallet's
		otherVSP    bool   // the wallet's fee tx went to another VSP
		noHost      bool   // the ticket's record names no VSP
		noVSPHash   bool   // the VSP names no fee tx
		failWrites  bool   // recording the VSP's hash fails
	}{
		{name: "confirmed, VSP names another fee tx", feeStatus: "confirmed"},
		{name: "received, VSP names another fee tx", feeStatus: "received"},
		{name: "VSP names the wallet's fee tx", feeStatus: "confirmed", vspNamesOwn: true},
		{name: "fee tx sent to another VSP", feeStatus: "confirmed", otherVSP: true},
		{name: "broadcast, VSP names another fee tx", feeStatus: "broadcast"},
		// An errored fee would take the wallet's tx again.
		{name: "VSP fee errored", feeStatus: "error"},
		{name: "record names no VSP", feeStatus: "confirmed", noHost: true},
		{name: "confirmed without a fee hash", feeStatus: "confirmed", noVSPHash: true},
		{name: "recording the VSP's hash fails, confirmed", feeStatus: "confirmed", failWrites: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			vspFeeHash := chainhash.Hash{0xfe}
			var c *VSPClient
			var ticket *VSPTicket
			c = testVSPClient(ctx, t, func(path string, body []byte) (int, any) {
				// failVSPWrites lengthens the URL's path.
				path = path[strings.Index(path, "/api/v3/"):]
				if path == "/api/v3/ticketstatus" {
					feeHash := vspFeeHash.String()
					if tc.noVSPHash {
						feeHash = ""
					}
					return http.StatusOK, types.TicketStatusResponse{
						FeeTxStatus: tc.feeStatus,
						FeeTxHash:   feeHash,
						Request:     body,
					}
				}
				return apiError(types.ErrInternalError)
			})
			w := c.wallet
			ticket = testVSPTicket(ctx, t, c, 1)

			// A fee tx paid before a restart, recorded unpublished.
			op := testWalletOutput(ctx, t, w, 2)
			own := wire.NewMsgTx()
			own.AddTxIn(wire.NewTxIn(op, 1e8, nil))
			if err := w.CreateVspPayment(ctx, own, 1e7, ticket.votingAddr, 0, 0); err != nil {
				t.Fatal(err)
			}
			ownHash := own.TxHash()
			host := c.URL
			if tc.otherVSP {
				host = "https://other.vsp.example"
			}
			if err := ticket.UpdateFeeStarted(ctx, ownHash, host, c.PubKey); err != nil {
				t.Fatal(err)
			}
			if tc.vspNamesOwn {
				vspFeeHash = ownHash
			}
			// setHost rewrites the host the ticket's record names.  The
			// host record is keyed by its id, so any host can be stored.
			setHost := func(host string) {
				err := walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
					rec, err := udb.GetVSPTicket(dbtx, *ticket.Hash())
					if err != nil {
						return err
					}
					return udb.SetVSPHost(dbtx, rec.VSPHostID, &udb.VSPHost{Host: []byte(host)})
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.noHost {
				setHost("")
			}
			if tc.failWrites {
				failVSPWrites(c)
				// The record names this VSP under its lengthened URL, so
				// only the write fails.
				setHost(c.URL)
			}

			err := c.ProcessManagedTickets(ctx, []*VSPTicket{ticket})
			if tc.failWrites != (err != nil) {
				t.Fatalf("ProcessManagedTickets: %v, want an error %v", err, tc.failWrites)
			}
			info, err := ticket.VSPTicketInfo(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if info.FeeHash != ownHash {
				t.Fatalf("fee hash %v, want %v", info.FeeHash, ownHash)
			}
			confirmed := info.FeeTxStatus == uint32(udb.VSPFeeProcessConfirmed)
			if want := tc.feeStatus == "confirmed" && !tc.failWrites && !tc.otherVSP; confirmed != want {
				t.Fatalf("fee confirmed = %v, want %v", confirmed, want)
			}
			if !testHoldsUnmined(ctx, t, w, ownHash) {
				t.Fatal("the wallet's fee tx is gone")
			}
		})
	}
}
