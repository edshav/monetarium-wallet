// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package spv

import (
	"context"
	"testing"

	"github.com/monetarium/monetarium-node/wire"
)

// TestGetInitStateDuringAddTSpend checks, under -race, that GetInitState reads
// the tspend cache safely while another goroutine adds to it.
func TestGetInitStateDuringAddTSpend(t *testing.T) {
	ctx := context.Background()
	w := newTestWallet(t)
	cached, arriving := wire.NewMsgTx(), wire.NewMsgTx()
	arriving.Expiry = 1 // another hash
	if err := w.AddTSpend(*cached); err != nil {
		t.Fatal(err)
	}
	rp, _ := connectRecordingPeer(t, false, cached.TxHash())

	// Nothing orders this write with the read below.
	added := make(chan error, 1)
	go func() { added <- w.AddTSpend(*arriving) }()
	if err := (&Syncer{wallet: w}).GetInitState(ctx, rp); err != nil {
		t.Fatal(err)
	}
	if err := <-added; err != nil {
		t.Fatal(err)
	}
}
