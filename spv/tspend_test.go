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
	cached := wire.NewMsgTx()
	if err := w.AddTSpend(*cached); err != nil {
		t.Fatal(err)
	}
	rp, _ := connectRecordingPeer(t, false, cached.TxHash())

	// Only the lock is meant to order these writes and the lookups below.
	// Both repeat, so that they overlap.
	added := make(chan error, 1)
	go func() {
		var err error
		for i := uint32(1); i <= 10000 && err == nil; i++ {
			tx := wire.NewMsgTx()
			tx.Expiry = i // another hash
			err = w.AddTSpend(*tx)
		}
		added <- err
	}()
	s := &Syncer{wallet: w}
	for range 100 {
		if err := s.GetInitState(ctx, rp); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-added; err != nil {
		t.Fatal(err)
	}
}
