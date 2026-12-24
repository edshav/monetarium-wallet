// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/monetarium/monetarium-node/chaincfg/chainhash"
	"github.com/monetarium/monetarium-node/cointype"
	"github.com/monetarium/monetarium-node/dcrec/secp256k1"
	"github.com/monetarium/monetarium-node/hdkeychain"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// batchNetwork records the batches of addresses it was asked to watch.  load,
// if non-nil, runs in the call with this index before its batch is recorded,
// and its error refuses the batch.  loaded, if non-nil, runs after that.
type batchNetwork struct {
	mockNetwork
	load   func(ctx context.Context, call int) error
	loaded func(ctx context.Context)

	mu      sync.Mutex
	calls   int
	batches [][]string
}

var errEmptyLoad = errors.New("the call loads nothing")

func (n *batchNetwork) LoadTxFilter(ctx context.Context, reload bool, addrs []stdaddr.Address, outpoints []wire.OutPoint) error {
	if !reload && len(addrs)+len(outpoints) == 0 {
		return errEmptyLoad
	}
	if len(addrs) == 0 {
		if reload {
			n.mu.Lock()
			n.batches = nil
			n.mu.Unlock()
		}
		return nil
	}
	if reload {
		return errors.New("the request clears the filter")
	}
	n.mu.Lock()
	call := n.calls
	n.calls++
	n.mu.Unlock()
	if call >= 100 {
		return errors.New("the request loads batches without end")
	}
	if n.load != nil {
		if err := n.load(ctx, call); err != nil {
			return err
		}
	}
	batch := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		batch = append(batch, addr.String())
	}
	n.mu.Lock()
	n.batches = append(n.batches, batch)
	n.mu.Unlock()
	if n.loaded != nil {
		n.loaded(ctx)
	}
	return nil
}

func (n *batchNetwork) watches(addr stdaddr.Address) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, batch := range n.batches {
		for _, a := range batch {
			if a == addr.String() {
				return true
			}
		}
	}
	return false
}

// deferredAddress returns the next address past the gap limit of a branch, and
// defers the update of the database like the operations which take several.
func deferredAddress(ctx context.Context, w *Wallet, updates *accountBranchChildUpdates, branch uint32) (addr stdaddr.Address, err error) {
	err = w.retryUnwatched(ctx, func() (err error) {
		addr, err = w.nextAddress(ctx, "", updates, nil, "", 0, branch, WithGapPolicyIgnore())
		return err
	})
	return addr, err
}

// payChild connects a block which pays a child of a branch.
func payChild(ctx context.Context, w *Wallet, branch, child uint32) error {
	alb := &w.addressBuffers[0].albExternal
	if branch == udb.InternalBranch {
		alb = &w.addressBuffers[0].albInternal
	}
	addr, err := deriveChildAddress(alb.branchXpub, child, w.chainParams)
	if err != nil {
		return err
	}
	tip, _ := w.MainChainTip(ctx)
	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: tip, Index: child, Tree: int8(branch)}, 0, nil))
	tx.AddTxOut(coinOutput(addr, cointype.CoinTypeVAR, 1))
	return connectBlock(ctx, w, tx)
}

// gapLimitWallet returns a wallet whose next address on a branch of the default
// account is the first one past the gap limit, and the child index of that
// address.  The second address of the branch is used.
func gapLimitWallet(ctx context.Context, t *testing.T, branch uint32) (*Wallet, uint32) {
	t.Helper()
	cfg := basicWalletConfig
	w, teardown := testWallet(ctx, t, &cfg, nil)
	t.Cleanup(teardown)
	w.SetNetworkBackend(mockNetwork{})
	next := func() stdaddr.Address {
		addr, err := w.nextAddress(ctx, "", nil, nil, "", 0, branch)
		if err != nil {
			t.Fatal(err)
		}
		return addr
	}
	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Hash: chainhash.Hash{1}}, 0, nil))
	next()
	tx.AddTxOut(coinOutput(next(), cointype.CoinTypeVAR, 1))
	attachBlock(ctx, t, w, tx)
	for range w.gapLimit {
		next()
	}
	return w, 2 + w.gapLimit
}

func newExternal(ctx context.Context, w *Wallet) (stdaddr.Address, error) {
	return w.NewExternalAddress(ctx, 0, WithGapPolicyIgnore())
}

func newInternal(ctx context.Context, w *Wallet) (stdaddr.Address, error) {
	return w.NewInternalAddress(ctx, 0, WithGapPolicyIgnore())
}

func accountAddress(ctx context.Context, w *Wallet) (stdaddr.Address, error) {
	return w.CurrentAddressAndPersist(ctx, 0)
}

// addressRequests are the requests which open their own transaction for an
// address past the gap limit.  other takes one of the other branch.
var addressRequests = []struct {
	name       string
	branch     uint32
	run, other func(context.Context, *Wallet) (stdaddr.Address, error)
}{
	{"external", udb.ExternalBranch, newExternal, newInternal},
	{"internal", udb.InternalBranch, newInternal, newExternal},
	{"account address", udb.ExternalBranch, accountAddress, newInternal},
}

// TestStalledFilterLoad ensures that a network backend which does not answer an
// address request blocks no other write to the database, whether or not it
// takes an address too, and that the address is returned once it answers.
func TestStalledFilterLoad(t *testing.T) {
	for _, tc := range addressRequests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, want := gapLimitWallet(ctx, t, tc.branch)
			stalled, answer := make(chan struct{}), make(chan struct{})
			network := &batchNetwork{load: func(_ context.Context, call int) error {
				if call == 0 {
					close(stalled)
					<-answer
				}
				return nil
			}}
			w.SetNetworkBackend(network)

			var addr stdaddr.Address
			requested := make(chan error, 1)
			go func() {
				var err error
				addr, err = tc.run(ctx, w)
				requested <- err
			}()
			select {
			case <-stalled:
			case err := <-requested:
				t.Fatalf("address %v, error %v returned without loading the filter", addr, err)
			}

			for _, write := range []struct {
				name string
				run  func() error
			}{
				{"write", func() error {
					return walletdb.Update(ctx, w.db, func(walletdb.ReadWriteTx) error { return nil })
				}},
				{"address of the other branch", func() error {
					_, err := tc.other(ctx, w)
					return err
				}},
				{"sync with another wallet", func() error {
					return w.SyncLastReturnedAddress(ctx, 0, udb.ExternalBranch, 0)
				}},
			} {
				done := make(chan error, 1)
				go func() { done <- write.run() }()
				select {
				case err := <-done:
					if err != nil {
						t.Errorf("%s: %v", write.name, err)
					}
				case <-time.After(10 * time.Second):
					t.Errorf("%s waits for the network backend", write.name)
					// Let everything end before the teardown.
					close(answer)
					<-done
					<-requested
					return
				}
			}

			close(answer)
			if err := <-requested; err != nil {
				t.Fatal(err)
			}
			if child := childOf(t, w, addr); child != want {
				t.Errorf("returned child %d, want %d", child, want)
			}
			if len(network.batches) != 1 || !network.watches(addr) {
				t.Errorf("%d batches loaded, address watched: %v, want one with the address",
					len(network.batches), network.watches(addr))
			}

			// The batch covers the addresses up to the next one.
			for i := range w.gapLimit {
				addr, err := w.nextAddress(ctx, "", nil, nil, "", 0, tc.branch, WithGapPolicyIgnore())
				if err != nil {
					t.Fatal(err)
				}
				if !network.watches(addr) {
					t.Errorf("returned child %d without watching it", want+1+i)
				}
				if i == w.gapLimit-2 && len(network.batches) != 1 {
					t.Errorf("%d batches loaded for the addresses of one", len(network.batches))
				}
			}
		})
	}
}

// TestFailedFilterLoad ensures that a request whose address the network backend
// fails to watch returns the error and no address, and takes none: the next
// request loads the same batch and returns its first address.
func TestFailedFilterLoad(t *testing.T) {
	errLoad := errors.New("filter not loaded")
	for _, tc := range addressRequests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, want := gapLimitWallet(ctx, t, tc.branch)
			network := &batchNetwork{load: func(_ context.Context, call int) error {
				if call == 0 {
					return errLoad
				}
				return nil
			}}
			w.SetNetworkBackend(network)

			extBefore, intBefore := returnedChildren(ctx, t, w)
			addr, err := tc.run(ctx, w)
			if !errors.Is(err, errLoad) || addr != nil {
				t.Errorf("address %v, error %v, want none and %v", addr, err, errLoad)
			}
			ext, internal := returnedChildren(ctx, t, w)
			if ext != extBefore || internal != intBefore {
				t.Errorf("last returned children %d and %d, want %d and %d",
					ext, internal, extBefore, intBefore)
			}

			addr, err = tc.run(ctx, w)
			if err != nil {
				t.Fatal(err)
			}
			if child := childOf(t, w, addr); child != want {
				t.Errorf("returned child %d after a failed load, want %d", child, want)
			}
			if !network.watches(addr) {
				t.Errorf("returned %v without watching it", addr)
			}
		})
	}
}

// TestFailedSecondFilterLoad ensures that a request which has to load a second
// batch, since a sync moved the branch past the first one, returns the error and
// no address when that load fails.
func TestFailedSecondFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, want := gapLimitWallet(ctx, t, udb.ExternalBranch)
	errLoad := errors.New("filter not loaded")
	network := &batchNetwork{}
	network.load = func(_ context.Context, call int) error {
		switch call {
		case 0:
			duringLoad(t, func() {
				if err := w.SyncLastReturnedAddress(ctx, 0, udb.ExternalBranch, want+100); err != nil {
					t.Error(err)
				}
			})
		case 2: // after the load of the sync
			return errLoad
		}
		return nil
	}
	w.SetNetworkBackend(network)
	addr, err := newExternal(ctx, w)
	if !errors.Is(err, errLoad) || addr != nil {
		t.Errorf("address %v, error %v, want none and %v", addr, err, errLoad)
	}
	if child := takeWatched(ctx, t, w, network, udb.ExternalBranch, 1); child != want+101 {
		t.Errorf("returned child %d after a failed load, want %d", child, want+101)
	}
}

// TestCancelledFilterLoad ensures that a request cancelled while it loads the
// filter returns the error and takes no address.  Cancelling also ends the wait
// for a network backend which does not answer.
func TestCancelledFilterLoad(t *testing.T) {
	untilCancelled := func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Second):
			return errors.New("the load is not cancelled with the request")
		}
	}
	for _, tc := range []struct {
		name string
		run  func(context.Context, *Wallet) (stdaddr.Address, error)
		load func(context.Context) error
	}{
		{"stalled", newExternal, untilCancelled},
		{"loaded", newExternal, func(context.Context) error { return nil }},
		{"account address", accountAddress, untilCancelled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, want := gapLimitWallet(context.Background(), t, udb.ExternalBranch)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			w.SetNetworkBackend(&batchNetwork{load: func(ctx context.Context, _ int) error {
				cancel()
				return tc.load(ctx)
			}})
			addr, err := tc.run(ctx, w)
			if !errors.Is(err, context.Canceled) || addr != nil {
				t.Errorf("address %v, error %v, want none and %v", addr, err, context.Canceled)
			}
			ext, _, err := w.BIP0044BranchNextIndexes(context.Background(), 0)
			if err != nil {
				t.Fatal(err)
			}
			if ext != want {
				t.Errorf("next child %d after a cancelled request, want %d", ext, want)
			}
		})
	}
}

// TestConcurrentFilterLoad ensures that two requests which pass the gap limit
// at the same time return different addresses, and both watched.
func TestConcurrentFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, want := gapLimitWallet(ctx, t, udb.ExternalBranch)
	// The first load does not end before the second one has begun.
	second := make(chan struct{})
	network := &batchNetwork{load: func(_ context.Context, call int) error {
		switch call {
		case 0:
			select {
			case <-second:
			case <-time.After(10 * time.Second):
				t.Error("the second request waits for the first one's load")
			}
		case 1:
			close(second)
		}
		return nil
	}}
	w.SetNetworkBackend(network)

	var addrs [2]stdaddr.Address
	var errs [2]error
	var wg sync.WaitGroup
	for i := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs[i], errs[i] = newExternal(ctx, w)
			if errs[i] == nil && !network.watches(addrs[i]) {
				t.Errorf("returned %v without watching it", addrs[i])
			}
		}()
	}
	wg.Wait()
	if err := errors.Join(errs[:]...); err != nil {
		t.Fatal(err)
	}
	a, b := childOf(t, w, addrs[0]), childOf(t, w, addrs[1])
	if min(a, b) != want || max(a, b) != want+1 {
		t.Errorf("returned children %d and %d, want %d and %d", a, b, want, want+1)
	}
	if n := len(network.batches); n != 2 {
		t.Errorf("%d batches loaded, want one by each request", n)
	}
}

// TestConcurrentRangeUpdates ensures that requests, syncs and blocks which load
// the filter at the same time record only addresses which are watched.
func TestConcurrentRangeUpdates(t *testing.T) {
	ctx := context.Background()
	w, first := gapLimitWallet(ctx, t, udb.InternalBranch)
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	// Reading the range all the time shows the race detector any update of it
	// without the mutex.
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
			}
			w.addressBuffersMu.Lock()
			watched := w.addressBuffers[0].albInternal.watched
			w.addressBuffersMu.Unlock()
			if max(watched.first, watched.end) > hdkeychain.HardenedKeyStart {
				t.Errorf("recorded children %d to %d", watched.first, watched.end)
				return
			}
			runtime.Gosched()
		}
	}()
	const rounds = 5
	var wg sync.WaitGroup
	for _, op := range []func(round uint32) error{
		func(uint32) error {
			addr, err := newInternal(ctx, w)
			if err == nil && !network.watches(addr) {
				t.Errorf("returned %v without watching it", addr)
			}
			return err
		},
		func(round uint32) error {
			return w.SyncLastReturnedAddress(ctx, 0, udb.InternalBranch, first+15*round)
		},
		func(uint32) error { return connectBlock(ctx, w) },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range uint32(rounds) {
				if err := op(round); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	<-stopped
	checkRecorded(t, w, network, udb.InternalBranch)
	takeWatched(ctx, t, w, network, udb.InternalBranch, int(w.gapLimit)+1)
	if checkRecorded(t, w, network, udb.InternalBranch) == 0 {
		t.Error("no child is recorded as watched")
	}
}

// TestConcurrentAccountAddress ensures that a request for the account address
// does not wait for the load of another one, and that both return one address.
func TestConcurrentAccountAddress(t *testing.T) {
	ctx := context.Background()
	w, want := gapLimitWallet(ctx, t, udb.ExternalBranch)
	var second stdaddr.Address
	network := &batchNetwork{load: func(_ context.Context, call int) error {
		if call == 0 {
			duringLoad(t, func() {
				var err error
				if second, err = accountAddress(ctx, w); err != nil {
					t.Error(err)
				}
			})
		}
		return nil
	}}
	w.SetNetworkBackend(network)
	first, err := accountAddress(ctx, w)
	if err != nil {
		t.Fatal(err)
	}
	if network.calls != 2 || second == nil || first.String() != second.String() {
		t.Errorf("addresses %v and %v after %d loads, want the same one after 2", first, second, network.calls)
	}
	if child := childOf(t, w, first); child != want {
		t.Errorf("returned child %d, want %d", child, want)
	}
	if !network.watches(first) {
		t.Errorf("returned %v without watching it", first)
	}
}

// TestCurrentAddressFilterLoad ensures that the next address, which
// CurrentAddress returns without a request, is watched after each request which
// ignores the gap limit, also when all addresses were loaded at another position.
func TestCurrentAddressFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, _ := gapLimitWallet(ctx, t, udb.ExternalBranch)
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
		t.Fatal(err)
	}
	for range 3 * w.gapLimit {
		child := takeWatched(ctx, t, w, network, udb.ExternalBranch, 1)
		addr, err := w.CurrentAddress(0)
		if err != nil {
			t.Fatal(err)
		}
		if !network.watches(addr) {
			t.Errorf("child %d after the last returned one is not watched", child+1)
		}
	}
}

// TestOfflineFilterLoad ensures that a wallet in offline mode returns addresses
// past the gap limit and syncs past it, as one without a network backend does.
func TestOfflineFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, want := gapLimitWallet(ctx, t, udb.ExternalBranch)
	w.SetNetworkBackend(OfflineNetworkBackend{})
	for i := range w.gapLimit + 1 {
		addr, err := newExternal(ctx, w)
		if err != nil {
			t.Fatal(err)
		}
		if child := childOf(t, w, addr); child != want+i {
			t.Errorf("returned child %d, want %d", child, want+i)
		}
	}
	if err := w.SyncLastReturnedAddress(ctx, 0, udb.ExternalBranch, want+100); err != nil {
		t.Error(err)
	}
}

// hookDB calls read after each read transaction, and rolledBack after each write
// transaction it rolls back.
type hookDB struct {
	walletdb.DB
	read, rolledBack func()
}

type hookReadTx struct {
	walletdb.ReadTx
	ended func()
}

type hookWriteTx struct {
	walletdb.ReadWriteTx
	rolledBack func()
}

func (db hookDB) BeginReadTx() (walletdb.ReadTx, error) {
	tx, err := db.DB.BeginReadTx()
	if err != nil {
		return nil, err
	}
	return hookReadTx{tx, db.read}, nil
}

func (db hookDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	tx, err := db.DB.BeginReadWriteTx()
	if err != nil {
		return nil, err
	}
	return hookWriteTx{tx, db.rolledBack}, nil
}

func (tx hookReadTx) Rollback() error {
	err := tx.ReadTx.Rollback()
	tx.ended()
	return err
}

func (tx hookWriteTx) Rollback() error {
	err := tx.ReadWriteTx.Rollback()
	tx.rolledBack()
	return err
}

// TestReplacedBackendFilterLoad ensures that a request loads its batch into the
// new network backend when the backend is replaced while the batch is loaded,
// and still returns the address when the backend is removed, as it does for a
// wallet which has none.
func TestReplacedBackendFilterLoad(t *testing.T) {
	for _, tc := range []struct {
		name       string
		replace    bool
		beforeLoad bool // change the backend before the load, not during it
	}{
		{"replaced", true, false},
		{"removed", false, false},
		{"removed before the load", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, want := gapLimitWallet(ctx, t, udb.ExternalBranch)
			replacement := &batchNetwork{}
			change := func() {
				if tc.replace {
					w.SetNetworkBackend(replacement)
				} else {
					w.SetNetworkBackend(nil)
				}
			}
			network := &batchNetwork{}
			if tc.beforeLoad {
				w.db = hookDB{w.db, func() {}, change}
			} else {
				network.load = func(context.Context, int) error {
					change()
					return nil
				}
			}
			w.SetNetworkBackend(network)

			addr, err := newExternal(ctx, w)
			if err != nil {
				t.Fatal(err)
			}
			if child := childOf(t, w, addr); child != want {
				t.Errorf("returned child %d, want %d", child, want)
			}
			if !network.watches(addr) {
				t.Errorf("returned %v without watching it", addr)
			}
			if tc.replace && !replacement.watches(addr) {
				t.Errorf("returned %v without watching it on the new backend", addr)
			}
		})
	}
}

// duringLoad runs f while the network backend loads addresses, and fails the
// test when f waits for the end of that load.
func duringLoad(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("an operation waits for the load of another request")
		t.Cleanup(func() { <-done })
	}
}

type firstRequest struct{} // of the context of the request whose load is overtaken

// takeWatched takes n addresses past the gap limit, and ensures that network
// watches each of them.  It returns the child of the last one.
func takeWatched(ctx context.Context, t *testing.T, w *Wallet, network *batchNetwork, branch uint32, n int) (child uint32) {
	t.Helper()
	for range n {
		addr, err := w.nextAddress(ctx, "", nil, nil, "", 0, branch, WithGapPolicyIgnore())
		if err != nil {
			t.Fatal(err)
		}
		child = childOf(t, w, addr)
		if !network.watches(addr) {
			t.Errorf("returned child %d without watching it", child)
		}
	}
	return child
}

// checkRecorded ensures that network watches every child which a branch of the
// default account records as loaded into it.  It returns how many there are.
func checkRecorded(t *testing.T, w *Wallet, network *batchNetwork, branch uint32) (n int) {
	t.Helper()
	alb := &w.addressBuffers[0].albExternal
	if branch == udb.InternalBranch {
		alb = &w.addressBuffers[0].albInternal
	}
	if !sameBackend(alb.watched.network, network) {
		return 0
	}
	for child := alb.watched.first; child < alb.watched.end; child++ {
		addr, err := deriveChildAddress(alb.branchXpub, child, w.chainParams)
		if err != nil {
			t.Fatal(err)
		}
		if !network.watches(addr) {
			t.Errorf("child %d of branch %d is recorded as watched and is not", child, branch)
		}
		n++
	}
	return n
}

// takeAllowed takes every address up to the gap limit, and ensures that network
// watches each of them.
func takeAllowed(ctx context.Context, t *testing.T, w *Wallet, network *batchNetwork, branch uint32) {
	t.Helper()
	next := w.NewExternalAddress
	if branch == udb.InternalBranch {
		next = w.NewInternalAddress
	}
	for n := 0; ; n++ {
		addr, err := next(ctx, 0)
		if errors.Is(err, errors.Policy) {
			if n == 0 {
				t.Error("no address is left below the gap limit")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if !network.watches(addr) {
			t.Errorf("returned child %d without watching it", childOf(t, w, addr))
		}
	}
}

// TestMovedBranchFilterLoad ensures that every request returns a watched address
// when the branch moves while another request loads the filter: the request
// itself, the ones made in the meantime, and the ones after it.
func TestMovedBranchFilterLoad(t *testing.T) {
	for _, tc := range []struct {
		name string
		// during runs in the loads of the first request.
		during func(ctx context.Context, t *testing.T, w *Wallet, load int, first uint32, take func(int))
		want   uint32 // the child the first request returns, counted from first
	}{
		{"block", func(ctx context.Context, t *testing.T, w *Wallet, load int, _ uint32, take func(int)) {
			if load != 0 {
				return
			}
			if err := payChild(ctx, w, udb.ExternalBranch, 2); err != nil {
				t.Fatal(err)
			}
			take(1)
		}, 1},
		{"requests", func(_ context.Context, _ *testing.T, _ *Wallet, load int, _ uint32, take func(int)) {
			switch load {
			case 0:
				take(42) // past the batch and the gap limit after it
			case 1:
				take(15)
			}
		}, 57},
		{"wrapping requests", func(ctx context.Context, t *testing.T, w *Wallet, load int, _ uint32, take func(int)) {
			if load != 0 {
				return
			}
			take(3)
			policy := WithGapPolicyWrap()
			for range w.gapLimit + 5 {
				if _, err := w.NewExternalAddress(ctx, 0, policy); err != nil {
					t.Fatal(err)
				}
				policy = WithGapPolicyIgnore()
			}
		}, 5},
		{"sync past the batch", func(ctx context.Context, t *testing.T, w *Wallet, load int, first uint32, take func(int)) {
			switch load {
			case 0:
				if err := w.SyncLastReturnedAddress(ctx, 0, udb.ExternalBranch, first+24); err != nil {
					t.Fatal(err)
				}
			case 1:
				take(15)
			}
		}, 40},
		{"sync into the batch", func(ctx context.Context, t *testing.T, w *Wallet, load int, first uint32, take func(int)) {
			if load != 0 {
				return
			}
			if err := w.SyncLastReturnedAddress(ctx, 0, udb.ExternalBranch, first+2); err != nil {
				t.Fatal(err)
			}
			take(1)
		}, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, first := gapLimitWallet(ctx, t, udb.ExternalBranch)
			network := &batchNetwork{}
			take := func(n int) { takeWatched(ctx, t, w, network, udb.ExternalBranch, n) }
			loads := 0
			network.load = func(loadCtx context.Context, _ int) error {
				if loadCtx.Value(firstRequest{}) != nil {
					loads++
					duringLoad(t, func() { tc.during(ctx, t, w, loads-1, first, take) })
				}
				return nil
			}
			w.SetNetworkBackend(network)

			child := takeWatched(context.WithValue(ctx, firstRequest{}, true), t, w, network, udb.ExternalBranch, 1)
			if child != first+tc.want {
				t.Errorf("returned child %d, want %d", child, first+tc.want)
			}
			if loads == 0 {
				t.Error("the first request did not load the filter")
			}
			take(22)
		})
	}
}

// TestWrappedBranchFilterLoad ensures that a request returns a watched address of
// the start of the branch, although it was returned before, when another request
// wraps the cursor while the first one loads the filter.
func TestWrappedBranchFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, first := gapLimitWallet(ctx, t, udb.ExternalBranch)
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
		t.Fatal(err)
	}
	unused := first - w.gapLimit // the first child after the last paid one
	network.loaded = func(context.Context) {
		network.loaded = nil
		duringLoad(t, func() {
			addr, err := w.NewExternalAddress(ctx, 0, WithGapPolicyWrap())
			if err != nil {
				t.Error(err)
			} else if child := childOf(t, w, addr); child != unused {
				t.Errorf("the wrapping request returned child %d, want %d", child, unused)
			}
		})
	}
	if child := takeWatched(ctx, t, w, network, udb.ExternalBranch, 1); child != unused+1 {
		t.Errorf("returned child %d, want %d", child, unused+1)
	}
	if network.loaded != nil {
		t.Error("the request did not load the filter")
	}
}

// TestSyncedBranchFilterLoad ensures that a request after a sync with another
// wallet returns a watched address wherever the sync moves the branch.
func TestSyncedBranchFilterLoad(t *testing.T) {
	for _, tc := range addressRequests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, first := gapLimitWallet(ctx, t, tc.branch)
			network := &batchNetwork{}
			w.SetNetworkBackend(network)
			if err := w.SyncLastReturnedAddress(ctx, 0, tc.branch, first+4); err != nil {
				t.Fatal(err)
			}
			addr, err := tc.run(ctx, w)
			if err != nil {
				t.Fatal(err)
			}
			if child := childOf(t, w, addr); child != first+5 {
				t.Errorf("returned child %d, want %d", child, first+5)
			}
			if !network.watches(addr) {
				t.Errorf("returned %v without watching it", addr)
			}
		})
	}
}

// beginHookDB calls begin before each write transaction.
type beginHookDB struct {
	walletdb.DB
	begin func()
}

func (db beginHookDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	db.begin()
	return db.DB.BeginReadWriteTx()
}

// TestReloadedSyncFilterLoad ensures that the addresses which a sync loads are not
// loaded again by the next block when all filters were loaded anew during the
// sync, before it writes to the database.
func TestReloadedSyncFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, first := gapLimitWallet(ctx, t, udb.InternalBranch)
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	db, reloaded := w.db, false
	w.db = beginHookDB{db, func() {
		if reloaded {
			return
		}
		reloaded = true
		if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
			t.Error(err)
		}
	}}
	err := w.SyncLastReturnedAddress(ctx, 0, udb.InternalBranch, first+30)
	w.db = db
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded {
		t.Fatal("the sync opens no write transaction")
	}
	checkRecorded(t, w, network, udb.InternalBranch)
	network.batches = network.batches[len(network.batches)-1:] // of the sync
	synced := len(network.batches[0])
	if err := connectBlock(ctx, w); err != nil {
		t.Fatal(err)
	}
	loaded := make(map[string]bool)
	for _, batch := range network.batches {
		for _, addr := range batch {
			if loaded[addr] {
				t.Errorf("%v is loaded again", addr)
			}
			loaded[addr] = true
		}
	}
	if len(loaded) == synced {
		t.Error("the block loads nothing")
	}
}

// TestReplacedSyncFilterLoad ensures that a sync loads its addresses into the
// current network backend when the backend was replaced during the sync, before it
// writes to the database.
func TestReplacedSyncFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, first := gapLimitWallet(ctx, t, udb.InternalBranch)
	w.SetNetworkBackend(&batchNetwork{})
	current := &batchNetwork{}
	db, replaced := w.db, false
	w.db = beginHookDB{db, func() {
		if replaced {
			return
		}
		replaced = true
		w.SetNetworkBackend(current)
		if err := w.LoadActiveDataFilters(ctx, current, true); err != nil {
			t.Error(err)
		}
	}}
	err := w.SyncLastReturnedAddress(ctx, 0, udb.InternalBranch, first+30)
	w.db = db
	if err != nil {
		t.Fatal(err)
	}
	addr, err := w.AddressAtIdx(ctx, 0, udb.InternalBranch, first+30)
	if err != nil {
		t.Fatal(err)
	}
	if !current.watches(addr) {
		t.Error("the synced address is not watched by the current backend")
	}
	checkRecorded(t, w, current, udb.InternalBranch)
}

// TestReloadedFilterLoad ensures that the addresses past the gap limit are
// watched after the filter of the same network backend is loaded again, also when
// the cursor wrapped around before.
func TestReloadedFilterLoad(t *testing.T) {
	const ahead = 25 // more than a gap limit
	take := func(ctx context.Context, t *testing.T, w *Wallet, branch uint32, policy gapPolicy, n int) (addr stdaddr.Address) {
		t.Helper()
		for range n {
			var err error
			addr, err = w.nextAddress(ctx, "", nil, nil, "", 0, branch, withGapPolicy(policy))
			if err != nil {
				t.Fatal(err)
			}
		}
		return addr
	}
	// inReload runs f in a reload, after it has read the database.
	inReload := func(ctx context.Context, t *testing.T, w *Wallet, n NetworkBackend, f func()) {
		t.Helper()
		db, read := w.db, false
		w.db = hookDB{db, func() {
			if !read {
				read = true
				f()
			}
		}, func() {}}
		if err := w.LoadActiveDataFilters(ctx, n, true); err != nil {
			t.Fatal(err)
		}
		w.db = db
	}

	for _, tc := range []struct {
		name string
		// run reloads the filter, and returns an address the caller may use.
		run func(ctx context.Context, t *testing.T, w *Wallet, n *batchNetwork, branch uint32) stdaddr.Address
	}{
		{"address taken during the reload", func(ctx context.Context, t *testing.T, w *Wallet, n *batchNetwork, branch uint32) (addr stdaddr.Address) {
			inReload(ctx, t, w, n, func() { addr = take(ctx, t, w, branch, gapPolicyIgnore, 1) })
			return addr
		}},
		{"wrap during the reload", func(ctx context.Context, t *testing.T, w *Wallet, n *batchNetwork, branch uint32) (addr stdaddr.Address) {
			inReload(ctx, t, w, n, func() {
				addr = take(ctx, t, w, branch, gapPolicyIgnore, 1)
				take(ctx, t, w, branch, gapPolicyWrap, 1)
			})
			return addr
		}},
		{"wrap before the reload", func(ctx context.Context, t *testing.T, w *Wallet, n *batchNetwork, branch uint32) stdaddr.Address {
			var updates accountBranchChildUpdates
			addr, err := deferredAddress(ctx, w, &updates, branch)
			if err != nil {
				t.Fatal(err)
			}
			take(ctx, t, w, branch, gapPolicyWrap, 1)
			if err := w.LoadActiveDataFilters(ctx, n, true); err != nil {
				t.Fatal(err)
			}
			if err := updates.UpdateDB(ctx, w, nil); err != nil {
				t.Fatal(err)
			}
			return addr
		}},
		{"address loaded before the reload", func(ctx context.Context, t *testing.T, w *Wallet, n *batchNetwork, branch uint32) stdaddr.Address {
			// The load ends before the reload, and the request after it.
			n.loaded = func(loadCtx context.Context) {
				if loadCtx.Value(firstRequest{}) != nil {
					n.loaded = nil
					duringLoad(t, func() {
						take(ctx, t, w, branch, gapPolicyWrap, 1)
						if err := w.LoadActiveDataFilters(ctx, n, true); err != nil {
							t.Error(err)
						}
					})
				}
			}
			for n.loaded != nil {
				take(context.WithValue(ctx, firstRequest{}, true), t, w, branch, gapPolicyIgnore, 1)
			}
			return take(ctx, t, w, branch, gapPolicyIgnore, 2*int(w.gapLimit))
		}},
	} {
		for _, branch := range []uint32{udb.ExternalBranch, udb.InternalBranch} {
			t.Run(fmt.Sprintf("%s, branch %d", tc.name, branch), func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				w, _ := gapLimitWallet(ctx, t, branch)
				network := &batchNetwork{}
				w.SetNetworkBackend(network)
				var updates accountBranchChildUpdates
				for range ahead {
					if _, err := deferredAddress(ctx, w, &updates, branch); err != nil {
						t.Fatal(err)
					}
				}
				addr := tc.run(ctx, t, w, network, branch)
				if !network.watches(addr) {
					t.Errorf("child %d is not watched after the reload", childOf(t, w, addr))
				}
				takeWatched(ctx, t, w, network, branch, int(w.gapLimit)+1)
			})
		}
	}
}

// TestWatchLastFilterLoad ensures that a limit of the watched previous addresses
// counts them from the last returned address in the database, and leaves out no
// address of a branch without any.
func TestWatchLastFilterLoad(t *testing.T) {
	t.Run("ahead of the database", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		w, first := gapLimitWallet(ctx, t, udb.InternalBranch)
		w.watchLast = w.gapLimit
		network := &batchNetwork{}
		w.SetNetworkBackend(network)
		var updates accountBranchChildUpdates
		for range 30 {
			if _, err := deferredAddress(ctx, w, &updates, udb.InternalBranch); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
			t.Fatal(err)
		}
		for range w.gapLimit {
			addr, err := w.NewInternalAddress(ctx, 0, WithGapPolicyWrap())
			if err != nil {
				t.Fatal(err)
			}
			if !network.watches(addr) {
				t.Errorf("returned child %d without watching it", childOf(t, w, addr))
			}
		}
		before, err := deriveChildAddress(w.addressBuffers[0].albInternal.branchXpub,
			first-1-w.watchLast-1, w.chainParams)
		if err != nil {
			t.Fatal(err)
		}
		if network.watches(before) {
			t.Error("an address before the limit is watched")
		}
	})
	t.Run("wrap before the limit", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		w, _ := gapLimitWallet(ctx, t, udb.InternalBranch)
		w.watchLast = 2
		network := &batchNetwork{}
		w.SetNetworkBackend(network)
		if err := w.SyncLastReturnedAddress(ctx, 0, udb.InternalBranch, 200); err != nil {
			t.Fatal(err)
		}
		if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
			t.Fatal(err)
		}
		for range w.gapLimit {
			addr, err := w.NewInternalAddress(ctx, 0, WithGapPolicyWrap())
			if err != nil {
				t.Fatal(err)
			}
			if !network.watches(addr) {
				t.Errorf("returned child %d without watching it", childOf(t, w, addr))
			}
		}
		if checkRecorded(t, w, network, udb.InternalBranch) == 0 {
			t.Error("no child is recorded as watched")
		}
	})
	for _, branch := range []uint32{udb.ExternalBranch, udb.InternalBranch} {
		t.Run(fmt.Sprintf("use past the loaded addresses, branch %d", branch), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, _ := gapLimitWallet(ctx, t, branch)
			w.watchLast = 2
			network := &batchNetwork{}
			if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
				t.Fatal(err)
			}
			if err := w.SyncLastReturnedAddress(ctx, 0, branch, 200); err != nil {
				t.Fatal(err)
			}
			w.SetNetworkBackend(network)
			network.batches = nil
			if err := payChild(ctx, w, branch, 190); err != nil {
				t.Fatal(err)
			}
			loaded := 0
			for _, batch := range network.batches {
				loaded += len(batch)
			}
			if want := int(200 + w.gapLimit - 190); loaded != want {
				t.Errorf("the block loads %d addresses, want %d", loaded, want)
			}
		})
	}
	t.Run("no address returned", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		cfg := basicWalletConfig
		cfg.WatchLast = 5
		w, teardown := testWallet(ctx, t, &cfg, nil)
		defer teardown()
		network := &batchNetwork{}
		w.SetNetworkBackend(network)
		if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
			t.Fatal(err)
		}
		takeAllowed(ctx, t, w, network, udb.ExternalBranch)
		takeAllowed(ctx, t, w, network, udb.InternalBranch)
	})
	t.Run("first address used during the reload", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		cfg := basicWalletConfig
		cfg.WatchLast = 5
		w, teardown := testWallet(ctx, t, &cfg, nil)
		defer teardown()
		network := &batchNetwork{}
		w.SetNetworkBackend(network)
		if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
			t.Fatal(err)
		}
		// Return children 0 to 7 and pay child 5 once the reload has read
		// the database.
		db, read := w.db, false
		w.db = hookDB{db, func() {
			if read {
				return
			}
			read = true
			for range 8 {
				if _, err := w.NewInternalAddress(ctx, 0); err != nil {
					t.Error(err)
				}
			}
			if err := payChild(ctx, w, udb.InternalBranch, 5); err != nil {
				t.Error(err)
			}
		}, func() {}}
		err := w.LoadActiveDataFilters(ctx, network, true)
		w.db = db
		if err != nil {
			t.Fatal(err)
		}
		if !read {
			t.Fatal("the reload does not read the database")
		}
		// From the limit before the last returned child up to the gap limit.
		for child := 7 - w.watchLast; child <= 5+w.gapLimit; child++ {
			addr, err := w.AddressAtIdx(ctx, 0, udb.InternalBranch, child)
			if err != nil {
				t.Fatal(err)
			}
			if !network.watches(addr) {
				t.Errorf("child %d is not watched", child)
			}
		}
	})
	t.Run("limit past the loaded addresses", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		w, _ := gapLimitWallet(ctx, t, udb.InternalBranch)
		w.watchLast = 5
		network := &batchNetwork{}
		w.SetNetworkBackend(network)
		if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
			t.Fatal(err)
		}
		errLoad := errors.New("filter not loaded")
		network.load = func(context.Context, int) error { return errLoad }
		if err := w.SyncLastReturnedAddress(ctx, 0, udb.InternalBranch, 100); !errors.Is(err, errLoad) {
			t.Fatalf("error %v, want %v", err, errLoad)
		}
		network.load, network.batches = nil, nil
		if err := payChild(ctx, w, udb.InternalBranch, 90); err != nil {
			t.Fatal(err)
		}
		loaded := 0
		for _, batch := range network.batches {
			loaded += len(batch)
		}
		if want := int(100 + w.gapLimit - 90); loaded != want {
			t.Errorf("the block loads %d addresses, want %d", loaded, want)
		}
	})
}

// TestFailedReloadFilterLoad ensures that addresses do not count as watched when
// loading all filters fails, whether or not that cleared the filter first: the
// next blocks load them.
func TestFailedReloadFilterLoad(t *testing.T) {
	errLoad := errors.New("filter not loaded")
	for _, tc := range []struct {
		reload bool
		branch uint32
	}{{false, udb.InternalBranch}, {true, udb.InternalBranch}, {true, udb.ExternalBranch}} {
		t.Run(fmt.Sprintf("reload %v, branch %d", tc.reload, tc.branch), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, first := gapLimitWallet(ctx, t, tc.branch)
			network := &batchNetwork{}
			w.SetNetworkBackend(network)
			if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
				t.Fatal(err)
			}
			var updates accountBranchChildUpdates
			for range 30 {
				if _, err := deferredAddress(ctx, w, &updates, tc.branch); err != nil {
					t.Fatal(err)
				}
			}
			network.load = func(context.Context, int) error { return errLoad }
			if err := w.LoadActiveDataFilters(ctx, network, tc.reload); !errors.Is(err, errLoad) {
				t.Fatalf("error %v, want %v", err, errLoad)
			}
			network.load = nil
			// Each block raises the gap limit up to an address the next pays.
			for _, child := range []uint32{first - 2, first + 18, first + 38} {
				if err := payChild(ctx, w, tc.branch, child); err != nil {
					t.Fatal(err)
				}
			}
			takeAllowed(ctx, t, w, network, tc.branch)
		})
	}
}

// TestFailedBlockFilterLoad ensures that once requests went past the gap limit, a
// gap limit of addresses after one of the last returned ones is watched, although
// the network backend loads nothing after the block which pays it.
func TestFailedBlockFilterLoad(t *testing.T) {
	errLoad := errors.New("filter not loaded")
	for _, branch := range []uint32{udb.ExternalBranch, udb.InternalBranch} {
		for _, back := range []uint32{0, 2} {
			t.Run(fmt.Sprintf("branch %d, %d before the last", branch, back), func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				cfg := basicWalletConfig
				w, teardown := testWallet(ctx, t, &cfg, nil)
				defer teardown()
				network := &batchNetwork{}
				w.SetNetworkBackend(network)
				if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
					t.Fatal(err)
				}
				// The block loads a few addresses past the gap limit.
				takeWatched(ctx, t, w, network, branch, 5)
				if err := payChild(ctx, w, branch, 1); err != nil {
					t.Fatal(err)
				}
				last := takeWatched(ctx, t, w, network, branch, int(w.gapLimit)-2)
				if want := 2 + w.gapLimit; last != want {
					t.Fatalf("returned child %d, want %d, the first past the gap limit", last, want)
				}
				network.load = func(context.Context, int) error { return errLoad }
				if err := payChild(ctx, w, branch, last-back); err != nil && !errors.Is(err, errLoad) {
					t.Fatal(err)
				}
				network.load = nil
				takeAllowed(ctx, t, w, network, branch)
			})
		}
	}
}

// publishHookNetwork calls published when a transaction is published.
type publishHookNetwork struct {
	*batchNetwork
	published func()
}

func (n *publishHookNetwork) PublishTransactions(context.Context, ...*wire.MsgTx) error {
	n.published()
	return nil
}

// TestOldBackendFilterLoad ensures that addresses do not count as watched by the
// current network backend when an operation which began before the backend was
// replaced loads them into the old one.
func TestOldBackendFilterLoad(t *testing.T) {
	forEachCoin(t, []coinOp{{"consolidate", consolidateCoins}}, func(t *testing.T, op coinOp, ct cointype.CoinType) {
		ctx := context.Background()
		w, teardown := addressLockWallet(ctx, t)
		defer teardown()
		// The reload waits for the operation once it has loaded both branches.
		network, branches := &batchNetwork{}, make(chan struct{}, 2)
		network.loaded = func(context.Context) { branches <- struct{}{} }
		reloaded := make(chan error, 1)
		w.SetNetworkBackend(&publishHookNetwork{&batchNetwork{}, func() {
			w.SetNetworkBackend(network)
			go func() { reloaded <- w.LoadActiveDataFilters(ctx, network, true) }()
			<-branches
			<-branches
			network.loaded = nil
			for range 5 {
				if _, err := w.NewInternalAddress(ctx, 0); err != nil {
					t.Error(err)
				}
			}
		}})
		if err := errors.Join(op.run(ctx, w, ct), <-reloaded); err != nil {
			t.Fatal(err)
		}
		_, internal := returnedChildren(ctx, t, w)
		if err := payChild(ctx, w, udb.InternalBranch, internal); err != nil {
			t.Fatal(err)
		}
		takeAllowed(ctx, t, w, network, udb.InternalBranch)
	})
}

// TestPassedBackendFilterLoad ensures that a ticket purchase through a backend
// which wraps the wallet's own does not load all addresses again, and that it
// uses the passed one when the wallet's is removed in the meantime.
func TestPassedBackendFilterLoad(t *testing.T) {
	for _, removed := range []bool{false, true} {
		t.Run(fmt.Sprintf("backend removed %v", removed), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			p := newPurchaseFixture(ctx, t)
			p.pastSVH(ctx, t)
			p.fund(ctx, t, true, 1e8)
			// The wallet watches new addresses only when no block is left to
			// rescan.
			err := walletdb.Update(ctx, p.w.db, func(dbtx walletdb.ReadWriteTx) error {
				tip, _ := p.w.txStore.MainChainTip(dbtx)
				return p.w.txStore.UpdateProcessedTxsBlockMarker(dbtx, &tip)
			})
			if err != nil {
				t.Fatal(err)
			}
			network := &batchNetwork{}
			p.w.SetNetworkBackend(network)
			if err := p.w.LoadActiveDataFilters(ctx, network, true); err != nil {
				t.Fatal(err)
			}
			network.batches = nil
			passed := &publishHookNetwork{network, func() {
				if removed {
					p.w.SetNetworkBackend(nil)
				}
			}}
			_, err = p.w.PurchaseTickets(ctx, passed, &PurchaseTicketsRequest{Count: 1, MinConf: 1})
			if err != nil {
				t.Fatal(err)
			}
			if len(network.batches) == 0 {
				t.Error("the purchase loads no address")
			}
			for _, branch := range []uint32{udb.ExternalBranch, udb.InternalBranch} {
				first, err := p.w.AddressAtIdx(ctx, 0, branch, 0)
				if err != nil {
					t.Fatal(err)
				}
				if !removed && network.watches(first) {
					t.Errorf("the purchase loads the first address of branch %d again", branch)
				}
			}
		})
	}
}

// valueNetwork is a network backend whose values can not be compared.
type valueNetwork struct {
	*batchNetwork
	_ []byte
}

// TestUncomparableBackendFilterLoad ensures that a network backend of a type
// which can not be compared watches the addresses, with one load per batch.
func TestUncomparableBackendFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, _ := gapLimitWallet(ctx, t, udb.ExternalBranch)
	network := &batchNetwork{}
	w.SetNetworkBackend(valueNetwork{batchNetwork: network})
	takeWatched(ctx, t, w, network, udb.ExternalBranch, int(w.gapLimit)+2)
	if network.calls != 2 {
		t.Errorf("%d loads for the addresses of two batches", network.calls)
	}
}

// TestGapLimitZeroFilterLoad ensures that a wallet without a gap of unused
// addresses watches each one it returns past the gap limit, with one load for
// every two of them.
func TestGapLimitZeroFilterLoad(t *testing.T) {
	ctx := context.Background()
	cfg := basicWalletConfig
	cfg.GapLimit = 0
	w, teardown := testWallet(ctx, t, &cfg, nil)
	defer teardown()
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	// The timeout only ends a load of every possible address.
	loadCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := errors.Join(w.LoadActiveDataFilters(loadCtx, network, true), loadCtx.Err()); err != nil {
		t.Fatal(err)
	}
	for _, branch := range []uint32{udb.ExternalBranch, udb.InternalBranch} {
		if child := takeWatched(ctx, t, w, network, branch, 3); child != 2 {
			t.Errorf("returned child %d, want 2", child)
		}
	}
	if network.calls != 4 {
		t.Errorf("%d loads for 3 addresses of each branch, want 4", network.calls)
	}
}

// TestWatchedRange ensures that only loaded children count as watched, that none
// is loaded twice, and that none is left out when a branch gets its first used
// address while the filter is loaded.
func TestWatchedRange(t *testing.T) {
	network, other := &batchNetwork{}, &batchNetwork{}
	loaded := func(first, end uint32) watchedRange { return watchedRange{network, 1, first, end} }
	for _, tc := range []struct {
		name                 string
		before, load, expect watchedRange
	}{
		{"follows", loaded(5, 10), loaded(10, 12), loaded(5, 12)},
		{"precedes", loaded(5, 10), loaded(3, 5), loaded(3, 10)},
		{"overlaps the start", loaded(5, 10), loaded(3, 7), loaded(3, 10)},
		{"inside", loaded(5, 10), loaded(6, 8), loaded(5, 10)},
		{"gap before", loaded(5, 10), loaded(1, 4), loaded(1, 4)},
		{"gap after", loaded(5, 10), loaded(11, 12), loaded(11, 12)},
		{"nothing left to load", loaded(5, 10), loaded(10, 7), loaded(5, 10)},
		{"after nothing was left to load", loaded(10, 7), loaded(6, 12), loaded(6, 12)},
		{"before the reload", loaded(5, 10), watchedRange{network, 0, 10, 12}, loaded(5, 10)},
		{"other backend", loaded(5, 10), watchedRange{other, 1, 10, 12}, watchedRange{other, 1, 10, 12}},
	} {
		b := addressBuffer{watched: tc.before}
		b.setWatched(tc.load)
		if got := b.watched; got != tc.expect {
			t.Errorf("%s: children %d to %d are watched after %d reloads, want %d to %d after %d, same backend %v",
				tc.name, got.first, got.end, got.reloads, tc.expect.first, tc.expect.end, tc.expect.reloads,
				got.network == tc.expect.network)
		}
	}

	const none = ^uint32(0) // no child is returned or used
	for _, tc := range []struct {
		name                              string
		b                                 addressBuffer
		lastReturned, gapLimit, watchLast uint32
		first, end                        uint32
	}{
		{"loaded children", addressBuffer{lastUsed: 10, watched: loaded(0, 30)}, 20, 20, 0, 30, 41},
		{"nothing left to load", addressBuffer{lastUsed: 10, watched: loaded(0, 50)}, 20, 20, 0, 50, 41},
		{"limit past the watched range", addressBuffer{lastUsed: 90, watched: loaded(0, 10)}, 100, 20, 5, 91, 121},
		{"first used address", addressBuffer{lastUsed: 5}, none, 20, 5, 0, 20},
	} {
		r := tc.b.toWatch(network, false, tc.lastReturned, tc.gapLimit, tc.watchLast)
		if r.first != tc.first || r.end != tc.end {
			t.Errorf("%s: loads children %d to %d, want %d to %d", tc.name,
				r.first, r.end, tc.first, tc.end)
		}
	}
}

// wrapBranch moves the cursor of the internal branch back to the last used
// address, and takes every address up to the gap limit.
func wrapBranch(ctx context.Context, t *testing.T, w *Wallet) {
	t.Helper()
	policy := WithGapPolicyWrap()
	for range w.gapLimit {
		if _, err := w.NewInternalAddress(ctx, 0, policy); err != nil {
			t.Fatal(err)
		}
		policy = WithGapPolicyError()
	}
}

// TestSeparateBatchesFilterLoad ensures that the addresses between two loaded
// batches do not count as watched, after a sync past them failed to load them.
func TestSeparateBatchesFilterLoad(t *testing.T) {
	errLoad := errors.New("filter not loaded")
	for _, ahead := range []uint32{1, 30} {
		t.Run(fmt.Sprintf("%d ahead", ahead), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, first := gapLimitWallet(ctx, t, udb.InternalBranch)
			network := &batchNetwork{}
			w.SetNetworkBackend(network)
			takeWatched(ctx, t, w, network, udb.InternalBranch, 1)
			network.load = func(context.Context, int) error { return errLoad }
			err := w.SyncLastReturnedAddress(ctx, 0, udb.InternalBranch, first+w.gapLimit+ahead)
			if !errors.Is(err, errLoad) {
				t.Fatalf("error %v, want %v", err, errLoad)
			}
			network.load = nil
			takeWatched(ctx, t, w, network, udb.InternalBranch, 1)
			if n := len(network.batches[len(network.batches)-1]); n > 2*int(w.gapLimit)+1 {
				t.Errorf("the request loads %d addresses", n)
			}
			wrapBranch(ctx, t, w)
			if child := takeWatched(ctx, t, w, network, udb.InternalBranch, 70); child != first+69 {
				t.Errorf("returned child %d, want %d", child, first+69)
			}
		})
	}
}

// TestWrapBelowBatchFilterLoad ensures that the addresses before the only loaded
// batch do not count as watched, after they were returned without a backend and
// the cursor wrapped around.
func TestWrapBelowBatchFilterLoad(t *testing.T) {
	for _, ahead := range []int{1, 25} {
		t.Run(fmt.Sprintf("%d ahead", ahead), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, first := gapLimitWallet(ctx, t, udb.InternalBranch)
			w.SetNetworkBackend(nil)
			for range ahead {
				if _, err := newInternal(ctx, w); err != nil {
					t.Fatal(err)
				}
			}
			network := &batchNetwork{}
			w.SetNetworkBackend(network)
			takeWatched(ctx, t, w, network, udb.InternalBranch, 1)
			wrapBranch(ctx, t, w)
			if child := takeWatched(ctx, t, w, network, udb.InternalBranch, 45); child != first+44 {
				t.Errorf("returned child %d, want %d", child, first+44)
			}
		})
	}
}

// TestLoadedOnceFilterLoad ensures that addresses are not loaded again when a
// batch lies inside of the loaded ones, or ends where they begin.
func TestLoadedOnceFilterLoad(t *testing.T) {
	t.Run("inside", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		w, _ := gapLimitWallet(ctx, t, udb.InternalBranch)
		network := &batchNetwork{}
		network.load = func(loadCtx context.Context, _ int) error {
			if loadCtx.Value(firstRequest{}) != nil {
				// These need two batches, the first of them the same.
				duringLoad(t, func() {
					takeWatched(ctx, t, w, network, udb.InternalBranch, int(w.gapLimit)+5)
				})
			}
			return nil
		}
		w.SetNetworkBackend(network)
		takeWatched(context.WithValue(ctx, firstRequest{}, true), t, w, network, udb.InternalBranch, 1)
		if network.calls != 3 {
			t.Errorf("%d loads, want 3", network.calls)
		}
	})
	t.Run("ends at the first", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		w, _ := gapLimitWallet(ctx, t, udb.InternalBranch)
		w.SetNetworkBackend(nil)
		for range w.gapLimit + 1 {
			if _, err := newInternal(ctx, w); err != nil {
				t.Fatal(err)
			}
		}
		network := &batchNetwork{}
		w.SetNetworkBackend(network)
		takeWatched(ctx, t, w, network, udb.InternalBranch, 1)
		wrapBranch(ctx, t, w)
		takeWatched(ctx, t, w, network, udb.InternalBranch, 2*int(w.gapLimit))
		if network.calls != 2 {
			t.Errorf("%d loads, want 2", network.calls)
		}
	})
}

// TestOvertakenFilterLoad ensures that addresses do not count as watched when the
// filter is cleared, or the backend replaced, before the operation which loaded
// them goes on.  The reload which clears it fails, so only the next request loads
// them again.
func TestOvertakenFilterLoad(t *testing.T) {
	errLoad := errors.New("filter not loaded")
	for _, tc := range []struct {
		name string
		run  func(ctx context.Context, w *Wallet, first uint32) error
		next uint32 // the next child after it, counted from first
	}{
		{"request", func(ctx context.Context, w *Wallet, _ uint32) error {
			_, err := newInternal(ctx, w)
			return err
		}, 1},
		{"sync", func(ctx context.Context, w *Wallet, first uint32) error {
			return w.SyncLastReturnedAddress(ctx, 0, udb.InternalBranch, first+4)
		}, 5},
		{"block", func(ctx context.Context, w *Wallet, _ uint32) error {
			return connectBlock(ctx, w)
		}, 0},
	} {
		for _, replace := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, backend replaced %v", tc.name, replace), func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				w, first := gapLimitWallet(ctx, t, udb.InternalBranch)
				current := &batchNetwork{}
				network := &batchNetwork{load: func(ctx context.Context, _ int) error {
					if ctx.Value(requestKey{}) != nil {
						return errLoad
					}
					return nil
				}}
				if !replace {
					current = network
				}
				overtaken := false
				network.loaded = func(context.Context) {
					if overtaken {
						return
					}
					overtaken = true
					duringLoad(t, func() {
						if replace {
							w.SetNetworkBackend(current)
							return
						}
						err := w.LoadActiveDataFilters(context.WithValue(ctx, requestKey{}, true), network, true)
						if !errors.Is(err, errLoad) {
							t.Errorf("error %v, want %v", err, errLoad)
						}
					})
				}
				w.SetNetworkBackend(network)
				if err := tc.run(ctx, w, first); err != nil {
					t.Fatal(err)
				}
				if !overtaken {
					t.Fatal("the operation did not load the filter")
				}
				checkRecorded(t, w, current, udb.ExternalBranch)
				checkRecorded(t, w, current, udb.InternalBranch)
				if child := takeWatched(ctx, t, w, current, udb.InternalBranch, 3); child != first+tc.next+2 {
					t.Errorf("returned child %d, want %d", child, first+tc.next+2)
				}
			})
		}
	}
}

// TestSyncedRange ensures that a sync past the gap limit records the children it
// loads for the branch and the account it moves, and for no other.
func TestSyncedRange(t *testing.T) {
	ctx := context.Background()
	w, teardown := addressLockWallet(ctx, t)
	defer teardown()
	w.accountGapLimit = 1 // allow one account without history
	second, err := w.NextAccount(ctx, "second")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := w.LoadActiveDataFilters(ctx, &batchNetwork{}, true); err != nil {
			t.Fatal(err)
		}
	}
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	recorded := make(map[*addressBuffer]watchedRange)
	for _, account := range []uint32{0, second} {
		ad := w.addressBuffers[account]
		recorded[&ad.albExternal], recorded[&ad.albInternal] = ad.albExternal.watched, ad.albInternal.watched
	}
	for i, tc := range []struct {
		account, branch, ahead uint32
		alb                    *addressBuffer
	}{
		{0, udb.ExternalBranch, 5, &w.addressBuffers[0].albExternal},
		{0, udb.InternalBranch, 1, &w.addressBuffers[0].albInternal},
		{second, udb.ExternalBranch, 1, &w.addressBuffers[second].albExternal},
		{second, udb.InternalBranch, 5, &w.addressBuffers[second].albInternal},
	} {
		lastWatched := tc.alb.lastUsed + w.gapLimit
		child := lastWatched + tc.ahead
		if err := w.SyncLastReturnedAddress(ctx, tc.account, tc.branch, child); err != nil {
			t.Fatal(err)
		}
		recorded[tc.alb] = watchedRange{network, 2, lastWatched + 1, child + 2}
		for alb, want := range recorded {
			if alb.watched != want {
				t.Errorf("sync %d of account %d: recorded children %d to %d after %d reloads, want %d to %d after %d", i,
					tc.account, alb.watched.first, alb.watched.end, alb.watched.reloads, want.first, want.end, want.reloads)
			}
		}
		if network.calls != i+1 || len(network.batches[i]) != int(tc.ahead)+1 {
			t.Errorf("sync %d of account %d: %d loads, want one of %d addresses", i, tc.account, network.calls-i, tc.ahead+1)
		}
	}
}

// TestBlockFilterLoad ensures that a block after a single new address loads the
// one which that adds to the gap limit.
func TestBlockFilterLoad(t *testing.T) {
	ctx := context.Background()
	cfg := basicWalletConfig
	w, teardown := testWallet(ctx, t, &cfg, nil)
	defer teardown()
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
		t.Fatal(err)
	}
	for _, branch := range []uint32{udb.ExternalBranch, udb.InternalBranch} {
		if _, err := w.nextAddress(ctx, "", nil, nil, "", 0, branch); err != nil {
			t.Fatal(err)
		}
		if err := connectBlock(ctx, w); err != nil {
			t.Fatal(err)
		}
		last, err := w.AddressAtIdx(ctx, 0, branch, w.gapLimit)
		if err != nil {
			t.Fatal(err)
		}
		if !network.watches(last) {
			t.Errorf("child %d of branch %d is not watched", w.gapLimit, branch)
		}
		if checkRecorded(t, w, network, branch) == 0 {
			t.Error("no child is recorded as watched")
		}
	}
}

// TestNewAccountFilterLoad ensures that the loads for an account which was created
// after all filters were loaded anew twice are recorded, and those for an older one.
func TestNewAccountFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, teardown := addressLockWallet(ctx, t)
	defer teardown()
	w.accountGapLimit = 1 // allow one account without history
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	for range 2 {
		if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
			t.Fatal(err)
		}
	}
	account, err := w.NextAccount(ctx, "new")
	if err != nil {
		t.Fatal(err)
	}

	child := w.gapLimit + 4
	if err := w.SyncLastReturnedAddress(ctx, account, udb.InternalBranch, child); err != nil {
		t.Fatal(err)
	}
	got, want := w.addressBuffers[account].albInternal.watched, watchedRange{network, 0, w.gapLimit, child + 2}
	if got != want {
		t.Errorf("sync recorded children %d to %d after %d reloads, want %d to %d after %d",
			got.first, got.end, got.reloads, want.first, want.end, want.reloads)
	}
	for _, account := range []uint32{account, 0} {
		for child := range 2 * w.gapLimit {
			addr, err := w.NewExternalAddress(ctx, account, WithGapPolicyIgnore())
			if err != nil {
				t.Fatalf("account %d: %v", account, err)
			}
			if !network.watches(addr) {
				t.Errorf("returned child %d of account %d without watching it", child, account)
			}
		}
	}
}

// TestAccountDuringFilterLoad ensures that the first address of an account which
// is recorded while all filters are loaded, after the load read the accounts from
// the database, is not skipped, and is watched by the backend of that load.
func TestAccountDuringFilterLoad(t *testing.T) {
	for _, tc := range []struct {
		name string
		add  func(context.Context, *testing.T, *Wallet) uint32
	}{
		{"new", func(ctx context.Context, t *testing.T, w *Wallet) uint32 {
			account, err := w.NextAccount(ctx, "new")
			if err != nil {
				t.Error(err)
			}
			return account
		}},
		{"imported", func(ctx context.Context, t *testing.T, w *Wallet) uint32 {
			return importXpub(ctx, t, w, 1)
		}},
		{"voting", func(ctx context.Context, t *testing.T, w *Wallet) uint32 {
			account, err := w.ImportVotingAccount(ctx, votingKey(t, w), []byte("voting"), "voting")
			if err != nil {
				t.Error(err)
			}
			return account
		}},
	} {
		for _, replaced := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, backend replaced %v", tc.name, replaced), func(t *testing.T) {
				ctx := context.Background()
				w, teardown := addressLockWallet(ctx, t)
				defer teardown()
				w.accountGapLimit = 1 // allow one account without history
				network := &batchNetwork{}
				w.SetNetworkBackend(network)
				if replaced {
					network = &batchNetwork{}
				}

				var account uint32
				var once sync.Once
				db := w.db
				w.db = hookDB{db, func() {
					once.Do(func() {
						w.db = db
						account = tc.add(ctx, t, w)
					})
				}, func() {}}
				if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
					t.Fatal(err)
				}
				w.SetNetworkBackend(network)
				if account == 0 {
					t.Fatal("no account was added during the load")
				}
				ad := w.addressBuffers[account]
				for _, r := range []watchedRange{ad.albExternal.watched, ad.albInternal.watched} {
					if r.first != 0 || r.end != w.gapLimit {
						t.Errorf("loaded children %d to %d, want 0 to %d", r.first, r.end, w.gapLimit)
					}
				}

				// A voting account returns no addresses to requests.
				for _, branch := range []uint32{udb.ExternalBranch, udb.InternalBranch} {
					addr, err := w.nextAddress(ctx, "", nil, nil, "", account, branch)
					if err != nil {
						t.Fatal(err)
					}
					if child := childOf(t, w, addr); child != 0 {
						t.Errorf("the first address is child %d, want 0", child)
					}
					if !network.watches(addr) {
						t.Errorf("returned %v without watching it", addr)
					}
				}
			})
		}
	}
}

// TestDeriveErrorFilterLoad ensures that a load of all filters which fails to
// derive an address returns that error only after the call to the network backend
// has ended, and leaves no goroutine behind.
func TestDeriveErrorFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, teardown := addressLockWallet(ctx, t)
	defer teardown()
	var loading atomic.Int32
	network := &batchNetwork{load: func(ctx context.Context, _ int) error {
		loading.Add(1)
		defer loading.Add(-1)
		<-ctx.Done()
		return ctx.Err()
	}}
	// The external branch of the account is loaded before this one.
	w.addressBuffers[0].albInternal.branchXpub.Zero()

	err := w.LoadActiveDataFilters(ctx, network, true)
	if !errors.Is(err, secp256k1.ErrPubKeyInvalidLen) {
		t.Errorf("error %v, want %v", err, secp256k1.ErrPubKeyInvalidLen)
	}
	if loading.Load() != 0 {
		t.Error("returned before the call to the network backend ended")
	}
	if network.calls != 1 {
		t.Errorf("%d calls to the network backend, want 1", network.calls)
	}
	buf := make([]byte, 1<<20)
	for end := time.Now().Add(10 * time.Second); ; runtime.Gosched() {
		if !bytes.Contains(buf[:runtime.Stack(buf, true)], []byte("watchHDAddrs.func")) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("a goroutine of the load never ends")
		}
	}
}

// TestImportedAccountFilterLoad ensures that both branches of an imported voting
// account are watched after the next block, since the import loads only one, and
// that a request on an imported xpub account returns a watched address.
func TestImportedAccountFilterLoad(t *testing.T) {
	ctx := context.Background()
	w, teardown := addressLockWallet(ctx, t)
	defer teardown()
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	newKey := func(seed byte) *hdkeychain.ExtendedKey {
		key, err := hdkeychain.NewMaster(bytes.Repeat([]byte{seed}, hdkeychain.RecommendedSeedLen), w.chainParams)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	if err := w.ImportXpubAccount(ctx, "xpub", newKey(1).Neuter()); err != nil {
		t.Fatal(err)
	}
	xpub, err := w.AccountNumber(ctx, "xpub")
	if err != nil {
		t.Fatal(err)
	}
	for child := range w.gapLimit + 1 {
		addr, err := w.NewExternalAddress(ctx, xpub, WithGapPolicyIgnore())
		if err != nil {
			t.Fatal(err)
		}
		if !network.watches(addr) {
			t.Errorf("returned child %d of the xpub account without watching it", child)
		}
	}
	voting, err := w.ImportVotingAccount(ctx, newKey(2), []byte("voting"), "voting")
	if err != nil {
		t.Fatal(err)
	}
	if err := connectBlock(ctx, w); err != nil {
		t.Fatal(err)
	}
	for _, branch := range []uint32{udb.ExternalBranch, udb.InternalBranch} {
		for child := range w.gapLimit {
			addr, err := w.AddressAtIdx(ctx, voting, branch, child)
			if err != nil {
				t.Fatal(err)
			}
			if !network.watches(addr) {
				t.Errorf("child %d of branch %d is not watched", child, branch)
			}
		}
	}
}

// votingKey returns the key of an account to import as a voting account.
func votingKey(t *testing.T, w *Wallet) *hdkeychain.ExtendedKey {
	t.Helper()
	key, err := hdkeychain.NewMaster(bytes.Repeat([]byte{7}, hdkeychain.RecommendedSeedLen), w.chainParams)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestFailedVotingImport ensures that the import of a voting account whose
// addresses the network backend fails to load returns the error and records no
// account: a discovery still works, and so does repeating the import.  Another
// import under the same name is refused.
func TestFailedVotingImport(t *testing.T) {
	ctx := context.Background()
	w, used, _ := discoveryWallet(ctx, t)
	n := runningWallet(ctx, t, w, used)
	discover := func() {
		t.Helper()
		err := w.DiscoverActiveAddresses(ctx, n, &w.chainParams.GenesisHash, false, w.GapLimit())
		if err != nil {
			t.Fatal(err)
		}
	}

	n.err = errors.New("filter load")
	_, err := w.ImportVotingAccount(ctx, votingKey(t, w), []byte("voting"), "voting")
	if !errors.Is(err, n.err) {
		t.Fatalf("import with a failing filter load: %v, want %v", err, n.err)
	}
	if account, err := w.AccountNumber(ctx, "voting"); !errors.Is(err, errors.NotExist) {
		t.Fatalf("the failed import recorded account %d (error %v)", account, err)
	}
	n.err = nil
	discover()

	account, err := w.ImportVotingAccount(ctx, votingKey(t, w), []byte("voting"), "voting")
	if err != nil {
		t.Fatal(err)
	}
	for child := range w.gapLimit {
		addr, err := w.AddressAtIdx(ctx, account, udb.ExternalBranch, child)
		if err != nil {
			t.Fatal(err)
		}
		if !n.watched[addr.String()] {
			t.Errorf("external child %d is not watched", child)
		}
	}
	discover()

	// The database refuses the same name again.
	refused, err := w.ImportVotingAccount(ctx, votingKey(t, w), []byte("voting"), "voting")
	if !errors.Is(err, errors.Exist) {
		t.Errorf("import under a taken name: account %d, error %v, want %v", refused, err, errors.Exist)
	}
}

// TestReloadedImportFilterLoad ensures that both branches of an imported account
// are watched after the next block, when all filters are loaded anew after the load
// of the import and before the wallet keeps the keys of the account in memory.
func TestReloadedImportFilterLoad(t *testing.T) {
	for _, tc := range []struct {
		name       string
		importAcct func(context.Context, *Wallet, *hdkeychain.ExtendedKey) error
	}{
		{"xpub", func(ctx context.Context, w *Wallet, key *hdkeychain.ExtendedKey) error {
			return w.ImportXpubAccount(ctx, "restored", key.Neuter())
		}},
		{"voting", func(ctx context.Context, w *Wallet, key *hdkeychain.ExtendedKey) error {
			_, err := w.ImportVotingAccount(ctx, key, []byte("voting"), "restored")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, teardown := addressLockWallet(ctx, t)
			defer teardown()
			key, err := hdkeychain.NewMaster(bytes.Repeat([]byte{1}, hdkeychain.RecommendedSeedLen), w.chainParams)
			if err != nil {
				t.Fatal(err)
			}
			network := &batchNetwork{}
			reloaded := false
			network.loaded = func(context.Context) {
				if reloaded {
					return
				}
				reloaded = true
				if err := w.LoadActiveDataFilters(ctx, network, true); err != nil {
					t.Error(err)
				}
			}
			w.SetNetworkBackend(network)
			if err := tc.importAcct(ctx, w, key); err != nil {
				t.Fatal(err)
			}
			if !reloaded {
				t.Fatal("the import did not load the filter")
			}
			if err := connectBlock(ctx, w); err != nil {
				t.Fatal(err)
			}
			account, err := w.AccountNumber(ctx, "restored")
			if err != nil {
				t.Fatal(err)
			}
			for _, branch := range []uint32{udb.ExternalBranch, udb.InternalBranch} {
				missing := 0
				for child := range w.gapLimit {
					addr, err := w.AddressAtIdx(ctx, account, branch, child)
					if err != nil {
						t.Fatal(err)
					}
					if !network.watches(addr) {
						missing++
					}
				}
				if missing != 0 {
					t.Errorf("%d of %d addresses of branch %d are not watched", missing, w.gapLimit, branch)
				}
			}
		})
	}
}

// TestFilterBatchSize ensures that every batch adds a gap limit of addresses and
// one to the loaded ones, and that only the first also holds the gap limit which
// must follow the returned address.
func TestFilterBatchSize(t *testing.T) {
	ctx := context.Background()
	w, _ := gapLimitWallet(ctx, t, udb.InternalBranch)
	network := &batchNetwork{}
	w.SetNetworkBackend(network)
	takeWatched(ctx, t, w, network, udb.InternalBranch, 3*int(w.gapLimit))
	if len(network.batches) != 3 {
		t.Errorf("%d batches, want 3", len(network.batches))
	}
	want := 2*int(w.gapLimit) + 1
	for i, batch := range network.batches {
		if len(batch) != want {
			t.Errorf("batch %d has %d addresses, want %d", i, len(batch), want)
		}
		want = int(w.gapLimit) + 1
	}
}

// TestBranchEndFilterLoad ensures that the last addresses of a branch are watched,
// and that a request past them fails without a load.
func TestBranchEndFilterLoad(t *testing.T) {
	const end = hdkeychain.HardenedKeyStart
	setup := func(t *testing.T) (context.Context, *Wallet, *batchNetwork, *addressBuffer) {
		// The timeout only ends a request which goes on without end.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		t.Cleanup(cancel)
		w, _ := gapLimitWallet(ctx, t, udb.InternalBranch)
		network := &batchNetwork{}
		w.SetNetworkBackend(network)
		return ctx, w, network, &w.addressBuffers[0].albInternal
	}

	for _, left := range []int{0, 1, 42, 45} {
		t.Run(fmt.Sprintf("%d left", left), func(t *testing.T) {
			t.Parallel()
			ctx, w, network, alb := setup(t)
			alb.cursor = end - uint32(left) - alb.lastUsed - 1
			var updates accountBranchChildUpdates
			for i := range left {
				addr, err := deferredAddress(ctx, w, &updates, udb.InternalBranch)
				if err != nil {
					t.Fatal(err)
				}
				if !network.watches(addr) {
					t.Errorf("returned address %d of %d without watching it", i+1, left)
				}
			}
			calls := network.calls
			_, err := deferredAddress(ctx, w, &updates, udb.InternalBranch)
			if err == nil || errors.Is(err, errEmptyLoad) || ctx.Err() != nil || network.calls != calls {
				t.Errorf("error %v and %d loads past the last address", err, network.calls-calls)
			}
		})
	}

	t.Run("block", func(t *testing.T) {
		t.Parallel()
		ctx, w, network, alb := setup(t)
		alb.returnedEnd = end - 5
		alb.watched = watchedRange{network: network, end: end - 5}
		if err := connectBlock(ctx, w); err != nil {
			t.Fatal(err)
		}
		last, err := w.AddressAtIdx(ctx, 0, udb.InternalBranch, end-1)
		if err != nil {
			t.Fatal(err)
		}
		if !network.watches(last) {
			t.Error("the last address of the branch is not watched")
		}
	})
}

// callerOps are the operations which take an address past the gap limit inside
// of their own transaction, or defer its update.  They return the wallet and the
// operation, whose next internal address is the first one past the gap limit.
var callerOps = []struct {
	name  string
	setup func(ctx context.Context, t *testing.T) (*Wallet, func(NetworkBackend) error)
}{
	{"consolidate/VAR", coinOpSetup(consolidateCoins, cointype.CoinTypeVAR)},
	{"consolidate/SKA1", coinOpSetup(consolidateCoins, 1)},
	{"mixed outputs", coinOpSetup(mixedOutputs, cointype.CoinTypeVAR)},
	{"mixed split", func(ctx context.Context, t *testing.T) (*Wallet, func(NetworkBackend) error) {
		p := newPurchaseFixture(ctx, t)
		p.pastSVH(ctx, t)
		p.fund(ctx, t, true, 1e8)
		alb := &p.w.addressBuffers[0].albInternal
		return p.w, func(n NetworkBackend) error {
			// The timeout only ends a mix whose split is not authored.
			ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			defer cancel()
			db := p.w.db
			defer func() { p.w.db = db }()
			returnedEnd := alb.returnedEnd
			selected := false
			p.w.db = &authoredDB{DB: db, authored: func() {
				// The first transaction to end is the one of the selection.
				if !selected && p.w.lockedOutpointMu.TryLock() {
					p.w.lockedOutpointMu.Unlock()
					t.Error("the split selects its inputs without the mutex of the locked outputs")
				}
				selected = true
				if alb.returnedEnd != returnedEnd {
					cancel()
				}
			}}
			_, err := p.w.PurchaseTickets(ctx, n, &PurchaseTicketsRequest{
				Count: 1, MinConf: 1, Mixing: true, MixedAccountBranch: udb.InternalBranch,
			})
			if errors.Is(err, context.Canceled) {
				return nil // once the split is authored
			}
			return err
		}
	}},
}

func coinOpSetup(run func(context.Context, *Wallet, cointype.CoinType) error, ct cointype.CoinType) func(context.Context, *testing.T) (*Wallet, func(NetworkBackend) error) {
	return func(ctx context.Context, t *testing.T) (*Wallet, func(NetworkBackend) error) {
		w, teardown := addressLockWallet(ctx, t)
		t.Cleanup(teardown)
		return w, func(NetworkBackend) error { return run(ctx, w, ct) }
	}
}

// TestCallerFilterLoad ensures that the operations which take an address inside
// of their own transaction, or defer its update, hold no transaction and no
// mutex a block needs while the network backend does not answer, return the
// error of a failed load, and take only watched addresses.
func TestCallerFilterLoad(t *testing.T) {
	errLoad := errors.New("filter not loaded")
	for _, op := range callerOps {
		t.Run(op.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			w, run := op.setup(context.WithValue(ctx, requestKey{}, true), t)
			alb := &w.addressBuffers[0].albInternal
			for alb.cursor < w.gapLimit {
				if _, err := w.NewInternalAddress(ctx, 0); err != nil {
					t.Fatal(err)
				}
			}
			first := alb.lastUsed + 1 + alb.cursor
			stalled, answer := make(chan struct{}), make(chan struct{})
			network := &batchNetwork{load: func(ctx context.Context, call int) error {
				if call < 2 {
					if ctx.Value(requestKey{}) == nil {
						t.Error("the load does not use the context of the caller")
					}
					if w.lockedOutpointMu.TryLock() {
						w.lockedOutpointMu.Unlock()
					} else {
						t.Error("the mutex of the locked outputs is held during the load")
					}
				}
				switch call {
				case 0:
					return errLoad
				case 1:
					close(stalled)
					<-answer
				}
				return nil
			}}
			w.SetNetworkBackend(network)

			if err := run(network); !errors.Is(err, errLoad) {
				t.Errorf("error %v, want %v", err, errLoad)
			}
			if next := alb.lastUsed + 1 + alb.cursor; next != first {
				t.Errorf("next child %d after a failed load, want %d", next, first)
			}
			if n := len(w.lockedOutpoints); n != 0 {
				t.Errorf("%d outputs are locked after a failed load", n)
			}

			done := make(chan error, 1)
			go func() { done <- run(network) }()
			select {
			case <-stalled:
			case err := <-done:
				t.Fatalf("returned without loading the filter, error %v", err)
			}
			others := make(chan error, 1)
			go func() {
				err := walletdb.Update(ctx, w.db, func(walletdb.ReadWriteTx) error { return nil })
				if err == nil {
					_, err = newExternal(ctx, w)
				}
				if err == nil {
					err = connectBlock(ctx, w)
				}
				others <- err
			}()
			select {
			case err := <-others:
				if err != nil {
					t.Error(err)
				}
				close(answer)
			case <-time.After(10 * time.Second):
				t.Error("a write, an address request or a block waits for the network backend")
				close(answer)
				<-others
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if alb.returnedEnd <= first {
				t.Fatal("no address past the gap limit was taken")
			}
			for child := first; child < alb.returnedEnd; child++ {
				addr, err := deriveChildAddress(alb.branchXpub, child, w.chainParams)
				if err != nil {
					t.Fatal(err)
				}
				if !network.watches(addr) {
					t.Errorf("child %d is not watched", child)
				}
			}
		})
	}
}
