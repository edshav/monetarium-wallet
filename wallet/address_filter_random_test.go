// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"fmt"
	"math/rand"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/monetarium/monetarium-node/cointype"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// interleaver runs one operation at a time, until it parks or ends.
type interleaver struct {
	events  chan chan struct{} // from the running operation, nil when it ends
	stopped chan struct{}      // closed to let every operation run on
}

// park suspends the running operation until the test resumes it.
func (s *interleaver) park() {
	resume := make(chan struct{})
	select {
	case s.events <- resume:
	case <-s.stopped:
		return
	}
	select {
	case <-resume:
	case <-s.stopped:
	}
}

// parkingNetwork watches addresses as a node does: a reload clears them.  The
// running operation parks before and after each change.
type parkingNetwork struct {
	mockNetwork
	*interleaver
	fails func() bool // whether the next load of a request fails

	mu      sync.Mutex
	watched map[string]bool
}

type requestKey struct{} // of the context of an operation whose loads may fail

var errRandomLoad = errors.New("filter not loaded")

func (n *parkingNetwork) LoadTxFilter(ctx context.Context, reload bool, addrs []stdaddr.Address, _ []wire.OutPoint) error {
	if !reload && len(addrs) == 0 {
		return nil
	}
	n.park()
	if ctx.Value(requestKey{}) != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		if n.fails() {
			return errRandomLoad
		}
	}
	n.mu.Lock()
	if reload {
		clear(n.watched)
	}
	for _, addr := range addrs {
		n.watched[addr.String()] = true
	}
	n.mu.Unlock()
	n.park()
	return nil
}

// parkingDB parks the running operation after each of its transactions.
type parkingDB struct {
	walletdb.DB
	*interleaver
}

type parkingReadTx struct {
	walletdb.ReadTx
	*interleaver
}

type parkingWriteTx struct {
	walletdb.ReadWriteTx
	*interleaver
}

func (db parkingDB) BeginReadTx() (walletdb.ReadTx, error) {
	tx, err := db.DB.BeginReadTx()
	return parkingReadTx{tx, db.interleaver}, err
}

func (db parkingDB) BeginReadWriteTx() (walletdb.ReadWriteTx, error) {
	tx, err := db.DB.BeginReadWriteTx()
	return parkingWriteTx{tx, db.interleaver}, err
}

func (tx parkingReadTx) Rollback() error {
	defer tx.park()
	return tx.ReadTx.Rollback()
}

func (tx parkingWriteTx) Rollback() error {
	defer tx.park()
	return tx.ReadWriteTx.Rollback()
}

func (tx parkingWriteTx) Commit() error {
	defer tx.park()
	return tx.ReadWriteTx.Commit()
}

// TestRandomFilterLoads runs address requests, syncs with another wallet,
// blocks, new connections to a node and reloads of its filter in random
// interleavings, and ensures that the network backend watches every returned
// address.  An interleaving depends on the seed only.
func TestRandomFilterLoads(t *testing.T) {
	for seed := range int64(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			testRandomFilterLoads(t, seed, 600)
		})
	}
}

func testRandomFilterLoads(t *testing.T, seed int64, steps int) {
	ctx := context.Background()
	cfg := basicWalletConfig
	cfg.GapLimit = 3
	w, teardown := testWallet(ctx, t, &cfg, nil)
	defer teardown()

	rnd := rand.New(rand.NewSource(seed))
	s := &interleaver{events: make(chan chan struct{}), stopped: make(chan struct{})}
	db := w.db
	w.db = parkingDB{db, s}
	defer func() { w.db = db }()

	type operation struct {
		name   string
		run    func(context.Context) (stdaddr.Address, error)
		cancel context.CancelFunc
		resume chan struct{}
		addr   stdaddr.Address
		err    error
	}
	var (
		parked   []*operation
		returned []stdaddr.Address
		network  *parkingNetwork // nil while the wallet is offline
		pastGap  int
	)
	alive := func(names ...string) bool {
		return slices.ContainsFunc(parked, func(op *operation) bool {
			return slices.Contains(names, op.name)
		})
	}
	connect := func(ctx context.Context) (stdaddr.Address, error) {
		w.SetNetworkBackend(nil)
		network = &parkingNetwork{
			interleaver: s,
			fails:       func() bool { return rnd.Intn(10) == 0 },
			watched:     make(map[string]bool),
		}
		s.park()
		w.SetNetworkBackend(network)
		s.park()
		return nil, w.LoadActiveDataFilters(ctx, network, true)
	}
	request := func(branch uint32, policy gapPolicy) func(context.Context) (stdaddr.Address, error) {
		return func(ctx context.Context) (stdaddr.Address, error) {
			if branch == udb.InternalBranch {
				return w.NewInternalAddress(ctx, 0, withGapPolicy(policy))
			}
			return w.NewExternalAddress(ctx, 0, withGapPolicy(policy))
		}
	}
	// next returns an operation which may run beside the parked ones.
	next := func() *operation {
		branch := uint32(rnd.Intn(2))
		switch p := rnd.Intn(100); {
		case p < 30:
			return &operation{name: "request", run: request(branch, gapPolicyIgnore)}
		case p < 34:
			return &operation{name: "limited request", run: request(branch, gapPolicyError)}
		case p < 46:
			return &operation{name: "wrapping request", run: request(branch, gapPolicyWrap)}
		case p < 50 && !alive("account address", "sync"):
			return &operation{name: "account address", run: func(ctx context.Context) (stdaddr.Address, error) {
				return accountAddress(ctx, w)
			}}
		case p < 72:
			// An operation which takes addresses before it updates the
			// database.  They are returned whether or not it does.
			n, writes := 1+rnd.Intn(4), rnd.Intn(4) == 0
			return &operation{name: "deferred request", run: func(ctx context.Context) (addr stdaddr.Address, err error) {
				var updates accountBranchChildUpdates
				for range n {
					addr, err = deferredAddress(ctx, w, &updates, branch)
					if err != nil {
						return nil, err
					}
				}
				s.park()
				if writes {
					err = updates.UpdateDB(ctx, w, nil)
				}
				return addr, err
			}}
		case p < 77 && !alive("account address"):
			ahead := uint32(rnd.Intn(7))
			return &operation{name: "sync", run: func(ctx context.Context) (stdaddr.Address, error) {
				child, internal, err := w.BIP0044BranchNextIndexes(ctx, 0)
				if err != nil {
					return nil, err
				}
				if branch == udb.InternalBranch {
					child = internal
				}
				return nil, w.SyncLastReturnedAddress(ctx, 0, branch, child+ahead)
			}}
		case p < 84 && len(returned) > 0 && !alive("block", "connect"):
			tx := wire.NewMsgTx()
			var prev wire.OutPoint
			rnd.Read(prev.Hash[:])
			tx.AddTxIn(wire.NewTxIn(&prev, 0, nil))
			tx.AddTxOut(coinOutput(returned[rnd.Intn(len(returned))], cointype.CoinTypeVAR, 1))
			return &operation{name: "block", run: func(ctx context.Context) (stdaddr.Address, error) {
				return nil, connectBlock(ctx, w, tx)
			}}
		case (p < 88 || network == nil) && !alive("block", "connect"):
			return &operation{name: "connect", run: connect}
		case p < 98 && network != nil && !alive("block", "connect"):
			return &operation{name: "connect", run: func(ctx context.Context) (stdaddr.Address, error) {
				return nil, w.LoadActiveDataFilters(ctx, network, true)
			}}
		case p < 99 && !alive("block", "connect"):
			return &operation{name: "disconnect", run: func(context.Context) (stdaddr.Address, error) {
				network = nil
				w.SetNetworkBackend(nil)
				return nil, nil
			}}
		}
		return &operation{name: "request", run: request(branch, gapPolicyIgnore)}
	}

	for step := 0; step < steps || len(parked) > 0; step++ {
		var op *operation
		if step < steps && (len(parked) == 0 || len(parked) < 6 && rnd.Intn(4) == 0) {
			op = next()
			opCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			op.cancel = cancel
			if op.name != "block" && op.name != "connect" {
				opCtx = context.WithValue(opCtx, requestKey{}, true)
			}
			go func() {
				op.addr, op.err = op.run(opCtx)
				select {
				case s.events <- nil:
				case <-s.stopped:
				}
			}()
		} else {
			i := rnd.Intn(len(parked))
			op = parked[i]
			parked = append(parked[:i], parked[i+1:]...)
			if op.name != "block" && op.name != "connect" && rnd.Intn(50) == 0 {
				op.cancel()
			}
			close(op.resume)
		}
		select {
		case op.resume = <-s.events:
		case <-time.After(30 * time.Second):
			close(s.stopped)
			t.Fatalf("step %d: %s waits for a parked operation", step, op.name)
		}
		if op.resume != nil {
			parked = append(parked, op)
			continue
		}

		switch {
		case op.err == nil:
		case errors.Is(op.err, errRandomLoad), errors.Is(op.err, context.Canceled):
		case op.name == "limited request" && errors.Is(op.err, errors.Policy):
		default:
			t.Fatalf("step %d: %s: %v", step, op.name, op.err)
		}
		if op.err != nil && op.addr != nil {
			t.Fatalf("step %d: %s returned %v and the error %v", step, op.name, op.addr, op.err)
		}
		if op.addr != nil {
			returned = append(returned, op.addr)
		}
		if network == nil || alive("connect") {
			continue // every address is watched once the wallet is connected
		}
		check := returned
		if alive("block") {
			// The other addresses are checked once the block has ended,
			// so check only one past the gap limit here.
			check = nil
		}
		// getaccountaddress returns the same address again without its path.
		if a, ok := op.addr.(BIP0044Address); ok {
			_, branch, child := a.Path()
			alb := &w.addressBuffers[0].albExternal
			if branch == udb.InternalBranch {
				alb = &w.addressBuffers[0].albInternal
			}
			if child+1 > alb.lastUsed+1+w.gapLimit {
				pastGap++
				check = append(check, op.addr)
			}
		}
		for _, addr := range check {
			if !network.watched[addr.String()] {
				t.Fatalf("step %d: %s ended, %v is not watched", step, op.name, addr)
			}
		}
	}
	if pastGap == 0 {
		t.Error("no address past the gap limit was returned")
	}
	t.Logf("%d addresses returned, %d of them past the gap limit", len(returned), pastGap)
}

// indexNetwork watches addresses by their branch and child.  While failing is
// set, it refuses them.
type indexNetwork struct {
	mockNetwork
	children map[string][2]uint32
	watched  map[[2]uint32]bool
	failing  bool
}

func (n *indexNetwork) LoadTxFilter(_ context.Context, reload bool, addrs []stdaddr.Address, _ []wire.OutPoint) error {
	if reload {
		clear(n.watched)
	}
	if n.failing && len(addrs) > 0 {
		return errRandomLoad
	}
	for _, addr := range addrs {
		child, ok := n.children[addr.String()]
		if !ok {
			return errors.Errorf("unknown address %v", addr)
		}
		n.watched[child] = true
	}
	return nil
}

// inferringFilter is the filter of a wallet which infers from the cursor whether
// an address past the gap limit is watched, and counts the addresses up to the
// gap limit as watched when it begins to load them.  The wallet did so when all
// loads ran inside of the transaction which takes the address, so it must watch
// each address this filter watches.
type inferringFilter struct {
	gapLimit, watchLast uint32
	lastWatched         [2]uint32
	watched             map[[2]uint32]bool
}

func (f *inferringFilter) load(branch, first, last uint32) {
	for child := first; child <= last && last < 1<<31; child++ {
		f.watched[[2]uint32{branch, child}] = true
	}
}

// watch loads the addresses up to the gap limit, all or the new ones only.
func (f *inferringFilter) watch(lastReturned [2]uint32, all, fails bool) {
	for branch := range f.lastWatched {
		first, last := f.lastWatched[branch], lastReturned[branch]+f.gapLimit
		if all {
			first, f.lastWatched[branch] = 0, last
		}
		if first == 0 && f.watchLast != 0 && last-f.gapLimit > f.watchLast {
			first = last - f.gapLimit - f.watchLast
		}
		if fails {
			continue
		}
		f.load(uint32(branch), first, last)
		f.lastWatched[branch] = max(f.lastWatched[branch], last)
	}
}

// TestFilterWatchesNoLess runs random operations one after another, some with a
// failing load, and ensures that the network backend watches each address when
// it is returned, and each one after the last used one, if an inferringFilter
// does.  It must also watch all addresses returned before, except those which the
// wallet's limit of watched previous addresses leaves out, and none between a
// failed load and the next complete one.
func TestFilterWatchesNoLess(t *testing.T) {
	for seed := range int64(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			testFilterWatchesNoLess(t, seed, 150)
		})
	}
}

func testFilterWatchesNoLess(t *testing.T, seed int64, steps int) {
	ctx := context.Background()
	cfg := basicWalletConfig
	cfg.GapLimit = 3
	cfg.WatchLast = []uint32{0, 2, 7}[seed%3]
	w, teardown := testWallet(ctx, t, &cfg, nil)
	defer teardown()

	rnd := rand.New(rand.NewSource(seed))
	branches := [2]*addressBuffer{&w.addressBuffers[0].albExternal, &w.addressBuffers[0].albInternal}
	children := make(map[string][2]uint32)
	for branch, alb := range branches {
		for child := range uint32(4 * steps) {
			addr, err := deriveChildAddress(alb.branchXpub, child, w.chainParams)
			if err != nil {
				t.Fatal(err)
			}
			children[addr.String()] = [2]uint32{uint32(branch), child}
		}
	}
	var (
		network  *indexNetwork // nil while the wallet is offline
		model    inferringFilter
		returned [][2]uint32
		pending  accountBranchChildUpdates
		first    [2]uint32 // where the last load of all addresses begins
		failed   bool      // addresses may be missing until the next complete load
		compared int
	)
	lastReturned := func() [2]uint32 {
		ext, internal := returnedChildren(ctx, t, w)
		return [2]uint32{ext, internal}
	}
	// loadedAll notes that the filter watches all addresses again.
	loadedAll := func() {
		failed = false
		for branch, child := range lastReturned() {
			first[branch] = 0
			if w.watchLast != 0 && child != ^uint32(0) && child > w.watchLast {
				first[branch] = min(child-w.watchLast, branches[branch].lastUsed+1)
			}
		}
	}
	for step := range steps {
		branch := uint32(rnd.Intn(2))
		alb := branches[branch]
		fails := rnd.Intn(6) == 0
		if network != nil {
			network.failing = fails
		}
		var name string
		var err error
		again := len(returned) // the addresses from here on are returned in this step
		switch p := rnd.Intn(100); {
		case p < 60:
			policy := []gapPolicy{gapPolicyError, gapPolicyWrap, gapPolicyIgnore, gapPolicyIgnore, gapPolicyIgnore, gapPolicyIgnore, gapPolicyIgnore}[rnd.Intn(7)]
			name = fmt.Sprintf("request with policy %d", policy)
			next := alb.lastUsed + 1 + alb.cursor
			if policy == gapPolicyIgnore && network != nil && !fails &&
				alb.cursor >= w.gapLimit && alb.cursor%w.gapLimit == 0 {
				model.load(branch, next, next+w.gapLimit-1)
			}
			var updates *accountBranchChildUpdates
			if rnd.Intn(2) == 0 {
				updates = &pending
			}
			var addr stdaddr.Address
			err = w.retryUnwatched(ctx, func() (err error) {
				addr, err = w.nextAddress(ctx, "", updates, nil, "", 0, branch, withGapPolicy(policy))
				return err
			})
			if err == nil {
				returned = append(returned, children[addr.String()])
			}
		case p < 65:
			name = "write or drop of deferred updates"
			if rnd.Intn(2) == 0 {
				err = pending.UpdateDB(ctx, w, nil)
			}
			pending = nil
		case p < 72:
			name = "sync"
			child := alb.lastUsed + 1 + alb.cursor + uint32(rnd.Intn(7))
			if first := alb.lastUsed + 1 + w.gapLimit; network != nil && !fails && child >= first {
				model.load(branch, first, child)
			}
			err = w.SyncLastReturnedAddress(ctx, 0, branch, child)
			failed = failed || err != nil
		case p < 84:
			name = "block"
			if len(returned) == 0 {
				continue
			}
			paid := returned[rnd.Intn(len(returned))]
			err = payChild(ctx, w, paid[0], paid[1])
			if network != nil {
				model.watch(lastReturned(), false, fails)
				if failed && err == nil {
					loadedAll()
				}
				failed = err != nil
			}
		case p < 94 || network == nil:
			name = "load of all addresses"
			reload := true
			if network == nil || rnd.Intn(3) == 0 {
				network = &indexNetwork{children: children, watched: make(map[[2]uint32]bool), failing: fails}
				w.SetNetworkBackend(network)
			} else {
				reload = rnd.Intn(3) != 0
			}
			if reload {
				model = inferringFilter{gapLimit: w.gapLimit, watchLast: w.watchLast, watched: make(map[[2]uint32]bool)}
			}
			model.watch(lastReturned(), true, fails)
			err = w.LoadActiveDataFilters(ctx, network, reload)
			if err == nil && (reload || failed) {
				loadedAll()
			}
			failed = err != nil
		default:
			name = "disconnect"
			network = nil
			w.SetNetworkBackend(nil)
		}
		if err != nil && !errors.Is(err, errRandomLoad) && !errors.Is(err, errors.Policy) {
			t.Fatalf("step %d: %s: %v", step, name, err)
		}
		if network == nil {
			continue
		}
		for branch, alb := range branches {
			for child := alb.watched.first; child < alb.watched.end; child++ {
				if alb.watched.network == NetworkBackend(network) && !network.watched[[2]uint32{uint32(branch), child}] {
					t.Fatalf("step %d: %s, failing load %v: branch %d child %d is recorded as watched and is not",
						step, name, fails, branch, child)
				}
			}
		}
		// Whether a request returns them soon depends on the seed, so also
		// compare all addresses which one may still return.
		for child := range model.watched {
			if child[1]+1 > branches[child[0]].lastUsed+1 && !network.watched[child] {
				t.Fatalf("step %d: %s, failing load %v: branch %d child %d would be watched and is not",
					step, name, fails, child[0], child[1])
			}
		}
		current, err := w.CurrentAddress(0)
		if err != nil {
			t.Fatal(err)
		}
		if child := children[current.String()]; !failed && model.watched[child] && !network.watched[child] {
			t.Fatalf("step %d: %s, failing load %v: the current address, child %d, is not watched",
				step, name, fails, child[1])
		}
		for i, child := range returned {
			want := !failed && child[1] >= first[child[0]]
			if i >= again {
				want = model.watched[child]
				if want {
					compared++
				}
			}
			if want && !network.watched[child] {
				t.Fatalf("step %d: %s, failing load %v: branch %d child %d is not watched",
					step, name, fails, child[0], child[1])
			}
		}
	}
	if compared == 0 {
		t.Error("no address was compared")
	}
}
