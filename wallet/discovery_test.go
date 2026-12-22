// Copyright (c) 2020-2023 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"testing"

	"github.com/monetarium/monetarium-node/hdkeychain"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// TestDiscoveryCursorPos tests that the account cursor index is not reset
// during address discovery such that an address could be reused.
func TestDiscoveryCursorPos(t *testing.T) {
	ctx := context.Background()

	cfg := basicWalletConfig
	// normally would just do the upgrade, but the buffers record
	// off-by-ones after the upgrade.  will be fixed in a later commit.
	cfg.DisableCoinTypeUpgrades = true

	w, teardown := testWallet(ctx, t, &cfg, nil)
	defer teardown()

	/*
		// Upgrade the cointype before proceeding.  The test is invalid if a
		// cointype upgrade occurs during discovery.
		err := w.UpgradeToSLIP0044CoinType(ctx)
		if err != nil {
			t.Fatal(err)
		}
	*/

	// Advance the cursor within the gap limit but without recording the
	// returned addresses in the database (these may be persisted during a
	// later update).
	w.addressBuffersMu.Lock()
	xpub := w.addressBuffers[0].albExternal.branchXpub
	w.addressBuffers[0].albExternal.cursor = 9 // 0-9 have been returned
	w.addressBuffersMu.Unlock()

	// Perform address discovery
	// All peer funcs may be left unimplemented; wallet only records the genesis block.
	network := &mockNetwork{}
	err := w.DiscoverActiveAddresses(ctx, network, &w.chainParams.GenesisHash, false, w.GapLimit())
	if err != nil {
		t.Fatal(err)
	}

	w.addressBuffersMu.Lock()
	lastUsed := w.addressBuffers[0].albExternal.lastUsed
	cursor := w.addressBuffers[0].albExternal.cursor
	w.addressBuffersMu.Unlock()
	wasLastUsed := ^uint32(0)
	wasCursor := uint32(9)
	if lastUsed != wasLastUsed || cursor != wasCursor {
		t.Errorf("cursor was reset: lastUsed=%d (want %d) cursor=%d (want %d)",
			lastUsed, wasLastUsed, cursor, wasCursor)
	}

	// Manually mark an address between the lastUsed and cursor as used, and
	// addresses through the cursor as returned, then perform discovery
	// again.  The cursor should be reduced such that the next returned
	// address would be the same as before, without introducing a backwards
	// reset or wasted addresses.
	addr4, err := deriveChildAddress(xpub, 4, w.chainParams)
	if err != nil {
		t.Fatal(err)
	}
	err = walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
		ns := dbtx.ReadBucket(waddrmgrNamespaceKey)
		err = w.manager.MarkReturnedChildIndex(dbtx, 0, 0, 9) // 0-9 have been returned
		if err != nil {
			return err
		}
		maddr4, err := w.manager.Address(ns, addr4)
		if err != nil {
			return err
		}
		return w.markUsedAddress("", dbtx, maddr4)
	})
	if err != nil {
		t.Fatal(err)
	}
	err = w.DiscoverActiveAddresses(ctx, network, &w.chainParams.GenesisHash, false, w.GapLimit())
	if err != nil {
		t.Fatal(err)
	}

	w.addressBuffersMu.Lock()
	lastUsed = w.addressBuffers[0].albExternal.lastUsed
	cursor = w.addressBuffers[0].albExternal.cursor
	w.addressBuffersMu.Unlock()
	wasLastUsed += 5
	wasCursor -= 5
	if lastUsed != wasLastUsed || cursor != wasCursor {
		t.Errorf("cursor was reset: lastUsed=%d (want %d) cursor=%d (want %d)",
			lastUsed, wasLastUsed, cursor, wasCursor)
	}
}

// discoveryNetwork keeps the addresses loaded into its transaction filter, or
// fails to load any while err is set.
type discoveryNetwork struct {
	*usedAddressNetwork
	watched map[string]bool
	err     error
}

func (n *discoveryNetwork) LoadTxFilter(_ context.Context, reload bool, addrs []stdaddr.Address, _ []wire.OutPoint) error {
	if n.err != nil {
		return n.err
	}
	if reload {
		clear(n.watched)
	}
	for _, addr := range addrs {
		n.watched[addr.String()] = true
	}
	return nil
}

// runningWallet makes network the backend of w and loads its filter, as a
// sync does.
func runningWallet(ctx context.Context, t *testing.T, w *Wallet, network *usedAddressNetwork) *discoveryNetwork {
	t.Helper()
	n := &discoveryNetwork{usedAddressNetwork: network, watched: make(map[string]bool)}
	if err := w.LoadActiveDataFilters(ctx, n, true); err != nil {
		t.Fatal(err)
	}
	w.SetNetworkBackend(n)
	return n
}

// useChildren reports children of both branches of account as used.
func (n *discoveryNetwork) useChildren(t *testing.T, w *Wallet, account uint32, children ...uint32) {
	t.Helper()
	w.addressBuffersMu.Lock()
	defer w.addressBuffersMu.Unlock()
	b := w.addressBuffers[account]
	for _, child := range children {
		for _, alb := range []*addressBuffer{&b.albExternal, &b.albInternal} {
			addr, err := deriveChildAddress(alb.branchXpub, child, w.chainParams)
			if err != nil {
				t.Fatal(err)
			}
			n.used[addr.String()] = true
		}
	}
}

// checkNextWatched checks that the next address of both branches of account is
// in the filter.
func (n *discoveryNetwork) checkNextWatched(ctx context.Context, t *testing.T, w *Wallet, account uint32) {
	t.Helper()
	ext, err := w.NewExternalAddress(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	internal, err := w.NewInternalAddress(ctx, account)
	if err != nil {
		t.Fatal(err)
	}
	if !n.watched[ext.String()] {
		t.Errorf("account %d: the next external address is not watched", account)
	}
	if !n.watched[internal.String()] {
		t.Errorf("account %d: the next internal address is not watched", account)
	}
}

// TestDiscoveryWatchesAddresses ensures that a discovery on a running wallet
// loads the filter with the addresses it moves the wallet to: past the watched
// range of a known account, derived or imported, and in the accounts it finds.
func TestDiscoveryWatchesAddresses(t *testing.T) {
	ctx := context.Background()
	w, used, _ := discoveryWallet(ctx, t)
	key, err := hdkeychain.NewMaster(make([]byte, hdkeychain.RecommendedSeedLen), w.chainParams)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.ImportXpubAccount(ctx, "xpub", key.Neuter()); err != nil {
		t.Fatal(err)
	}
	imported, err := w.AccountNumber(ctx, "xpub")
	if err != nil {
		t.Fatal(err)
	}
	n := runningWallet(ctx, t, w, used)
	// Child 30 is past the watched range, which ends at the gap limit of 20.
	n.useChildren(t, w, 0, 10, 30)
	n.useChildren(t, w, imported, 10, 30)

	err = w.DiscoverActiveAddresses(ctx, n, &w.chainParams.GenesisHash, true, w.GapLimit())
	if err != nil {
		t.Fatal(err)
	}
	for _, acct := range []uint32{0, 1, discoveredAccount, imported} {
		n.checkNextWatched(ctx, t, w, acct)
	}
}

// TestDiscoveryWatchesUpgradedAccount ensures that the addresses of the default
// account are watched after a discovery replaces its keys by a coin type
// upgrade.
func TestDiscoveryWatchesUpgradedAccount(t *testing.T) {
	ctx := context.Background()
	cfg := basicWalletConfig
	w, teardown := testWallet(ctx, t, &cfg, nil)
	defer teardown()
	n := runningWallet(ctx, t, w, &usedAddressNetwork{})

	err := w.DiscoverActiveAddresses(ctx, n, &w.chainParams.GenesisHash, false, w.GapLimit())
	if err != nil {
		t.Fatal(err)
	}
	coinType, err := w.CoinType(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, slip0044 := udb.CoinTypes(w.chainParams); coinType != slip0044 {
		t.Fatalf("coin type %d, want %d", coinType, slip0044)
	}
	n.checkNextWatched(ctx, t, w, 0)
}

// TestDiscoveryFilterError ensures that a discovery returns the error of a
// failed filter load, and that repeating it loads the addresses.
func TestDiscoveryFilterError(t *testing.T) {
	ctx := context.Background()
	w, used, _ := discoveryWallet(ctx, t)
	n := runningWallet(ctx, t, w, used)
	n.useChildren(t, w, 0, 10, 30)

	n.err = errors.New("filter load")
	err := w.DiscoverActiveAddresses(ctx, n, &w.chainParams.GenesisHash, false, w.GapLimit())
	if !errors.Is(err, n.err) {
		t.Fatalf("discovery with a failing filter load: %v, want %v", err, n.err)
	}
	n.err = nil
	err = w.DiscoverActiveAddresses(ctx, n, &w.chainParams.GenesisHash, false, w.GapLimit())
	if err != nil {
		t.Fatal(err)
	}
	n.checkNextWatched(ctx, t, w, 0)
}

// TestDiscoveryDuringSync ensures that a discovery loads no filter while the
// wallet has blocks to rescan: a sync loads all of them after its discovery.
func TestDiscoveryDuringSync(t *testing.T) {
	ctx := context.Background()
	w, used, _ := discoveryWallet(ctx, t)
	n := &discoveryNetwork{usedAddressNetwork: used, watched: make(map[string]bool)}
	n.useChildren(t, w, 0, 10, 30)
	f := &vspPaymentFixture{w: w, cfg: basicWalletConfig,
		tip: basicWalletConfig.Params.GenesisBlock.Header}
	f.mineEmpty(ctx, t, 1) // its transactions are not known to be processed

	err := w.DiscoverActiveAddresses(ctx, n, &w.chainParams.GenesisHash, false, w.GapLimit())
	if err != nil {
		t.Fatal(err)
	}
	if len(n.watched) != 0 {
		t.Errorf("discovery during a sync loaded %d addresses", len(n.watched))
	}
}
