// Copyright (c) 2017-2020 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package wallet

import (
	"context"
	"encoding/binary"
	"reflect"

	"github.com/monetarium/monetarium-node/chaincfg"
	"github.com/monetarium/monetarium-node/dcrutil"
	"github.com/monetarium/monetarium-node/hdkeychain"
	"github.com/monetarium/monetarium-node/txscript"
	"github.com/monetarium/monetarium-node/txscript/stdaddr"
	"github.com/monetarium/monetarium-wallet/errors"
	"github.com/monetarium/monetarium-wallet/internal/compat"
	"github.com/monetarium/monetarium-wallet/wallet/txsizes"
	"github.com/monetarium/monetarium-wallet/wallet/udb"
	"github.com/monetarium/monetarium-wallet/wallet/walletdb"
)

// AccountKind describes the purpose and type of a wallet account.
type AccountKind int

const (
	// AccountKindBIP0044 describes a BIP0044 account derived from the
	// wallet seed.  New addresses created from the account encode secp256k1
	// P2PKH output scripts.
	AccountKindBIP0044 AccountKind = iota

	// AccountKindImported describes an account with only singular, possibly
	// unrelated imported keys.  Keys must be manually reimported after seed
	// restore.  New addresses can not be derived from the account.
	AccountKindImported

	// AccountKindImportedXpub describes a BIP0044 account created from an
	// imported extended key.  It operates like a seed-derived BIP0044
	// account.
	AccountKindImportedXpub
)

// Address is a human-readable encoding of an output script.
//
// Address encodings may include a network identifier, to prevent misuse on an
// alternate Decred network.
type Address interface {
	String() string

	// PaymentScript returns the output script and script version to pay the
	// address.  The version is always returned with the script, as it is
	// not useful to use the script without the version.
	PaymentScript() (version uint16, script []byte)

	// ScriptLen returns the known length of the address output script.
	ScriptLen() int
}

// KnownAddress represents an address recorded by the wallet.  It is potentially
// watched for involving transactions during wallet syncs.
type KnownAddress interface {
	Address

	// AccountName returns the account name associated with the known
	// address.
	AccountName() string

	// AccountKind describes the kind or purpose of the address' account.
	AccountKind() AccountKind
}

// PubKeyHashAddress is a KnownAddress for a secp256k1 pay-to-pubkey-hash
// (P2PKH) output script.
type PubKeyHashAddress interface {
	KnownAddress

	// PubKey returns the serialized compressed public key. This key must be
	// included in scripts redeeming P2PKH outputs paying the address. An
	// error is returned only when the address is backed by a derivation
	// path that cannot be re-derived (e.g. a corrupted xpub); under normal
	// operation the call always succeeds.
	PubKey() ([]byte, error)

	// PubKeyHash returns the hashed compressed public key.  This hash must
	// appear in output scripts paying to the address.
	PubKeyHash() []byte
}

// BIP0044Address is a KnownAddress for a secp256k1 pay-to-pubkey-hash output,
// with keys created from a derived or imported BIP0044 account extended pubkey.
type BIP0044Address interface {
	PubKeyHashAddress

	// Path returns the BIP0032 indexes to derive the BIP0044 address from
	// the coin type key.  The account index is always the non-hardened
	// identifier, with values between 0 through 1<<31 - 1 (inclusive).  The
	// account index will always be zero if this address belongs to an
	// imported xpub or imported xpriv account.
	Path() (account, branch, child uint32)
}

// P2SHAddress is a KnownAddress which pays to the hash of an arbitrary script.
type P2SHAddress interface {
	KnownAddress

	// RedeemScript returns the preimage of the script hash.  The returned
	// version is the script version of the address, or the script version
	// of the redeemed previous output, and must be used for any operations
	// involving the script.
	RedeemScript() (version uint16, script []byte)
}

// managedAddress implements KnownAddress for a wrapped udb.ManagedAddress.
type managedAddress struct {
	acct      string
	acctKind  AccountKind
	addr      udb.ManagedAddress
	script    func() (uint16, []byte)
	scriptLen int
}

func (m *managedAddress) String() string                  { return m.addr.Address().String() }
func (m *managedAddress) PaymentScript() (uint16, []byte) { return m.script() }
func (m *managedAddress) ScriptLen() int                  { return m.scriptLen }
func (m *managedAddress) AccountName() string             { return m.acct }
func (m *managedAddress) AccountKind() AccountKind        { return m.acctKind }

// Possible implementations of m.script
func (m *managedAddress) p2pkhScript() (uint16, []byte) {
	pkh := m.addr.(udb.ManagedPubKeyAddress).AddrHash()
	s := []byte{
		0:  txscript.OP_DUP,
		1:  txscript.OP_HASH160,
		2:  txscript.OP_DATA_20,
		23: txscript.OP_EQUALVERIFY,
		24: txscript.OP_CHECKSIG,
	}
	copy(s[3:23], pkh)
	return 0, s
}
func (m *managedAddress) p2shScript() (uint16, []byte) {
	sh := m.addr.(udb.ManagedScriptAddress).AddrHash()
	s := []byte{
		0:  txscript.OP_HASH160,
		1:  txscript.OP_DATA_20,
		22: txscript.OP_EQUAL,
	}
	copy(s[2:22], sh)
	return 0, s
}

// managedP2PKHAddress implements PubKeyHashAddress for a wrapped udb.ManagedAddress.
type managedP2PKHAddress struct {
	managedAddress
}

func (m *managedP2PKHAddress) PubKey() ([]byte, error) {
	// The udb-backed managedAddress carries an already-serialized pubkey
	// in memory, so this call cannot fail in practice. Surfacing an error
	// keeps the interface uniform with the xpub-derived path.
	return m.addr.(udb.ManagedPubKeyAddress).PubKey(), nil
}
func (m *managedP2PKHAddress) PubKeyHash() []byte {
	return m.addr.(udb.ManagedPubKeyAddress).AddrHash()
}

// managedBIP0044Address implements BIP0044Address for a wrapped udb.ManagedAddress.
type managedBIP0044Address struct {
	managedP2PKHAddress
	account, branch, child uint32
}

func (m *managedBIP0044Address) Path() (account, branch, child uint32) {
	return m.account, m.branch, m.child
}

// managedP2SHAddress implements P2SHAddress for a wrapped udb.ManagedAddress.
type managedP2SHAddress struct {
	managedAddress
}

func (m *managedP2SHAddress) RedeemScript() (uint16, []byte) {
	return m.addr.(udb.ManagedScriptAddress).RedeemScript()
}

func wrapManagedAddress(addr udb.ManagedAddress, account string, kind AccountKind) (KnownAddress, error) {
	ma := managedAddress{
		acct:     account,
		acctKind: kind,
		addr:     addr,
	}
	switch a := addr.(type) {
	case udb.ManagedPubKeyAddress:
		ma.script = ma.p2pkhScript
		ma.scriptLen = 25

		if kind == AccountKindImported {
			return &managedP2PKHAddress{ma}, nil
		}

		var acctNum, branch uint32
		if kind == AccountKindBIP0044 {
			acctNum = a.Account()
		}
		if a.Internal() {
			branch = 1
		}
		return &managedBIP0044Address{
			managedP2PKHAddress: managedP2PKHAddress{ma},
			account:             acctNum,
			branch:              branch,
			child:               a.Index(),
		}, nil
	case udb.ManagedScriptAddress:
		ma.script = ma.p2shScript
		ma.scriptLen = 23
		return &managedP2SHAddress{ma}, nil
	default:
		err := errors.Errorf("don't know how to wrap %T", a)
		return nil, errors.E(errors.Bug, err)
	}
}

// KnownAddress returns the KnownAddress implementation for an address.  The
// returned address may implement other interfaces (such as, but not limited to,
// PubKeyHashAddress, BIP0044Address, or P2SHAddress) depending on the script
// type and account for the address.
func (w *Wallet) KnownAddress(ctx context.Context, a stdaddr.Address) (KnownAddress, error) {
	const op errors.Op = "wallet.KnownAddress"

	var ma udb.ManagedAddress
	var acct uint32
	var acctName string
	err := walletdb.View(ctx, w.db, func(tx walletdb.ReadTx) error {
		addrmgrNs := tx.ReadBucket(waddrmgrNamespaceKey)
		var err error
		ma, err = w.manager.Address(addrmgrNs, a)
		if err != nil {
			return err
		}
		acct = ma.Account()
		acctName, err = w.manager.AccountName(addrmgrNs, acct)
		return err
	})
	if err != nil {
		return nil, errors.E(op, err)
	}

	var acctKind AccountKind
	switch {
	case acct < udb.ImportedAddrAccount:
		acctKind = AccountKindBIP0044
	case acct == udb.ImportedAddrAccount:
		acctKind = AccountKindImported
	default:
		acctKind = AccountKindImportedXpub
	}
	return wrapManagedAddress(ma, acctName, acctKind)
}

type stakeAddress interface {
	voteRights() (script []byte, version uint16)
	ticketChange() (script []byte, version uint16)
	rewardCommitment(amount dcrutil.Amount, limits uint16) (script []byte, version uint16)
	payVoteCommitment() (script []byte, version uint16)
	payRevokeCommitment() (script []byte, version uint16)
}

type xpubAddress struct {
	*stdaddr.AddressPubKeyHashEcdsaSecp256k1V0
	xpub        *hdkeychain.ExtendedKey
	accountName string
	account     uint32
	branch      uint32
	child       uint32
}

var _ BIP0044Address = (*xpubAddress)(nil)
var _ stakeAddress = (*xpubAddress)(nil)

func (x *xpubAddress) PaymentScript() (uint16, []byte) {
	s := []byte{
		0:  txscript.OP_DUP,
		1:  txscript.OP_HASH160,
		2:  txscript.OP_DATA_20,
		23: txscript.OP_EQUALVERIFY,
		24: txscript.OP_CHECKSIG,
	}
	copy(s[3:23], x.Hash160()[:])
	return 0, s
}

func (x *xpubAddress) ScriptLen() int      { return txsizes.P2PKHPkScriptSize }
func (x *xpubAddress) AccountName() string { return x.accountName }

func (x *xpubAddress) AccountKind() AccountKind {
	if x.account > udb.ImportedAddrAccount {
		return AccountKindImportedXpub
	}
	return AccountKindBIP0044
}
func (x *xpubAddress) Path() (account, branch, child uint32) {
	account, branch, child = x.account, x.branch, x.child
	if x.account > udb.ImportedAddrAccount {
		account = 0
	}
	return
}

func (x *xpubAddress) PubKey() ([]byte, error) {
	// Errors are unexpected under correct operation — the P2PKH address has
	// already been derived once via the same path. Returning the error
	// rather than panicking avoids unconditionally killing the RPC server's
	// goroutine on a corrupted xpub or an HD-derivation collision.
	branchKey, err := x.xpub.Child(x.branch)
	if err != nil {
		return nil, errors.E(errors.Bug, err)
	}
	childKey, err := branchKey.Child(x.child)
	if err != nil {
		return nil, errors.E(errors.Bug, err)
	}
	return childKey.SerializedPubKey(), nil
}

func (x *xpubAddress) PubKeyHash() []byte { return x.Hash160()[:] }

func (x *xpubAddress) voteRights() (script []byte, version uint16) {
	s := []byte{
		0:  txscript.OP_SSTX,
		1:  txscript.OP_DUP,
		2:  txscript.OP_HASH160,
		3:  txscript.OP_DATA_20,
		24: txscript.OP_EQUALVERIFY,
		25: txscript.OP_CHECKSIG,
	}
	copy(s[4:24], x.PubKeyHash())
	return s, 0
}

func (x *xpubAddress) ticketChange() (script []byte, version uint16) {
	s := []byte{
		0:  txscript.OP_SSTXCHANGE,
		1:  txscript.OP_DUP,
		2:  txscript.OP_HASH160,
		3:  txscript.OP_DATA_20,
		24: txscript.OP_EQUALVERIFY,
		25: txscript.OP_CHECKSIG,
	}
	copy(s[4:24], x.PubKeyHash())
	return s, 0
}

func (x *xpubAddress) rewardCommitment(amount dcrutil.Amount, limits uint16) ([]byte, uint16) {
	s := make([]byte, 32)
	s[0] = txscript.OP_RETURN
	s[1] = txscript.OP_DATA_30
	copy(s[2:22], x.PubKeyHash())
	binary.LittleEndian.PutUint64(s[22:30], uint64(amount))
	binary.LittleEndian.PutUint16(s[30:32], limits)
	return s, 0
}

func (x *xpubAddress) payVoteCommitment() (script []byte, version uint16) {
	s := []byte{
		0:  txscript.OP_SSGEN,
		1:  txscript.OP_DUP,
		2:  txscript.OP_HASH160,
		3:  txscript.OP_DATA_20,
		24: txscript.OP_EQUALVERIFY,
		25: txscript.OP_CHECKSIG,
	}
	copy(s[4:24], x.PubKeyHash())
	return s, 0
}

func (x *xpubAddress) payRevokeCommitment() (script []byte, version uint16) {
	s := []byte{
		0:  txscript.OP_SSRTX,
		1:  txscript.OP_DUP,
		2:  txscript.OP_HASH160,
		3:  txscript.OP_DATA_20,
		24: txscript.OP_EQUALVERIFY,
		25: txscript.OP_CHECKSIG,
	}
	copy(s[4:24], x.PubKeyHash())
	return s, 0
}

// DefaultGapLimit is the default unused address gap limit defined by BIP0044.
const DefaultGapLimit = uint32(20)

// DefaultAccountGapLimit is the default number of accounts that can be
// created in a row without using any of them
const DefaultAccountGapLimit = 10

// gapPolicy defines the policy to use when the BIP0044 address gap limit is
// exceeded.
type gapPolicy int

const (
	gapPolicyError gapPolicy = iota
	gapPolicyIgnore
	gapPolicyWrap
)

type nextAddressCallOptions struct {
	policy gapPolicy
}

// NextAddressCallOption defines a call option for the NextAddress family of
// wallet methods.
type NextAddressCallOption func(*nextAddressCallOptions)

func withGapPolicy(policy gapPolicy) NextAddressCallOption {
	return func(o *nextAddressCallOptions) {
		o.policy = policy
	}
}

// WithGapPolicyError configures the NextAddress family of methods to error
// whenever the gap limit would be exceeded.  When this default policy is used,
// callers should check errors against the GapLimit error code and let users
// specify whether to ignore the gap limit or wrap around to a previously
// returned address.
func WithGapPolicyError() NextAddressCallOption {
	return withGapPolicy(gapPolicyError)
}

// WithGapPolicyIgnore configures the NextAddress family of methods to ignore
// the gap limit entirely when generating addresses.  Exceeding the gap limit
// may result in unsynced address child indexes when seed restoring the wallet,
// unless the restoring gap limit is increased, as well as breaking automatic
// address synchronization of multiple running wallets.
//
// This is a good policy to use when addresses must never be reused, but be
// aware of the issues noted above.
func WithGapPolicyIgnore() NextAddressCallOption {
	return withGapPolicy(gapPolicyIgnore)
}

// WithGapPolicyWrap configures the NextAddress family of methods to wrap around
// to a previously returned address instead of erroring or ignoring the gap
// limit and returning a new unused address.
//
// This is a good policy to use for most individual users' wallets where funds
// are segmented by accounts and not the addresses that control each output.
func WithGapPolicyWrap() NextAddressCallOption {
	return withGapPolicy(gapPolicyWrap)
}

// watchedRange is a range of children of an account branch, without end, which
// are loaded into the transaction filter of a network backend.
type watchedRange struct {
	network    NetworkBackend
	reloads    uint32 // how many times the filter was loaded anew before
	first, end uint32
}

// sameBackend returns whether a and b are the same network backend.  Backends of
// a type which can not be compared all count as the same one of their type.
func sameBackend(a, b NetworkBackend) bool {
	return reflect.TypeOf(a) == reflect.TypeOf(b) &&
		(!reflect.ValueOf(a).Comparable() || !reflect.ValueOf(b).Comparable() || a == b)
}

type addressBuffer struct {
	branchXpub *hdkeychain.ExtendedKey
	lastUsed   uint32
	// cursor is added to lastUsed to derive child index
	// warning: this is not decremented after errors, and therefore may refer
	// to children beyond the last returned child recorded in the database.
	cursor uint32
	// returnedEnd is one past the highest child returned since the wallet
	// was opened.  The cursor may be behind it after it wrapped around.
	returnedEnd uint32
	watched     watchedRange
	// current is the child getaccountaddress returned, kept in memory
	// only.  It is valid while haveCurrent and unused, and
	// NewExternalAddress and a SyncLastReturnedAddress reaching it clear it.
	current     uint32
	haveCurrent bool
}

// currentChild returns the child getaccountaddress returned while it is
// unused, and false otherwise.
func (b *addressBuffer) currentChild() (uint32, bool) {
	return b.current, b.haveCurrent && b.current+1 > b.lastUsed+1
}

// toWatch returns the range to load into the filter of n so that it watches the
// addresses up to the gap limit past the last returned one, which is the child
// lastReturned in the database.  Children in b.watched are left out, unless the
// filter is loaded anew.  A nonzero watchLast limits how many children before
// lastReturned are watched, except for those a request may still return.  The
// range may end before its first child when nothing is left to load.
func (b *addressBuffer) toWatch(n NetworkBackend, anew bool, lastReturned, gapLimit, watchLast uint32) watchedRange {
	if anew {
		b.watched = watchedRange{reloads: b.watched.reloads + 1}
	}
	returnedEnd := lastReturned + 1 // zero when none was returned
	r := watchedRange{network: n, reloads: b.watched.reloads}
	if watchLast != 0 && returnedEnd != 0 && lastReturned > watchLast {
		r.first = min(lastReturned-watchLast, b.lastUsed+1)
	}
	if sameBackend(b.watched.network, n) && b.watched.first <= r.first {
		r.first = max(r.first, b.watched.end)
	}
	// A filter which is loaded anew must also watch the addresses returned
	// before the cursor wrapped around.
	r.end = min(max(returnedEnd, b.returnedEnd)+gapLimit, hdkeychain.HardenedKeyStart)
	return r
}

// setWatched records that r is loaded.  It must be called only after the load
// has succeeded.  A load which began before the filter was loaded anew does not
// count, since its addresses may be cleared.
func (b *addressBuffer) setWatched(r watchedRange) {
	switch w := &b.watched; {
	case r.reloads != w.reloads:
	case sameBackend(r.network, w.network) && r.first <= w.end && w.first <= r.end:
		w.first, w.end = min(w.first, r.first), max(w.end, r.end)
	default:
		*w = r
	}
}

// unwatchedError is returned instead of an address past the gap limit which the
// network backend does not watch yet.  See retryUnwatched.
type unwatchedError struct {
	alb   *addressBuffer
	batch watchedRange // to load, up to a gap limit past the address
}

func (*unwatchedError) Error() string {
	return "address is not loaded into the transaction filter"
}

// retryUnwatched calls f until it returns something else than an
// unwatchedError, and loads the batch of addresses of that error in between.
// The network backend may not answer for long, so f must have ended its database
// transactions, and retryUnwatched must not be called inside of any, or with the
// address buffers mutex locked.
//
// The rounds have no limit.  Another load follows only when the branch or its
// filter changed during the last one, and none follows once ctx is done.
func (w *Wallet) retryUnwatched(ctx context.Context, f func() error) error {
	for {
		err := f()
		var unwatched *unwatchedError
		if !errors.As(err, &unwatched) {
			return err
		}
		batch := unwatched.batch
		addrs, err := deriveChildAddresses(unwatched.alb.branchXpub, batch.first,
			batch.end-batch.first, w.chainParams)
		if err != nil {
			return err
		}
		err = batch.network.LoadTxFilter(ctx, false, addrs, nil)
		if err != nil {
			return err
		}
		w.addressBuffersMu.Lock()
		unwatched.alb.setWatched(batch)
		w.addressBuffersMu.Unlock()
	}
}

type bip0044AccountData struct {
	xpub        *hdkeychain.ExtendedKey
	albExternal addressBuffer
	albInternal addressBuffer
}

// accountBranchChild describes the child index of a returned address.
type accountBranchChild struct {
	account, branch, child uint32
}

// accountBranchChildUpdates are returned child indexes which are not yet
// written to the database.  This allows addresses to be generated in a database
// view, all updates to be written later in a single atomic transaction, and the
// updates to be dropped if a later error occurs.
type accountBranchChildUpdates []accountBranchChild

// UpdateDB writes the returned child indexes to the database, using maybeDBTX
// if it is non-nil, and opening a write transaction otherwise.  It must never
// be called with a nil maybeDBTX inside of any database transaction, or with
// the address buffers mutex held, as this results in a deadlock situation.
func (s accountBranchChildUpdates) UpdateDB(ctx context.Context, w *Wallet, maybeDBTX walletdb.ReadWriteTx) error {
	if len(s) == 0 {
		return nil
	}
	if maybeDBTX == nil {
		return walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
			return s.UpdateDB(ctx, w, dbtx)
		})
	}

	ns := maybeDBTX.ReadWriteBucket(waddrmgrNamespaceKey)
	for _, u := range s {
		err := w.manager.SyncAccountToAddrIndex(ns, u.account, u.child, u.branch)
		if err != nil {
			return err
		}
		err = w.manager.MarkReturnedChildIndex(maybeDBTX, u.account, u.branch, u.child)
		if err != nil {
			return err
		}
	}
	return nil
}

// nextAddress returns the next address of an account branch.
//
// The returned child index is appended to updates, if non-nil, and the caller
// must write it with UpdateDB.  Otherwise it is written using maybeDBTX, or, if
// that is nil too, in a write transaction opened by nextAddress, which must not
// be called inside of any database transaction in this case.
//
// With updates or maybeDBTX, a request which ignores the gap limit may return an
// unwatchedError, and the caller must use retryUnwatched.
//
// A database transaction must be opened before the address buffers mutex is
// acquired, and committed after it is released.  A commit may wait for every
// open read transaction to end, and the mutex is acquired inside of both read
// and write transactions.
func (w *Wallet) nextAddress(ctx context.Context, op errors.Op,
	updates *accountBranchChildUpdates, maybeDBTX walletdb.ReadWriteTx,
	accountName string, account, branch uint32,
	callOpts ...NextAddressCallOption) (stdaddr.Address, error) {

	if updates != nil && maybeDBTX != nil {
		return nil, errors.E(op, errors.Bug, "nextAddress must not be provided both a slice "+
			"to defer db updates and an open write transaction")
	}
	if updates == nil && maybeDBTX == nil {
		var addr stdaddr.Address
		err := w.retryUnwatched(ctx, func() error {
			return walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) error {
				var err error
				addr, err = w.nextAddress(ctx, op, nil, dbtx, accountName,
					account, branch, callOpts...)
				return err
			})
		})
		if err != nil {
			return nil, errors.E(op, err)
		}
		return addr, nil
	}

	var opts nextAddressCallOptions // TODO: zero values for now, add to wallet config later.
	for _, c := range callOpts {
		c(&opts)
	}

	defer w.addressBuffersMu.Unlock()
	w.addressBuffersMu.Lock()
	ad, ok := w.addressBuffers[account]
	if !ok {
		return nil, errors.E(op, errors.NotExist, errors.Errorf("account %d", account))
	}

	var alb *addressBuffer
	switch branch {
	case udb.ExternalBranch:
		alb = &ad.albExternal
	case udb.InternalBranch:
		alb = &ad.albInternal
	default:
		return nil, errors.E(op, errors.Invalid, "branch must be external (0) or internal (1)")
	}

	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if alb.cursor >= w.gapLimit {
			switch opts.policy {
			case gapPolicyError:
				return nil, errors.E(op, errors.Policy,
					"generating next address violates the unused address gap limit policy")

			case gapPolicyIgnore:
				// Addresses beyond the last used child + gap limit are not
				// already watched, so this must be done now if the wallet is
				// connected to a consensus RPC server.  Watch addresses in
				// batches of the gap limit at a time to avoid introducing many
				// RPCs from repeated new address calls.
				n, err := w.NetworkBackend()
				if err != nil {
					break
				}
				if _, ok := n.(OfflineNetworkBackend); ok {
					break
				}
				next := alb.lastUsed + 1 + alb.cursor
				if next >= hdkeychain.HardenedKeyStart {
					break
				}
				// A gap limit of addresses after this one must be watched
				// too, the same as after a block or a load of all filters.
				// They are the next ones which requests return, and
				// CurrentAddress returns the first of them.
				ahead := max(w.gapLimit, 1)
				batch := watchedRange{
					network: n,
					reloads: alb.watched.reloads,
					first:   next,
					end:     min(next+2*ahead+1, hdkeychain.HardenedKeyStart),
				}
				if sameBackend(alb.watched.network, n) && alb.watched.first <= next {
					if min(next+ahead, hdkeychain.HardenedKeyStart-1) < alb.watched.end {
						break
					}
					batch.first = max(next, alb.watched.end)
				}
				return nil, &unwatchedError{alb, batch}

			case gapPolicyWrap:
				alb.cursor = 0
			}
		}

		childIndex := alb.lastUsed + 1 + alb.cursor
		if childIndex >= hdkeychain.HardenedKeyStart {
			return nil, errors.E(op, errors.Errorf("account %d branch %d exhausted",
				account, branch))
		}
		child, err := alb.branchXpub.Child(childIndex)
		if errors.Is(err, hdkeychain.ErrInvalidChild) {
			alb.cursor++
			continue
		}
		if err != nil {
			return nil, errors.E(op, err)
		}
		apkh, err := compat.HD2Address(child, w.chainParams)
		if err != nil {
			return nil, errors.E(op, err)
		}
		// Write the returned child index to the database, or defer the
		// update for a later transaction.
		update := accountBranchChild{account, branch, childIndex}
		if updates != nil {
			*updates = append(*updates, update)
		} else {
			err := accountBranchChildUpdates{update}.UpdateDB(ctx, w, maybeDBTX)
			if err != nil {
				return nil, errors.E(op, err)
			}
		}
		alb.cursor++
		alb.returnedEnd = max(alb.returnedEnd, childIndex+1)
		addr := &xpubAddress{
			AddressPubKeyHashEcdsaSecp256k1V0: apkh,
			xpub:                              ad.xpub,
			account:                           account,
			accountName:                       accountName,
			branch:                            branch,
			child:                             childIndex,
		}
		log.Infof("Returning address (account=%v branch=%v child=%v)", account, branch, childIndex)
		return addr, nil
	}
}

// signingAddressAtIdx returns accounts's external branch's address at childIdx
// and persists that idx in the database. This address is never used on chain,
// but is used when signing messages sent to a vspd.
func (w *Wallet) signingAddressAtIdx(ctx context.Context, op errors.Op,
	account, childIdx uint32) (stdaddr.Address, error) {
	addr, err := w.AddressAtIdx(ctx, account, 0, childIdx)
	if err != nil {
		return nil, errors.E(op, err)
	}
	// Write the returned child index to the database.
	err = accountBranchChildUpdates{{account, 0, childIdx}}.UpdateDB(ctx, w, nil)
	if err != nil {
		return nil, errors.E(op, err)
	}
	return addr, nil
}

// AddressAtIndex returns the address at branch and childIdx. It does not persist
// the returned address in the database.
func (w *Wallet) AddressAtIdx(ctx context.Context, account, branch,
	childIdx uint32) (stdaddr.Address, error) {
	const op errors.Op = "wallet.AddressAtIdx"
	defer w.addressBuffersMu.Unlock()
	w.addressBuffersMu.Lock()
	ad, ok := w.addressBuffers[account]
	if !ok {
		return nil, errors.E(op, errors.NotExist, errors.Errorf("account %d", account))
	}

	var alb *addressBuffer
	switch branch {
	case 0:
		alb = &ad.albExternal
	case 1:
		alb = &ad.albInternal
	default:
		return nil, errors.E(op, errors.Invalid, "branch must be external (0) or internal (1)")
	}

	if childIdx >= hdkeychain.HardenedKeyStart {
		return nil, errors.E(op, errors.Errorf("child out of range"))
	}
	child, err := alb.branchXpub.Child(childIdx)
	if err != nil {
		return nil, errors.E(op, err)
	}
	apkh, err := compat.HD2Address(child, w.chainParams)
	if err != nil {
		return nil, errors.E(op, err)
	}
	addr := &xpubAddress{
		AddressPubKeyHashEcdsaSecp256k1V0: apkh,
		xpub:                              ad.xpub,
		account:                           account,
		branch:                            branch,
		child:                             childIdx,
	}
	log.Infof("Returning address (account=%v branch=%v child=%v)", account, branch, childIdx)
	return addr, nil
}

// markUsedAddress updates the database, recording that the previously looked up
// managed address has been publicly used.  After recording this usage, new
// addresses are derived and saved to the db.
func (w *Wallet) markUsedAddress(op errors.Op, dbtx walletdb.ReadWriteTx, addr udb.ManagedAddress) error {
	ns := dbtx.ReadWriteBucket(waddrmgrNamespaceKey)
	account := addr.Account()
	err := w.manager.MarkUsed(dbtx, addr.Address())
	if err != nil {
		return errors.E(op, err)
	}
	if account == udb.ImportedAddrAccount {
		return nil
	}
	props, err := w.manager.AccountProperties(ns, account)
	if err != nil {
		return errors.E(op, err)
	}
	lastUsed := props.LastUsedExternalIndex
	branch := udb.ExternalBranch
	if addr.Internal() {
		lastUsed = props.LastUsedInternalIndex
		branch = udb.InternalBranch
	}
	err = w.manager.SyncAccountToAddrIndex(ns, account,
		min(hdkeychain.HardenedKeyStart-1, lastUsed+w.gapLimit),
		branch)
	if err != nil {
		return errors.E(op, err)
	}
	return nil
}

// NewExternalAddress returns an external address.
func (w *Wallet) NewExternalAddress(ctx context.Context, account uint32, callOpts ...NextAddressCallOption) (stdaddr.Address, error) {
	const op errors.Op = "wallet.NewExternalAddress"
	var addr stdaddr.Address
	err := w.retryUnwatched(ctx, func() (err error) {
		addr, err = w.newExternalAddress(ctx, op, account, callOpts...)
		return err
	})
	if err != nil {
		return nil, errors.E(op, err)
	}
	return addr, nil
}

// newExternalAddress may return an unwatchedError, so the caller must use
// retryUnwatched.
func (w *Wallet) newExternalAddress(ctx context.Context, op errors.Op, account uint32, callOpts ...NextAddressCallOption) (stdaddr.Address, error) {
	// Imported voting accounts must not be used for normal transactions.
	if err := w.notVotingAcct(ctx, op, nil, account); err != nil {
		return nil, err
	}

	accountName, _ := w.AccountName(ctx, account)
	var addr stdaddr.Address
	err := walletdb.Update(ctx, w.db, func(dbtx walletdb.ReadWriteTx) (err error) {
		addr, err = w.nextAddress(ctx, op, nil, dbtx,
			accountName, account, udb.ExternalBranch, callOpts...)
		return err
	})
	if err != nil {
		return nil, err
	}
	// A requested new address replaces the one getaccountaddress returns.
	w.addressBuffersMu.Lock()
	if ad, ok := w.addressBuffers[account]; ok {
		ad.albExternal.haveCurrent = false
	}
	w.addressBuffersMu.Unlock()
	return addr, nil
}

// NewInternalAddress returns an internal address.
func (w *Wallet) NewInternalAddress(ctx context.Context, account uint32, callOpts ...NextAddressCallOption) (stdaddr.Address, error) {
	const op errors.Op = "wallet.NewInternalAddress"

	// Imported voting accounts must not be used for normal transactions.
	if err := w.notVotingAcct(ctx, op, nil, account); err != nil {
		return nil, err
	}

	accountName, _ := w.AccountName(ctx, account)
	return w.nextAddress(ctx, op, nil, nil,
		accountName, account, udb.InternalBranch, callOpts...)
}

// notVotingAcct errors if an account is a special voting type. This account
// should not be used to receive funds.
//
// A caller inside of a database transaction must pass it as maybeDBTX.  A read
// transaction opened inside of another one deadlocks with a commit that already
// waits for the outer one to end.
func (w *Wallet) notVotingAcct(ctx context.Context, op errors.Op, maybeDBTX walletdb.ReadTx, account uint32) error {
	if maybeDBTX == nil {
		err := walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
			return w.notVotingAcct(ctx, op, dbtx, account)
		})
		if err != nil {
			return errors.E(op, err)
		}
		return nil
	}
	props, err := w.manager.AccountProperties(maybeDBTX.ReadBucket(waddrmgrNamespaceKey), account)
	if err != nil {
		return errors.E(op, err)
	}
	if udb.IsImportedVoting(props.AccountType) {
		return errors.E(op, errors.Invalid, "cannot use voting accounts for normal transactions")
	}
	return nil
}

// newChangeAddress returns an internal address for change.  A caller inside of a
// read transaction must pass it as readTx, and a slice of updates.  See
// nextAddress for updates and maybeDBTX.
func (w *Wallet) newChangeAddress(ctx context.Context, op errors.Op, readTx walletdb.ReadTx,
	updates *accountBranchChildUpdates, maybeDBTX walletdb.ReadWriteTx, accountName string,
	account uint32, gap gapPolicy) (stdaddr.Address, error) {

	if maybeDBTX != nil {
		readTx = maybeDBTX
	}
	// Imported voting accounts must not be used for change.
	if err := w.notVotingAcct(ctx, op, readTx, account); err != nil {
		return nil, err
	}

	// Addresses can not be generated for the imported account, so as a
	// workaround, change is sent to the first account.
	//
	// Yep, our accounts are broken.
	if account == udb.ImportedAddrAccount {
		account = udb.DefaultAccountNum
	}
	return w.nextAddress(ctx, op, updates, maybeDBTX, accountName, account, udb.InternalBranch, withGapPolicy(gap))
}

// NewChangeAddress returns an internal address.  This is identical to
// NewInternalAddress but handles the imported account (which can't create
// addresses) by using account 0 instead, and always uses the wrapping gap limit
// policy.
func (w *Wallet) NewChangeAddress(ctx context.Context, account uint32) (stdaddr.Address, error) {
	const op errors.Op = "wallet.NewChangeAddress"
	accountName, _ := w.AccountName(ctx, account)
	return w.newChangeAddress(ctx, op, nil, nil, nil, accountName, account, gapPolicyWrap)
}

// BIP0044BranchNextIndexes returns the next external and internal branch child
// indexes of an account.
func (w *Wallet) BIP0044BranchNextIndexes(ctx context.Context, account uint32) (extChild, intChild uint32, err error) {
	const op errors.Op = "wallet.BIP0044BranchNextIndexes"

	defer w.addressBuffersMu.Unlock()
	w.addressBuffersMu.Lock()

	acctData, ok := w.addressBuffers[account]
	if !ok {
		return 0, 0, errors.E(op, errors.NotExist, errors.Errorf("account %v", account))
	}
	extChild = acctData.albExternal.lastUsed + 1 + acctData.albExternal.cursor
	intChild = acctData.albInternal.lastUsed + 1 + acctData.albInternal.cursor
	return extChild, intChild, nil
}

// SyncLastReturnedAddress advances the last returned child address for a
// BIP00044 account branch.  The next returned address for the branch will be
// child+1.
func (w *Wallet) SyncLastReturnedAddress(ctx context.Context, account, branch, child uint32) error {
	const op errors.Op = "wallet.SyncLastReturnedAddress"

	var (
		alb        *addressBuffer
		branchXpub *hdkeychain.ExtendedKey
		lastUsed   uint32
	)
	err := func() error {
		// getaccountaddress remembers its address only after taking it,
		// so a sync of its branch between the two would miss it.
		if branch == udb.ExternalBranch {
			w.currentAddressMu.Lock()
			defer w.currentAddressMu.Unlock()
		}
		defer w.addressBuffersMu.Unlock()
		w.addressBuffersMu.Lock()

		acctData, ok := w.addressBuffers[account]
		if !ok {
			return errors.E(op, errors.NotExist, errors.Errorf("account %v", account))
		}
		switch branch {
		case udb.ExternalBranch:
			alb = &acctData.albExternal
		case udb.InternalBranch:
			alb = &acctData.albInternal
		default:
			return errors.E(op, errors.Invalid, "branch must be external (0) or internal (1)")
		}

		branchXpub = alb.branchXpub
		lastUsed = alb.lastUsed
		// child - lastUsed is the right cursor across the wrap too: on a
		// branch with no used address yet lastUsed is ^uint32(0), and
		// child - ^uint32(0) == child + 1, so the next child is
		// lastUsed + 1 + cursor == child + 1.  Only move the cursor
		// forward: moving it back would hand out children below child
		// again, which getnewaddress may already have returned.
		if lastUsed == ^uint32(0) || child > lastUsed {
			if next := child - lastUsed; next > alb.cursor {
				alb.cursor = next
			}
		}
		// Another wallet on the same seed may have handed out every
		// child up to child, so getaccountaddress must not return one.
		if branch == udb.ExternalBranch && alb.haveCurrent && child >= alb.current {
			alb.haveCurrent = false
		}
		return nil
	}()
	if err != nil {
		return err
	}

	err = walletdb.Update(ctx, w.db, func(tx walletdb.ReadWriteTx) error {
		ns := tx.ReadWriteBucket(waddrmgrNamespaceKey)
		err = w.manager.SyncAccountToAddrIndex(ns, account, child, branch)
		if err != nil {
			return err
		}
		return w.manager.MarkReturnedChildIndex(tx, account, branch, child)
	})
	if err != nil {
		return err
	}

	// The load begins after this, so no reload counted here can clear it.
	w.addressBuffersMu.Lock()
	reloads := alb.watched.reloads
	w.addressBuffersMu.Unlock()
	if n, err := w.NetworkBackend(); err == nil {
		lastWatched := lastUsed + w.gapLimit
		if _, ok := n.(OfflineNetworkBackend); ok || child <= lastWatched {
			// No need to derive anything more.
			return nil
		}
		// CurrentAddress returns the address after child.
		if child < hdkeychain.HardenedKeyStart-1 {
			child++
		}
		synced := watchedRange{n, reloads, lastWatched + 1, child + 1}
		addrs, err := deriveChildAddresses(branchXpub, synced.first,
			synced.end-synced.first, w.chainParams)
		if err != nil {
			return errors.E(op, err)
		}
		err = n.LoadTxFilter(ctx, false, addrs, nil)
		if err != nil {
			return errors.E(op, err)
		}
		w.addressBuffersMu.Lock()
		alb.setWatched(synced)
		w.addressBuffersMu.Unlock()
	}

	return nil
}

// ImportedAddresses returns each of the addresses imported into an account.
func (w *Wallet) ImportedAddresses(ctx context.Context, account string) (_ []KnownAddress, err error) {
	const opf = "wallet.ImportedAddresses(%q)"
	defer func() {
		if err != nil {
			op := errors.Opf(opf, account)
			err = errors.E(op, err)
		}
	}()

	if account != "imported" {
		return nil, errors.E("account does not record imported keys")
	}

	var addrs []KnownAddress
	err = walletdb.View(ctx, w.db, func(dbtx walletdb.ReadTx) error {
		ns := dbtx.ReadBucket(waddrmgrNamespaceKey)
		f := func(a udb.ManagedAddress) error {
			ma, err := wrapManagedAddress(a, account, AccountKindImported)
			if err != nil {
				return err
			}
			addrs = append(addrs, ma)
			return nil
		}
		return w.manager.ForEachAccountAddress(ns, udb.ImportedAddrAccount, f)
	})
	return addrs, err
}

type p2PKHChangeSource struct {
	readTx    walletdb.ReadTx // the open read transaction, if any
	updates   *accountBranchChildUpdates
	dbtx      walletdb.ReadWriteTx
	account   uint32
	wallet    *Wallet
	ctx       context.Context
	gapPolicy gapPolicy
}

func (src *p2PKHChangeSource) Script() ([]byte, uint16, error) {
	const accountName = "" // not returned, so can be faked.
	changeAddress, err := src.wallet.newChangeAddress(src.ctx, "", src.readTx, src.updates,
		src.dbtx, accountName, src.account, src.gapPolicy)
	if err != nil {
		return nil, 0, err
	}
	vers, pkScript := changeAddress.PaymentScript()
	return pkScript, vers, nil
}

func (src *p2PKHChangeSource) ScriptSize() int {
	return txsizes.P2PKHPkScriptSize
}

// p2PKHTreasuryChangeSource is the change source that shall be used when there
// is change on an OP_TADD treasury send.
type p2PKHTreasuryChangeSource struct {
	readTx    walletdb.ReadTx // the open read transaction, if any
	updates   *accountBranchChildUpdates
	dbtx      walletdb.ReadWriteTx
	account   uint32
	wallet    *Wallet
	ctx       context.Context
	gapPolicy gapPolicy
}

// Script returns the treasury change script and is required for change source
// interface.
func (src *p2PKHTreasuryChangeSource) Script() ([]byte, uint16, error) {
	const accountName = "" // not returned, so can be faked.
	changeAddress, err := src.wallet.newChangeAddress(src.ctx, "", src.readTx, src.updates,
		src.dbtx, accountName, src.account, src.gapPolicy)
	if err != nil {
		return nil, 0, err
	}
	vers, script := changeAddress.PaymentScript()

	// Prefix script with OP_SSTXCHANGE.
	s := make([]byte, len(script)+1)
	s[0] = txscript.OP_SSTXCHANGE
	copy(s[1:], script)

	return s, vers, nil
}

// ScriptSize returns the treasury change script size. This function is
// required for the change source interface.
func (src *p2PKHTreasuryChangeSource) ScriptSize() int {
	return txsizes.P2PKHPkTreasruryScriptSize
}

func deriveChildAddresses(key *hdkeychain.ExtendedKey, startIndex, count uint32, params *chaincfg.Params) ([]stdaddr.Address, error) {
	addresses := make([]stdaddr.Address, 0, count)
	for i := uint32(0); i < count; i++ {
		child, err := key.Child(startIndex + i)
		if errors.Is(err, hdkeychain.ErrInvalidChild) {
			continue
		}
		if err != nil {
			return nil, err
		}
		addr, err := compat.HD2Address(child, params)
		if err != nil {
			return nil, err
		}
		addresses = append(addresses, addr)
	}
	return addresses, nil
}

func deriveChildAddress(key *hdkeychain.ExtendedKey, child uint32, params *chaincfg.Params) (stdaddr.Address, error) {
	childKey, err := key.Child(child)
	if err != nil {
		return nil, err
	}
	return compat.HD2Address(childKey, params)
}

func deriveBranches(acctXpub *hdkeychain.ExtendedKey) (extKey, intKey *hdkeychain.ExtendedKey, err error) {
	extKey, err = acctXpub.Child(udb.ExternalBranch)
	if err != nil {
		return
	}
	intKey, err = acctXpub.Child(udb.InternalBranch)
	return
}
