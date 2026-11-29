// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package jsonrpc

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/monetarium/monetarium-node/chaincfg"
	"github.com/monetarium/monetarium-node/dcrjson"
	"github.com/monetarium/monetarium-node/dcrutil"
	"github.com/monetarium/monetarium-node/wire"
	"github.com/monetarium/monetarium-wallet/internal/loader"
	"github.com/monetarium/monetarium-wallet/rpc/jsonrpc/types"
	_ "github.com/monetarium/monetarium-wallet/wallet/drivers/bdb"
)

// TestCreateSignatureNegativeInputIndex checks that createsignature rejects a
// negative input index instead of panicking in the signature hash code.
func TestCreateSignatureNegativeInputIndex(t *testing.T) {
	ctx := context.Background()
	params := chaincfg.SimNetParams()
	l := loader.NewLoader(params, t.TempDir(), false, 20, 0, false,
		dcrutil.Amount(1e5), 0, 10, false, false, false, 0, nil)
	w, err := l.CreateNewWallet(ctx, []byte("public"), []byte("private"),
		bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer l.UnloadWallet()
	if err := w.Unlock(ctx, []byte("private"), nil); err != nil {
		t.Fatal(err)
	}
	addr, err := w.NewExternalAddress(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}

	tx := wire.NewMsgTx()
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{}, 0, nil))
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}

	s := &Server{walletLoader: l}
	cmd := &types.CreateSignatureCmd{
		Address:               addr.String(),
		InputIndex:            -1,
		HashType:              0x81, // SigHashAll | SigHashAnyOneCanPay
		PreviousPkScript:      "",
		SerializedTransaction: hex.EncodeToString(buf.Bytes()),
	}

	_, err = func() (_ any, err error) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("createsignature panicked: %v", r)
			}
		}()
		return s.createSignature(ctx, cmd)
	}()
	var rpcErr *dcrjson.RPCError
	if !errors.As(err, &rpcErr) || rpcErr.Code != dcrjson.ErrRPCInvalidParameter {
		t.Fatalf("got error %v, want ErrRPCInvalidParameter", err)
	}
}
