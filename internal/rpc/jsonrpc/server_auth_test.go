// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package jsonrpc

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/monetarium/monetarium-node/chaincfg"
	"github.com/monetarium/monetarium-node/dcrutil"
	"github.com/monetarium/monetarium-wallet/internal/loader"
)

// TestWebsocketAuthenticate drives the authenticate RPC over a real /ws
// connection opened without an Authorization header.  Each client sends
// authenticate and then a second request, which an authenticated session
// answers.  Only the configured credentials may authenticate; wrong
// credentials and unparsable params must get no reply to either request.
func TestWebsocketAuthenticate(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opts := &Options{
		Username:            "user",
		Password:            "pass",
		MaxPOSTClients:      1,
		MaxWebsocketClients: 4,
	}
	// The second request is an unknown method and no node is connected, so
	// it gets an error reply.
	l := loader.NewLoader(chaincfg.SimNetParams(), t.TempDir(), false, 20, 0,
		false, dcrutil.Amount(1e5), 0, 10, false, false, false, 0, nil)
	s := NewServer(context.Background(), opts, nil, l, []net.Listener{lis})
	defer s.Stop()

	const next = `{"jsonrpc":"1.0","id":2,"method":"nosuchmethod","params":[]}`
	url := "ws://" + lis.Addr().String() + "/ws"
	tests := []struct {
		name   string
		req    string
		accept bool
	}{
		{"correct credentials", `{"jsonrpc":"1.0","id":1,"method":"authenticate","params":["user","pass"]}`, true},
		{"wrong credentials", `{"jsonrpc":"1.0","id":1,"method":"authenticate","params":["user","wrong"]}`, false},
		{"missing passphrase", `{"jsonrpc":"1.0","id":1,"method":"authenticate","params":["user"]}`, false},
		{"non-string params", `{"jsonrpc":"1.0","id":1,"method":"authenticate","params":[1,2]}`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			conn, _, err := websocket.DefaultDialer.Dial(url, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			for _, req := range []string{tc.req, next} {
				if err := conn.WriteMessage(websocket.TextMessage, []byte(req)); err != nil {
					t.Fatal(err)
				}
			}
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			_, resp, err := conn.ReadMessage()
			if !tc.accept {
				if err == nil {
					t.Fatalf("rejected client got a reply: %s", resp)
				}
				return
			}
			if err != nil {
				t.Fatalf("valid credentials rejected: %v", err)
			}
			const want = `{"jsonrpc":"","result":null,"error":null,"id":1}`
			if string(resp) != want {
				t.Fatalf("response %s, want %s", resp, want)
			}
			_, resp, err = conn.ReadMessage()
			if err != nil {
				t.Fatalf("authenticated session did not answer: %v", err)
			}
			if !strings.Contains(string(resp), `"id":2`) {
				t.Fatalf("unexpected reply %s", resp)
			}
		})
	}
}
