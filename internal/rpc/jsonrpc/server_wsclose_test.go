// Copyright (c) 2026 The Monetarium developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package jsonrpc

import (
	"context"
	"errors"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestWebsocketRejectedClientReleased checks that the server closes the
// connection of a websocket client it stops serving, and that no read
// goroutine outlives the client.  Each client sends two requests without
// authenticating: the first gets it rejected, and the second must not leave
// the read goroutine blocked on a channel nobody reads any more.
func TestWebsocketRejectedClientReleased(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opts := &Options{
		Username:            "user",
		Password:            "pass",
		MaxPOSTClients:      1,
		MaxWebsocketClients: 1,
	}
	s := NewServer(context.Background(), opts, nil, nil, []net.Listener{lis})
	defer s.Stop()

	url := "ws://" + lis.Addr().String() + "/ws"
	for i := 0; i < 10; i++ {
		conn := dialWhenSlotFree(t, url, i)
		for j := 0; j < 2; j++ {
			if err := conn.WriteMessage(websocket.TextMessage, []byte(`{}`)); err != nil {
				t.Fatal(err)
			}
		}
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		_, resp, err := conn.ReadMessage()
		conn.Close()
		var netErr net.Error
		switch {
		case err == nil:
			t.Fatalf("client %d: unauthenticated request answered: %s", i, resp)
		case errors.As(err, &netErr) && netErr.Timeout():
			t.Fatalf("client %d: server did not close the connection", i)
		}
	}

	// The clients are closed, so every read goroutine should exit.
	var readers int
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		buf := make([]byte, 1<<20)
		stacks := string(buf[:runtime.Stack(buf, true)])
		readers = strings.Count(stacks, "jsonrpc.(*Server).websocketClientRead(")
		if readers == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d websocket read goroutines still running after their clients closed", readers)
}

// dialWhenSlotFree dials url, retrying while the server answers 429.  A client
// sees its connection close before the server's handler returns and frees the
// MaxWebsocketClients slot.
func dialWhenSlotFree(t *testing.T, url string, i int) *websocket.Conn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, resp, err := websocket.DefaultDialer.Dial(url, nil)
		if err == nil {
			return conn
		}
		if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("dial %d: %v", i, err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %d: websocket slot still held after 5s", i)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestWebsocketReadClosesRequestsOnQuit checks that the read goroutine closes
// allRequests when it gives up on a request because the client is done.
// websocketClientRespond waits on allRequests and not on quit, so it relies
// on that close to return.
func TestWebsocketReadClosesRequestsOnQuit(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conns := make(chan *websocket.Conn, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := new(websocket.Upgrader).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		conns <- c
	})}
	go srv.Serve(lis)
	defer srv.Close()

	client, _, err := websocket.DefaultDialer.Dial("ws://"+lis.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn := <-conns
	defer conn.Close()

	wsc := newWebsocketClient(conn, func() {}, true)
	done := make(chan struct{})
	go func() {
		new(Server).websocketClientRead(context.Background(), wsc)
		close(done)
	}()
	// Nobody receives from allRequests, so the read goroutine holds this
	// request until quit is closed.
	if err := client.WriteMessage(websocket.TextMessage, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	close(wsc.quit)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("read goroutine did not return after quit")
	}
	select {
	case _, ok := <-wsc.allRequests:
		if ok {
			t.Fatal("request delivered after quit")
		}
	default:
		t.Fatal("allRequests not closed after the read goroutine returned")
	}
}
