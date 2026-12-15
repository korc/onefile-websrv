package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	grlws "github.com/gorilla/websocket"
)

// wstnlPools is global and persists across test runs, so each test uses a
// unique pool name to avoid colliding with listeners left over from earlier
// runs of the same test (e.g. under -count).
var wstnlTestPoolSeq atomic.Uint64

// wstnlDialClient connects a plain wstnl client to the given URL, retrying
// until the remote endpoint has a listener bound (otherwise the remote
// answers 404).
func wstnlDialClient(t *testing.T, wsURL string) *grlws.Conn {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		ws, resp, err := grlws.DefaultDialer.Dial(wsURL, nil)
		if err == nil {
			return ws
		}
		if time.Now().After(deadline) {
			t.Fatalf("could not connect wstnl client to %s: %s", wsURL, err)
		}
		_ = resp
		time.Sleep(50 * time.Millisecond)
	}
}

func TestWstnlTunnelListenServesHTTP(t *testing.T) {
	poolName := fmt.Sprintf("listen-test-%d", wstnlTestPoolSeq.Add(1))

	// remote wstnl endpoint accepting both the tcp-forwarder listener and clients
	srv := httptest.NewServer(&wstnlHandler{poolName: poolName, encoding: "utf-8"})
	defer srv.Close()
	wsURL := "ws://" + srv.Listener.Addr().String() + "/tunnel"

	// local HTTP server exposed through the tunnel
	ln := newWstnlTunnelLn(wsURL, false)
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "tunneled-echo: "+r.URL.Path)
	}))

	for _, path := range []string{"/hello", "/world"} {
		ws := wstnlDialClient(t, wsURL)
		ws.SetReadDeadline(time.Now().Add(15 * time.Second))
		ws.SetWriteDeadline(time.Now().Add(15 * time.Second))

		req := "GET " + path + " HTTP/1.1\r\nHost: tunnel.test\r\nConnection: close\r\n\r\n"
		if err := ws.WriteMessage(grlws.BinaryMessage, []byte(req)); err != nil {
			t.Fatal(err)
		}

		want := "tunneled-echo: " + path
		var respBuf bytes.Buffer
		for !bytes.Contains(respBuf.Bytes(), []byte(want)) {
			mt, chunk, err := ws.ReadMessage()
			if err != nil {
				t.Fatalf("reading tunneled response: %s", err)
			}
			if mt != grlws.BinaryMessage {
				t.Fatalf("unexpected message type: %d", mt)
			}
			respBuf.Write(chunk)
		}
		if !strings.Contains(respBuf.String(), "HTTP/1.1 200 OK") {
			t.Fatalf("unexpected response for %s: %q", path, respBuf.String())
		}
		ws.Close()
	}
}

func TestWstnlTunnelLnAddrAndClose(t *testing.T) {
	url := "ws://127.0.0.1:1/tunnel"
	ln := newWstnlTunnelLn(url, false)
	defer ln.Close()

	if got := ln.Addr().String(); got != url {
		t.Fatalf("unexpected addr: %s", got)
	}
	if got := ln.Addr().Network(); got != "wstnl" {
		t.Fatalf("unexpected network: %s", got)
	}

	go func() {
		time.Sleep(200 * time.Millisecond)
		ln.Close()
	}()
	if _, err := ln.Accept(); err == nil {
		t.Fatal("Accept() should fail after Close()")
	}
}