package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	grlws "github.com/gorilla/websocket"
)

// staticCreds builds a socksConfig from literal username/password values.
func staticCreds(user, pass string) socksConfig {
	return socksConfig{
		user: &credValue{kind: credPlain, text: user, current: user},
		pass: &credValue{kind: credPlain, text: pass, current: pass},
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// testIO adapts one end of a net.Pipe to the socksIO interface, so the
// protocol state machine can be driven without any websocket involved.
type testIO struct {
	rw     net.Conn
	done   chan struct{}
	chunks chan []byte
}

func newTestIO() (*testIO, net.Conn) {
	a, b := net.Pipe()
	return &testIO{rw: a, done: make(chan struct{}), chunks: make(chan []byte, 16)}, b
}

func (t *testIO) Read(p []byte) (int, error)  { return t.rw.Read(p) }
func (t *testIO) Write(p []byte) (int, error) { return t.rw.Write(p) }
func (t *testIO) Close() error                { return t.rw.Close() }
func (t *testIO) Done() <-chan struct{}       { return t.done }
func (t *testIO) Chunks() <-chan []byte       { return t.chunks }
func (t *testIO) StartUDP()                   {}

const ioTimeout = 5 * time.Second

func clientWrite(t *testing.T, c net.Conn, b []byte) {
	t.Helper()
	_ = c.SetWriteDeadline(time.Now().Add(ioTimeout))
	if _, err := c.Write(b); err != nil {
		t.Fatalf("client write: %v", err)
	}
}

func clientRead(t *testing.T, c net.Conn, n int) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(ioTimeout))
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatalf("client read %d bytes: %v", n, err)
	}
	return b
}

// clientWriteIgnoreErr writes without failing the test when the peer closes
// or stops consuming (net.Pipe is synchronous, so a write the server will
// never read blocks until the deadline).
func clientWriteIgnoreErr(c net.Conn, b []byte) {
	_ = c.SetWriteDeadline(time.Now().Add(ioTimeout))
	_, _ = c.Write(b)
}

func connRead(t *testing.T, c net.Conn, n int) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(ioTimeout))
	b := make([]byte, n)
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatalf("peer read %d bytes: %v", n, err)
	}
	return b
}

// startSocks runs the protocol state machine in the background and returns a
// cleanup func that tears it down.
func startSocks(t *testing.T, sio socksIO, cfg socksConfig) {
	t.Helper()
	errCh := make(chan error, 1)
	go func() { errCh <- runSocks(sio, cfg, sessLogger{0, 1}) }()
	t.Cleanup(func() {
		if tc, ok := sio.(*testIO); ok {
			close(tc.done)
		}
		sio.Close()
		select {
		case <-errCh:
		case <-time.After(ioTimeout):
		}
	})
}

// doGreet sends a greeting offering the given methods and returns the
// negotiated method.
func doGreet(t *testing.T, c net.Conn, methods ...byte) byte {
	t.Helper()
	msg := append([]byte{socksVer, byte(len(methods))}, methods...)
	clientWrite(t, c, msg)
	got := clientRead(t, c, 2)
	if got[0] != socksVer {
		t.Fatalf("greeting: bad version 0x%02x", got[0])
	}
	return got[1]
}

// readReply reads a SOCKS5 reply and returns REP plus BND address/port.
func readReply(t *testing.T, c net.Conn) (byte, string, int) {
	t.Helper()
	hdr := clientRead(t, c, 4)
	if hdr[0] != socksVer {
		t.Fatalf("reply: bad version 0x%02x", hdr[0])
	}
	if hdr[2] != 0x00 {
		t.Fatalf("reply: non-zero RSV 0x%02x", hdr[2])
	}
	var host string
	var n int
	switch hdr[3] {
	case atypIPv4:
		n = 4
	case atypIPv6:
		n = 16
	case atypDomain:
		lb := clientRead(t, c, 1)
		name := clientRead(t, c, int(lb[0]))
		pb := clientRead(t, c, 2)
		return hdr[1], string(name), int(binary.BigEndian.Uint16(pb))
	default:
		t.Fatalf("reply: bad BND ATYP 0x%02x", hdr[3])
	}
	addr := clientRead(t, c, n)
	pb := clientRead(t, c, 2)
	host = net.IP(addr).String()
	return hdr[1], host, int(binary.BigEndian.Uint16(pb))
}

// echoTCPServer starts a local TCP echo server and returns its address.
func echoTCPServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64*1024)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						_, _ = c.Write(buf[:n])
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func hostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	pn, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return h, pn
}

func connectRequest(cmd, atyp byte, host string, port int) []byte {
	req := []byte{socksVer, cmd, 0x00, atyp}
	switch atyp {
	case atypIPv4:
		req = append(req, net.ParseIP(host).To4()...)
	case atypIPv6:
		req = append(req, net.ParseIP(host).To16()...)
	case atypDomain:
		req = append(req, byte(len(host)))
		req = append(req, host...)
	}
	return append(req, byte(port>>8), byte(port))
}

// ---------------------------------------------------------------------------
// greeting / auth
// ---------------------------------------------------------------------------

func TestGreetNoAuth(t *testing.T) {
	sio, cli := newTestIO()
	defer cli.Close()
	startSocks(t, sio, socksConfig{})

	// Client offers the password method only; without credentials configured
	// the server must reject it.
	if got := doGreet(t, cli, methodUserPass); got != methodNoAccept {
		t.Fatalf("no-creds server offered method 0x%02x, want 0xFF", got)
	}
}

func TestGreetNoAuthSelected(t *testing.T) {
	sio, cli := newTestIO()
	defer cli.Close()
	startSocks(t, sio, socksConfig{})

	if got := doGreet(t, cli, methodNone, methodUserPass); got != methodNone {
		t.Fatalf("negotiated method 0x%02x, want 0x00", got)
	}
}

func TestGreetAuthRequired(t *testing.T) {
	cfg := staticCreds("bob", "secret")

	t.Run("only-noauth-offered", func(t *testing.T) {
		sio, cli := newTestIO()
		defer cli.Close()
		startSocks(t, sio, cfg)
		if got := doGreet(t, cli, methodNone); got != methodNoAccept {
			t.Fatalf("auth-required server offered method 0x%02x, want 0xFF", got)
		}
	})

	t.Run("wrong-password", func(t *testing.T) {
		sio, cli := newTestIO()
		defer cli.Close()
		startSocks(t, sio, cfg)
		if got := doGreet(t, cli, methodUserPass); got != methodUserPass {
			t.Fatalf("negotiated method 0x%02x, want 0x02", got)
		}
		clientWrite(t, cli, []byte{0x01, 3, 'b', 'o', 'b', 5, 'w', 'r', 'o', 'n', 'g'})
		st := clientRead(t, cli, 2)
		if st[0] != 0x01 || st[1] != 0x01 {
			t.Fatalf("auth status = %v, want failure 0x01", st)
		}
	})

	t.Run("correct-credentials", func(t *testing.T) {
		sio, cli := newTestIO()
		defer cli.Close()
		startSocks(t, sio, cfg)
		if got := doGreet(t, cli, methodUserPass); got != methodUserPass {
			t.Fatalf("negotiated method 0x%02x, want 0x02", got)
		}
		clientWrite(t, cli, []byte{0x01, 3, 'b', 'o', 'b', 6, 's', 'e', 'c', 'r', 'e', 't'})
		st := clientRead(t, cli, 2)
		if st[0] != 0x01 || st[1] != 0x00 {
			t.Fatalf("auth status = %v, want success 0x00", st)
		}
	})
}

// ---------------------------------------------------------------------------
// credential sources (env:/file:)
// ---------------------------------------------------------------------------

func TestCredSpecPlain(t *testing.T) {
	c, err := parseCredSpec("literal-pass")
	if err != nil {
		t.Fatal(err)
	}
	if c.kind != credPlain || c.refresh() != "literal-pass" {
		t.Fatalf("plain cred = %+v", c)
	}
}

func TestCredSpecEnv(t *testing.T) {
	t.Setenv("WS_SOCKS_TEST_USER", "envbob")
	c, err := parseCredSpec("env:WS_SOCKS_TEST_USER")
	if err != nil {
		t.Fatal(err)
	}
	if c.kind != credEnv || c.refresh() != "envbob" {
		t.Fatalf("env cred = %+v", c)
	}
	if _, err := parseCredSpec("env:WS_SOCKS_TEST_MISSING"); err == nil {
		t.Fatal("expected error for missing env var")
	}
	if _, err := parseCredSpec("env:"); err == nil {
		t.Fatal("expected error for empty env var name")
	}
}

func TestCredSpecFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := parseCredSpec("file:" + path)
	if err != nil {
		t.Fatal(err)
	}
	if c.kind != credFile || c.refresh() != "first" {
		t.Fatalf("file cred = %+v", c)
	}

	// Rotate the file with a distinctly different mtime; the next refresh
	// must pick up the new value.
	if err := os.WriteFile(path, []byte("second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Minute)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if got := c.refresh(); got != "second" {
		t.Fatalf("after rotation refresh = %q, want %q", got, "second")
	}
	// Unchanged file keeps the current value.
	if got := c.refresh(); got != "second" {
		t.Fatalf("stable refresh = %q, want %q", got, "second")
	}
}

func TestCredSpecFileErrors(t *testing.T) {
	if _, err := parseCredSpec("file:/nonexistent/cred/file"); err == nil {
		t.Fatal("expected error for missing file")
	}
	path := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCredSpec("file:" + path); err == nil {
		t.Fatal("expected error for empty file")
	}
}

// TestCredFileRotationE2E verifies that a rotated credential file is picked
// up by new connections: the first connection authenticates with the original
// password, the file is then rotated, and a second connection must
// authenticate with the new password (and reject the old one).
func TestCredFileRotationE2E(t *testing.T) {
	dir := t.TempDir()
	upath := filepath.Join(dir, "user")
	path := filepath.Join(dir, "pass")
	if err := os.WriteFile(upath, []byte("bob\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("secret1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	user, err := parseCredSpec("file:" + upath)
	if err != nil {
		t.Fatal(err)
	}
	pass, err := parseCredSpec("file:" + path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := socksConfig{user: user, pass: pass}

	authWith := func(t *testing.T, cli net.Conn, userStr, passStr string) byte {
		t.Helper()
		if got := doGreet(t, cli, methodUserPass); got != methodUserPass {
			t.Fatalf("negotiated method 0x%02x, want 0x02", got)
		}
		req := []byte{0x01, byte(len(userStr))}
		req = append(req, userStr...)
		req = append(req, byte(len(passStr)))
		req = append(req, passStr...)
		clientWrite(t, cli, req)
		st := clientRead(t, cli, 2)
		if st[0] != 0x01 {
			t.Fatalf("bad auth status frame %v", st)
		}
		return st[1]
	}

	// Connection 1: original password works.
	sio1, cli1 := newTestIO()
	defer cli1.Close()
	startSocks(t, sio1, cfg)
	if st := authWith(t, cli1, "bob", "secret1"); st != 0x00 {
		t.Fatalf("first connection auth status = 0x%02x, want success", st)
	}

	// Rotate the password file.
	if err := os.WriteFile(path, []byte("secret2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(5 * time.Minute)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}

	// Connection 2: new password works, old password is rejected.
	sio2, cli2 := newTestIO()
	defer cli2.Close()
	startSocks(t, sio2, cfg)
	if st := authWith(t, cli2, "bob", "secret1"); st != 0x01 {
		t.Fatalf("stale password auth status = 0x%02x, want failure", st)
	}

	sio3, cli3 := newTestIO()
	defer cli3.Close()
	startSocks(t, sio3, cfg)
	if st := authWith(t, cli3, "bob", "secret2"); st != 0x00 {
		t.Fatalf("rotated password auth status = 0x%02x, want success", st)
	}
}

// TestChunkDeliveryGatedUntilUDPMode verifies that inbound session messages
// are only delivered to the chunk channel (SOCKS UDP framing) after
// StartUDP(): pre-association control messages (greeting, auth, request)
// must not reach the UDP frame parser, which would log bogus errors like
// "bad udp frame: short udp frame" / "bad udp atyp 0x6f".
func TestChunkDeliveryGatedUntilUDPMode(t *testing.T) {
	l := &listener{sessions: make(map[uint32]*session), done: make(chan struct{})}
	st := newSession(7, l)
	l.sessions[7] = st

	frameBinary := func(payload []byte) []byte {
		out := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(out, 7)
		copy(out[4:], payload)
		return out
	}

	// A 3-byte greeting-like message before UDP mode: must go to the stream
	// only, never to the chunk channel.
	l.handleBinary(frameBinary([]byte{5, 1, 2}))
	select {
	case c := <-st.chunks:
		t.Fatalf("pre-UDP message delivered to chunks: %v", c)
	default:
	}
	if len(st.stream.buf) != 3 {
		t.Fatalf("pre-UDP message not fed to stream: buf=%v", st.stream.buf)
	}

	// After StartUDP, messages must arrive as discrete chunks.
	st.StartUDP()
	frame := []byte{0, 0, 0, atypIPv4, 127, 0, 0, 1, 0, 35, 'h', 'i'}
	l.handleBinary(frameBinary(frame))
	select {
	case c := <-st.chunks:
		if !bytes.Equal(c, frame) {
			t.Fatalf("chunk = %v, want %v", c, frame)
		}
	case <-time.After(time.Second):
		t.Fatal("post-UDP message not delivered to chunks")
	}
}

// ---------------------------------------------------------------------------
// CONNECT
// ---------------------------------------------------------------------------

func TestConnectEchoIPv4(t *testing.T) {
	echo := echoTCPServer(t)
	host, port := hostPort(t, echo)

	sio, cli := newTestIO()
	defer cli.Close()
	startSocks(t, sio, socksConfig{})

	doGreet(t, cli, methodNone)
	clientWrite(t, cli, connectRequest(cmdConnect, atypIPv4, host, port))
	rep, bndHost, _ := readReply(t, cli)
	if rep != repSuccess {
		t.Fatalf("REP = 0x%02x, want success", rep)
	}
	if bndHost != "127.0.0.1" {
		t.Fatalf("BND.ADDR = %s, want 127.0.0.1", bndHost)
	}

	clientWrite(t, cli, []byte("ping-123"))
	if got := clientRead(t, cli, 8); string(got) != "ping-123" {
		t.Fatalf("echo = %q", got)
	}
}

func TestConnectEchoDomain(t *testing.T) {
	echo := echoTCPServer(t)
	_, port := hostPort(t, echo)

	sio, cli := newTestIO()
	defer cli.Close()
	startSocks(t, sio, socksConfig{})

	doGreet(t, cli, methodNone)
	// Domain name: the proxy resolves it itself.
	clientWrite(t, cli, connectRequest(cmdConnect, atypDomain, "localhost", port))
	rep, _, _ := readReply(t, cli)
	if rep != repSuccess {
		t.Fatalf("REP = 0x%02x, want success", rep)
	}
	clientWrite(t, cli, []byte("domain-ok"))
	if got := clientRead(t, cli, 9); string(got) != "domain-ok" {
		t.Fatalf("echo = %q", got)
	}
}

func TestConnectRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port := hostPort(t, ln.Addr().String())
	ln.Close() // nothing listening anymore

	sio, cli := newTestIO()
	defer cli.Close()
	startSocks(t, sio, socksConfig{})

	doGreet(t, cli, methodNone)
	clientWrite(t, cli, connectRequest(cmdConnect, atypIPv4, "127.0.0.1", port))
	rep, _, _ := readReply(t, cli)
	if rep != repConnectionRefused {
		t.Fatalf("REP = 0x%02x, want connection refused 0x05", rep)
	}
}

func TestConnectBadAddressType(t *testing.T) {
	sio, cli := newTestIO()
	defer cli.Close()
	startSocks(t, sio, socksConfig{})

	doGreet(t, cli, methodNone)
	// The server rejects the unknown ATYP after the 4-byte request header,
	// without consuming the address, so write asynchronously.
	go clientWriteIgnoreErr(cli, connectRequest(cmdConnect, 0x05, "127.0.0.1", 80))
	rep, _, _ := readReply(t, cli)
	if rep != repAddrTypeNotSupported {
		t.Fatalf("REP = 0x%02x, want address type not supported 0x08", rep)
	}
}

func TestConnectBadCommand(t *testing.T) {
	sio, cli := newTestIO()
	defer cli.Close()
	startSocks(t, sio, socksConfig{})

	doGreet(t, cli, methodNone)
	clientWrite(t, cli, connectRequest(0x09, atypIPv4, "127.0.0.1", 80))
	rep, _, _ := readReply(t, cli)
	if rep != repCmdNotSupported {
		t.Fatalf("REP = 0x%02x, want command not supported 0x07", rep)
	}
}

// ---------------------------------------------------------------------------
// BIND
// ---------------------------------------------------------------------------

func TestBind(t *testing.T) {
	sio, cli := newTestIO()
	defer cli.Close()
	startSocks(t, sio, socksConfig{})

	doGreet(t, cli, methodNone)
	// Ask the proxy to bind any free port on loopback.
	clientWrite(t, cli, connectRequest(cmdBind, atypIPv4, "127.0.0.1", 0))
	rep, bndHost, bndPort := readReply(t, cli)
	if rep != repSuccess {
		t.Fatalf("REP = 0x%02x, want success", rep)
	}
	if bndHost != "127.0.0.1" || bndPort == 0 {
		t.Fatalf("BND = %s:%d, want 127.0.0.1 with a real port", bndHost, bndPort)
	}

	// Act as the incoming peer (e.g. an FTP server connecting back).
	peer, err := net.Dial("tcp", net.JoinHostPort(bndHost, strconv.Itoa(bndPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	clientWrite(t, cli, []byte("client-hello"))
	if got := connRead(t, peer, 12); string(got) != "client-hello" {
		t.Fatalf("peer got %q", got)
	}
	if _, err := peer.Write([]byte("peer-hello")); err != nil {
		t.Fatal(err)
	}
	if got := clientRead(t, cli, 10); string(got) != "peer-hello" {
		t.Fatalf("client got %q", got)
	}
}

// ---------------------------------------------------------------------------
// UDP ASSOCIATE
// ---------------------------------------------------------------------------

func TestUDPAssociateEcho(t *testing.T) {
	ul, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, peer, rerr := ul.ReadFrom(buf)
			if n > 0 {
				_, _ = ul.WriteTo(buf[:n], peer)
			}
			if rerr != nil {
				return
			}
		}
	}()
	_, echoPort := hostPort(t, ul.LocalAddr().String())

	sio, cli := newTestIO()
	defer cli.Close()
	startSocks(t, sio, socksConfig{})

	doGreet(t, cli, methodNone)
	clientWrite(t, cli, connectRequest(cmdUDPAssociate, atypIPv4, "127.0.0.1", 0))
	rep, relayHost, relayPort := readReply(t, cli)
	if rep != repSuccess {
		t.Fatalf("REP = 0x%02x, want success", rep)
	}
	// The relay socket binds a wildcard address (often ::), so only the port
	// is meaningful here.
	if relayPort == 0 {
		t.Fatalf("relay addr = %s:%d", relayHost, relayPort)
	}

	// Send a framed datagram to the echo server via the association.
	frame := []byte{0, 0, 0, atypIPv4, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
	frame = append(frame, []byte("udp-ping")...)
	sio.chunks <- frame

	// Read the framed reply.
	hdr := clientRead(t, cli, 4)
	if hdr[3] != atypIPv4 {
		t.Fatalf("reply frame ATYP = 0x%02x, want 0x01", hdr[3])
	}
	addr := clientRead(t, cli, 4)
	if net.IP(addr).String() != "127.0.0.1" {
		t.Fatalf("reply frame source = %s", net.IP(addr))
	}
	pb := clientRead(t, cli, 2)
	if int(binary.BigEndian.Uint16(pb)) != echoPort {
		t.Fatalf("reply frame source port = %d, want %d", binary.BigEndian.Uint16(pb), echoPort)
	}
	data := clientRead(t, cli, 8)
	if string(data) != "udp-ping" {
		t.Fatalf("udp echo = %q", data)
	}
}

func TestParseUDPFrame(t *testing.T) {
	frame := []byte{0, 0, 0, atypDomain, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm',
		0x01, 0xBB, 'h', 'i'}
	host, port, data, err := parseUDPFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if host != "example.com" || port != 0x01BB || string(data) != "hi" {
		t.Fatalf("parsed %s:%d %q", host, port, data)
	}
	if _, _, _, err := parseUDPFrame([]byte{1, 2}); err == nil {
		t.Fatal("expected error on short frame")
	}
}

// ---------------------------------------------------------------------------
// end-to-end over a real websocket (mini wstnl front-end)
// ---------------------------------------------------------------------------

// miniPool is a minimal reimplementation of the wstnl front-end, enough to
// wire a ws_socks listener to a websocket client and verify the session id
// framing end to end.
type miniPool struct {
	upgrader grlws.Upgrader

	mu       sync.Mutex
	writeMu  sync.Mutex
	listener *grlws.Conn
	sessions map[uint32]*miniClient
	pending  map[uint32]chan error
	nextID   atomic.Uint32
}

type miniClient struct {
	id   uint32
	conn *grlws.Conn
}

func hasSubprotocol(r *http.Request, name string) bool {
	for _, sp := range r.Header.Values("Sec-Websocket-Protocol") {
		for _, part := range strings.Split(sp, ",") {
			if strings.TrimSpace(part) == name {
				return true
			}
		}
	}
	return false
}

func (p *miniPool) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if hasSubprotocol(r, "tcp-forwarder") {
		p.serveListener(w, r)
		return
	}
	p.serveClient(w, r)
}

func (p *miniPool) writeListener(ws *grlws.Conn, mt int, data []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return ws.WriteMessage(mt, data)
}

func (p *miniPool) serveListener(w http.ResponseWriter, r *http.Request) {
	ws, err := p.upgrader.Upgrade(w, r, http.Header{
		"Sec-Websocket-Protocol": {"tcp-forwarder"},
	})
	if err != nil {
		return
	}
	p.mu.Lock()
	if p.listener != nil {
		p.mu.Unlock()
		ws.Close()
		return
	}
	p.listener = ws
	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		if p.listener == ws {
			p.listener = nil
		}
		p.mu.Unlock()
		ws.Close()
	}()

	for {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		switch mt {
		case grlws.TextMessage:
			fields := strings.Fields(string(data))
			if len(fields) < 2 {
				continue
			}
			id, perr := strconv.ParseUint(fields[1], 10, 32)
			if perr != nil {
				continue
			}
			switch fields[0] {
			case "CONNECTED", "OPENED":
				p.mu.Lock()
				ch := p.pending[uint32(id)]
				delete(p.pending, uint32(id))
				p.mu.Unlock()
				if ch != nil {
					select {
					case ch <- nil:
					default:
					}
				}
			case "CLOSED", "FAILED":
				p.closeClient(uint32(id))
			}
		case grlws.BinaryMessage:
			if len(data) < 4 {
				continue
			}
			id := binary.BigEndian.Uint32(data[:4])
			p.mu.Lock()
			mc := p.sessions[id]
			p.mu.Unlock()
			if mc != nil {
				_ = mc.conn.WriteMessage(grlws.BinaryMessage, data[4:])
			}
		}
	}
}

func (p *miniPool) closeClient(id uint32) {
	p.mu.Lock()
	mc := p.sessions[id]
	delete(p.sessions, id)
	p.mu.Unlock()
	if mc != nil {
		mc.conn.Close()
	}
}

func (p *miniPool) serveClient(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	listener := p.listener
	p.mu.Unlock()
	if listener == nil {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("404 Not Found\n"))
		return
	}

	id := p.nextID.Add(1)
	ws, err := p.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	opened := make(chan error, 1)
	p.mu.Lock()
	p.sessions[id] = &miniClient{id: id, conn: ws}
	p.pending[id] = opened
	p.mu.Unlock()

	if err := p.writeListener(listener, grlws.TextMessage,
		[]byte("OPEN "+strconv.FormatUint(uint64(id), 10))); err != nil {
		p.closeClient(id)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	select {
	case err := <-opened:
		if err != nil {
			p.closeClient(id)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	case <-time.After(5 * time.Second):
		p.closeClient(id)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	// Pump client -> listener (adding the session id prefix, like the real
	// front-end does).
	for {
		mt, data, rerr := ws.ReadMessage()
		if rerr != nil {
			break
		}
		out := make([]byte, 4+len(data))
		binary.BigEndian.PutUint32(out, id)
		copy(out[4:], data)
		if werr := p.writeListener(listener, mt, out); werr != nil {
			break
		}
	}

	_ = p.writeListener(listener, grlws.TextMessage,
		[]byte("CLOSE "+strconv.FormatUint(uint64(id), 10)))
	p.closeClient(id)
}

func TestEndToEndSocksOverWstnl(t *testing.T) {
	echo := echoTCPServer(t)
	_, echoPort := hostPort(t, echo)

	pool := &miniPool{
		upgrader: grlws.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		sessions: make(map[uint32]*miniClient),
		pending:  make(map[uint32]chan error),
	}
	srv := httptest.NewServer(pool)
	defer srv.Close()

	l := newListener(0, "ws://"+srv.Listener.Addr().String()+"/socks", socksConfig{})
	go l.run()

	// Wait for the listener to register.
	deadline := time.Now().Add(5 * time.Second)
	for {
		pool.mu.Lock()
		have := pool.listener != nil
		pool.mu.Unlock()
		if have {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ws_socks listener did not connect to the front-end")
		}
		time.Sleep(20 * time.Millisecond)
	}

	cli, _, err := grlws.DefaultDialer.Dial("ws://"+srv.Listener.Addr().String()+"/socks", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Cleanup order (LIFO): close the client first so the front-end request
	// handlers can finish before srv.Close() waits for them.
	t.Cleanup(func() { cli.Close() })
	t.Cleanup(func() { l.close() })

	_ = cli.SetReadDeadline(time.Now().Add(ioTimeout))
	_ = cli.SetWriteDeadline(time.Now().Add(ioTimeout))

	// Greeting.
	if err := cli.WriteMessage(grlws.BinaryMessage, []byte{socksVer, 1, methodNone}); err != nil {
		t.Fatal(err)
	}
	mt, data, err := cli.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if mt != grlws.BinaryMessage || len(data) != 2 || data[0] != socksVer || data[1] != methodNone {
		t.Fatalf("bad greeting reply: %d %v", mt, data)
	}

	// CONNECT to the echo server.
	if err := cli.WriteMessage(grlws.BinaryMessage,
		connectRequest(cmdConnect, atypIPv4, "127.0.0.1", echoPort)); err != nil {
		t.Fatal(err)
	}
	_, data, err = cli.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 10 || data[0] != socksVer || data[1] != repSuccess {
		t.Fatalf("bad CONNECT reply: %v", data)
	}

	// Relay a couple of messages (including one split across two frames, to
	// verify stream reassembly). The echo backend echoes whatever it reads,
	// so message boundaries are not guaranteed: accumulate until complete.
	payload := []byte("e2e-payload")
	if err := cli.WriteMessage(grlws.BinaryMessage, payload[:5]); err != nil {
		t.Fatal(err)
	}
	if err := cli.WriteMessage(grlws.BinaryMessage, payload[5:]); err != nil {
		t.Fatal(err)
	}
	var resp []byte
	for len(resp) < len(payload) {
		_, data, rerr := cli.ReadMessage()
		if rerr != nil {
			t.Fatal(rerr)
		}
		resp = append(resp, data...)
	}
	if !bytes.Equal(resp, payload) {
		t.Fatalf("echo = %q, want %q", resp, payload)
	}
}

// TestEndToEndUDPOverWstnl runs a UDP ASSOCIATE through the real session
// framing (mini wstnl front-end + live ws_socks listener), verifying that
// pre-association control messages never reach the UDP frame parser.
func TestEndToEndUDPOverWstnl(t *testing.T) {
	ul, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, peer, rerr := ul.ReadFrom(buf)
			if n > 0 {
				_, _ = ul.WriteTo(buf[:n], peer)
			}
			if rerr != nil {
				return
			}
		}
	}()
	_, echoPort := hostPort(t, ul.LocalAddr().String())

	pool := &miniPool{
		upgrader: grlws.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		sessions: make(map[uint32]*miniClient),
		pending:  make(map[uint32]chan error),
	}
	srv := httptest.NewServer(pool)
	defer srv.Close()

	l := newListener(0, "ws://"+srv.Listener.Addr().String()+"/socks", socksConfig{})
	go l.run()

	deadline := time.Now().Add(5 * time.Second)
	for {
		pool.mu.Lock()
		have := pool.listener != nil
		pool.mu.Unlock()
		if have {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ws_socks listener did not connect to the front-end")
		}
		time.Sleep(20 * time.Millisecond)
	}

	cli, _, err := grlws.DefaultDialer.Dial("ws://"+srv.Listener.Addr().String()+"/socks", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })
	t.Cleanup(func() { l.close() })

	_ = cli.SetReadDeadline(time.Now().Add(ioTimeout))
	_ = cli.SetWriteDeadline(time.Now().Add(ioTimeout))

	// Greeting.
	if err := cli.WriteMessage(grlws.BinaryMessage, []byte{socksVer, 1, methodNone}); err != nil {
		t.Fatal(err)
	}
	_, gdata, rerr := cli.ReadMessage()
	if rerr != nil || len(gdata) != 2 || gdata[1] != methodNone {
		t.Fatalf("bad greeting reply: %v %v", rerr, gdata)
	}

	// UDP ASSOCIATE.
	if err := cli.WriteMessage(grlws.BinaryMessage,
		connectRequest(cmdUDPAssociate, atypIPv4, "127.0.0.1", 0)); err != nil {
		t.Fatal(err)
	}
	_, data, err := cli.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) < 10 || data[0] != socksVer || data[1] != repSuccess {
		t.Fatalf("bad UDP ASSOCIATE reply: %v", data)
	}

	// Send one framed datagram to the echo server and read the echo back.
	payload := []byte("udp-e2e")
	frame := []byte{0, 0, 0, atypIPv4, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
	frame = append(frame, payload...)
	if err := cli.WriteMessage(grlws.BinaryMessage, frame); err != nil {
		t.Fatal(err)
	}
	var resp []byte
	wantLen := 10 + len(payload)
	for len(resp) < wantLen {
		_, data, rerr := cli.ReadMessage()
		if rerr != nil {
			t.Fatal(rerr)
		}
		resp = append(resp, data...)
	}
	if !bytes.Equal(resp[10:], payload) {
		t.Fatalf("udp echo frame = %v, want payload %q at offset 10", resp, payload)
	}
	if resp[4] != 127 || resp[5] != 0 || resp[6] != 0 || resp[7] != 1 {
		t.Fatalf("udp echo source addr = %v", resp[4:8])
	}
}
