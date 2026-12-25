// ws_socks serves the full SOCKS5 server protocol (RFC 1928, RFC 1929) on a
// wstnl-type websocket endpoint.
//
// Like cmd/ws_tunnel, it connects to a wstnl listener URL using the
// tcp-forwarder subprotocol, but instead of tunnelling every session to a
// commandline-specified TCP target, each session opened on it is served with
// the SOCKS5 server protocol: greeting with method negotiation, optional
// username/password authentication, CONNECT (with server-side hostname
// resolution), BIND (port binding) and UDP ASSOCIATE (UDP tunneling).
//
// Usage:
//
//	ws_socks [options] <ws-url> [<ws-url> ...]
//	ws_socks -user bob -pass ILoveAlice wss://example.com/iambob
package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

var debugLog bool

// SOCKS5 protocol constants (RFC 1928).
const (
	socksVer = 0x05

	methodNone     byte = 0x00
	methodUserPass byte = 0x02
	methodNoAccept byte = 0xFF

	cmdConnect      byte = 0x01
	cmdBind         byte = 0x02
	cmdUDPAssociate byte = 0x03

	atypIPv4   byte = 0x01
	atypDomain byte = 0x03
	atypIPv6   byte = 0x04

	repSuccess              byte = 0x00
	repGeneralFailure       byte = 0x01
	repNotAllowed           byte = 0x02
	repNetworkUnreachable   byte = 0x03
	repHostUnreachable      byte = 0x04
	repConnectionRefused    byte = 0x05
	repTTLExpired           byte = 0x06
	repCmdNotSupported      byte = 0x07
	repAddrTypeNotSupported byte = 0x08
)

// bindAcceptTimeout bounds how long a BIND request waits for the incoming
// peer connection before giving up.
const bindAcceptTimeout = 10 * time.Minute

// udpPollInterval is how often the UDP association loop wakes up to check for
// session termination; udpIdleTimeout ends the association when no datagram
// has been received from any peer for that long.
const (
	udpPollInterval = 1 * time.Second
	udpIdleTimeout  = 2 * time.Minute
)

// maxSessionBuffer caps how much unread session data is buffered. A session
// that stops consuming its input (e.g. a client spewing data at a stuck
// target) overflows the buffer and gets terminated instead of growing memory
// without bound or blocking the listener's websocket read loop.
const maxSessionBuffer = 4 * 1024 * 1024

const copyBufSize = 32 * 1024

// credKind distinguishes how a -user/-pass argument is resolved.
type credKind int

const (
	credPlain credKind = iota // literal value
	credEnv                   // env:<VAR>: read from the environment at startup
	credFile                  // file:<NAME>: read from a file, re-read on change
)

// credValue is a resolved username or password credential. File-backed
// credentials track the file's last-modified timestamp and are re-read before
// use on each new connection if the file changed, so rotating the file
// updates the accepted credentials without a restart.
//
// The zero value is not usable; build via parseCredSpec.
type credValue struct {
	kind credKind
	text string // literal value, environment variable name, or file name

	mu      sync.Mutex
	current string
	mtime   time.Time
}

// parseCredSpec resolves a -user/-pass argument. Values may be literals,
// env:<VAR> (read from the environment at startup) or file:<NAME> (read from
// a file; re-read on modification).
func parseCredSpec(spec string) (*credValue, error) {
	if strings.HasPrefix(spec, "env:") {
		name := strings.TrimPrefix(spec, "env:")
		if name == "" {
			return nil, errors.New("empty environment variable name after env:")
		}
		val := os.Getenv(name)
		if val == "" {
			return nil, fmt.Errorf("environment variable %s is not set or empty", name)
		}
		return &credValue{kind: credEnv, text: name, current: val}, nil
	}
	if strings.HasPrefix(spec, "file:") {
		name := strings.TrimPrefix(spec, "file:")
		if name == "" {
			return nil, errors.New("empty file name after file:")
		}
		val, mtime, err := readCredFile(name)
		if err != nil {
			return nil, err
		}
		if val == "" {
			return nil, fmt.Errorf("credential file %s is empty", name)
		}
		return &credValue{kind: credFile, text: name, current: val, mtime: mtime}, nil
	}
	return &credValue{kind: credPlain, text: spec, current: spec}, nil
}

// readCredFile reads a credential file and returns its content (with trailing
// newlines trimmed) plus the file's mtime as observed before the read, so a
// concurrent modification is detected on the next refresh.
func readCredFile(name string) (string, time.Time, error) {
	fi, err := os.Stat(name)
	if err != nil {
		return "", time.Time{}, err
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return "", time.Time{}, err
	}
	return strings.TrimRight(string(data), "\r\n"), fi.ModTime(), nil
}

// refresh returns the current credential value. File-backed credentials are
// re-read when the file's last-modified timestamp changed since the last
// read; on stat/read errors (e.g. the file was removed) the last known value
// is kept.
func (c *credValue) refresh() string {
	if c.kind != credFile {
		return c.current
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	fi, err := os.Stat(c.text)
	if err != nil {
		if debugLog {
			log.Printf("ws_socks: stat credential file %s: %v (keeping current value)", c.text, err)
		}
		return c.current
	}
	if fi.ModTime().Equal(c.mtime) {
		return c.current
	}
	data, rerr := os.ReadFile(c.text)
	if rerr != nil {
		if debugLog {
			log.Printf("ws_socks: re-read credential file %s: %v (keeping current value)", c.text, rerr)
		}
		return c.current
	}
	val := strings.TrimRight(string(data), "\r\n")
	if val == "" {
		if debugLog {
			log.Printf("ws_socks: credential file %s is empty (keeping current value)", c.text)
		}
		return c.current
	}
	c.current = val
	c.mtime = fi.ModTime()
	if debugLog {
		log.Printf("ws_socks: reloaded credential file %s", c.text)
	}
	return val
}

// socksConfig holds the optional SOCKS5 username/password credentials
// (RFC 1929). When set, only the password authentication method is offered
// and clients must supply matching credentials.
type socksConfig struct {
	user *credValue
	pass *credValue
}

func (c socksConfig) authRequired() bool {
	return c.user != nil && c.pass != nil
}

// socksIO is the per-session byte stream as seen by the SOCKS5 state machine.
// Reads return the session's byte stream (reassembled from wstnl binary
// frames), writes become websocket binary messages for the session, and
// Done/Chunks give access to session lifecycle and discrete websocket
// messages (needed for SOCKS UDP datagram framing).
type socksIO interface {
	io.ReadWriteCloser
	Done() <-chan struct{}
	Chunks() <-chan []byte
	StartUDP()
}

// ---------------------------------------------------------------------------
// byte stream layer
// ---------------------------------------------------------------------------

// byteStream reassembles the (possibly split or merged) wstnl binary frames
// of one session into a blocking io.Reader. feed() never blocks, so the
// listener's websocket read loop is never held up by a slow session.
type byteStream struct {
	mu     sync.Mutex
	buf    []byte
	ready  chan struct{}
	closed bool
	err    error
}

func newByteStream() *byteStream {
	return &byteStream{ready: make(chan struct{}, 1)}
}

// feed appends data to the stream and wakes a blocked reader. It never
// blocks; if the buffer cap is exceeded the stream is marked with an error
// and any reader is unblocked.
func (s *byteStream) feed(b []byte) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.buf = append(s.buf, b...)
	if len(s.buf) > maxSessionBuffer {
		s.closed = true
		s.err = errors.New("session input buffer overflow")
		s.buf = nil
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	select {
	case s.ready <- struct{}{}:
	default:
	}
}

// close unblocks any reader and marks the stream closed.
func (s *byteStream) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.buf = nil
	s.mu.Unlock()
	select {
	case s.ready <- struct{}{}:
	default:
	}
}

// Read implements io.Reader; it blocks until data is available or the stream
// is closed.
func (s *byteStream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if len(s.buf) > 0 {
			n := copy(p, s.buf)
			s.buf = s.buf[n:]
			if len(s.buf) == 0 {
				s.buf = nil
			}
			err := s.err
			s.mu.Unlock()
			return n, err
		}
		if s.closed {
			err := s.err
			if err == nil {
				err = io.EOF
			}
			s.mu.Unlock()
			return 0, err
		}
		s.mu.Unlock()
		<-s.ready
	}
}

// ---------------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------------

// session is one wstnl session (one websocket client tunnelling into this
// listener) running the SOCKS5 server protocol.
type session struct {
	id      uint32
	l       *listener
	stream  *byteStream
	chunks  chan []byte
	doneCh  chan struct{}
	udpMode atomic.Bool
	once    sync.Once
}

func newSession(id uint32, l *listener) *session {
	return &session{
		id:     id,
		l:      l,
		stream: newByteStream(),
		chunks: make(chan []byte, 256),
		doneCh: make(chan struct{}),
	}
}

func (s *session) Read(p []byte) (int, error) { return s.stream.Read(p) }

// Write sends p to the websocket client as one binary message carrying the
// session payload (the 4-byte id prefix is added by the listener).
func (s *session) Write(p []byte) (int, error) {
	out := make([]byte, 4+len(p))
	binary.BigEndian.PutUint32(out, s.id)
	copy(out[4:], p)
	err := s.l.sendBinary(out)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close terminates the input stream, unblocking the protocol state machine.
func (s *session) Close() error {
	s.stream.close()
	return nil
}

// Done returns a channel closed when the session is terminated.
func (s *session) Done() <-chan struct{} { return s.doneCh }

// Chunks returns the channel of discrete websocket messages (used for SOCKS
// UDP datagrams, which must preserve message boundaries).
func (s *session) Chunks() <-chan []byte { return s.chunks }

// StartUDP switches the session into UDP mode: from now on inbound messages
// are delivered as discrete chunks (for SOCKS UDP datagram framing) instead
// of being appended to the byte stream. Pre-association control messages
// (greeting, auth, request) must never reach the chunk stream, or the UDP
// frame parser would misinterpret them.
func (s *session) StartUDP() { s.udpMode.Store(true) }

// sessLogger emits session log lines tagged with the listener index and the
// session id (rendered as 8 lowercase hex digits), so every entry is
// attributable to one session without repeating the URL. The index->URL
// mapping is printed once at listener connect time (see run()).
type sessLogger struct {
	index int
	id    uint32
}

// info logs at normal level (always emitted).
func (l sessLogger) info(format string, args ...any) {
	log.Printf("[%d]%08x: %s", l.index, l.id, fmt.Sprintf(format, args...))
}

// debug logs at debug level (only with -debug).
func (l sessLogger) debug(format string, args ...any) {
	if debugLog {
		l.info(format, args...)
	}
}

// terminate ends the session: it unblocks all readers and waits, removes the
// session from the listener and (if notify) tells the front-end that the
// session is closed.
func (s *session) terminate(notify bool) {
	s.once.Do(func() {
		close(s.doneCh)
		s.l.removeSession(s.id)
		s.stream.close()
		if notify {
			_ = s.l.sendText(fmt.Sprintf("CLOSED %d", s.id))
		}
	})
}

// ---------------------------------------------------------------------------
// listener
// ---------------------------------------------------------------------------

type listener struct {
	index    int
	wsURL    string
	cfg      socksConfig
	mu       sync.Mutex
	ws       *websocket.Conn
	sessions map[uint32]*session
	done     chan struct{}
}

func newListener(index int, wsURL string, cfg socksConfig) *listener {
	return &listener{
		index:    index,
		wsURL:    wsURL,
		cfg:      cfg,
		sessions: make(map[uint32]*session),
		done:     make(chan struct{}),
	}
}

func (l *listener) isAlive() bool {
	select {
	case <-l.done:
		return false
	default:
		return true
	}
}

func (l *listener) sendText(s string) error {
	l.mu.Lock()
	ws := l.ws
	alive := l.isAlive()
	l.mu.Unlock()
	if !alive || ws == nil {
		return errors.New("listener closed")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return ws.WriteMessage(websocket.TextMessage, []byte(s))
}

func (l *listener) sendBinary(b []byte) error {
	l.mu.Lock()
	ws := l.ws
	alive := l.isAlive()
	l.mu.Unlock()
	if !alive || ws == nil {
		return errors.New("listener closed")
	}
	cp := append([]byte(nil), b...)
	l.mu.Lock()
	defer l.mu.Unlock()
	return ws.WriteMessage(websocket.BinaryMessage, cp)
}

func (l *listener) removeSession(id uint32) {
	l.mu.Lock()
	delete(l.sessions, id)
	l.mu.Unlock()
}

func (l *listener) close() {
	l.mu.Lock()
	ws := l.ws
	l.mu.Unlock()
	if ws != nil {
		ws.Close()
	}
}

func (l *listener) handleOpen(id uint32) {
	st := newSession(id, l)
	l.mu.Lock()
	if old, ok := l.sessions[id]; ok {
		delete(l.sessions, id)
		old.terminate(false)
	}
	l.sessions[id] = st
	l.mu.Unlock()

	if err := l.sendText(fmt.Sprintf("CONNECTED %d", id)); err != nil {
		st.terminate(false)
		return
	}
	sessLogger{l.index, id}.info("opened")
	go l.runSession(st)
}

func (l *listener) runSession(st *session) {
	lg := sessLogger{l.index, st.id}
	defer func() {
		st.terminate(true)
		lg.info("closed")
	}()
	if err := runSocks(st, l.cfg, lg); err != nil {
		lg.debug("ended: %v", err)
	}
}

func (l *listener) handleServerClose(id uint32) {
	l.mu.Lock()
	st := l.sessions[id]
	l.mu.Unlock()
	if st != nil {
		st.terminate(false)
	}
}

func (l *listener) handleBinary(data []byte) {
	if len(data) < 4 {
		return
	}
	id := binary.BigEndian.Uint32(data[:4])
	payload := data[4:]
	l.mu.Lock()
	st := l.sessions[id]
	l.mu.Unlock()
	if st == nil {
		return
	}
	if st.udpMode.Load() {
		// UDP mode: keep the discrete message for SOCKS UDP framing. The
		// channel is buffered and never blocks the read loop; dropping a
		// datagram when the session is not consuming chunks is acceptable
		// (UDP is lossy).
		cp := append([]byte(nil), payload...)
		select {
		case st.chunks <- cp:
		default:
		}
		return
	}
	st.stream.feed(payload)
}

func (l *listener) run() {
	header := http.Header{"Sec-Websocket-Protocol": {"tcp-forwarder"}}
	ws, resp, err := websocket.DefaultDialer.Dial(l.wsURL, header)
	if err != nil {
		log.Printf("ws_socks: could not connect websocket ws[%d]=%s: %v", l.index, l.wsURL, err)
		if resp != nil {
			log.Printf("ws_socks: response: %#v", resp)
		}
		return
	}
	l.mu.Lock()
	l.ws = ws
	l.mu.Unlock()

	log.Printf("ws_socks: listener connected: ws[%d]=%s auth=%v", l.index, l.wsURL, l.cfg.authRequired())
	defer func() {
		l.mu.Lock()
		close(l.done)
		sessions := make([]*session, 0, len(l.sessions))
		for _, s := range l.sessions {
			sessions = append(sessions, s)
		}
		l.sessions = make(map[uint32]*session)
		ws := l.ws
		l.ws = nil
		l.mu.Unlock()
		for _, s := range sessions {
			s.terminate(false)
		}
		if ws != nil {
			ws.Close()
		}
	}()

	for {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		switch mt {
		case websocket.TextMessage:
			fields := strings.Fields(string(data))
			if len(fields) >= 2 {
				id, perr := parseUint32(fields[1])
				if perr == nil {
					switch fields[0] {
					case "OPEN":
						l.handleOpen(id)
					case "CLOSE":
						l.handleServerClose(id)
					}
				}
			}
		case websocket.BinaryMessage:
			l.handleBinary(data)
		}
	}
}

func parseUint32(s string) (uint32, error) {
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

// ---------------------------------------------------------------------------
// SOCKS5 protocol
// ---------------------------------------------------------------------------

var errAddrType = errors.New("address type not supported")

// cmdName returns a human-readable name of a SOCKS command byte.
func cmdName(cmd byte) string {
	switch cmd {
	case cmdConnect:
		return "CONNECT"
	case cmdBind:
		return "BIND"
	case cmdUDPAssociate:
		return "UDP ASSOCIATE"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", cmd)
	}
}

// cmdTransport returns the transport (TCP/UDP) used by a SOCKS command.
func cmdTransport(cmd byte) string {
	switch cmd {
	case cmdConnect, cmdBind:
		return "TCP"
	case cmdUDPAssociate:
		return "UDP"
	default:
		return "?"
	}
}

// atypName returns a human-readable name of a SOCKS address type byte.
func atypName(atyp byte) string {
	switch atyp {
	case atypIPv4:
		return "IPv4"
	case atypDomain:
		return "DOMAIN"
	case atypIPv6:
		return "IPv6"
	default:
		return fmt.Sprintf("0x%02x", atyp)
	}
}

// repName returns a human-readable name of a SOCKS reply code.
func repName(rep byte) string {
	switch rep {
	case repSuccess:
		return "SUCCESS"
	case repGeneralFailure:
		return "GENERAL FAILURE"
	case repNotAllowed:
		return "NOT ALLOWED"
	case repNetworkUnreachable:
		return "NETWORK UNREACHABLE"
	case repHostUnreachable:
		return "HOST UNREACHABLE"
	case repConnectionRefused:
		return "CONNECTION REFUSED"
	case repTTLExpired:
		return "TTL EXPIRED"
	case repCmdNotSupported:
		return "CMD NOT SUPPORTED"
	case repAddrTypeNotSupported:
		return "ADDR TYPE NOT SUPPORTED"
	default:
		return fmt.Sprintf("0x%02x", rep)
	}
}

// maxSeenUDPPeers bounds the per-association peer tracking used for
// first-sighting logs, so an abusive client cannot grow it without limit.
const maxSeenUDPPeers = 1024

// runSocks drives the SOCKS5 server state machine for one session: greeting,
// optional authentication, one request, then the relay. It returns when the
// session ends.
func runSocks(sio socksIO, cfg socksConfig, lg sessLogger) error {
	if err := greet(sio, cfg, lg); err != nil {
		return err
	}
	// request header: VER CMD RSV ATYP
	hdr, err := readFull(sio, 4)
	if err != nil {
		return fmt.Errorf("read request: %w", err)
	}
	if hdr[0] != socksVer || hdr[2] != 0x00 {
		_ = writeReply(sio, repGeneralFailure, nil, 0)
		return errors.New("bad request version or reserved field")
	}
	host, err := readAddress(sio, hdr[3])
	if err != nil {
		if errors.Is(err, errAddrType) {
			_ = writeReply(sio, repAddrTypeNotSupported, nil, 0)
		} else {
			_ = writeReply(sio, repGeneralFailure, nil, 0)
		}
		return err
	}
	pb, err := readFull(sio, 2)
	if err != nil {
		return err
	}
	port := binary.BigEndian.Uint16(pb)

	lg.debug("request %s %s %s:%d (atyp %s)",
		cmdName(hdr[1]), cmdTransport(hdr[1]), host, port, atypName(hdr[3]))

	switch hdr[1] {
	case cmdConnect:
		return socksConnect(sio, host, port, lg)
	case cmdBind:
		return socksBind(sio, host, port, lg)
	case cmdUDPAssociate:
		return socksUDPAssociate(sio, host, port, lg)
	default:
		_ = writeReply(sio, repCmdNotSupported, nil, 0)
		return fmt.Errorf("unsupported command 0x%02x", hdr[1])
	}
}

// greet performs the version/method negotiation and, if needed, the RFC 1929
// username/password subnegotiation.
func greet(sio socksIO, cfg socksConfig, lg sessLogger) error {
	hdr, err := readFull(sio, 2)
	if err != nil {
		return fmt.Errorf("read greeting: %w", err)
	}
	if hdr[0] != socksVer {
		return fmt.Errorf("unsupported SOCKS version %d", hdr[0])
	}
	methods, err := readFull(sio, int(hdr[1]))
	if err != nil {
		return err
	}
	// With credentials configured, authentication is mandatory; otherwise only
	// NO AUTH is offered.
	want := methodNone
	if cfg.authRequired() {
		want = methodUserPass
	}
	chosen := methodNoAccept
	for _, m := range methods {
		if m == want {
			chosen = want
			break
		}
	}
	if _, err := sio.Write([]byte{socksVer, chosen}); err != nil {
		return err
	}
	if chosen == methodNoAccept {
		return errors.New("no acceptable authentication methods")
	}
	if chosen == methodUserPass {
		if err := userPassAuth(sio, cfg, lg); err != nil {
			return err
		}
	}
	return nil
}

// userPassAuth performs the RFC 1929 username/password subnegotiation.
// File-backed credentials are refreshed here, i.e. right before the check on
// every new connection.
func userPassAuth(sio socksIO, cfg socksConfig, lg sessLogger) error {
	ver, err := readFull(sio, 1)
	if err != nil {
		return err
	}
	if ver[0] != 0x01 {
		return errors.New("bad username/password version")
	}
	ulen, err := readFull(sio, 1)
	if err != nil {
		return err
	}
	wireUser, err := readFull(sio, int(ulen[0]))
	if err != nil {
		return err
	}
	plen, err := readFull(sio, 1)
	if err != nil {
		return err
	}
	wirePass, err := readFull(sio, int(plen[0]))
	if err != nil {
		return err
	}
	cfgUser := cfg.user.refresh()
	cfgPass := cfg.pass.refresh()
	status := byte(0x01)
	if subtle.ConstantTimeCompare([]byte(cfgUser), wireUser) == 1 &&
		subtle.ConstantTimeCompare([]byte(cfgPass), wirePass) == 1 {
		status = 0x00
	}
	if status == 0x00 {
		lg.debug("auth ok for user %q", cfgUser)
	} else {
		lg.debug("auth failed for user %q", string(wireUser))
	}
	if _, err := sio.Write([]byte{0x01, status}); err != nil {
		return err
	}
	if status != 0x00 {
		return errors.New("authentication failed")
	}
	return nil
}

// readAddress reads a SOCKS ATYP address and returns it as a host string
// suitable for net.JoinHostPort. Domains are returned as-is: the proxy
// performs the hostname resolution itself when it dials.
func readAddress(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case atypIPv4:
		b, err := readFull(r, 4)
		if err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case atypIPv6:
		b, err := readFull(r, 16)
		if err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case atypDomain:
		lb, err := readFull(r, 1)
		if err != nil {
			return "", err
		}
		name, err := readFull(r, int(lb[0]))
		if err != nil {
			return "", err
		}
		return string(name), nil
	default:
		return "", fmt.Errorf("%w: 0x%02x", errAddrType, atyp)
	}
}

// socksConnect handles the CONNECT command: it dials the requested target
// (resolving hostnames on the server), replies with the local bound address
// and relays data between the session and the target.
func socksConnect(sio socksIO, host string, port uint16, lg sessLogger) error {
	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		rep := mapDialError(err)
		lg.debug("CONNECT %s %s:%d failed: %v (REP %s)",
			cmdTransport(cmdConnect), host, port, err, repName(rep))
		_ = writeReply(sio, rep, nil, 0)
		return err
	}
	lport, _ := tcpPort(target.LocalAddr())
	lg.debug("CONNECT %s %s:%d -> %s",
		cmdTransport(cmdConnect), host, port, target.RemoteAddr())
	if err := writeReply(sio, repSuccess, target.LocalAddr(), uint16(lport)); err != nil {
		target.Close()
		return err
	}
	return relay(sio, target)
}

// socksBind handles the BIND command: the server listens on the requested
// address, replies immediately with the address actually bound (so clients
// asking for port 0 learn the real port), then waits for the incoming peer
// connection and relays it.
//
// Note: RFC 1928 describes the reply as being sent once the peer connects
// (carrying the peer's address); replying right after the bind is the
// pragmatic variant that makes dynamic ports discoverable.
func socksBind(sio socksIO, host string, port uint16, lg sessLogger) error {
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		lg.debug("BIND %s %s:%d failed: %v", cmdTransport(cmdBind), host, port, err)
		_ = writeReply(sio, repConnectionRefused, nil, 0)
		return err
	}
	defer ln.Close()
	laddr := ln.Addr()
	lport, _ := tcpPort(laddr)
	lg.debug("BIND %s %s:%d -> listening on %s", cmdTransport(cmdBind), host, port, laddr)
	if err := writeReply(sio, repSuccess, laddr, uint16(lport)); err != nil {
		return err
	}

	acceptCh := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		if tl, ok := ln.(*net.TCPListener); ok {
			_ = tl.SetDeadline(time.Now().Add(bindAcceptTimeout))
		}
		c, aerr := ln.Accept()
		if aerr != nil {
			acceptErr <- aerr
			return
		}
		acceptCh <- c
	}()

	select {
	case conn := <-acceptCh:
		lg.debug("BIND %s accepted peer %s", laddr, conn.RemoteAddr())
		return relay(sio, conn)
	case err := <-acceptErr:
		return fmt.Errorf("bind accept: %w", err)
	case <-sio.Done():
		return errors.New("session closed while waiting for bind peer")
	}
}

// socksUDPAssociate handles the UDP ASSOCIATE command: it creates a server-side
// UDP socket, replies with its address, then relays datagrams between SOCKS
// UDP frames on the session and the UDP socket.
func socksUDPAssociate(sio socksIO, host string, port uint16, lg sessLogger) error {
	uc, err := net.ListenUDP("udp", nil)
	if err != nil {
		_ = writeReply(sio, repGeneralFailure, nil, 0)
		return err
	}
	defer uc.Close()
	laddr, ok := uc.LocalAddr().(*net.UDPAddr)
	if !ok {
		_ = writeReply(sio, repGeneralFailure, nil, 0)
		return errors.New("unexpected udp local address type")
	}
	lg.debug("UDP ASSOCIATE %s from %s:%d, relay %s",
		cmdTransport(cmdUDPAssociate), host, port, laddr)
	// From here on, inbound messages are UDP frames, not stream bytes.
	sio.StartUDP()
	if err := writeReply(sio, repSuccess, laddr, uint16(laddr.Port)); err != nil {
		return err
	}

	// Track remote peers seen in this association so that first sightings of
	// new UDP "connections" can be logged; bounded against abusive clients.
	var seenMu sync.Mutex
	seen := make(map[string]bool)
	observePeer := func(addr string) {
		seenMu.Lock()
		defer seenMu.Unlock()
		if seen[addr] || len(seen) >= maxSeenUDPPeers {
			return
		}
		seen[addr] = true
		lg.debug("UDP new peer %s", addr)
	}

	// session frames -> UDP targets
	go func() {
		for {
			select {
			case msg, ok := <-sio.Chunks():
				if !ok {
					return
				}
				dhost, dport, data, perr := parseUDPFrame(msg)
				if perr != nil {
					lg.debug("bad udp frame: %v", perr)
					continue
				}
				if len(data) == 0 {
					continue // keepalive / empty datagram
				}
				daddr := net.JoinHostPort(dhost, strconv.Itoa(int(dport)))
				observePeer(daddr)
				raddr, rerr := net.ResolveUDPAddr("udp", daddr)
				if rerr != nil {
					lg.debug("udp resolve %s: %v", daddr, rerr)
					continue
				}
				if _, werr := uc.WriteTo(data, raddr); werr != nil {
					lg.debug("udp write to %s: %v", raddr, werr)
				}
			case <-sio.Done():
				return
			}
		}
	}()

	// UDP peers -> session frames
	buf := make([]byte, 64*1024)
	last := time.Now()
	for {
		_ = uc.SetReadDeadline(time.Now().Add(udpPollInterval))
		n, peer, rerr := uc.ReadFrom(buf)
		if n > 0 {
			last = time.Now()
			observePeer(peer.String())
			if _, werr := sio.Write(buildUDPFrame(peer, buf[:n])); werr != nil {
				return werr
			}
			continue
		}
		if rerr != nil {
			var ne net.Error
			if errors.As(rerr, &ne) && ne.Timeout() {
				select {
				case <-sio.Done():
					return nil
				default:
				}
				if time.Since(last) > udpIdleTimeout {
					lg.debug("udp association idle timeout")
					return nil
				}
				continue
			}
			return nil // socket closed
		}
	}
}

// relay pumps bytes between the session and a target connection until either
// side finishes, then closes both, ending the session.
func relay(sio socksIO, target net.Conn) error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer target.Close()
		defer sio.Close()
		buf := make([]byte, copyBufSize)
		for {
			n, rerr := target.Read(buf)
			if n > 0 {
				if _, werr := sio.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()
	_, err := io.Copy(target, sio)
	target.Close()
	<-done
	sio.Close()
	return err
}

// parseUDPFrame decodes a SOCKS UDP request frame:
// RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT(2) DATA. Each websocket message is
// treated as one complete datagram; the fragmentation field is ignored.
func parseUDPFrame(b []byte) (string, uint16, []byte, error) {
	if len(b) < 4 {
		return "", 0, nil, errors.New("short udp frame")
	}
	rest := b[3:]
	atyp := rest[0]
	rest = rest[1:]
	var host string
	n := 0
	switch atyp {
	case atypIPv4:
		n = 4
	case atypIPv6:
		n = 16
	case atypDomain:
		if len(rest) < 1 {
			return "", 0, nil, errors.New("short udp domain")
		}
		l := int(rest[0])
		if len(rest) < 1+l+2 {
			return "", 0, nil, errors.New("short udp domain")
		}
		host = string(rest[1 : 1+l])
		rest = rest[1+l:]
	default:
		return "", 0, nil, fmt.Errorf("bad udp atyp 0x%02x", atyp)
	}
	if n > 0 {
		if len(rest) < n+2 {
			return "", 0, nil, errors.New("short udp frame")
		}
		host = net.IP(rest[:n]).String()
		rest = rest[n:]
	}
	port := binary.BigEndian.Uint16(rest[:2])
	return host, port, rest[2:], nil
}

// buildUDPFrame wraps a datagram and its source address in a SOCKS UDP
// response frame.
func buildUDPFrame(peer net.Addr, data []byte) []byte {
	var atyp byte
	var addr []byte
	var port uint16
	if udpAddr, ok := peer.(*net.UDPAddr); ok {
		port = uint16(udpAddr.Port)
		if ip4 := udpAddr.IP.To4(); ip4 != nil {
			atyp, addr = atypIPv4, ip4
		} else if udpAddr.IP != nil {
			atyp, addr = atypIPv6, udpAddr.IP.To16()
		}
	}
	if addr == nil {
		atyp, addr = atypIPv4, make([]byte, 4)
	}
	frame := make([]byte, 0, 4+len(addr)+2+len(data))
	frame = append(frame, 0, 0, 0, atyp)
	frame = append(frame, addr...)
	frame = binary.BigEndian.AppendUint16(frame, port)
	frame = append(frame, data...)
	return frame
}

// writeReply sends a SOCKS5 reply. addr/port fill BND.ADDR/BND.PORT; a nil
// addr encodes 0.0.0.0:0.
func writeReply(w io.Writer, rep byte, addr net.Addr, port uint16) error {
	bndATYP, bndADDR := bndFields(addr)
	msg := []byte{socksVer, rep, 0x00, bndATYP}
	msg = append(msg, bndADDR...)
	msg = binary.BigEndian.AppendUint16(msg, port)
	_, err := w.Write(msg)
	return err
}

// bndFields returns the ATYP and address bytes for a BND.ADDR field.
func bndFields(addr net.Addr) (byte, []byte) {
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	}
	if ip == nil {
		return atypIPv4, make([]byte, 4)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return atypIPv4, ip4
	}
	if ip16 := ip.To16(); ip16 != nil {
		return atypIPv6, ip16
	}
	return atypIPv4, make([]byte, 4)
}

// tcpPort extracts the port from a TCP address.
func tcpPort(addr net.Addr) (int, bool) {
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		return tcpAddr.Port, true
	}
	return 0, false
}

// mapDialError maps a dial failure onto a SOCKS5 REP code.
func mapDialError(err error) byte {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return repHostUnreachable
		}
		return repNetworkUnreachable
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if errors.Is(opErr.Err, syscall.ECONNREFUSED) {
			return repConnectionRefused
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return repTTLExpired
	}
	return repGeneralFailure
}

func readFull(r io.Reader, n int) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

// ---------------------------------------------------------------------------

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	var debug bool
	var insecure bool
	var userSpec string
	var passSpec string

	flag.BoolVar(&debug, "debug", false, "turn on debugging")
	flag.BoolVar(&insecure, "insecure", false, "allow insecure TLS connections")
	flag.StringVar(&userSpec, "user", "", "SOCKS5 username: literal, env:<VAR> or file:<NAME> (requires -pass)")
	flag.StringVar(&passSpec, "pass", "", "SOCKS5 password: literal, env:<VAR> or file:<NAME> (requires -user)")
	flag.Parse()

	debugLog = debug

	if (userSpec == "") != (passSpec == "") {
		log.Fatalf("-user and -pass must be specified together")
	}
	var cfg socksConfig
	if userSpec != "" {
		user, err := parseCredSpec(userSpec)
		if err != nil {
			log.Fatalf("-user: %v", err)
		}
		pass, err := parseCredSpec(passSpec)
		if err != nil {
			log.Fatalf("-pass: %v", err)
		}
		cfg.user, cfg.pass = user, pass
	}

	urls := flag.Args()
	if len(urls) == 0 {
		log.Fatalf("Usage: %s [options] <ws-url> [<ws-url> ...]\n", "ws_socks")
	}

	if insecure {
		websocket.DefaultDialer.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	var wg sync.WaitGroup
	for i, u := range urls {
		l := newListener(i, u, cfg)
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.run()
		}()
	}
	wg.Wait()
}
