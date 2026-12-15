package main

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// wstnlTunnelLn is a net.Listener that does not bind a local socket. Instead
// it connects outwards to a remote wstnl endpoint (ws:// or wss:// URL) with
// the tcp-forwarder subprotocol, registering itself as the listener of that
// URL. Each session opened by a remote client is bridged to a local net.Conn
// via net.Pipe and returned from Accept(), so an HTTP server running on this
// listener is served from remote wstnl clients. This replaces the
// "-listen :port" + "ws_tunnel <ws-url> tcp://localhost:<port>" setup with
// a single process.
type wstnlTunnelLn struct {
	url    string
	dialer *websocket.Dialer

	incoming  chan net.Conn
	done      chan struct{}
	closeOnce sync.Once

	mu       sync.Mutex
	ws       *websocket.Conn
	sessions map[uint32]*wstnlLnSession
}

type wstnlLnSession struct {
	id   uint32
	tun  net.Conn
	once sync.Once
}

func (s *wstnlLnSession) closeTun() {
	s.once.Do(func() { s.tun.Close() })
}

type wstnlTunnelAddr struct {
	url string
}

func (a wstnlTunnelAddr) Network() string { return "wstnl" }
func (a wstnlTunnelAddr) String() string  { return a.url }

// wstnlWsWriter serializes websocket writes (gorilla allows a single writer).
type wstnlWsWriter struct {
	ws *websocket.Conn
	mu sync.Mutex
}

func (w *wstnlWsWriter) writeText(s string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ws.WriteMessage(websocket.TextMessage, []byte(s))
}

func (w *wstnlWsWriter) writeBinary(b []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ws.WriteMessage(websocket.BinaryMessage, b)
}

func newWstnlTunnelLn(url string, insecure bool) *wstnlTunnelLn {
	dialer := websocket.DefaultDialer
	if insecure {
		// mirror websocket.DefaultDialer, but skip TLS verification
		dialer = &websocket.Dialer{
			HandshakeTimeout: 45 * time.Second,
			TLSClientConfig:  &tls.Config{InsecureSkipVerify: true},
		}
	}
	ln := &wstnlTunnelLn{
		url:      url,
		dialer:   dialer,
		incoming: make(chan net.Conn, 16),
		done:     make(chan struct{}),
		sessions: make(map[uint32]*wstnlLnSession),
	}
	go ln.run()
	return ln
}

func (l *wstnlTunnelLn) isClosed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

func (l *wstnlTunnelLn) Addr() net.Addr {
	return wstnlTunnelAddr{url: l.url}
}

func (l *wstnlTunnelLn) Accept() (net.Conn, error) {
	select {
	case conn := <-l.incoming:
		return conn, nil
	case <-l.done:
		return nil, errors.New("wstnl listener closed")
	}
}

func (l *wstnlTunnelLn) Close() error {
	l.closeOnce.Do(func() {
		close(l.done)
		l.mu.Lock()
		ws := l.ws
		l.ws = nil
		sessions := l.sessions
		l.sessions = make(map[uint32]*wstnlLnSession)
		l.mu.Unlock()
		// Closing the active websocket unblocks the dial/read loop and lets
		// the remote endpoint tear down the listener binding.
		if ws != nil {
			ws.Close()
		}
		for _, s := range sessions {
			s.closeTun()
		}
		drained := true
		for drained {
			select {
			case conn := <-l.incoming:
				conn.Close()
			default:
				drained = false
			}
		}
	})
	return nil
}

// setWS registers the active websocket; returns false if the listener was
// closed while dialing, in which case the caller must close the connection.
func (l *wstnlTunnelLn) setWS(ws *websocket.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.isClosed() {
		return false
	}
	l.ws = ws
	return true
}

func (l *wstnlTunnelLn) clearWS(ws *websocket.Conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ws == ws {
		l.ws = nil
	}
}

func (l *wstnlTunnelLn) run() {
	delay := time.Second
	for {
		connected := time.Now()
		err := l.runOnce()
		if l.isClosed() {
			return
		}
		if err != nil {
			logf(nil, logLevelWarning, "wstnl listen %s disconnected: %s", l.url, err)
		}
		if time.Since(connected) > time.Minute {
			delay = time.Second
		}
		select {
		case <-time.After(delay):
		case <-l.done:
			return
		}
		if delay < 30*time.Second {
			delay *= 2
		}
	}
}

func (l *wstnlTunnelLn) runOnce() error {
	header := http.Header{"Sec-Websocket-Protocol": {"tcp-forwarder"}}
	ws, resp, err := l.dialer.Dial(l.url, header)
	if err != nil {
		if resp != nil {
			return fmt.Errorf("could not connect websocket %s: %s (%s)", l.url, err, resp.Status)
		}
		return fmt.Errorf("could not connect websocket %s: %s", l.url, err)
	}
	if !l.setWS(ws) {
		ws.Close()
		return errors.New("listener closed")
	}
	w := &wstnlWsWriter{ws: ws}
	logf(nil, logLevelInfo, "wstnl listener connected: %s", l.url)
	defer func() {
		l.clearWS(ws)
		l.closeAllSessions()
		ws.Close()
	}()

	for {
		msgType, data, err := ws.ReadMessage()
		if err != nil {
			return err
		}
		switch msgType {
		case websocket.TextMessage:
			fields := strings.Fields(string(data))
			if len(fields) < 2 {
				continue
			}
			id, perr := parseUint32(fields[1])
			if perr != nil {
				continue
			}
			switch fields[0] {
			case "OPEN":
				l.handleOpen(w, id)
			case "CLOSE":
				l.closeSession(w, id, false)
			}
		case websocket.BinaryMessage:
			l.handleBinary(w, data)
		}
	}
}

func (l *wstnlTunnelLn) handleOpen(w *wstnlWsWriter, id uint32) {
	clientEnd, tunEnd := net.Pipe()
	session := &wstnlLnSession{id: id, tun: tunEnd}

	l.mu.Lock()
	l.sessions[id] = session
	l.mu.Unlock()

	if err := w.writeText(fmt.Sprintf("CONNECTED %d", id)); err != nil {
		l.closeSession(w, id, false)
		clientEnd.Close()
		return
	}
	select {
	case l.incoming <- clientEnd:
	case <-l.done:
		l.closeSession(w, id, false)
		clientEnd.Close()
		return
	}
	go l.pipeToWS(w, session)
}

// pipeToWS forwards data read from the local (tunneled) connection back to
// the remote listener, prefixed by the session id.
func (l *wstnlTunnelLn) pipeToWS(w *wstnlWsWriter, s *wstnlLnSession) {
	buf := make([]byte, 32*1024)
	for {
		n, err := s.tun.Read(buf)
		if n > 0 {
			out := make([]byte, 4+n)
			binary.BigEndian.PutUint32(out, s.id)
			copy(out[4:], buf[:n])
			if werr := w.writeBinary(out); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	l.closeSession(w, s.id, true)
}

func (l *wstnlTunnelLn) handleBinary(w *wstnlWsWriter, data []byte) {
	if len(data) < 4 {
		return
	}
	id := binary.BigEndian.Uint32(data[:4])
	payload := data[4:]
	l.mu.Lock()
	s, have := l.sessions[id]
	l.mu.Unlock()
	if !have || len(payload) == 0 {
		return
	}
	if _, err := s.tun.Write(payload); err != nil {
		l.closeSession(w, id, true)
	}
}

func (l *wstnlTunnelLn) closeSession(w *wstnlWsWriter, id uint32, notifyRemote bool) {
	l.mu.Lock()
	s, have := l.sessions[id]
	delete(l.sessions, id)
	l.mu.Unlock()
	if !have {
		return
	}
	s.closeTun()
	if notifyRemote && w != nil {
		_ = w.writeText(fmt.Sprintf("CLOSED %d", id))
	}
}

func (l *wstnlTunnelLn) closeAllSessions() {
	l.mu.Lock()
	sessions := l.sessions
	l.sessions = make(map[uint32]*wstnlLnSession)
	l.mu.Unlock()
	for _, s := range sessions {
		s.closeTun()
	}
}