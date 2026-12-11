package dnstun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// ClientConfig configures the SlowDNS client.
type ClientConfig struct {
	// Resolver is the IP:port of the SlowDNS server (its authoritative DNS).
	Resolver string
	// Zone is the tunnel domain served by the server.
	Zone string
	// Password must match the server password.
	Password string
	// Target is the host:port the server must dial. Empty means the server
	// uses its configured target. The server must allow remote targets.
	Target string
	// Timeout is the wait for one DNS answer.
	Timeout time.Duration
	// PollInterval is how long an idle client waits before polling.
	PollInterval time.Duration
	// Logf receives log lines. It may be nil.
	Logf func(format string, args ...any)
}

// Conn is one tunneled byte stream. It implements net.Conn.
type Conn struct {
	cfg ClientConfig
	box box
	sid [8]byte
	udp *net.UDPConn

	txSeq  uint32
	nonce  uint32
	up     chan []byte
	stop   chan struct{}
	closed bool

	mu            sync.Mutex
	notify        chan struct{}
	rbuf          []byte
	recvSeq       uint32
	remoteEOF     bool
	readErr       error
	readDeadline  time.Time
	writeDeadline time.Time
}

// Dial opens a tunnel session on the server.
func Dial(cfg ClientConfig) (*Conn, error) {
	switch {
	case cfg.Resolver == "":
		return nil, errors.New("dnstun: Resolver is empty")
	case cfg.Zone == "":
		return nil, errors.New("dnstun: Zone is empty")
	case cfg.Password == "":
		return nil, errors.New("dnstun: Password is empty")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 100 * time.Millisecond
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	raddr, err := net.ResolveUDPAddr("udp", cfg.Resolver)
	if err != nil {
		return nil, err
	}
	udp, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, err
	}
	sid, err := randomSID()
	if err != nil {
		udp.Close()
		return nil, err
	}
	c := &Conn{
		cfg:    cfg,
		box:    newBox(cfg.Password),
		sid:    sid,
		udp:    udp,
		up:     make(chan []byte, 64),
		stop:   make(chan struct{}),
		notify: make(chan struct{}),
	}
	var lastErr error
	for i := 0; i < 3; i++ {
		resp, err := c.round(TypeSyn, []byte(cfg.Target))
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Type == TypeError {
			udp.Close()
			return nil, fmt.Errorf("dnstun: server refused session: %s", strings.TrimSpace(string(resp.Payload)))
		}
		if resp.Type == TypeSynAck {
			go c.loop()
			return c, nil
		}
		lastErr = fmt.Errorf("dnstun: unexpected handshake answer %d", resp.Type)
	}
	udp.Close()
	if lastErr == nil {
		lastErr = errors.New("dnstun: handshake failed")
	}
	return nil, lastErr
}

func (c *Conn) loop() {
	for {
		var payload []byte
		typ := TypePing
		select {
		case payload = <-c.up:
			typ = TypeData
			c.txSeq++
		case <-time.After(c.cfg.PollInterval):
		case <-c.stop:
			if _, err := c.round(TypeFin, nil); err != nil {
				c.cfg.Logf("close session: %v", err)
			}
			c.udp.Close()
			return
		}

		if typ == TypePing {
			if _, err := c.round(TypePing, nil); err != nil {
				c.cfg.Logf("poll: %v", err)
			}
			continue
		}

		for {
			resp, err := c.round(TypeData, payload)
			if err != nil {
				select {
				case <-c.stop:
					c.udp.Close()
					return
				case <-time.After(50 * time.Millisecond):
				}
				continue
			}
			if resp.Type == TypeError {
				c.fail(fmt.Errorf("dnstun: server error: %s", strings.TrimSpace(string(resp.Payload))))
				c.udp.Close()
				return
			}
			if resp.Ack >= c.txSeq {
				break
			}
		}
	}
}

func (c *Conn) round(typ byte, payload []byte) (frame, error) {
	f := frame{Type: typ, Seq: c.txSeq, Ack: c.currentAck(), Payload: payload}
	c.nonce++
	sealed, err := c.box.seal(c.sid, dirQuery, c.nonce, f.encode())
	if err != nil {
		return frame{}, err
	}
	qname, err := encodeQName(sealed, c.sid, c.cfg.Zone)
	if err != nil {
		return frame{}, err
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return frame{}, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	msg, err := buildQuery(id, qname)
	if err != nil {
		return frame{}, err
	}
	if err := c.udp.SetDeadline(time.Now().Add(c.cfg.Timeout)); err != nil {
		return frame{}, err
	}
	if _, err := c.udp.Write(msg); err != nil {
		return frame{}, err
	}
	buf := make([]byte, 2048)
	for {
		n, err := c.udp.Read(buf)
		if err != nil {
			return frame{}, err
		}
		strs, err := parseResponse(buf[:n], id)
		if err != nil {
			if errors.Is(err, errShort) || strings.Contains(err.Error(), "transaction id") {
				continue
			}
			return frame{}, err
		}
		enc := strings.Join(strs, "")
		if enc == "" {
			continue
		}
		data, err := b64enc.DecodeString(enc)
		if err != nil {
			return frame{}, err
		}
		plain, err := c.box.open(c.sid, dirResponse, data)
		if err != nil {
			return frame{}, err
		}
		resp, err := decodeFrame(plain)
		if err != nil {
			return frame{}, err
		}
		c.deliver(resp)
		return resp, nil
	}
}

func (c *Conn) deliver(f frame) {
	if f.Type == TypeError && len(f.Payload) > 0 {
		c.fail(fmt.Errorf("dnstun: server error: %s", strings.TrimSpace(string(f.Payload))))
	}
	c.mu.Lock()
	if len(f.Payload) > 0 && f.Seq > c.recvSeq {
		c.rbuf = append(c.rbuf, f.Payload...)
		c.recvSeq = f.Seq
	}
	if f.Type == TypeFin {
		c.remoteEOF = true
	}
	c.signalLocked()
	c.mu.Unlock()
}

func (c *Conn) currentAck() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.recvSeq
}

func (c *Conn) fail(err error) {
	c.mu.Lock()
	if c.readErr == nil {
		c.readErr = err
	}
	c.signalLocked()
	c.mu.Unlock()
}

func (c *Conn) signalLocked() {
	close(c.notify)
	c.notify = make(chan struct{})
}

// Read reads tunneled bytes from the server side.
func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if len(c.rbuf) > 0 {
			n := copy(p, c.rbuf)
			c.rbuf = c.rbuf[n:]
			c.mu.Unlock()
			return n, nil
		}
		if c.readErr != nil {
			err := c.readErr
			c.mu.Unlock()
			return 0, err
		}
		if c.remoteEOF {
			c.mu.Unlock()
			return 0, io.EOF
		}
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		ch := c.notify
		dl := c.readDeadline
		c.mu.Unlock()

		var timer <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			t := time.NewTimer(d)
			timer = t.C
			defer t.Stop()
		}
		select {
		case <-ch:
		case <-timer:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// Write sends p through the tunnel. It returns when the data is queued.
func (c *Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	closed := c.closed
	dl := c.writeDeadline
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if !dl.IsZero() && time.Now().After(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > MaxUpPayload {
			n = MaxUpPayload
		}
		chunk := append([]byte(nil), p[:n]...)
		select {
		case c.up <- chunk:
		case <-c.stop:
			return total, net.ErrClosed
		}
		p = p[n:]
		total += n
	}
	return total, nil
}

// Close closes the tunnel session.
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.signalLocked()
	c.mu.Unlock()
	close(c.stop)
	return nil
}

// LocalAddr returns the local UDP address of the tunnel.
func (c *Conn) LocalAddr() net.Addr { return c.udp.LocalAddr() }

// RemoteAddr returns the resolver address of the tunnel.
func (c *Conn) RemoteAddr() net.Addr { return c.udp.RemoteAddr() }

// SetDeadline sets both deadlines.
func (c *Conn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.signalLocked()
	c.mu.Unlock()
	return nil
}

// SetReadDeadline sets the read deadline.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.signalLocked()
	c.mu.Unlock()
	return nil
}

// SetWriteDeadline sets the write deadline.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}
