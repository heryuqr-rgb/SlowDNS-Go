package dnstun

import (
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// Config configures the SlowDNS server.
type Config struct {
	// Listen is the UDP address for the DNS server, for example ":53".
	Listen string
	// Zone is the domain that points to this server, for example "t.example.com".
	Zone string
	// Target is the internal TCP service the tunnel forwards to.
	Target string
	// Password must match the client password.
	Password string
	// AllowTargets lets a client choose the target host:port in its first
	// packet. Without it every session goes to Target.
	AllowTargets bool
	// IdleTimeout drops sessions without traffic. Zero means 60s.
	IdleTimeout time.Duration
	// Logf receives log lines. It may be nil.
	Logf func(format string, args ...any)
}

// Server is the DNS side of the tunnel. It answers TXT queries for Zone and
// forwards each session to Target over TCP.
type Server struct {
	cfg       Config
	box       box
	conn      *net.UDPConn
	sessions  map[[8]byte]*session
	mu        sync.Mutex
	nonce     uint32
	wg        sync.WaitGroup
	closeOnce sync.Once
	done      chan struct{}
}

type downChunk struct {
	seq  uint32
	data []byte
}

type session struct {
	srv *Server
	sid [8]byte
	tcp net.Conn

	mu        sync.Mutex
	lastSeen  time.Time
	expectUp  uint32
	pendingUp map[uint32][]byte
	downSeq   uint32
	down      []downChunk
	clientFin bool
	tcpEOF    bool
	closed    bool
}

// NewServer binds the UDP socket.
func NewServer(cfg Config) (*Server, error) {
	switch {
	case cfg.Listen == "":
		return nil, errors.New("dnstun: Listen is empty")
	case cfg.Zone == "":
		return nil, errors.New("dnstun: Zone is empty")
	case cfg.Target == "":
		return nil, errors.New("dnstun: Target is empty")
	case cfg.Password == "":
		return nil, errors.New("dnstun: Password is empty")
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 60 * time.Second
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:      cfg,
		box:      newBox(cfg.Password),
		conn:     conn,
		sessions: make(map[[8]byte]*session),
		done:     make(chan struct{}),
	}, nil
}

// Addr returns the bound UDP address.
func (s *Server) Addr() net.Addr { return s.conn.LocalAddr() }

// Serve answers DNS queries until Close is called.
func (s *Server) Serve() error {
	s.wg.Add(1)
	go s.reapLoop()
	buf := make([]byte, 4096)
	for {
		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.done:
				return nil
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		s.handle(pkt, addr)
	}
}

// Close stops the server and closes all sessions.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.conn.Close()
		s.mu.Lock()
		for sid, sess := range s.sessions {
			sess.close()
			delete(s.sessions, sid)
		}
		s.mu.Unlock()
	})
	return nil
}

func (s *Server) handle(pkt []byte, addr *net.UDPAddr) {
	id, qname, err := parseQuestion(pkt)
	if err != nil {
		return
	}
	data, sid, err := decodeQName(qname, s.cfg.Zone)
	if err != nil {
		return
	}
	plain, err := s.box.open(sid, dirQuery, data)
	if err != nil {
		s.cfg.Logf("drop packet from %s: %v", addr, err)
		return
	}
	f, err := decodeFrame(plain)
	if err != nil {
		return
	}

	s.mu.Lock()
	sess := s.sessions[sid]
	s.mu.Unlock()

	var resp frame
	switch {
	case f.Type == TypeSyn:
		if sess == nil {
			target, err := s.sessionTarget(f.Payload)
			if err != nil {
				resp = frame{Type: TypeError, Payload: []byte(err.Error())}
				break
			}
			sess, err = s.newSession(sid, target)
			if err != nil {
				s.cfg.Logf("session %x: dial %s: %v", sid, target, err)
				resp = frame{Type: TypeError, Payload: []byte(err.Error())}
				break
			}
			s.cfg.Logf("session %x opened to %s", sid, target)
		}
		resp = frame{Type: TypeSynAck}
	case sess == nil:
		resp = frame{Type: TypeError, Payload: []byte("unknown session")}
	default:
		resp = sess.handle(f)
	}

	sealed, err := s.box.seal(sid, dirResponse, s.nextNonce(), resp.encode())
	if err != nil {
		return
	}
	msg, err := buildResponse(id, qname, sealed)
	if err != nil {
		return
	}
	if _, err := s.conn.WriteToUDP(msg, addr); err != nil {
		s.cfg.Logf("send answer to %s: %v", addr, err)
	}
}

func (s *Server) nextNonce() uint32 {
	s.nonce++
	return s.nonce
}

// sessionTarget returns the destination the client asked for, or the
// configured target when the client did not ask for one.
func (s *Server) sessionTarget(payload []byte) (string, error) {
	if len(payload) == 0 {
		return s.cfg.Target, nil
	}
	target := strings.TrimSpace(string(payload))
	if !s.cfg.AllowTargets {
		return "", errors.New("remote targets are disabled on this server")
	}
	if len(target) > 255 {
		return "", errors.New("target is too long")
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		return "", errors.New("target must be host:port")
	}
	return target, nil
}

func (s *Server) newSession(sid [8]byte, target string) (*session, error) {
	conn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		return nil, err
	}
	sess := &session{
		srv:       s,
		sid:       sid,
		tcp:       conn,
		lastSeen:  time.Now(),
		expectUp:  1,
		pendingUp: make(map[uint32][]byte),
	}
	s.mu.Lock()
	s.sessions[sid] = sess
	s.mu.Unlock()
	s.wg.Add(1)
	go sess.readLoop()
	return sess, nil
}

func (s *Server) reapLoop() {
	defer s.wg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			cut := time.Now().Add(-s.cfg.IdleTimeout)
			s.mu.Lock()
			for sid, sess := range s.sessions {
				sess.mu.Lock()
				idle := sess.lastSeen.Before(cut)
				sess.mu.Unlock()
				if idle {
					s.cfg.Logf("session %x idle, closed", sid)
					sess.close()
					delete(s.sessions, sid)
				}
			}
			s.mu.Unlock()
		}
	}
}

func (s *session) readLoop() {
	defer s.srv.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, err := s.tcp.Read(buf)
		if n > 0 {
			data := append([]byte(nil), buf[:n]...)
			s.mu.Lock()
			for len(data) > 0 {
				c := len(data)
				if c > MaxDownPayload {
					c = MaxDownPayload
				}
				s.downSeq++
				s.down = append(s.down, downChunk{seq: s.downSeq, data: data[:c]})
				data = data[c:]
			}
			s.mu.Unlock()
		}
		if err != nil {
			s.mu.Lock()
			s.tcpEOF = true
			s.mu.Unlock()
			return
		}
	}
}

func (s *session) handle(f frame) frame {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSeen = time.Now()

	ack := f.Ack
	if ack > s.downSeq {
		ack = s.downSeq
	}
	for len(s.down) > 0 && s.down[0].seq <= ack {
		s.down = s.down[1:]
	}

	switch f.Type {
	case TypeData:
		s.pushUp(f.Seq, f.Payload)
	case TypeFin:
		if !s.clientFin {
			s.clientFin = true
			if cw, ok := s.tcp.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
	}

	resp := frame{Ack: s.expectUp - 1, Seq: s.downSeq}
	switch {
	case len(s.down) > 0:
		resp.Type = TypeData
		resp.Payload = s.down[0].data
		resp.Seq = s.down[0].seq
	case s.tcpEOF:
		resp.Type = TypeFin
	default:
		resp.Type = TypePing
	}
	return resp
}

func (s *session) pushUp(seq uint32, data []byte) {
	for {
		if seq < s.expectUp {
			return // duplicate, already forwarded
		}
		if seq > s.expectUp {
			if len(s.pendingUp) < 1024 {
				s.pendingUp[seq] = data
			}
			return
		}
		s.tcp.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := s.tcp.Write(data); err != nil {
			s.srv.cfg.Logf("session %x: write target: %v", s.sid, err)
		}
		s.expectUp++
		next, ok := s.pendingUp[s.expectUp]
		if !ok {
			return
		}
		delete(s.pendingUp, s.expectUp)
		data = next
	}
}

func (s *session) close() {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.mu.Unlock()
	if !already {
		s.tcp.Close()
	}
}

// randomSID makes a new session id.
func randomSID() ([8]byte, error) {
	var sid [8]byte
	_, err := rand.Read(sid[:])
	return sid, err
}
