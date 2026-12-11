package dnstun

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
)

// DialFunc opens one tunneled connection.
type DialFunc func() (net.Conn, error)

// ServeSOCKS5 runs a minimal SOCKS5 CONNECT proxy. The proxy only accepts
// no-auth clients and ignores the requested address: the server chooses the
// target service.
func ServeSOCKS5(l net.Listener, dial DialFunc, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go handleSOCKS5(c, dial, logf)
	}
}

// ServeForward forwards every accepted TCP connection through a new tunnel.
func ServeForward(l net.Listener, dial DialFunc, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			t, err := dial()
			if err != nil {
				logf("connect: %v", err)
				return
			}
			defer t.Close()
			pipe(c, bufio.NewReader(c), t)
		}(c)
	}
}

func handleSOCKS5(c net.Conn, dial DialFunc, logf func(string, ...any)) {
	defer c.Close()
	br := bufio.NewReader(c)

	head, err := readFull(br, 2)
	if err != nil || head[0] != 5 {
		return
	}
	methods, err := readFull(br, int(head[1]))
	if err != nil {
		return
	}
	ok := false
	for _, m := range methods {
		if m == 0 {
			ok = true
		}
	}
	if !ok {
		c.Write([]byte{5, 0xFF})
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}

	req, err := readFull(br, 4)
	if err != nil || req[0] != 5 {
		return
	}
	cmd, atyp := req[1], req[3]
	var host string
	switch atyp {
	case 1:
		b, err := readFull(br, 4)
		if err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		n, err := readFull(br, 1)
		if err != nil {
			return
		}
		b, err := readFull(br, int(n[0]))
		if err != nil {
			return
		}
		host = string(b)
	case 4:
		b, err := readFull(br, 16)
		if err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		replySOCKS(c, 8)
		return
	}
	pb, err := readFull(br, 2)
	if err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb)
	if cmd != 1 {
		replySOCKS(c, 7) // command not supported
		return
	}
	logf("socks5 connect %s:%d (target comes from the server config)", host, port)

	t, err := dial()
	if err != nil {
		logf("socks5 dial: %v", err)
		replySOCKS(c, 4)
		return
	}
	defer t.Close()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipe(c, br, t)
}

func replySOCKS(c net.Conn, code byte) {
	c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}

func readFull(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

func pipe(c net.Conn, br *bufio.Reader, t net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(t, br)
		if cw, ok := t.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		io.Copy(c, t)
		done <- struct{}{}
	}()
	<-done
}

// ErrNoDialer guards against a nil dial function.
var ErrNoDialer = errors.New("dnstun: no dial function")
