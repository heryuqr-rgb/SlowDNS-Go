package dnstun

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestFrameRoundTrip(t *testing.T) {
	in := frame{Type: TypeData, Seq: 7, Ack: 3, Payload: []byte("halo")}
	out, err := decodeFrame(in.encode())
	if err != nil {
		t.Fatal(err)
	}
	if out.Type != in.Type || out.Seq != in.Seq || out.Ack != in.Ack || string(out.Payload) != "halo" {
		t.Fatalf("frame mismatch: %+v", out)
	}
	if _, err := decodeFrame([]byte{1, 2}); err == nil {
		t.Fatal("short frame accepted")
	}
}

func TestBoxRoundTripAndTamper(t *testing.T) {
	b := newBox("rahasia")
	sid, _ := randomSID()
	sealed, err := b.seal(sid, dirQuery, 1, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := b.open(sid, dirQuery, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "payload" {
		t.Fatalf("got %q", plain)
	}
	sealed[len(sealed)-1] ^= 0xFF
	if _, err := b.open(sid, dirQuery, sealed); err == nil {
		t.Fatal("tampered packet accepted")
	}
	if _, err := newBox("salah").open(sid, dirQuery, sealed); err == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestQNameRoundTrip(t *testing.T) {
	sid, _ := randomSID()
	packet := bytes.Repeat([]byte{0xAB}, 103)
	qname, err := encodeQName(packet, sid, "t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(qname) > 253 {
		t.Fatalf("qname too long: %d", len(qname))
	}
	got, gotSID, err := decodeQName(qname, "t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, packet) || gotSID != sid {
		t.Fatal("qname data mismatch")
	}
	if _, _, err := decodeQName("a.b.other.com", "t.example.com"); err == nil {
		t.Fatal("name outside zone accepted")
	}
}

func startEcho(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	eof := make(chan struct{}, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
				eof <- struct{}{}
			}(c)
		}
	}()
	return l.Addr().String(), eof
}

func startServer(t *testing.T, target string) (*Server, ClientConfig) {
	t.Helper()
	return startServerWith(t, target, false)
}

func startServerWith(t *testing.T, target string, allowTargets bool) (*Server, ClientConfig) {
	t.Helper()
	srv, err := NewServer(Config{
		Listen:       "127.0.0.1:0",
		Zone:         "t.example.com",
		Target:       target,
		Password:     "rahasia",
		AllowTargets: allowTargets,
		IdleTimeout:  30 * time.Second,
		Logf:         t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go func() {
		if err := srv.Serve(); err != nil {
			t.Logf("server stopped: %v", err)
		}
	}()
	return srv, ClientConfig{
		Resolver:     srv.Addr().String(),
		Zone:         "t.example.com",
		Password:     "rahasia",
		Timeout:      2 * time.Second,
		PollInterval: 5 * time.Millisecond,
	}
}

func TestEndToEnd(t *testing.T) {
	target, eof := startEcho(t)
	_, cfg := startServer(t, target)

	c, err := Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	msg := []byte("halo slowdns")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %q", got)
	}

	big := bytes.Repeat([]byte("0123456789abcdef"), 64) // 1024 bytes
	if _, err := c.Write(big); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	gotBig := make([]byte, len(big))
	if _, err := io.ReadFull(c, gotBig); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBig, big) {
		t.Fatal("large payload mismatch")
	}

	c.Close()
	select {
	case <-eof:
	case <-time.After(5 * time.Second):
		t.Fatal("server side did not see the close")
	}
}

func TestRemoteTarget(t *testing.T) {
	fallback, _ := startEcho(t)
	other, _ := startEcho(t)
	_, cfg := startServerWith(t, fallback, true)
	cfg.Target = other

	c, err := Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	msg := []byte("remote target")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %q", got)
	}
}

func TestRemoteTargetDisabled(t *testing.T) {
	fallback, _ := startEcho(t)
	other, _ := startEcho(t)
	_, cfg := startServerWith(t, fallback, false)
	cfg.Target = other
	cfg.Timeout = 500 * time.Millisecond
	if c, err := Dial(cfg); err == nil {
		c.Close()
		t.Fatal("server accepted a remote target while targets are disabled")
	}
}

func TestBadPasswordFails(t *testing.T) {
	target, _ := startEcho(t)
	_, cfg := startServer(t, target)
	cfg.Password = "salah"
	cfg.Timeout = 300 * time.Millisecond
	if c, err := Dial(cfg); err == nil {
		c.Close()
		t.Fatal("handshake with a wrong password succeeded")
	}
}
