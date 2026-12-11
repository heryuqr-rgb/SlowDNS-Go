// Package vpn turns IP packets from an Android tun device into tunnel
// streams. TCP connections and DNS (UDP port 53) go over the SlowDNS tunnel;
// other UDP packets are dropped.
package vpn

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"slowdns/internal/dnstun"
)

// Config holds the tunnel and device settings.
type Config struct {
	// TunFD is the file descriptor from VpnService.establish().
	TunFD int
	// MTU is the tun MTU. Zero means 1500.
	MTU int
	// DNS is the TCP host:port of the resolver used for app DNS queries.
	DNS string
	// Tunnel is the base client config. Target is replaced per connection.
	Tunnel dnstun.ClientConfig
}

// Device is a running tun-to-tunnel bridge.
type Device struct {
	cfg     Config
	stack   *stack.Stack
	logf    func(string, ...any)
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closing bool
}

// Start connects the tun file descriptor to the DNS tunnel.
func Start(cfg Config) (*Device, error) {
	if cfg.TunFD < 0 {
		return nil, errors.New("vpn: invalid tun descriptor")
	}
	if cfg.MTU <= 0 {
		cfg.MTU = 1500
	}
	if cfg.DNS == "" {
		cfg.DNS = "1.1.1.1:53"
	}
	if _, _, err := net.SplitHostPort(cfg.DNS); err != nil {
		return nil, errors.New("vpn: DNS must be host:port")
	}
	if cfg.Tunnel.Logf == nil {
		cfg.Tunnel.Logf = func(string, ...any) {}
	}

	linkEP, err := fdbased.New(&fdbased.Options{FDs: []int{cfg.TunFD}, MTU: uint32(cfg.MTU)})
	if err != nil {
		return nil, err
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	d := &Device{
		cfg:   cfg,
		stack: s,
		logf:  cfg.Tunnel.Logf,
		conns: make(map[net.Conn]struct{}),
	}
	nickID := s.NextNICID()

	// Install the transport handlers before the NIC starts to pass packets.
	tcpFwd := tcp.NewForwarder(s, 0, 1024, d.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, d.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	if err := s.CreateNIC(nickID, linkEP); err != nil {
		return nil, errors.New("vpn: create NIC: " + err.String())
	}
	s.SetPromiscuousMode(nickID, true)
	s.SetSpoofing(nickID, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nickID}})

	// The app sends DNS to this address. The host side uses 10.0.0.2.
	dnsAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	if err := s.AddProtocolAddress(nickID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: dnsAddr, PrefixLen: 32},
	}, stack.AddressProperties{}); err != nil {
		return nil, errors.New("vpn: add DNS address: " + err.String())
	}

	d.logf("VPN ready: tun mtu %d, DNS over tunnel via %s", cfg.MTU, cfg.DNS)
	return d, nil
}

// Close stops the device and all tunnel streams.
func (d *Device) Close() error {
	d.mu.Lock()
	if d.closing {
		d.mu.Unlock()
		return nil
	}
	d.closing = true
	conns := make([]net.Conn, 0, len(d.conns))
	for c := range d.conns {
		conns = append(conns, c)
	}
	d.conns = map[net.Conn]struct{}{}
	d.mu.Unlock()

	for _, c := range conns {
		c.Close()
	}
	if d.stack != nil {
		d.stack.Close()
	}
	d.logf("VPN stopped")
	return nil
}

func (d *Device) dial(target string) (net.Conn, error) {
	cfg := d.cfg.Tunnel
	cfg.Target = target
	conn, err := dnstun.Dial(cfg)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	if d.closing {
		d.mu.Unlock()
		conn.Close()
		return nil, net.ErrClosed
	}
	d.conns[conn] = struct{}{}
	d.mu.Unlock()
	return &trackedConn{Conn: conn, dev: d}, nil
}

func (d *Device) release(c net.Conn) {
	d.mu.Lock()
	delete(d.conns, c)
	d.mu.Unlock()
}

func (d *Device) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	target := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	local := gonet.NewTCPConn(&wq, ep)

	go func() {
		remote, err := d.dial(target)
		if err != nil {
			d.logf("connect %s: %v", target, err)
			local.Close()
			return
		}
		pipe(local, remote)
	}()
}

func (d *Device) handleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	if id.LocalPort != 53 {
		return false
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return false
	}
	go d.serveDNS(gonet.NewUDPConn(&wq, ep))
	return true
}

// serveDNS relays one DNS flow over a single tunnel stream. Each datagram is
// sent with a two byte length prefix, because the tunnel is a byte stream.
func (d *Device) serveDNS(local *gonet.UDPConn) {
	defer local.Close()
	remote, err := d.dial(d.cfg.DNS)
	if err != nil {
		d.logf("dns: %v", err)
		return
	}
	defer remote.Close()

	buf := make([]byte, d.cfg.MTU)
	for {
		local.SetReadDeadline(time.Now().Add(2 * time.Minute))
		n, err := local.Read(buf)
		if err != nil {
			return
		}
		resp, err := exchange(remote, append([]byte(nil), buf[:n]...))
		if err != nil {
			d.logf("dns query: %v", err)
			return
		}
		if _, err := local.Write(resp); err != nil {
			return
		}
	}
}

func exchange(c net.Conn, query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, errors.New("vpn: DNS query too long")
	}
	_ = c.SetWriteDeadline(time.Now().Add(15 * time.Second))
	head := []byte{byte(len(query) >> 8), byte(len(query))}
	if _, err := c.Write(head); err != nil {
		return nil, err
	}
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, err
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(head)))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func pipe(a net.Conn, b net.Conn) {
	defer a.Close()
	defer b.Close()
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
}

type trackedConn struct {
	net.Conn
	dev  *Device
	once sync.Once
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.dev.release(c.Conn) })
	return err
}
