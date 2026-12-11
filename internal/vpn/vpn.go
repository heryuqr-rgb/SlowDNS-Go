// Package vpn turns IP packets from an Android tun device into tunnel
// streams. TCP connections and DNS (UDP port 53) go over the SlowDNS tunnel;
// other UDP packets are dropped.
package vpn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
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
	// SSH logs in to an SSH server through the tunnel. When User is empty
	// the device keeps the old mode: one tunnel stream per phone connection.
	SSH SSHConfig
}

// SSHConfig is the SSH login used through the tunnel.
type SSHConfig struct {
	// Addr is the SSH server host:port, reached through the DNS tunnel.
	Addr string
	// User is the SSH account name.
	User string
	// Password is used for SSH password login.
	Password string
	// PrivateKey is an OpenSSH or PEM private key. It may be empty.
	PrivateKey string
}

// Device is a running tun-to-tunnel bridge.
type Device struct {
	cfg     Config
	stack   *stack.Stack
	logf    func(string, ...any)
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closing bool
	ssh     *ssh.Client
	sshRaw  net.Conn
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

	var sshClient *ssh.Client
	var sshRaw net.Conn
	var err error
	if cfg.SSH.User != "" {
		if _, _, err := net.SplitHostPort(cfg.SSH.Addr); err != nil {
			return nil, errors.New("vpn: SSH address must be host:port")
		}
		sshClient, sshRaw, err = loginSSH(cfg)
		if err != nil {
			return nil, err
		}
	}

	linkEP, err := fdbased.New(&fdbased.Options{FDs: []int{cfg.TunFD}, MTU: uint32(cfg.MTU)})
	if err != nil {
		if sshClient != nil {
			sshClient.Close()
		}
		if sshRaw != nil {
			sshRaw.Close()
		}
		return nil, err
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	d := &Device{
		cfg:    cfg,
		stack:  s,
		logf:   cfg.Tunnel.Logf,
		conns:  make(map[net.Conn]struct{}),
		ssh:    sshClient,
		sshRaw: sshRaw,
	}
	nicID := s.NextNICID()

	// Install the transport handlers before the NIC starts to pass packets.
	tcpFwd := tcp.NewForwarder(s, 0, 1024, d.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, d.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	if err := s.CreateNIC(nicID, linkEP); err != nil {
		return nil, errors.New("vpn: create NIC: " + err.String())
	}
	s.SetPromiscuousMode(nicID, true)
	s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	// The app sends DNS to this address. The host side uses 10.0.0.2.
	dnsAddr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	if err := s.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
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
	if d.ssh != nil {
		d.ssh.Close()
	}
	if d.sshRaw != nil {
		d.sshRaw.Close()
	}
	if d.stack != nil {
		d.stack.Close()
	}
	d.logf("VPN stopped")
	return nil
}

func (d *Device) dial(target string) (net.Conn, error) {
	var conn net.Conn
	var err error
	if d.ssh != nil {
		conn, err = d.ssh.Dial("tcp", target)
	} else {
		cfg := d.cfg.Tunnel
		cfg.Target = target
		conn, err = dnstun.Dial(cfg)
	}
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

// loginSSH opens one tunnel stream to the SSH server, runs the SSH handshake,
// and returns a client that carries all phone connections.
func loginSSH(cfg Config) (*ssh.Client, net.Conn, error) {
	dialCfg := cfg.Tunnel
	dialCfg.Target = cfg.SSH.Addr
	raw, err := dnstun.Dial(dialCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("vpn: SSH connect: %w", err)
	}
	auth, err := sshAuth(cfg.SSH)
	if err != nil {
		raw.Close()
		return nil, nil, err
	}

	var hostKey string
	sshCfg := &ssh.ClientConfig{
		User: cfg.SSH.User,
		Auth: auth,
		HostKeyCallback: func(host string, remote net.Addr, key ssh.PublicKey) error {
			hostKey = ssh.FingerprintSHA256(key)
			return nil
		},
	}

	_ = raw.SetDeadline(time.Now().Add(3 * time.Minute))
	conn, chans, reqs, err := ssh.NewClientConn(raw, cfg.SSH.Addr, sshCfg)
	_ = raw.SetDeadline(time.Time{})
	if err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("vpn: SSH login %s@%s: %w", cfg.SSH.User, cfg.SSH.Addr, err)
	}
	cfg.Tunnel.Logf("SSH login %s@%s ok, host key %s", cfg.SSH.User, cfg.SSH.Addr, hostKey)
	return ssh.NewClient(conn, chans, reqs), raw, nil
}

func sshAuth(cfg SSHConfig) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if key := strings.TrimSpace(cfg.PrivateKey); key != "" {
		signer, err := ssh.ParsePrivateKey([]byte(key))
		if err != nil && cfg.Password != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(key), []byte(cfg.Password))
		}
		if err != nil {
			return nil, fmt.Errorf("vpn: SSH private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		methods = append(methods, ssh.Password(cfg.Password))
	}
	if len(methods) == 0 {
		return nil, errors.New("vpn: SSH needs a password or a private key")
	}
	return methods, nil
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
