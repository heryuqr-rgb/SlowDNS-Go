// Package mobile is the gomobile binding of the SlowDNS client.
// The Android app calls StartVpn, Stop, Log and Running.
package mobile

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"slowdns/internal/dnstun"
	"slowdns/internal/vpn"
)

var (
	mu       sync.Mutex
	current  net.Listener
	device   *vpn.Device
	logs     []string
	logLimit = 400
)

func logf(format string, args ...any) {
	line := time.Now().Format("15:04:05 ") + fmt.Sprintf(format, args...)
	mu.Lock()
	logs = append(logs, line)
	if len(logs) > logLimit {
		logs = logs[len(logs)-logLimit:]
	}
	mu.Unlock()
}

func tunnelConfig(resolver, zone, password string) dnstun.ClientConfig {
	return dnstun.ClientConfig{
		Resolver:     resolver,
		Zone:         zone,
		Password:     password,
		Timeout:      3 * time.Second,
		PollInterval: 100 * time.Millisecond,
		Logf:         logf,
	}
}

// Start opens a SOCKS5 proxy on listen that sends traffic over the DNS tunnel.
// listen is a local address such as 127.0.0.1:1080.
func Start(resolver, zone, password, listen string) error {
	if resolver == "" || zone == "" || password == "" {
		return errors.New("resolver, zone and password are required")
	}
	if listen == "" {
		listen = "127.0.0.1:1080"
	}
	mu.Lock()
	if current != nil || device != nil {
		mu.Unlock()
		return errors.New("the tunnel is already running")
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		mu.Unlock()
		return err
	}
	current = l
	mu.Unlock()

	cfg := tunnelConfig(resolver, zone, password)
	dial := func() (net.Conn, error) { return dnstun.Dial(cfg) }

	logf("proxy SOCKS5 on %s, server %s, zone %s", l.Addr(), resolver, zone)
	go func(l net.Listener) {
		err := dnstun.ServeSOCKS5(l, dial, logf)
		mu.Lock()
		wasCurrent := current == l
		if wasCurrent {
			current = nil
		}
		mu.Unlock()
		if err != nil && wasCurrent && !strings.Contains(err.Error(), "closed") {
			logf("proxy stopped: %v", err)
		}
	}(l)
	return nil
}

// StartVpn takes all device traffic from the tun descriptor, logs in to the
// SSH server through the tunnel, and sends TCP and DNS over that SSH session.
// dns is the TCP resolver used for app DNS queries. sshPort is the SSH port on
// the server host; zero means 22. An empty username keeps the old raw mode.
func StartVpn(tunFd, mtu int, resolver, zone, password, dns, username, privateKey string, sshPort int) error {
	if resolver == "" || zone == "" || password == "" {
		syscall.Close(tunFd)
		return errors.New("resolver, zone and password are required")
	}
	if dns == "" {
		dns = "1.1.1.1:53"
	}
	mu.Lock()
	if current != nil || device != nil {
		mu.Unlock()
		syscall.Close(tunFd)
		return errors.New("the tunnel is already running")
	}
	mu.Unlock()

	if sshPort <= 0 {
		sshPort = 22
	}
	serverHost, _, err := net.SplitHostPort(resolver)
	if err != nil {
		syscall.Close(tunFd)
		return errors.New("resolver must be host:port")
	}
	cfg := vpn.Config{
		TunFD:  tunFd,
		MTU:    mtu,
		DNS:    dns,
		Tunnel: tunnelConfig(resolver, zone, password),
		SSH: vpn.SSHConfig{
			Addr:       net.JoinHostPort(serverHost, fmt.Sprint(sshPort)),
			User:       username,
			Password:   password,
			PrivateKey: privateKey,
		},
	}
	d, err := vpn.Start(cfg)
	if err != nil {
		syscall.Close(tunFd)
		logf("VPN start failed: %v", err)
		return err
	}
	mu.Lock()
	device = d
	mu.Unlock()
	if username != "" {
		logf("VPN up: server %s, zone %s, SSH %s@%s, DNS %s", resolver, zone, username, cfg.SSH.Addr, dns)
	} else {
		logf("VPN up: server %s, zone %s, DNS %s", resolver, zone, dns)
	}
	return nil
}

// Stop closes the SOCKS5 proxy or the VPN device.
func Stop() error {
	mu.Lock()
	l := current
	d := device
	current = nil
	device = nil
	mu.Unlock()

	if l != nil {
		_ = l.Close()
		logf("proxy closed")
	}
	if d != nil {
		_ = d.Close()
		logf("VPN closed")
	}
	return nil
}

// Log returns the recent log lines.
func Log() string {
	mu.Lock()
	defer mu.Unlock()
	var b strings.Builder
	for i, line := range logs {
		if i > 0 {
			b.WriteByte(10)
		}
		b.WriteString(line)
	}
	return b.String()
}

// Version returns the client version.
func Version() string { return "1.3.0" }

// Running reports whether the proxy or the VPN is open.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return current != nil || device != nil
}
