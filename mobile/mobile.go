// Package mobile is the gomobile binding of the SlowDNS client.
// The Android app calls Start, Stop and Log.
package mobile

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"slowdns/internal/dnstun"
)

var (
	mu      sync.Mutex
	current net.Listener
	logs    []string
)

func logf(format string, args ...any) {
	line := time.Now().Format("15:04:05 ") + fmt.Sprintf(format, args...)
	mu.Lock()
	logs = append(logs, line)
	if len(logs) > 300 {
		logs = logs[len(logs)-300:]
	}
	mu.Unlock()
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
	if current != nil {
		mu.Unlock()
		return errors.New("proxy is already running")
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		mu.Unlock()
		return err
	}
	current = l
	mu.Unlock()

	cfg := dnstun.ClientConfig{
		Resolver:     resolver,
		Zone:         zone,
		Password:     password,
		Timeout:      3 * time.Second,
		PollInterval: 100 * time.Millisecond,
		Logf:         logf,
	}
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

// Stop closes the SOCKS5 proxy.
func Stop() error {
	mu.Lock()
	l := current
	current = nil
	mu.Unlock()
	if l == nil {
		return nil
	}
	err := l.Close()
	logf("proxy closed")
	return err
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
func Version() string { return "1.1.0" }

// Running reports whether the proxy is open.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return current != nil
}
