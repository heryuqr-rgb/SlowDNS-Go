package vpn

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"slowdns/internal/dnstun"
)

// startSSHTestServer runs a small SSH server that accepts direct-tcpip
// channels, so the test can prove the login and the forwarded connections.
func startSSHTestServer(t *testing.T, authorized ssh.PublicKey) string {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "tester" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, io.EOF
		},
	}
	if authorized != nil {
		cfg.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(authorized.Marshal()) {
				return nil, nil
			}
			return nil, io.EOF
		}
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSHConn(c, cfg)
		}
	}()
	return ln.Addr().String()
}

func serveSSHConn(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		if ch.ChannelType() != "direct-tcpip" {
			ch.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		var req struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(ch.ExtraData(), &req); err != nil {
			ch.Reject(ssh.ConnectionFailed, "bad request")
			continue
		}
		target, err := net.Dial("tcp", net.JoinHostPort(req.Host, itoa(req.Port)))
		if err != nil {
			ch.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		channel, chReqs, err := ch.Accept()
		if err != nil {
			target.Close()
			continue
		}
		go ssh.DiscardRequests(chReqs)
		go func() {
			io.Copy(channel, target)
			channel.Close()
		}()
		go func() {
			io.Copy(target, channel)
			target.Close()
		}()
	}
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func startTunnel(t *testing.T, sshAddr string) dnstun.ClientConfig {
	t.Helper()
	srv, err := dnstun.NewServer(dnstun.Config{
		Listen:       "127.0.0.1:0",
		Zone:         "t.example.com",
		Target:       sshAddr,
		Password:     "secret",
		AllowTargets: true,
		IdleTimeout:  30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	go srv.Serve()
	return dnstun.ClientConfig{
		Resolver:     srv.Addr().String(),
		Zone:         "t.example.com",
		Password:     "secret",
		Timeout:      2 * time.Second,
		PollInterval: 20 * time.Millisecond,
		Logf:         t.Logf,
	}
}

func dialAndEcho(t *testing.T, client *ssh.Client, echoAddr string) {
	t.Helper()
	conn, err := client.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write([]byte("hello over ssh")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("hello over ssh"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello over ssh" {
		t.Fatalf("echo = %q", buf)
	}
}

func TestSSHLoginPassword(t *testing.T) {
	if testing.Short() {
		t.Skip("slow tunnel handshake")
	}
	sshAddr := startSSHTestServer(t, nil)
	echoAddr := startEcho(t)

	cfg := Config{
		Tunnel: startTunnel(t, sshAddr),
		SSH: SSHConfig{
			Addr:     sshAddr,
			User:     "tester",
			Password: "secret",
		},
	}
	client, raw, err := loginSSH(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	defer client.Close()
	dialAndEcho(t, client, echoAddr)
}

func TestSSHLoginPrivateKey(t *testing.T) {
	if testing.Short() {
		t.Skip("slow tunnel handshake")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.NewSignerFromKey(priv); err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(block))

	sshAddr := startSSHTestServer(t, sshPub)
	echoAddr := startEcho(t)

	cfg := Config{
		Tunnel: startTunnel(t, sshAddr),
		SSH: SSHConfig{
			Addr:       sshAddr,
			User:       "tester",
			PrivateKey: keyPEM,
		},
	}
	client, raw, err := loginSSH(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	defer client.Close()
	dialAndEcho(t, client, echoAddr)
}
