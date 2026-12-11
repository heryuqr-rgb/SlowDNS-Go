package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"slowdns/internal/dnstun"
	"slowdns/internal/i18n"
)

func main() {
	langFlag := flag.String("lang", "both", "bahasa / language: id, en, both")
	resolver := flag.String("resolver", "", "alamat server SlowDNS (IP:port) / SlowDNS server address (IP:port)")
	zone := flag.String("zone", "", "zone tunnel, mis. t.example.com / tunnel zone, e.g. t.example.com")
	password := flag.String("password", "", "password bersama / shared password")
	socks := flag.String("socks", "", "jalankan proxy SOCKS5 lokal di alamat ini / run a local SOCKS5 proxy on this address")
	forward := flag.String("forward", "", "jalankan forwarder TCP lokal di alamat ini / run a local TCP forwarder on this address")
	timeout := flag.Duration("timeout", 2*time.Second, "batas tunggu satu jawaban DNS / wait for one DNS answer")
	poll := flag.Duration("poll", 100*time.Millisecond, "jeda polling saat idle / idle poll interval")
	flag.Usage = func() {
		lang := i18n.Parse(*langFlag)
		fmt.Fprintln(os.Stderr, lang.T("Pakai:", "Usage:"))
		fmt.Fprintln(os.Stderr, "  slowdns-client -resolver 1.2.3.4:53 -zone t.example.com -password rahasia \\\\")
		fmt.Fprintln(os.Stderr, "      [-socks 127.0.0.1:1080 | -forward 127.0.0.1:2222]")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, lang.T("Opsi:", "Flags:"))
		flag.PrintDefaults()
	}
	flag.Parse()

	lang := i18n.Parse(*langFlag)
	log.SetFlags(0)

	if *resolver == "" || *zone == "" || *password == "" {
		fmt.Fprintln(os.Stderr, lang.T("Opsi -resolver, -zone, dan -password wajib diisi.",
			"Flags -resolver, -zone and -password are required."))
		flag.Usage()
		os.Exit(2)
	}
	if *socks == "" && *forward == "" {
		fmt.Fprintln(os.Stderr, lang.T("Pilih -socks atau -forward.", "Choose -socks or -forward."))
		flag.Usage()
		os.Exit(2)
	}

	cfg := dnstun.ClientConfig{
		Resolver:     *resolver,
		Zone:         *zone,
		Password:     *password,
		Timeout:      *timeout,
		PollInterval: *poll,
		Logf:         func(format string, args ...any) { log.Printf("[tunnel] "+format, args...) },
	}
	dial := func() (net.Conn, error) { return dnstun.Dial(cfg) }

	fmt.Println(lang.T("Server: %s | zone: %s", "Server: %s | zone: %s", *resolver, *zone))

	switch {
	case *socks != "":
		l, err := net.Listen("tcp", *socks)
		if err != nil {
			log.Fatalf(lang.T("tidak bisa membuka proxy: %v", "cannot open proxy: %v"), err)
		}
		fmt.Println(lang.T("Proxy SOCKS5 aktif di %s", "SOCKS5 proxy listening on %s", l.Addr()))
		fmt.Println(lang.T("Atur aplikasi memakai SOCKS5 127.0.0.1:%s (tanpa login).",
			"Point apps at SOCKS5 127.0.0.1:%s (no login).", portOf(l.Addr())))
		if err := dnstun.ServeSOCKS5(l, dial, logf(lang)); err != nil {
			log.Fatalf(lang.T("proxy berhenti: %v", "proxy stopped: %v"), err)
		}
	default:
		l, err := net.Listen("tcp", *forward)
		if err != nil {
			log.Fatalf(lang.T("tidak bisa membuka port lokal: %v", "cannot open local port: %v"), err)
		}
		fmt.Println(lang.T("Port lokal %s diteruskan ke layanan di server.", "Local port %s forwards to the service on the server.", l.Addr()))
		if err := dnstun.ServeForward(l, dial, logf(lang)); err != nil {
			log.Fatalf(lang.T("forwarder berhenti: %v", "forwarder stopped: %v"), err)
		}
	}
}

func logf(lang i18n.Lang) func(string, ...any) {
	return func(format string, args ...any) { log.Printf("[conn] "+format, args...) }
}

func portOf(a net.Addr) string {
	if ta, ok := a.(*net.TCPAddr); ok {
		return fmt.Sprint(ta.Port)
	}
	return a.String()
}
