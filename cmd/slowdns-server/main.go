package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"slowdns/internal/dnstun"
	"slowdns/internal/i18n"
)

func main() {
	langFlag := flag.String("lang", "both", "bahasa / language: id, en, both")
	listen := flag.String("listen", "0.0.0.0:53", "alamat UDP DNS / DNS UDP address")
	zone := flag.String("zone", "", "zone tunnel, mis. t.example.com / tunnel zone, e.g. t.example.com")
	target := flag.String("target", "127.0.0.1:22", "layanan TCP tujuan bawaan / default internal TCP service")
	allowTargets := flag.Bool("allow-targets", false, "izinkan client memilih target sendiri / let clients choose their own target")
	password := flag.String("password", "", "password bersama / shared password")
	idle := flag.Duration("idle", 60*time.Second, "batas sesi tanpa trafik / idle session timeout")
	flag.Usage = func() {
		lang := i18n.Parse(*langFlag)
		fmt.Fprintln(os.Stderr, lang.T("Pakai:", "Usage:"))
		fmt.Fprintln(os.Stderr, "  slowdns-server -zone t.example.com -password rahasia -target 127.0.0.1:22")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, lang.T("Opsi:", "Flags:"))
		flag.PrintDefaults()
	}
	flag.Parse()

	lang := i18n.Parse(*langFlag)
	log.SetFlags(0)

	if *zone == "" || *password == "" {
		fmt.Fprintln(os.Stderr, lang.T("Opsi -zone dan -password wajib diisi.", "Flags -zone and -password are required."))
		flag.Usage()
		os.Exit(2)
	}

	srv, err := dnstun.NewServer(dnstun.Config{
		Listen:       *listen,
		Zone:         *zone,
		Target:       *target,
		Password:     *password,
		AllowTargets: *allowTargets,
		IdleTimeout:  *idle,
		Logf:         func(format string, args ...any) { log.Printf("[srv] "+format, args...) },
	})
	if err != nil {
		log.Fatalf(lang.T("server gagal start: %v", "server failed to start: %v"), err)
	}
	defer srv.Close()

	fmt.Println(lang.T("DNS server di %s, zone %s", "DNS server on %s, zone %s", srv.Addr(), *zone))
	if *allowTargets {
		fmt.Println(lang.T("Client boleh memilih target sendiri (port forward penuh).",
			"Clients may choose their own target (full port forward)."))
	} else {
		fmt.Println(lang.T("Meneruskan sesi ke %s", "Forwarding sessions to %s", *target))
	}
	fmt.Println(lang.T("Arahkan NS zone ke IP publik mesin ini.", "Point the zone NS record at this machine's public IP."))

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		fmt.Println(lang.T("Berhenti...", "Shutting down..."))
		srv.Close()
	}()

	if err := srv.Serve(); err != nil {
		log.Fatalf(lang.T("server berhenti: %v", "server stopped: %v"), err)
	}
}
