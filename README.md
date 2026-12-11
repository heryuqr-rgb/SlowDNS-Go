# SlowDNS

Tunnel TCP di atas DNS. Satu server DNS kecil, satu client baris perintah, dan
satu aplikasi Android dengan VpnService: semua trafik HP lewat tunnel tanpa
setting proxy. Dipakai untuk melewati jaringan yang hanya mengizinkan port 53.

TCP tunnel over DNS. One small DNS server, one command line client, and one
Android app with VpnService: all phone traffic uses the tunnel with no proxy
settings. Use it on networks that only allow port 53.

## Struktur / Layout

```
cmd/slowdns-server   DNS server + forwarder ke layanan TCP di VPS
cmd/slowdns-client   client: SOCKS5 atau port forward lokal
internal/dnstun      protokol, kripto, server, client, SOCKS5
internal/i18n        pesan CLI dua bahasa / bilingual CLI messages
internal/vpn         tun ke tunnel untuk VpnService Android
android              aplikasi Android (VpnService, tanpa setting proxy)
```

## Cara pakai / Usage

Server (butuh port UDP 53 terbuka dan domain yang NS-nya menunjuk ke VPS):

```
go build ./...
./slowdns-server -zone t.example.com -password rahasia -target 127.0.0.1:22
```

Client, mode port forward (cocok untuk akun SSH di server SlowDNS):

```
./slowdns-client -resolver 203.0.113.5:53 -zone t.example.com -password rahasia -forward 127.0.0.1:2222
ssh -p 2222 user@127.0.0.1
```

Client, mode SOCKS5:

```
./slowdns-client -resolver 203.0.113.5:53 -zone t.example.com -password rahasia -socks 127.0.0.1:1080
```

### Mode VPN (aplikasi Android)

APK `slowdns-android.apk` membuka VPN, bukan proxy. Isi kolom server, zone,
username SSH, kata sandi, port SSH, dan pubkey (opsional), lalu tekan SAMBUNG.
Android meminta izin VPN sekali.

- Aplikasi membuka satu sesi SSH ke `username@host-server:port-ssh` lewat
  tunnel. Host SSH diambil dari kolom server, port dari kolom port SSH
  (default 22). Setelah login, semua koneksi HP memakai kanal SSH itu.
- Server harus dijalankan dengan `-allow-targets`, karena aplikasi meminta
  target `host:22` dan alamat tujuan asli tiap koneksi.
- Kolom pubkey berisi private key OpenSSH. Key yang punya passphrase memakai
  kata sandi yang sama. Key dan host key server tidak diverifikasi; host key
  hanya dicatat di log.
- DNS aplikasi masuk ke `10.0.0.1`, lalu dikirim lewat sesi SSH ke resolver TCP
  pilihanmu (default `1.1.1.1:53`). Isi kolom DNS dengan `host:port`.
- UDP selain DNS belum didukung dan akan dibuang. IPv6 belum didukung.
- Hanya ABI arm64 dan x86_64. HP 32-bit tidak didukung.
- Handshake SSH lewat DNS lambat. Login bisa makan puluhan detik.
- Server lama tanpa `-allow-targets` tetap membuka sesi ke `-target` saja,
  jadi mode VPN tidak jalan di server itu.

Tanpa `-allow-targets`, semua sesi tetap menuju `-target` (perilaku lama).
Dengan flag itu, client yang tahu password boleh memilih alamat tujuan; jangan
pakai di server yang tidak kamu percaya.

VPN mode: all phone TCP traffic is tunneled and the server dials the original
destination, so the server needs `-allow-targets`. The app logs in to an SSH
server through the tunnel and carries all phone connections over that session.
App DNS is relayed over the tunnel to a TCP resolver. Non-DNS UDP and IPv6 are
not supported. The APK contains arm64 and x86_64 only.

Opsi bahasa: `-lang id`, `-lang en`, atau `-lang both` (default).
Language flag: `-lang id`, `-lang en`, or `-lang both` (default).

### Memakai server SlowDNS orang lain / Using an existing SlowDNS account

Akun SSH SlowDNS memberi kamu tiga hal: host/NS server, zone, dan password.
Masukkan ketiganya ke client di atas. Client tidak perlu tahu layanan tujuan:
server yang menentukan target (biasanya SSH di `127.0.0.1:22`).
Minta juga port forward yang disediakan penyedia, lalu hubungkan SSH ke port
lokal client.

## Protokol / Protocol

- Query membawa data naik: `<base32(paket)>.<8 byte session id>.<zone>`, tipe TXT.
- Jawaban TXT membawa data turun (satu potongan per jawaban, maksimal 400 byte).
- Paket: `type(1) seq(4) ack(4) len(2) payload`, dienkripsi AES-256-CTR dengan
  nonce per paket dan tag HMAC-SHA256 (8 byte).
- Client mengirim satu potongan naik per round trip dan menunggu ack. Data turun
  diambil dari jawaban. Server selalu mengirim ulang potongan yang belum di-ack,
  jadi paket hilang pulih sendiri.
- Sesi ditutup dengan FIN, sesi idle dibuang setelah `-idle`.

## Batasan / Limits

- Throughput rendah: sekitar 90 byte naik dan 400 byte turun per round trip.
  Ini sifat DNS tunnel, bukan bug.
- Client harus mengirim query langsung ke server (bukan lewat resolver lain),
  dan port 53 harus terbuka. Ukuran jawaban di atas 512 byte butuh jalur UDP
  yang bersih.
- Enkripsi di sini adalah obfuscation + integritas, bukan pengganti TLS.
  Password lemah berarti tunnel mudah dikenali dan dibuka.
- Hanya TCP yang diteruskan. IPv6 dan UDP selain DNS belum ditangani.
- Server menerima semua sesi yang password-nya benar; tidak ada pembatasan user.
  Dengan `-allow-targets`, server itu menjadi forwarder TCP terbuka bagi siapa
  pun yang tahu password.

## Tes / Tests

```
go vet ./...
go test ./...
```

`TestEndToEnd` menjalankan server DNS di `127.0.0.1:0`, echo TCP lokal, lalu
menguji kirim/terima 1 KB dan penutupan sesi lewat tunnel.
`TestSSHLoginPassword` dan `TestSSHLoginPrivateKey` login ke SSH server lokal
lewat tunnel, lalu menguji satu koneksi TCP yang diteruskan.
