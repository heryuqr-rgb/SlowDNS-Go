package dnstun

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Frame types carried by the DNS tunnel.
const (
	TypeSyn    byte = 1
	TypeSynAck byte = 2
	TypeData   byte = 3
	TypePing   byte = 4
	TypeFin    byte = 5
	TypeError  byte = 6
)

const (
	frameHeaderLen = 11
	macLen         = 8
	nonceLen       = 4

	dirQuery    byte = 0
	dirResponse byte = 1
)

var (
	errFrameShort = errors.New("dnstun: frame too short")
	errBadMAC     = errors.New("dnstun: bad packet authenticator")
)

// frame is one packet of the tunnel protocol.
//
// Wire format: type(1) seq(4) ack(4) length(2) payload(n).
type frame struct {
	Type    byte
	Seq     uint32
	Ack     uint32
	Payload []byte
}

func (f frame) encode() []byte {
	b := make([]byte, frameHeaderLen+len(f.Payload))
	b[0] = f.Type
	binary.BigEndian.PutUint32(b[1:5], f.Seq)
	binary.BigEndian.PutUint32(b[5:9], f.Ack)
	binary.BigEndian.PutUint16(b[9:11], uint16(len(f.Payload)))
	copy(b[frameHeaderLen:], f.Payload)
	return b
}

func decodeFrame(b []byte) (frame, error) {
	if len(b) < frameHeaderLen {
		return frame{}, errFrameShort
	}
	n := int(binary.BigEndian.Uint16(b[9:11]))
	if len(b) < frameHeaderLen+n {
		return frame{}, errFrameShort
	}
	return frame{
		Type:    b[0],
		Seq:     binary.BigEndian.Uint32(b[1:5]),
		Ack:     binary.BigEndian.Uint32(b[5:9]),
		Payload: b[frameHeaderLen : frameHeaderLen+n],
	}, nil
}

// box encrypts and authenticates tunnel packets. The password is turned into
// an AES-256 key; every packet gets its own counter nonce and a truncated
// HMAC-SHA256 tag. This is obfuscation with integrity, not a replacement for
// TLS: DNS traffic must still look like DNS.
type box struct {
	key []byte
}

func newBox(password string) box {
	sum := sha256.Sum256([]byte("slowdns-v1|" + password))
	return box{key: sum[:]}
}

func (b box) tag(iv, data []byte) []byte {
	h := hmac.New(sha256.New, b.key)
	h.Write(iv)
	h.Write(data)
	return h.Sum(nil)[:macLen]
}

func (b box) iv(sid [8]byte, dir byte, nonce uint32) []byte {
	iv := make([]byte, aes.BlockSize)
	copy(iv[0:8], sid[:])
	iv[8] = dir
	binary.BigEndian.PutUint32(iv[9:13], nonce)
	return iv
}

func (b box) seal(sid [8]byte, dir byte, nonce uint32, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return nil, err
	}
	iv := b.iv(sid, dir, nonce)
	out := make([]byte, nonceLen+len(plain)+macLen)
	binary.BigEndian.PutUint32(out[0:4], nonce)
	ct := out[nonceLen : nonceLen+len(plain)]
	cipher.NewCTR(block, iv).XORKeyStream(ct, plain)
	copy(out[nonceLen+len(plain):], b.tag(iv, ct))
	return out, nil
}

func (b box) open(sid [8]byte, dir byte, buf []byte) ([]byte, error) {
	if len(buf) < nonceLen+macLen {
		return nil, errFrameShort
	}
	nonce := binary.BigEndian.Uint32(buf[0:4])
	ct := buf[nonceLen : len(buf)-macLen]
	iv := b.iv(sid, dir, nonce)
	if !hmac.Equal(b.tag(iv, ct), buf[len(buf)-macLen:]) {
		return nil, errBadMAC
	}
	block, err := aes.NewCipher(b.key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(ct))
	cipher.NewCTR(block, iv).XORKeyStream(plain, ct)
	return plain, nil
}
