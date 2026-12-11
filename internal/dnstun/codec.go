package dnstun

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

var (
	b32enc = base32.StdEncoding.WithPadding(base32.NoPadding)
	b64enc = base64.RawURLEncoding
)

const (
	maxLabel = 63
	typeTXT  = 16
	classIN  = 1

	// MaxUpPayload is the most tunnel data one DNS query can carry.
	MaxUpPayload = 90
	// MaxDownPayload is the most tunnel data one DNS answer can carry.
	MaxDownPayload = 400
)

var errShort = errors.New("dnstun: short dns message")

// encodeQName builds the query name: <base32 data>.<session id>.<zone>.
func encodeQName(packet []byte, sid [8]byte, zone string) (string, error) {
	enc := b32enc.EncodeToString(packet)
	var labels []string
	for len(enc) > maxLabel {
		labels = append(labels, enc[:maxLabel])
		enc = enc[maxLabel:]
	}
	if enc != "" {
		labels = append(labels, enc)
	}
	labels = append(labels, hex.EncodeToString(sid[:]))
	qname := strings.Join(labels, ".") + "." + strings.TrimSuffix(strings.ToLower(zone), ".")
	if len(qname) > 253 {
		return "", errors.New("dnstun: query name too long, use a shorter zone")
	}
	return qname, nil
}

// decodeQName splits a query name into the tunnel packet and the session id.
func decodeQName(qname, zone string) ([]byte, [8]byte, error) {
	var sid [8]byte
	q := strings.TrimSuffix(strings.ToLower(qname), ".")
	zlabels := strings.Split(strings.TrimSuffix(strings.ToLower(zone), "."), ".")
	labels := strings.Split(q, ".")
	if len(labels) <= len(zlabels) {
		return nil, sid, errors.New("dnstun: name outside zone")
	}
	labels = labels[:len(labels)-len(zlabels)]
	sidLabel := labels[len(labels)-1]
	labels = labels[:len(labels)-1]
	raw, err := hex.DecodeString(sidLabel)
	if err != nil || len(raw) != 8 {
		return nil, sid, errors.New("dnstun: bad session id")
	}
	copy(sid[:], raw)
	enc := strings.ToUpper(strings.Join(labels, ""))
	data, err := b32enc.DecodeString(enc)
	if err != nil {
		return nil, sid, fmt.Errorf("dnstun: bad payload: %w", err)
	}
	return data, sid, nil
}

func appendLabels(buf []byte, qname string) ([]byte, error) {
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		if len(label) == 0 || len(label) > maxLabel {
			return nil, errors.New("dnstun: bad label")
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	return buf, nil
}

// buildQuery builds a recursive TXT query.
func buildQuery(id uint16, qname string) ([]byte, error) {
	buf := make([]byte, 12, 256)
	binary.BigEndian.PutUint16(buf[0:2], id)
	buf[2] = 0x01 // recursion desired
	binary.BigEndian.PutUint16(buf[4:6], 1)
	var err error
	if buf, err = appendLabels(buf, qname); err != nil {
		return nil, err
	}
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, typeTXT)
	buf = binary.BigEndian.AppendUint16(buf, classIN)
	return buf, nil
}

// buildResponse builds a TXT answer that carries the given tunnel bytes.
func buildResponse(id uint16, qname string, data []byte) ([]byte, error) {
	enc := b64enc.EncodeToString(data)
	var strs [][]byte
	for len(enc) > 0 {
		n := len(enc)
		if n > 255 {
			n = 255
		}
		strs = append(strs, []byte(enc[:n]))
		enc = enc[n:]
	}
	rdlen := 0
	for _, s := range strs {
		rdlen += 1 + len(s)
	}
	buf := make([]byte, 12, 12+len(qname)+32+rdlen)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x8180) // response, recursion available
	binary.BigEndian.PutUint16(buf[4:6], 1)
	binary.BigEndian.PutUint16(buf[6:8], 1)
	var err error
	if buf, err = appendLabels(buf, qname); err != nil {
		return nil, err
	}
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, typeTXT)
	buf = binary.BigEndian.AppendUint16(buf, classIN)
	buf = append(buf, 0xC0, 0x0C) // pointer to the question name
	buf = binary.BigEndian.AppendUint16(buf, typeTXT)
	buf = binary.BigEndian.AppendUint16(buf, classIN)
	buf = binary.BigEndian.AppendUint32(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, uint16(rdlen))
	for _, s := range strs {
		buf = append(buf, byte(len(s)))
		buf = append(buf, s...)
	}
	return buf, nil
}

// parseQuestion returns the transaction id and the query name.
func parseQuestion(msg []byte) (uint16, string, error) {
	if len(msg) < 12 {
		return 0, "", errShort
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	name, _, err := readName(msg, 12)
	if err != nil {
		return 0, "", err
	}
	return id, name, nil
}

// parseResponse returns the TXT strings of the first answer.
func parseResponse(msg []byte, id uint16) ([]string, error) {
	if len(msg) < 12 {
		return nil, errShort
	}
	if binary.BigEndian.Uint16(msg[0:2]) != id {
		return nil, errors.New("dnstun: transaction id mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if rcode := flags & 0x000F; rcode != 0 {
		return nil, fmt.Errorf("dnstun: dns error code %d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		if off, err = skipName(msg, off); err != nil {
			return nil, err
		}
		off += 4
	}
	if off > len(msg) {
		return nil, errShort
	}
	var out []string
	for i := 0; i < an; i++ {
		var err error
		if off, err = skipName(msg, off); err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, errShort
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, errShort
		}
		if typ == typeTXT && rdlen > 0 {
			strs, err := readTXT(msg[off : off+rdlen])
			if err != nil {
				return nil, err
			}
			out = append(out, strs...)
		}
		off += rdlen
	}
	return out, nil
}

func readTXT(rdata []byte) ([]string, error) {
	var out []string
	for i := 0; i < len(rdata); {
		n := int(rdata[i])
		if i+1+n > len(rdata) {
			return nil, errShort
		}
		out = append(out, string(rdata[i+1:i+1+n]))
		i += 1 + n
	}
	return out, nil
}

func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errShort
		}
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			return off + 2, nil
		case l > maxLabel:
			return 0, errors.New("dnstun: bad label length")
		}
		off += 1 + l
	}
}

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	for {
		if off >= len(msg) {
			return "", 0, errShort
		}
		l := int(msg[off])
		switch {
		case l == 0:
			off++
			if end < 0 {
				end = off
			}
			return strings.Join(labels, "."), end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errShort
			}
			p := binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF
			if end < 0 {
				end = off + 2
			}
			off = int(p)
		case l > maxLabel:
			return "", 0, errors.New("dnstun: bad label length")
		default:
			if off+1+l > len(msg) {
				return "", 0, errShort
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
}
