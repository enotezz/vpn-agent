package front

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// socksConn serves one connection of the socks inbound: a SOCKS5 CONNECT,
// carried the way an http one is. The other versions and commands go to
// xray's own socks inbound, which speaks them all: UDP associations, whose
// datagrams then pass the front by on their own.
func (s *Server) socksConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	conn.SetDeadline(time.Now().Add(s.clock.client))
	var ver [1]byte
	if _, err := io.ReadFull(br, ver[:]); err != nil {
		return
	}
	if ver[0] != 5 {
		conn.SetDeadline(time.Time{}) // a handed-over session is not a head to wait for
		s.handoff(conn, br, nil, ver[:])
		return
	}
	var count [1]byte
	if _, err := io.ReadFull(br, count[:]); err != nil {
		return
	}
	methods := make([]byte, int(count[0]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	greeting := append([]byte{5, count[0]}, methods...) // as the client wrote it
	if _, err := conn.Write([]byte{5, 0}); err != nil { // no authentication, the only method there is
		return
	}
	var hdr [4]byte // version, command, reserved, address type
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	host, port, raw, err := socksAddr(br, hdr[3])
	if err != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	if hdr[1] != 1 { // BIND or UDP ASSOCIATE
		s.handoff(conn, br, greeting, append(hdr[:], raw...))
		return
	}
	s.tunnel(conn, br, hostName(host), port, replySocks, failSocks, nil, true, 0)
}

// socksAddr reads a SOCKS5 address and port after the address type, and
// returns them with the bytes they took.
func socksAddr(br *bufio.Reader, atyp byte) (host string, port int, raw []byte, err error) {
	var a []byte
	switch atyp {
	case 1:
		a = make([]byte, 4)
	case 4:
		a = make([]byte, 16)
	case 3:
		var n [1]byte
		if _, err = io.ReadFull(br, n[:]); err != nil {
			return "", 0, nil, err
		}
		a = make([]byte, int(n[0]))
		raw = []byte{n[0]}
	default:
		return "", 0, nil, errBadAddressType
	}
	if _, err = io.ReadFull(br, a); err != nil {
		return "", 0, nil, err
	}
	raw = append(raw, a...)
	if atyp == 3 {
		host = string(a)
	} else {
		host = net.IP(a).String()
	}
	var p [2]byte
	if _, err = io.ReadFull(br, p[:]); err != nil {
		return "", 0, nil, err
	}
	return host, int(binary.BigEndian.Uint16(p[:])), append(raw, p[:]...), nil
}

var errBadAddressType = errors.New("bad socks address type")

var (
	socksReplyOK   = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	socksReplyFail = []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}
)

func replySocks(w io.Writer) error {
	_, err := w.Write(socksReplyOK)
	return err
}

func failSocks(w io.Writer) {
	w.Write(socksReplyFail)
}
