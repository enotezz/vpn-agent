package front

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vpn-agent/internal/config"
)

// httpConn serves one connection of the http inbound: a CONNECT tunnel, or a
// plain http request in absolute form. Anything else is refused, the way a
// proxy refuses a request it cannot read.
func (s *Server) httpConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReaderSize(conn, config.Get().Front.HeadCap)
	conn.SetDeadline(time.Now().Add(s.clock.client))
	head, err := readHead(br)
	if err != nil {
		if errors.Is(err, errHeadTooLong) || errors.Is(err, bufio.ErrBufferFull) {
			io.WriteString(conn, "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	conn.SetDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		host, port, ok := authority(req.RequestURI)
		if !ok {
			io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
			return
		}
		s.tunnel(conn, br, hostName(host), port, replyHTTP, failHTTP, nil, true, 0)
		return
	}
	if req.URL.Scheme != "http" || req.URL.Host == "" {
		io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	port := 80
	if p := req.URL.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	body := 0 // what the client may still say for this request; past it lies a pipelined one
	if req.ContentLength > 0 {
		body = int(req.ContentLength)
	}
	s.tunnel(conn, br, hostName(req.URL.Hostname()), port, nil, failHTTP, originForm(req, head), replayable(req.Method), body)
}

// authority is the host and port of a CONNECT request line.
func authority(raw string) (host string, port int, ok bool) {
	h, p, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, false
	}
	port, err = strconv.Atoi(p)
	return h, port, err == nil
}

// readHead reads one request head, the empty line included.
func readHead(br *bufio.Reader) ([]byte, error) {
	var head []byte
	headCap := config.Get().Front.HeadCap
	for len(head) < headCap {
		line, err := br.ReadSlice('\n')
		head = append(head, line...)
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return head, nil
		}
	}
	return nil, errHeadTooLong
}

var errHeadTooLong = errors.New("request head too long")

// originForm is a plain http request as its server takes it, and as the one
// request of its connection. The absolute line of the proxy request is
// rewritten to a path; the Host is the authority of the request-target, not
// the client's header (RFC 7230 §5.4), so the front and xray decide by the
// same name; the client's Connection headers are dropped for `Connection:
// close` — the front carries one request per connection, and a client that
// reused the proxy connection for another host would send it to this
// request's origin.
func originForm(req *http.Request, head []byte) []byte {
	var out bytes.Buffer
	out.WriteString(req.Method + " " + req.URL.RequestURI() + " " + req.Proto + "\r\n")
	out.WriteString("Host: " + req.URL.Host + "\r\n")
	rest := bytes.SplitN(head, []byte("\n"), 2)[1]
	for _, line := range bytes.Split(rest, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			continue // the empty line that ends the head, and the tail after it
		}
		if key, _, found := bytes.Cut(line, []byte(":")); found && oneOf(strings.TrimSpace(string(key)), "host", "connection", "proxy-connection") {
			continue
		}
		out.Write(line)
		out.WriteString("\r\n")
	}
	out.WriteString("Connection: close\r\n\r\n")
	return out.Bytes()
}

// oneOf reports whether name is one of the header names, whatever the case.
func oneOf(name string, names ...string) bool {
	for _, n := range names {
		if strings.EqualFold(name, n) {
			return true
		}
	}
	return false
}

// replayable reports whether a request may be sent twice: one that changes
// nothing on the server. A trial that fails replays the request through the
// VPN target, and a POST that reached its server before the line died must
// not be carried there twice.
func replayable(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

func replyHTTP(w io.Writer) error {
	_, err := io.WriteString(w, "HTTP/1.1 200 Connection established\r\n\r\n")
	return err
}

func failHTTP(w io.Writer) {
	io.WriteString(w, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
}
