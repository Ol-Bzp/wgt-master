// Package tv finds Samsung TVs on the local network and reads what they are.
package tv

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
)

// SDB is Samsung's variant of the ADB wire protocol: 24-byte little-endian
// headers (command, arg0, arg1, length, checksum, magic) followed by a payload.
const (
	cmdCNXN = 0x4e584e43
	cmdAUTH = 0x48545541
	cmdOPEN = 0x4e45504f
	cmdOKAY = 0x59414b4f
	cmdCLSE = 0x45534c43
	cmdWRTE = 0x45545257

	sdbVersion = 0x01000000
	sdbMaxData = 4096
	maxPayload = 1 << 20 // refuse absurd lengths from a broken peer
	maxReply   = 1 << 20
)

var ErrAuth = errors.New("ТВ просить підтвердження ключа, цей спосіб ще не підтримується")

type sdbConn struct {
	c         net.Conn
	nextID    uint32
	max       int // largest block the TV takes
	announced uint32
}

type packet struct {
	cmd, arg0, arg1 uint32
	data            []byte
}

func checksum(b []byte) (s uint32) {
	for _, x := range b {
		s += uint32(x)
	}
	return
}

func writePacket(w io.Writer, p packet) error {
	buf := make([]byte, 24+len(p.data))
	for i, v := range []uint32{p.cmd, p.arg0, p.arg1, uint32(len(p.data)), checksum(p.data), p.cmd ^ 0xffffffff} {
		binary.LittleEndian.PutUint32(buf[i*4:], v)
	}
	copy(buf[24:], p.data)
	_, err := w.Write(buf)
	return err
}

func readPacket(r io.Reader) (packet, error) {
	var h [24]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return packet{}, err
	}
	u := func(i int) uint32 { return binary.LittleEndian.Uint32(h[i*4:]) }
	if u(5) != u(0)^0xffffffff {
		return packet{}, errors.New("неправильна відповідь на порту SDB")
	}
	n := u(3)
	if n > maxPayload {
		return packet{}, fmt.Errorf("завеликий пакет: %d", n)
	}
	p := packet{cmd: u(0), arg0: u(1), arg1: u(2), data: make([]byte, n)}
	_, err := io.ReadFull(r, p.data)
	return p, err
}

func dialSDB(local, addr string, wait time.Duration) (*sdbConn, error) {
	c, err := dialFrom(local, addr, wait)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(2 * wait))
	fail := func(e error) (*sdbConn, error) { c.Close(); return nil, e }
	if err := writePacket(c, packet{cmdCNXN, sdbVersion, sdbMaxData, []byte("host::\x00")}); err != nil {
		return fail(err)
	}
	for {
		p, err := readPacket(c)
		if err != nil {
			return fail(err)
		}
		switch p.cmd {
		case cmdCNXN:
			// Some sets announce more than they really take and drop the link on a
			// bigger packet, so never go over the protocol's original limit.
			size := int(p.arg1)
			if size < 256 || size > sdbMaxData {
				size = sdbMaxData
			}
			return &sdbConn{c: c, max: size, announced: p.arg1}, nil
		case cmdAUTH:
			return fail(ErrAuth)
		}
	}
}

// run opens one service, collects its output until the TV closes it.
func (s *sdbConn) run(service string) (string, error) {
	s.nextID++
	id := s.nextID
	s.c.SetDeadline(time.Now().Add(8 * time.Second))
	if err := writePacket(s.c, packet{cmdOPEN, id, 0, []byte(service + "\x00")}); err != nil {
		return "", err
	}
	var out []byte
	opened := false
	for {
		p, err := readPacket(s.c)
		if err != nil {
			return string(out), err
		}
		if p.arg1 != id { // leftovers of an earlier stream
			continue
		}
		switch p.cmd {
		case cmdOKAY:
			opened = true
		case cmdWRTE:
			out = append(out, p.data...)
			if len(out) > maxReply {
				return "", errors.New("завелика відповідь")
			}
			if err := writePacket(s.c, packet{cmdOKAY, id, p.arg0, nil}); err != nil {
				return string(out), err
			}
		case cmdCLSE:
			writePacket(s.c, packet{cmdCLSE, id, p.arg0, nil})
			if !opened {
				return "", fmt.Errorf("ТВ відхилив команду %q", service)
			}
			return string(out), nil
		}
	}
}

// accepts tells whether the TV really talks to this computer. A refused host is
// dropped before the greeting, so an answered greeting is proof.
func accepts(local, ip string) bool {
	for range 2 { // old sets may drop the first connection
		if c, err := dialSDB(local, net.JoinHostPort(ip, SDBPort), 1500*time.Millisecond); err == nil {
			c.c.Close()
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

var (
	capLine = regexp.MustCompile(`([a-z][a-z0-9_]*):([^\r\n\x00]*)`)
	duidRe  = regexp.MustCompile(`^[A-Za-z0-9]{10,64}$`)
)

// parseCapability reads "key:value" lines. The reply starts with a short binary
// length prefix; matching the keys makes the parser independent of its form.
func parseCapability(s string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if g := capLine.FindStringSubmatch(line); g != nil {
			m[g[1]] = strings.TrimSpace(g[2])
		}
	}
	return m
}

func parseDUID(s string) string {
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); duidRe.MatchString(l) {
			return l
		}
	}
	return ""
}

// Details is what only the debug port can tell.
type Details struct {
	Tizen      string            `json:"tizen"`
	DUID       string            `json:"duid"`
	Capability map[string]string `json:"capability"`
}

// ReadDetails asks for the Tizen version and DUID. Old sets often drop the
// first connection, so each part is retried on a fresh socket.
func ReadDetails(ctx context.Context, ip string) (Details, error) {
	var d Details
	t, err := Read(ctx, ip)
	if err != nil {
		return d, err
	}
	var last error
	for try := 0; try < 3 && (d.Tizen == "" || d.DUID == ""); try++ {
		if try > 0 {
			time.Sleep(time.Duration(try) * 500 * time.Millisecond)
		}
		c, err := dialSDB(t.MyIP, net.JoinHostPort(ip, SDBPort), 3*time.Second)
		if err != nil {
			if last = err; errors.Is(err, ErrAuth) {
				break
			}
			continue
		}
		if d.Tizen == "" {
			s, err := c.run("capability:")
			if err != nil {
				last = err
			}
			if m := parseCapability(s); len(m) > 0 {
				d.Capability, d.Tizen = m, m["platform_version"]
			}
		}
		if d.DUID == "" {
			s, err := c.run("shell:0 getduid")
			if err != nil {
				last = err
			}
			d.DUID = parseDUID(s)
		}
		c.c.Close()
	}
	if d.Tizen != "" || d.DUID != "" {
		return d, nil // partial data is still useful; the UI shows what is missing
	}
	if last == nil {
		last = errors.New("ТВ не повідомив версію Tizen і DUID")
	}
	return d, last
}
