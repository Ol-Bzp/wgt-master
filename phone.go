package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"wgtmaster/qr"
)

// phone lets one phone on the home network drive the program. It is closed
// until the user asks for it, has a secret of its own and ends with the program.
type phone struct {
	mu     sync.Mutex
	srv    *http.Server
	url    string
	ip     string
	seen   time.Time
	first  bool
	handle func(host, token string) http.Handler
}

// A fixed port keeps the answer that the user gave to the Windows firewall.
const phonePort = "47940"

// addresses lists this computer's home-network addresses, the likeliest first.
func addresses() []string {
	first := ""
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil { // sends nothing, picks the main route
		first = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	var out []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP.To4()); ok && ip.IsPrivate() {
					out = append(out, ip.String())
				}
			}
		}
	}
	if i := slices.Index(out, first); i > 0 {
		out = append([]string{first}, slices.Delete(out, i, i+1)...)
	}
	return out
}

func (p *phone) start(ip string) error {
	all := addresses()
	if len(all) == 0 {
		return errors.New("Комп’ютер не підключений до домашньої мережі.")
	}
	if !slices.Contains(all, ip) {
		ip = all[0]
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srv != nil && p.ip == ip {
		return nil
	}
	p.close()
	l, err := net.Listen("tcp4", net.JoinHostPort(ip, phonePort))
	if err != nil {
		if l, err = net.Listen("tcp4", net.JoinHostPort(ip, "0")); err != nil {
			return errors.New("Не вдалося відкрити доступ для телефона: " + err.Error())
		}
	}
	b := make([]byte, 16)
	rand.Read(b)
	token := base64.RawURLEncoding.EncodeToString(b)
	host := l.Addr().String()
	p.url, p.ip, p.seen, p.first = "http://"+host+"/?t="+token, ip, time.Time{}, false
	p.srv = &http.Server{Handler: p.watch(p.handle(host, token)), ReadHeaderTimeout: 10 * time.Second}
	go p.srv.Serve(l)
	return nil
}

func (p *phone) close() {
	if p.srv != nil {
		p.srv.Close()
		p.srv = nil
	}
}

func (p *phone) stop() { p.mu.Lock(); p.close(); p.mu.Unlock() }

type status struct {
	http.ResponseWriter
	code int
}

func (s *status) WriteHeader(c int)           { s.code = c; s.ResponseWriter.WriteHeader(c) }
func (s *status) Unwrap() http.ResponseWriter { return s.ResponseWriter }
func (s *status) Flush()                      { http.NewResponseController(s.ResponseWriter).Flush() }

// watch notes when an admitted phone was last heard of.
func (p *phone) watch(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := &status{w, 200}
		note := func() {
			if s.code != http.StatusForbidden {
				p.mu.Lock()
				p.seen, p.first = time.Now(), true
				p.mu.Unlock()
			}
		}
		if r.URL.Path == "/api/alive" { // stays open for as long as the page is shown
			stop := make(chan bool)
			go func() {
				for {
					select {
					case <-stop:
						return
					case <-time.After(2 * time.Second):
						note()
					}
				}
			}()
			defer close(stop)
		}
		h.ServeHTTP(s, r)
		note()
	})
}

func (p *phone) view() (any, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srv == nil {
		return map[string]any{"on": false}, nil
	}
	pic, err := qr.SVG(p.url)
	if err != nil {
		return nil, err
	}
	// Chrome on Android claims this address, so it opens there whatever the default browser is.
	chrome, err := qr.SVG("googlechrome://navigate?url=" + p.url)
	return map[string]any{"on": true, "url": p.url, "ip": p.ip, "all": addresses(), "qr": pic, "qrChrome": chrome,
		"joined": p.first, "online": p.first && time.Since(p.seen) < 6*time.Second}, err
}
