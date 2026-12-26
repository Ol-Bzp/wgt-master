package tv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	APIPort = "8001"  // public info, answers without any setup
	SDBPort = "26101" // developer port, answers only the configured host
)

// States, in the order a user meets them.
const (
	StateDevOff   = "dev_off"  // Developer Mode is off
	StateWrongIP  = "wrong_ip" // Developer Mode names another computer
	StateReversed = "reversed" // the right IP, octets back to front
	StateLoopback = "loopback" // Host PC IP is 127.0.0.1 (TizenBrew, TV-Store)
	StateRestart  = "restart"  // settings fine, port closed: TV needs a restart
	StateReady    = "ready"    // port open and the IP matches
	StateUnknown  = "unknown"  // the TV does not report Developer Mode
)

type TV struct {
	IP       string `json:"ip"`
	Name     string `json:"name"`
	Model    string `json:"model"`
	Platform string `json:"platform"` // e.g. 18_KANTM2_UHD
	Year     int    `json:"year"`     // from Platform; 0 when unknown
	Guess    string `json:"guess"`    // Tizen the year shipped with; only a hint
	DevMode  string `json:"devMode"`  // on, off, unknown
	DevIP    string `json:"devIp"`
	MyIP     string `json:"myIp"` // this computer as that TV sees it
	PortOpen bool   `json:"portOpen"`
	State    string `json:"state"`
	Standby  bool   `json:"standby"` // only newer sets tell
}

var shippedTizen = map[int]string{2015: "2.3", 2016: "2.4", 2017: "3.0", 2018: "4.0", 2019: "5.0", 2020: "5.5",
	2021: "6.0", 2022: "6.5", 2023: "7.0", 2024: "8.0", 2025: "9.0", 2026: "10.0"}

var yearRe = regexp.MustCompile(`^(\d\d)_`)

func yearOf(platform string) int {
	if g := yearRe.FindStringSubmatch(platform); g != nil {
		if y, _ := strconv.Atoi(g[1]); y >= 10 && y <= 40 {
			return 2000 + y
		}
	}
	return 0
}

var httpc = &http.Client{
	Timeout:       3 * time.Second,
	Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// ParseIP accepts only addresses of a home network.
func ParseIP(s string) (string, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return "", errors.New("Це не схоже на IP-адресу. Приклад: 192.168.1.50")
	}
	if !a.IsPrivate() && !a.IsLinkLocalUnicast() {
		return "", errors.New("Це не адреса домашньої мережі")
	}
	return a.String(), nil
}

func localIPToward(ip string) string {
	c, err := net.Dial("udp4", net.JoinHostPort(ip, "9")) // sends nothing, only picks the route
	if err != nil {
		return ""
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}

func ownsIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.IsLoopback() {
		return false
	}
	addrs, _ := net.InterfaceAddrs()
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok && n.IP.String() == ip {
			return true
		}
	}
	return false
}

// dialFrom connects from a chosen address of this computer, because the TV
// accepts only the address it was given.
func dialFrom(local, addr string, wait time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: wait}
	if ip := net.ParseIP(local); ip != nil {
		d.LocalAddr = &net.TCPAddr{IP: ip}
	}
	return d.Dial("tcp", addr)
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(fmt.Sprint(v)))
}

var ErrNoTV = errors.New("За цією адресою телевізор Samsung не відповідає")

// Read asks one address for the public info and works out what is missing.
func Read(ctx context.Context, ip string) (*TV, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+net.JoinHostPort(ip, APIPort)+"/api/v2/", nil)
	res, err := httpc.Do(req)
	if err != nil {
		return nil, ErrNoTV
	}
	defer res.Body.Close()
	var body struct {
		Device map[string]any `json:"device"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<18)).Decode(&body) != nil || body.Device == nil {
		return nil, ErrNoTV
	}
	d := body.Device
	t := &TV{IP: ip, Name: str(d["name"]), Model: str(d["modelName"]), Platform: str(d["model"]),
		DevIP: str(d["developerIP"]), MyIP: localIPToward(ip), DevMode: "unknown"}
	if t.Model == "" && !strings.Contains(str(d["type"]), "Samsung") {
		return nil, ErrNoTV
	}
	switch str(d["developerMode"]) {
	case "1", "true":
		t.DevMode = "on"
	case "0", "false":
		t.DevMode = "off"
	}
	if ownsIP(t.DevIP) { // PC with cable and Wi-Fi: the TV may know its other address
		t.MyIP = t.DevIP
	}
	t.Standby = strings.EqualFold(str(d["PowerState"]), "standby")
	t.Year = yearOf(t.Platform)
	t.Guess = shippedTizen[t.Year]
	if t.DevMode != "off" {
		if c, err := dialFrom(t.MyIP, net.JoinHostPort(ip, SDBPort), 1500*time.Millisecond); err == nil {
			c.Close()
			t.PortOpen = true
		}
	}
	t.State = diagnose(t)
	// Some sets keep reporting an old Host PC IP, so the port has the last word.
	if t.PortOpen && t.State != StateReady && accepts(t.MyIP, ip) {
		t.State = StateReady
	}
	return t, nil
}

func reversed(ip string) string {
	p := strings.Split(ip, ".")
	for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
		p[i], p[j] = p[j], p[i]
	}
	return strings.Join(p, ".")
}

func diagnose(t *TV) string {
	ipKnown := t.DevIP != "" && t.DevIP != "0.0.0.0" && t.MyIP != ""
	switch {
	case t.DevMode == "off":
		return StateDevOff
	case t.DevIP == "127.0.0.1":
		return StateLoopback
	case ipKnown && t.DevIP != t.MyIP && t.DevIP == reversed(t.MyIP):
		return StateReversed
	case ipKnown && t.DevIP != t.MyIP:
		return StateWrongIP
	case t.PortOpen:
		return StateReady
	case t.DevMode == "on":
		return StateRestart
	}
	return StateUnknown
}

// hosts lists the neighbours on every home-network adapter, at most the /24
// around each of this computer's addresses.
func hosts() []string {
	seen := map[string]bool{}
	var out []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP.To4())
			if !ok || !ip.IsPrivate() {
				continue
			}
			bits, _ := n.Mask.Size()
			p, _ := ip.Prefix(max(bits, 24))
			for h := p.Masked().Addr(); h.IsValid() && p.Contains(h); h = h.Next() {
				if s := h.String(); !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
		}
	}
	return out
}

// Scan returns every Samsung TV that answers.
func Scan(ctx context.Context) []*TV {
	jobs := make(chan string)
	out := []*TV{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 96 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := net.Dialer{Timeout: 1200 * time.Millisecond}
			for ip := range jobs {
				c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, APIPort))
				if err != nil {
					continue
				}
				c.Close()
				if t, err := Read(ctx, ip); err == nil {
					mu.Lock()
					out = append(out, t)
					mu.Unlock()
				}
			}
		}()
	}
loop:
	for _, h := range hosts() {
		select {
		case jobs <- h:
		case <-ctx.Done():
			break loop
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		a, _ := netip.ParseAddr(out[i].IP)
		b, _ := netip.ParseAddr(out[j].IP)
		return a.Less(b)
	})
	return out
}

// Method is how a package will have to be installed on a given Tizen.
type Method struct {
	PushProfile bool `json:"pushProfile"` // up to 4.0: device profile goes to the TV first
	SamsungCert bool `json:"samsungCert"` // from 7.0 nothing else is accepted
	Supported   bool `json:"supported"`
}

func MethodFor(version string) Method {
	p := strings.SplitN(version+".0", ".", 3)
	major, err := strconv.Atoi(p[0])
	if err != nil {
		return Method{}
	}
	minor, _ := strconv.Atoi(p[1])
	v := major*100 + minor
	return Method{PushProfile: v <= 400, SamsungCert: v >= 700, Supported: v >= 203}
}
