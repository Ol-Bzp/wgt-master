// faketv імітує телевізор: публічне API на 8001 і порт розробника 26101.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

var (
	reply  *string
	have   *bool
	ours   *bool
	power  *string
	dest   string
	tvDUID string
)

func main() {
	ip := flag.String("ip", "", "")
	model := flag.String("model", "TV-2018", "")
	name := flag.String("name", "[TV] Room &amp; 1", "")
	plat := flag.String("platform", "18_KANTM2_UHD", "")
	dev := flag.String("dev", "1", "")
	devip := flag.String("devip", "", "")
	tizen := flag.String("tizen", "4.0", "")
	port := flag.Bool("port", true, "")
	flaky := flag.Bool("flaky", false, "drop the first connections")
	reply = flag.String("reply", "ok", "ok or the failure text")
	have = flag.Bool("have", false, "app already installed")
	strict := flag.Bool("strict", false, "drop links opened right after another closed")
	ours = flag.Bool("ours", false, "accept only packages signed by WGT Master")
	power = flag.String("power", "on", "")
	duid := flag.String("duid", "FAKEDUID00001", "")
	refuse := flag.Bool("refuse", false, "accept and drop every connection")
	flag.Parse()
	tvDUID = *duid
	go http.ListenAndServe(*ip+":8001", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"device":{"type":"Samsung SmartTV","name":%q,"modelName":%q,"model":%q,"developerMode":%q,"developerIP":%q,"OS":"Tizen","PowerState":%q},"version":"2.0.25"}`, *name, *model, *plat, *dev, *devip, *power)
	}))
	if !*port {
		select {}
	}
	l, err := net.Listen("tcp", *ip+":26101")
	if err != nil {
		panic(err)
	}
	n := 0
	for {
		c, _ := l.Accept()
		n++
		if *refuse || *flaky && n%3 != 0 {
			c.Close()
			continue
		}
		go func() {
			if *strict && time.Since(time.Unix(0, lastClose.Load())) < 700*time.Millisecond {
				h := make([]byte, 31)
				io.ReadFull(c, h)
				send(c, "CNXN", 0x01000000, 262144, []byte("device::TV::0\x00"))
				time.Sleep(30 * time.Millisecond)
				c.Close()
				return
			}
			serve(c, *tizen)
			lastClose.Store(time.Now().UnixNano())
		}()
	}
}

func send(c net.Conn, cmd string, a, b uint32, d []byte) {
	h := make([]byte, 24)
	copy(h, cmd)
	var s uint32
	for _, x := range d {
		s += uint32(x)
	}
	binary.LittleEndian.PutUint32(h[4:], a)
	binary.LittleEndian.PutUint32(h[8:], b)
	binary.LittleEndian.PutUint32(h[12:], uint32(len(d)))
	binary.LittleEndian.PutUint32(h[16:], s)
	binary.LittleEndian.PutUint32(h[20:], binary.LittleEndian.Uint32(h)^0xffffffff)
	c.Write(append(h, d...))
}

func serve(c net.Conn, tizen string) {
	defer c.Close()
	for {
		h := make([]byte, 24)
		if _, err := io.ReadFull(c, h); err != nil {
			return
		}
		d := make([]byte, binary.LittleEndian.Uint32(h[12:]))
		io.ReadFull(c, d)
		id := binary.LittleEndian.Uint32(h[4:])
		switch string(h[:4]) {
		case "CNXN":
			send(c, "CNXN", 0x01000000, 262144, []byte("device::TV::0\x00"))
		case "OPEN":
			svc := strings.TrimRight(string(d), "\x00")
			var out []byte
			switch svc {
			case "capability:":
				t := "secure_protocol:enabled\nintershell_support:disabled\ncpu_arch:armv7\nprofile_name:tv\nvendor_name:Samsung\nplatform_version:" + tizen + "\nproduct_version:4.0\nsdk_toolpath:/home/owner/share/tmp/sdk_tools\n"
				out = append(binary.LittleEndian.AppendUint16(nil, uint16(len(t))), t...)
			case "sync:":
				if !receive(c, id) {
					return
				}
				continue
			case "shell:0 vd_applist":
				t := "---app_id   =111299001912----\n---app_title  =YouTube----\n---app_tizen_id =9Ur5IzDKqV.TizenYouTube----\n"
				if *have {
					t += "---app_tizen_id =WgtMTest01.Test----\n"
				}
				out = []byte(t)
			case "shell:0 vd_appuninstall WgtMTest01":
				*have = false
				*reply = "ok"
				out = []byte("uninstall completed\n")
			case "shell:0 was_execute WgtMTest01.Test":
				out = []byte("app_id[WgtMTest01.Test] launch start\napp_id[WgtMTest01.Test] launched\n")
			case "shell:0 vd_appinstall WgtMTest01 /home/owner/share/tmp/sdk_tools/wgtmaster.wgt":
				fmt.Printf("install, got %d bytes, sha %s\n", len(got), sum())
				send(c, "OKAY", 7, id, nil)
				for _, l := range []string{"app_id[WgtMTest01] install start\n", "app_id[WgtMTest01] installing[8]\n", "app_id[WgtMTest01] installing[60]\n"} {
					send(c, "WRTE", 7, id, []byte(l))
					time.Sleep(700 * time.Millisecond)
				}
				if *reply == "ok" && (!*ours || signedByUs()) {
					*have = true
					send(c, "WRTE", 7, id, []byte("app_id[WgtMTest01] installing[100]\napp_id[WgtMTest01] install completed\ncmd_ret:0"))
				} else {
					send(c, "WRTE", 7, id, []byte("app_id[WgtMTest01] install "+map[bool]string{true: "failed[118012]", false: *reply}[*ours]+"\ncmd_ret:0\n"))
				}
				send(c, "CLSE", 7, id, nil)
				continue
			case "shell:0 getduid":
				out = []byte(tvDUID + "\r\n")
			default:
				send(c, "CLSE", 0, id, nil)
				continue
			}
			send(c, "OKAY", 7, id, nil)
			send(c, "WRTE", 7, id, out[:9]) // split to test reassembly
			send(c, "WRTE", 7, id, out[9:])
			send(c, "CLSE", 7, id, nil)
		}
	}
}

var (
	got       []byte
	lastClose atomic.Int64
)

func sum() string { return fmt.Sprintf("%x", sha256.Sum256(got))[:16] }

// receive plays the TV's side of "sdb push".
func receive(c net.Conn, id uint32) bool {
	send(c, "OKAY", 7, id, nil)
	var in []byte
	got = nil
	for {
		h := make([]byte, 24)
		if _, err := io.ReadFull(c, h); err != nil {
			return false
		}
		d := make([]byte, binary.LittleEndian.Uint32(h[12:]))
		io.ReadFull(c, d)
		if len(d) > 4096 {
			return false // real sets just hang up
		}
		if string(h[:4]) != "WRTE" {
			continue
		}
		send(c, "OKAY", 7, id, nil)
		in = append(in, d...)
		for len(in) >= 8 {
			n := int(binary.LittleEndian.Uint32(in[4:]))
			switch string(in[:4]) {
			case "SEND", "DATA":
				if len(in) < 8+n {
					goto more
				}
				if string(in[:4]) == "DATA" {
					got = append(got, in[8:8+n]...)
				} else {
					dest = strings.Split(string(in[8:8+n]), ",")[0]
					fmt.Println("push to", dest)
				}
				in = in[8+n:]
			case "DONE":
				in = in[8:]
				os.WriteFile("/tmp/push-"+path.Base(dest), got, 0o644)
				send(c, "WRTE", 7, id, []byte("OKAY\x00\x00\x00\x00"))
			case "QUIT":
				send(c, "CLSE", 7, id, nil)
				return true
			}
		}
	more:
	}
}

func signedByUs() bool {
	z, err := zip.NewReader(bytes.NewReader(got), int64(len(got)))
	if err != nil {
		return false
	}
	f, err := z.Open("author-signature.xml")
	if err != nil {
		return false
	}
	b, _ := io.ReadAll(f)
	g := regexp.MustCompile(`(?s)<X509Certificate>(.*?)</`).FindSubmatch(b)
	der, _ := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(g[1])), ""))
	c, err := x509.ParseCertificate(der)
	return err == nil && c.Subject.CommonName == "WGT Master"
}
