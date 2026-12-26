// Package wgt reads a Tizen web package and tells whether it fits a TV.
// The Partner rules follow Apps2Samsung 3.2.1 (MIT, Copyright (c) 2025 Patrick Stel).
package wgt

import (
	"archive/zip"
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxManifest = 2 << 20
	maxIcon     = 3 << 20
	maxPage     = 4 << 20
	maxFiles    = 50000
	maxUnpacked = 2 << 30
)

type Signature struct {
	Present     bool      `json:"present"`
	Author      string    `json:"author"`
	SignedSince time.Time `json:"from"`
	Until       time.Time `json:"until"` // the earliest end date of all signers
	Expired     bool      `json:"expired"`
}

type Host struct {
	Name     string `json:"name"`
	Insecure bool   `json:"insecure"`
}

type Info struct {
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	ID        string    `json:"id"`
	Package   string    `json:"package"`
	Size      int64     `json:"size"`
	Files     int       `json:"files"`
	Icon      string    `json:"icon"` // data: URI
	Requires  string    `json:"requires"`
	Profiles  []string  `json:"profiles"`
	Access    []string  `json:"access"` // privileges in plain words
	Partner   []string  `json:"partner"`
	Service   bool      `json:"service"`
	Signature Signature `json:"signature"`
	Remote    []Host    `json:"remote"` // addresses named by the start page
}

func has(files map[string]*zip.File, name string) bool { _, ok := files[name]; return ok }

func read(f *zip.File, limit int64) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("завеликий файл " + f.Name)
	}
	return b, err
}

type manifest struct {
	XMLName xml.Name
	Version string `xml:"version,attr"`
	Names   []struct {
		Lang string `xml:"lang,attr"`
		Text string `xml:",chardata"`
	} `xml:"name"`
	App []struct {
		ID       string `xml:"id,attr"`
		Package  string `xml:"package,attr"`
		Required string `xml:"required_version,attr"`
	} `xml:"application"`
	Icons []struct {
		Src string `xml:"src,attr"`
	} `xml:"icon"`
	Content struct {
		Src string `xml:"src,attr"`
	} `xml:"content"`
	Privileges []struct {
		Name string `xml:"name,attr"`
	} `xml:"privilege"`
	Profiles []struct {
		Name string `xml:"name,attr"`
	} `xml:"profile"`
	Services []struct {
		OnBoot  string `xml:"on-boot,attr"`
		Restart string `xml:"auto-restart,attr"`
	} `xml:"service"`
}

func parseManifest(b []byte) (*manifest, error) {
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	d.Strict = false
	d.Entity = xml.HTMLEntity
	var m manifest
	if err := d.Decode(&m); err != nil || m.XMLName.Local != "widget" {
		return nil, errors.New("Опис програми (config.xml) пошкоджений")
	}
	return &m, nil
}

func Open(file string) (*Info, error) {
	z, err := zip.OpenReader(file)
	if err != nil {
		return nil, errors.New("Це не пакет .wgt або файл завантажився не повністю. Завантажте його ще раз.")
	}
	defer z.Close()
	if len(z.File) > maxFiles {
		return nil, errors.New("У пакеті забагато файлів")
	}
	files := map[string]*zip.File{}
	info := &Info{Profiles: []string{}, Access: []string{}, Partner: []string{}, Remote: []Host{}}
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		files[strings.ReplaceAll(f.Name, "\\", "/")] = f
		info.Files++
	}
	if !has(files, "config.xml") {
		return nil, notWgt(files)
	}
	left := int64(maxUnpacked)
	for _, f := range files { // reading everything verifies each file's checksum
		r, err := f.Open()
		if err == nil {
			var n int64
			n, err = io.Copy(io.Discard, io.LimitReader(r, left+1))
			left -= n
			r.Close()
		}
		if left < 0 {
			return nil, errors.New("Пакет завеликий після розпакування")
		}
		if err != nil {
			return nil, fmt.Errorf("Пакет пошкоджений (файл %s). Завантажте його ще раз.", f.Name)
		}
	}
	b, err := read(files["config.xml"], maxManifest)
	if err != nil {
		return nil, errors.New("Не вдалося прочитати опис програми (config.xml)")
	}
	m, err := parseManifest(b)
	if err != nil {
		return nil, err
	}
	if len(m.App) == 0 || m.App[0].ID == "" {
		return nil, errors.New("В описі немає ідентифікатора Tizen. Це віджет не для Tizen.")
	}
	info.Version, info.ID, info.Package, info.Requires = m.Version, m.App[0].ID, m.App[0].Package, m.App[0].Required
	info.Name = info.ID
	best := 0
	for _, n := range m.Names {
		rank := map[string]int{"uk": 4, "": 3, "en": 2}[strings.ToLower(strings.SplitN(n.Lang, "-", 2)[0])]
		if t := strings.Join(strings.Fields(n.Text), " "); t != "" && rank+1 > best {
			best, info.Name = rank+1, t
		}
	}
	for _, p := range m.Profiles {
		info.Profiles = append(info.Profiles, p.Name)
	}
	info.Service = len(m.Services) > 0
	privileges(info, m)
	for _, s := range m.Services {
		if s.OnBoot == "true" || s.Restart == "true" {
			info.Partner = append(info.Partner, "автозапуск у фоні")
			break
		}
	}
	for _, i := range m.Icons {
		if f := files[path.Clean(strings.TrimPrefix(i.Src, "/"))]; f != nil {
			if b, err := read(f, maxIcon); err == nil {
				if t := http.DetectContentType(b); t == "image/png" || t == "image/jpeg" || t == "image/gif" || t == "image/webp" {
					info.Icon = "data:" + t + ";base64," + base64.StdEncoding.EncodeToString(b)
					break
				}
			}
		}
	}
	info.Signature = signature(files, time.Now())
	remote(info, files, m.Content.Src)
	return info, nil
}

func notWgt(files map[string]*zip.File) error {
	switch {
	case has(files, "AndroidManifest.xml"):
		return errors.New("Це програма для Android (.apk). На телевізорах Samsung вона не працює. Потрібен файл .wgt.")
	case has(files, "tizen-manifest.xml"):
		return errors.New("Це пакет .tpk (нативна програма Tizen). Поки що підтримуються лише .wgt.")
	case has(files, "[Content_Types].xml"):
		return errors.New("Це документ Office, а не програма для телевізора.")
	}
	for n := range files {
		if strings.HasSuffix(strings.ToLower(n), ".wgt") {
			return errors.New("Це архів, а програма лежить усередині: " + path.Base(n) + ". Розпакуйте його й виберіть цей файл.")
		}
	}
	for n := range files {
		if path.Base(n) == "config.xml" {
			return errors.New("Пакет зібрано неправильно: config.xml лежить у вкладеній папці, а має бути в корені.")
		}
	}
	return errors.New("Це архів, але не програма для Tizen: у ньому немає config.xml.")
}

// ---- privileges ----

var partner = map[string]string{"vpnservice": "VPN", "drminfo": "дані про захист відео (DRM)", "sso.partner": "вхід через акаунт Samsung"}

var plain = map[string]string{
	"internet": "інтернет", "network.public": "відомості про мережу", "network.get": "відомості про мережу", "network.set": "керування мережею",
	"filesystem.read": "читання файлів", "filesystem.write": "запис файлів", "content.read": "перегляд медіафайлів", "content.write": "зміна медіафайлів",
	"mediastorage": "медіафайли", "externalstorage": "USB-накопичувачі", "unlimitedstorage": "необмежене сховище", "widgetdata": "власні збережені дані",
	"contentsdownload": "завантаження файлів", "download": "завантаження файлів",
	"productinfo": "модель і код телевізора", "systeminfo": "відомості про систему", "system": "відомості про систему",
	"application.info": "список програм", "application.launch": "запуск інших програм", "appmanager.kill": "закриття інших програм", "packagemanager.install": "встановлення програм", "package.info": "список програм",
	"tv.inputdevice": "кнопки пульта", "tv.audio": "гучність", "tv.channel": "телеканали", "tv.window": "показ телеефіру", "tv.display": "керування екраном",
	"fullscreen": "повний екран", "avplay": "відтворення відео", "drmplay": "захищене відео (DRM)", "adstore": "рекламний ідентифікатор", "billing": "платежі", "sso": "акаунт Samsung",
	"mediacapture": "камера й мікрофон", "microphone": "мікрофон", "recorder": "запис звуку", "camera": "камера", "volume.set": "гучність", "alarm": "запуск за розкладом", "alarm.get": "запуск за розкладом", "alarm.set": "запуск за розкладом",
	"notification": "сповіщення", "bluetooth": "Bluetooth", "bluetooth.admin": "Bluetooth", "location": "розташування", "power": "керування живленням", "time": "годинник телевізора", "websetting": "налаштування браузера", "telephony": "телефонні дані", "setting": "налаштування",
}

func privileges(info *Info, m *manifest) {
	seen := map[string]bool{}
	for _, p := range m.Privileges {
		full := strings.TrimSpace(p.Name)
		key := strings.ToLower(full[strings.LastIndex(full, "/")+1:])
		if key == "" {
			continue
		}
		text := plain[key]
		special, ok := partner[key]
		if ok || strings.HasSuffix(key, ".partner") {
			if special == "" {
				special = key
			}
			info.Partner = append(info.Partner, special)
			text = special
		}
		if text == "" {
			text = key
		}
		if !seen[text] {
			seen[text] = true
			info.Access = append(info.Access, text)
		}
	}
	sort.Strings(info.Access)
}

// ---- signature ----

var certRe = regexp.MustCompile(`(?s)<(?:\w+:)?X509Certificate>(.*?)</`)

func signature(files map[string]*zip.File, now time.Time) Signature {
	var s Signature
	for _, name := range []string{"author-signature.xml", "signature1.xml"} {
		f := files[name]
		if f == nil {
			continue
		}
		b, err := read(f, 16<<20)
		if err != nil {
			continue
		}
		g := certRe.FindSubmatch(b) // the signer comes first, its authorities after it
		if g == nil {
			continue
		}
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(g[1])), ""))
		if err != nil {
			continue
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		s.Present = true
		if name == "author-signature.xml" {
			s.Author, s.SignedSince = c.Subject.CommonName, c.NotBefore
		}
		if s.Until.IsZero() || c.NotAfter.Before(s.Until) {
			s.Until = c.NotAfter
		}
	}
	s.Expired = s.Present && now.After(s.Until)
	return s
}

// ---- code from the internet ----

var (
	urlRe     = regexp.MustCompile(`(?i)https?://[a-z0-9][a-z0-9.-]*[a-z0-9](?::\d+)?`)
	commentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
	docHosts  = map[string]bool{"www.w3.org": true, "w3.org": true, "tizen.org": true, "schema.org": true, "developer.samsung.com": true, "localhost": true, "127.0.0.1": true}
)

// remote looks at the start page only: a big script bundle mentions many
// addresses it never loads code from, a start page hardly does.
func remote(info *Info, files map[string]*zip.File, src string) {
	if src == "" {
		src = "index.html"
	}
	text := src
	if !strings.Contains(src, "://") {
		f := files[path.Clean(strings.TrimPrefix(strings.SplitN(src, "?", 2)[0], "/"))]
		if f == nil {
			return
		}
		b, err := read(f, maxPage)
		if err != nil {
			return
		}
		text = commentRe.ReplaceAllString(string(b), "")
	}
	at := map[string]int{}
	for _, u := range urlRe.FindAllString(text, -1) {
		p, err := url.Parse(strings.ToLower(u))
		if err != nil || docHosts[p.Hostname()] {
			continue
		}
		i, ok := at[p.Host]
		if !ok {
			i = len(info.Remote)
			at[p.Host] = i
			info.Remote = append(info.Remote, Host{Name: p.Host})
		}
		info.Remote[i].Insecure = info.Remote[i].Insecure || p.Scheme == "http"
	}
}

// ---- verdict ----

const (
	Fits    = "fits"
	Caution = "caution"
	NoFit   = "nofit"
	Unknown = "unknown" // no TV chosen, or its Tizen version was not read
)

type Verdict struct {
	Level string   `json:"level"`
	Notes []string `json:"notes"`
}

func parse(v string) (int, bool) {
	p := strings.SplitN(strings.TrimSpace(v)+".0", ".", 3)
	a, e1 := strconv.Atoi(p[0])
	b, e2 := strconv.Atoi(p[1])
	return a*100 + b, e1 == nil && e2 == nil
}

func (i *Info) For(tizen string) Verdict {
	v := Verdict{Level: Fits, Notes: []string{}}
	add := func(level, note string) {
		v.Notes = append(v.Notes, note)
		if v.Level != NoFit {
			v.Level = level
		}
	}
	tvOnly := len(i.Profiles) == 0
	for _, p := range i.Profiles {
		tvOnly = tvOnly || strings.HasPrefix(p, "tv")
	}
	if !tvOnly {
		add(Caution, "Програму створено не для телевізорів ("+strings.Join(i.Profiles, ", ")+"). ТВ може її не прийняти.")
	}
	if len(i.Partner) > 0 {
		add(Caution, "Потрібен партнерський сертифікат Samsung: "+strings.Join(i.Partner, ", ")+".")
	}
	have, ok := parse(tizen)
	need, needOK := parse(i.Requires)
	if !ok {
		v.Level = Unknown
		return v
	}
	if needOK && need > have {
		add(NoFit, fmt.Sprintf("Програмі потрібен Tizen %s, а на вашому ТВ %s. Пошукайте старішу версію програми.", i.Requires, tizen))
	}
	if i.Service && have < 400 {
		add(Caution, "Програма має фонову службу. ТВ до Tizen 4.0 зазвичай відхиляють такі пакети.")
	}
	return v
}
