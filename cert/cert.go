// Package cert obtains and keeps the Samsung certificates that a TV accepts.
// The requests follow Apps2Samsung 3.2.1 (MIT, Copyright (c) 2025 Patrick Stel).
package cert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"wgtmaster/sign"
)

// Base is Samsung's certificate service; only tests point it elsewhere.
var Base = "https://svdca.samsungqbe.com/apis"

// extraCA is empty; a test build links in the authority of its pretend server.
var extraCA string

//go:embed ca/*.pem
var caFiles embed.FS

// Level of the distributor certificate.
const (
	Public  = "public"
	Partner = "partner"
)

var duidRe = regexp.MustCompile(`^[A-Za-z0-9]{10,64}$`)

type Store struct{ Dir string }

func (s Store) path(n string) string { return filepath.Join(s.Dir, n) }

func (s Store) write(n string, b []byte) error {
	tmp := s.path(n + ".new")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(n))
}

func parseCert(b []byte) (*x509.Certificate, error) {
	if p, _ := pem.Decode(b); p != nil {
		b = p.Bytes
	}
	return x509.ParseCertificate(b)
}

func issuerOf(leaf *x509.Certificate) (*x509.Certificate, error) {
	if der, _ := base64.StdEncoding.DecodeString(extraCA); len(der) > 0 {
		if c, err := x509.ParseCertificate(der); err == nil && leaf.CheckSignatureFrom(c) == nil {
			return c, nil
		}
	}
	list, _ := caFiles.ReadDir("ca")
	var same *x509.Certificate
	for _, f := range list {
		b, _ := caFiles.ReadFile("ca/" + f.Name())
		c, err := parseCert(b)
		if err != nil || !bytes.Equal(c.RawSubject, leaf.RawIssuer) {
			continue
		}
		if leaf.CheckSignatureFrom(c) == nil {
			return c, nil
		}
		if same == nil || len(leaf.AuthorityKeyId) > 0 && bytes.Equal(leaf.AuthorityKeyId, c.SubjectKeyId) {
			same = c
		}
	}
	if same == nil {
		return nil, fmt.Errorf("невідомий видавець сертифіката: %s", leaf.Issuer.CommonName)
	}
	return same, nil
}

type meta struct {
	DUIDs []string `json:"duids"`
}

func (s Store) duids(level string) []string {
	var m meta
	if b, err := os.ReadFile(s.path("tvs-" + level + ".json")); err == nil {
		json.Unmarshal(b, &m)
	}
	return m.DUIDs
}

func (s Store) key() (*rsa.PrivateKey, error) {
	b, err := os.ReadFile(s.path("key.pem"))
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, errors.New("пошкоджений ключ")
	}
	k, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		return nil, err
	}
	r, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("пошкоджений ключ")
	}
	return r, nil
}

func (s Store) signer(name string, k *rsa.PrivateKey) (sign.Signer, error) {
	b, err := os.ReadFile(s.path(name))
	if err != nil {
		return sign.Signer{}, err
	}
	c, err := parseCert(b)
	if err != nil {
		return sign.Signer{}, err
	}
	if !k.PublicKey.Equal(c.PublicKey) {
		return sign.Signer{}, errors.New("сертифікат не відповідає ключу")
	}
	ca, err := issuerOf(c)
	if err != nil {
		return sign.Signer{}, err
	}
	return sign.Signer{Key: k, Chain: []*x509.Certificate{c, ca}}, nil
}

// Set is everything needed to sign for one TV.
type Set struct {
	Author, Distributor sign.Signer
	Profile             []byte // device profile for sets up to Tizen 4.0
	Until               time.Time
}

const margin = 24 * time.Hour

// For returns the certificates for a TV; an error means a sign-in is needed.
func (s Store) For(duid, level string) (*Set, error) {
	if !slices.Contains(s.duids(level), duid) {
		return nil, errors.New("для цього ТВ сертифіката ще немає")
	}
	k, err := s.key()
	if err != nil {
		return nil, err
	}
	a, err := s.signer("author.pem", k)
	if err != nil {
		return nil, err
	}
	d, err := s.signer("distributor-"+level+".pem", k)
	if err != nil {
		return nil, err
	}
	p, _ := os.ReadFile(s.path("profile-" + level + ".xml"))
	until := a.Chain[0].NotAfter
	if d.Chain[0].NotAfter.Before(until) {
		until = d.Chain[0].NotAfter
	}
	if time.Now().Add(margin).After(until) {
		return nil, errors.New("термін дії сертифіката закінчився")
	}
	return &Set{a, d, p, until}, nil
}

// ---- requests ----

func subject(pairs ...[2]any) []byte {
	var seq pkix.RDNSequence
	for _, p := range pairs {
		tag := asn1.TagUTF8String
		if p[0].(string) == "1.2.840.113549.1.9.1" {
			tag = asn1.TagIA5String
		}
		seq = append(seq, pkix.RelativeDistinguishedNameSET{{Type: oid(p[0].(string)), Value: asn1.RawValue{Tag: tag, Bytes: []byte(p[1].(string))}}})
	}
	b, _ := asn1.Marshal(seq)
	return b
}

func oid(s string) (o asn1.ObjectIdentifier) {
	for _, p := range strings.Split(s, ".") {
		n := 0
		fmt.Sscan(p, &n)
		o = append(o, n)
	}
	return
}

func csr(k *rsa.PrivateKey, subj []byte, uris []string) ([]byte, error) {
	t := &x509.CertificateRequest{RawSubject: subj, SignatureAlgorithm: x509.SHA256WithRSA}
	if len(uris) > 0 {
		var names []asn1.RawValue
		for _, u := range uris { // written by hand: a URL parser would change the case of "URN"
			names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(u)})
		}
		b, err := asn1.Marshal(names)
		if err != nil {
			return nil, err
		}
		t.ExtraExtensions = []pkix.Extension{{Id: oid("2.5.29.17"), Value: b}}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, t, k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// Account is what Samsung's sign-in hands over. It is used at once and never saved.
type Account struct {
	Token string `json:"access_token"`
	User  string `json:"userId"`
	Email string `json:"inputEmailID"`
}

var client = &http.Client{Timeout: 60 * time.Second}

func post(ctx context.Context, path string, fields [][2]string, file string, data []byte) ([]byte, error) {
	var body bytes.Buffer
	m := multipart.NewWriter(&body)
	for _, f := range fields {
		m.WriteField(f[0], f[1])
	}
	w, err := m.CreateFormFile("csr", file)
	if err != nil {
		return nil, err
	}
	w.Write(data)
	m.Close()
	req, err := http.NewRequestWithContext(ctx, "POST", Base+path, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", m.FormDataContentType())
	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("Сервер Samsung не відповідає. Перевірте інтернет і спробуйте ще раз.")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, errors.New("Відповідь сервера Samsung обірвалася. Спробуйте ще раз.")
	}
	if res.StatusCode != 200 {
		why := strings.Join(strings.Fields(string(b)), " ")
		if len(why) > 300 {
			why = strings.ToValidUTF8(why[:300], "")
		}
		return nil, fmt.Errorf("Сервер Samsung відмовив у сертифікаті (%d, %s): %s", res.StatusCode, path, why)
	}
	return b, nil
}

// Request asks Samsung for certificates that cover this TV and those before it.
// The author certificate is kept, so apps signed earlier can still be updated.
func (s Store) Request(ctx context.Context, acc Account, duid, level string) error {
	if acc.Token == "" || acc.User == "" {
		return errors.New("Samsung не передав дані входу. Спробуйте увійти ще раз.")
	}
	if acc.Email == "" {
		return errors.New("В акаунті Samsung немає електронної пошти. Додайте її в налаштуваннях акаунта або ввійдіть іншим.")
	}
	if !duidRe.MatchString(duid) {
		return errors.New("Не вдалося прочитати код ТВ (DUID). Перевірте телевізор ще раз.")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return errors.New("Не вдалося створити папку для сертифіката: " + err.Error())
	}
	who := [][2]string{{"access_token", acc.Token}, {"user_id", acc.User}}

	k, err := s.key()
	if err == nil {
		if a, e := s.signer("author.pem", k); e != nil || time.Now().Add(margin).After(a.Chain[0].NotAfter) {
			err = errors.New("автор не дійсний")
		}
	}
	if err != nil {
		if k, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return err
		}
		req, err := csr(k, subject([2]any{"2.5.4.6", ""}, [2]any{"2.5.4.8", ""}, [2]any{"2.5.4.7", ""}, [2]any{"2.5.4.10", ""}, [2]any{"2.5.4.11", ""}, [2]any{"2.5.4.3", "WGT Master"}), nil)
		if err != nil {
			return err
		}
		b, err := post(ctx, "/v3/authors", append(slices.Clone(who), [2]string{"platform", "VD"}), "author.csr", req)
		if err != nil {
			return err
		}
		if err := s.keep("author.pem", b, k); err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		if err := s.write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
			return err
		}
		for _, l := range []string{Public, Partner} { // made for the old key
			os.Remove(s.path("distributor-" + l + ".pem"))
		}
	}

	duids := s.duids(level)
	if !slices.Contains(duids, duid) {
		duids = append(duids, duid)
	}
	uris := []string{"URN:tizen:packageid="}
	for _, d := range duids {
		uris = append(uris, "URN:tizen:deviceid="+d)
	}
	req, err := csr(k, subject([2]any{"2.5.4.3", "TizenSDK"}, [2]any{"2.5.4.11", ""}, [2]any{"2.5.4.10", ""}, [2]any{"2.5.4.7", ""}, [2]any{"2.5.4.8", ""}, [2]any{"2.5.4.6", ""}, [2]any{"1.2.840.113549.1.9.1", acc.Email}), uris)
	if err != nil {
		return err
	}
	fields := append(slices.Clone(who), [2]string{"privilege_level", level}, [2]string{"developer_type", "Individual"}, [2]string{"platform", "VD"})
	profile, err := post(ctx, "/v1/distributors", fields, "distributor.csr", req)
	if err != nil {
		return err
	}
	b, err := post(ctx, "/v3/distributors", fields, "distributor.csr", req)
	if err != nil {
		return err
	}
	if err := s.keep("distributor-"+level+".pem", b, k); err != nil {
		return err
	}
	if err := s.write("profile-"+level+".xml", profile); err != nil {
		return err
	}
	m, _ := json.Marshal(meta{duids})
	return s.write("tvs-"+level+".json", m)
}

// keep saves a certificate only if it fits our key and a known authority.
func (s Store) keep(name string, b []byte, k *rsa.PrivateKey) error {
	c, err := parseCert(b)
	if err != nil {
		return errors.New("Сервер Samsung надіслав незрозумілий сертифікат. Спробуйте ще раз.")
	}
	if !k.PublicKey.Equal(c.PublicKey) {
		return errors.New("Сервер Samsung надіслав чужий сертифікат. Спробуйте ще раз.")
	}
	if _, err := issuerOf(c); err != nil {
		return err
	}
	return s.write(name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}
