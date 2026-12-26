// Package sign replaces the signatures of a .wgt with ones made from the
// user's own certificates (W3C "XML Digital Signatures for Widgets").
package sign

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Signer is a key with its certificate, the leaf first, then its authority.
type Signer struct {
	Key   *rsa.PrivateKey
	Chain []*x509.Certificate
}

type ref struct{ name, digest string }

const (
	dsig   = "http://www.w3.org/2000/09/xmldsig#"
	sha    = "http://www.w3.org/2001/04/xmlenc#sha256"
	author = "author-signature.xml"
)

var sigName = regexp.MustCompile(`(?i)^(author-signature|signature\d*)\.xml$`)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func wrap(b []byte) string {
	s, out := b64(b), ""
	for len(s) > 76 {
		out += s[:76] + "\n"
		s = s[76:]
	}
	return out + s
}

// uri percent-encodes everything but unreserved characters and the slash.
func uri(name string) string {
	var b strings.Builder
	for _, c := range []byte(name) {
		if c == '/' || c == '-' || c == '_' || c == '.' || c == '~' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// The parts below are written in canonical form already: full end tags, sorted
// attributes, no needless spaces. Their digest then only needs the namespace
// that a cut-out element inherits from <Signature>.
func canonical(part, tag string) []byte {
	return []byte(strings.Replace(part, "<"+tag, "<"+tag+` xmlns="`+dsig+`"`, 1))
}

func object(id, role string) string {
	p := func(name, body string) string {
		return `<SignatureProperty Id="` + name + `" Target="#` + id + `">` + body + `</SignatureProperty>`
	}
	return `<Object Id="prop"><SignatureProperties xmlns:dsp="http://www.w3.org/2009/xmldsig-properties">` +
		p("profile", `<dsp:Profile URI="http://www.w3.org/ns/widgets-digsig#profile"></dsp:Profile>`) +
		p("role", `<dsp:Role URI="http://www.w3.org/ns/widgets-digsig#role-`+role+`"></dsp:Role>`) +
		p("identifier", `<dsp:Identifier></dsp:Identifier>`) +
		`</SignatureProperties></Object>`
}

func digest(b []byte) string { h := sha256.Sum256(b); return b64(h[:]) }

func signedInfo(refs []ref, prop string) string {
	var b strings.Builder
	b.WriteString("<SignedInfo>\n" +
		`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>` + "\n" +
		`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>` + "\n")
	for _, r := range refs {
		b.WriteString(`<Reference URI="` + uri(r.name) + `">` + "\n" + `<DigestMethod Algorithm="` + sha + `"></DigestMethod>` + "\n" +
			"<DigestValue>" + r.digest + "</DigestValue>\n</Reference>\n")
	}
	b.WriteString(`<Reference URI="#prop">` + "\n<Transforms>\n" + `<Transform Algorithm="http://www.w3.org/2006/12/xml-c14n11"></Transform>` + "\n</Transforms>\n" +
		`<DigestMethod Algorithm="` + sha + `"></DigestMethod>` + "\n<DigestValue>" + prop + "</DigestValue>\n</Reference>\n</SignedInfo>")
	return b.String()
}

func build(id, role string, refs []ref, s Signer) ([]byte, error) {
	if s.Key == nil || len(s.Chain) == 0 {
		return nil, errors.New("немає сертифіката")
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].name < refs[j].name })
	obj := object(id, role)
	info := signedInfo(refs, digest(canonical(obj, "Object")))
	h := sha256.Sum256(canonical(info, "SignedInfo"))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.Key, crypto.SHA256, h[:])
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(`<Signature xmlns="` + dsig + `" Id="` + id + `">` + "\n" + info + "\n<SignatureValue>\n" + wrap(sig) + "\n</SignatureValue>\n<KeyInfo>\n<X509Data>\n")
	for _, c := range s.Chain {
		b.WriteString("<X509Certificate>\n" + wrap(c.Raw) + "\n</X509Certificate>\n")
	}
	b.WriteString("</X509Data>\n</KeyInfo>\n" + obj + "\n</Signature>")
	return []byte(b.String()), nil
}

// Package writes a freshly signed copy of src to dst; src stays as it is.
func Package(src, dst string, authorKey, distributor Signer) (err error) {
	z, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer z.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer func() {
		if e := out.Close(); err == nil {
			err = e
		}
		if err != nil {
			os.Remove(dst)
		}
	}()
	w := zip.NewWriter(out)
	var refs []ref
	seen := map[string]bool{}
	for _, f := range z.File {
		if f.FileInfo().IsDir() || sigName.MatchString(f.Name) {
			continue
		}
		if seen[f.Name] || strings.Contains(f.Name, "\\") {
			return fmt.Errorf("неправильна назва файлу в пакеті: %s", f.Name)
		}
		seen[f.Name] = true
		r, err := f.Open()
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, r)
		r.Close()
		if err != nil {
			return err
		}
		refs = append(refs, ref{f.Name, b64(h.Sum(nil))})
		if err := w.Copy(f); err != nil { // the compressed bytes stay untouched
			return err
		}
	}
	put := func(name string, b []byte) error {
		x, err := w.Create(name)
		if err == nil {
			_, err = io.Copy(x, bytes.NewReader(b))
		}
		return err
	}
	a, err := build("AuthorSignature", "author", refs, authorKey)
	if err != nil {
		return err
	}
	if err := put(author, a); err != nil {
		return err
	}
	d, err := build("DistributorSignature", "distributor", append(refs, ref{author, digest(a)}), distributor)
	if err != nil {
		return err
	}
	if err := put("signature1.xml", d); err != nil {
		return err
	}
	return w.Close()
}
