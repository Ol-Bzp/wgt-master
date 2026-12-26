package sign

import (
	"archive/zip"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
)

// A package signed by Samsung's own tools must verify with our canonical form.
func TestAgainstRealPackage(t *testing.T) {
	p := os.Getenv("REAL_WGT")
	if p == "" {
		t.Skip("REAL_WGT not set")
	}
	z, err := zip.OpenReader(p)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range z.File {
		r, _ := f.Open()
		b, _ := io.ReadAll(r)
		files[f.Name] = string(b)
	}
	for name, who := range map[string][2]string{"author-signature.xml": {"AuthorSignature", "author"}, "signature1.xml": {"DistributorSignature", "distributor"}} {
		x := files[name]
		var refs []ref
		for _, g := range regexp.MustCompile(`<Reference URI="([^#"]+)">\s*<DigestMethod[^>]*></DigestMethod>\s*<DigestValue>([^<]+)`).FindAllStringSubmatch(x, -1) {
			refs = append(refs, ref{g[1], g[2]})
			if digest([]byte(files[g[1]])) != g[2] {
				t.Error("digest", g[1])
			}
		}
		obj := object(who[0], who[1])
		if !strings.Contains(x, obj) {
			t.Error(name, "object differs from ours")
		}
		info := signedInfo(refs, digest(canonical(obj, "Object")))
		if !strings.Contains(x, info) {
			t.Error(name, "SignedInfo differs from ours")
		}
		raw := func(tag string) []byte {
			g := regexp.MustCompile(`(?s)<` + tag + `>(.*?)</`).FindStringSubmatch(x)
			b, _ := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(g[1]), ""))
			return b
		}
		c, err := x509.ParseCertificate(raw("X509Certificate"))
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(canonical(info, "SignedInfo"))
		if err := rsa.VerifyPKCS1v15(c.PublicKey.(*rsa.PublicKey), crypto.SHA256, h[:], raw("SignatureValue")); err != nil {
			t.Error(name, err)
		}
	}
}
