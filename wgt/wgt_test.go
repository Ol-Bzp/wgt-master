package wgt

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func pack(t *testing.T, files map[string]string) string {
	p := filepath.Join(t.TempDir(), "a.wgt")
	f, _ := os.Create(p)
	z := zip.NewWriter(f)
	for n, s := range files {
		w, _ := z.Create(n)
		w.Write([]byte(s))
	}
	z.Close()
	f.Close()
	return p
}

const head = `<?xml version="1.0"?><widget xmlns="http://www.w3.org/ns/widgets" xmlns:tizen="http://tizen.org/ns/widgets" version="2.0">`

func TestRejects(t *testing.T) {
	for want, files := range map[string]map[string]string{
		"Android":      {"AndroidManifest.xml": "x"},
		".tpk":         {"tizen-manifest.xml": "x"},
		"b.wgt":        {"x/b.wgt": "x"},
		"вкладеній":    {"app/config.xml": "x"},
		"немає config": {"a.txt": "x"},
		"пошкоджений":  {"config.xml": "<html"},
		"не для Tizen": {"config.xml": head + `</widget>`},
	} {
		if _, err := Open(pack(t, files)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	bad := filepath.Join(t.TempDir(), "x.wgt")
	os.WriteFile(bad, []byte("not a zip"), 0o600)
	if _, err := Open(bad); err == nil {
		t.Error("garbage accepted")
	}
	// one flipped byte inside a stored file must be noticed
	p := pack(t, map[string]string{"config.xml": head + `<tizen:application id="a.b" package="a"/></widget>`})
	b, _ := os.ReadFile(p)
	b[60] ^= 1
	os.WriteFile(p, b, 0o600)
	if _, err := Open(p); err == nil || !strings.Contains(err.Error(), "пошкоджений") {
		t.Error("damage missed:", err)
	}
}

func TestInfoAndVerdict(t *testing.T) {
	i, err := Open(pack(t, map[string]string{"config.xml": head + `<!-- <tizen:privilege name="http://tizen.org/privilege/vpnservice"/> -->
<tizen:application id="abc.App" package="abc" required_version="6.0"/><name>App</name><name xml:lang="uk-UA">Програма</name>
<tizen:privilege name="http://tizen.org/privilege/internet"/><tizen:privilege name="http://developer.samsung.com/privilege/drminfo"/>
<tizen:service id="abc.S" on-boot="true"/><tizen:profile name="tv-samsung"/><content src="https://app.example.com/x"/></widget>`}))
	if err != nil {
		t.Fatal(err)
	}
	if i.Name != "Програма" || i.Version != "2.0" || len(i.Partner) != 2 || !i.Service || i.Signature.Present ||
		len(i.Remote) != 1 || i.Remote[0].Insecure {
		t.Errorf("%+v", i)
	}
	for v, want := range map[string]string{"": Unknown, "5.5": NoFit, "3.0": NoFit, "6.0": Caution, "10.0": Caution} {
		if g := i.For(v); g.Level != want {
			t.Errorf("%q: %+v", v, g)
		}
	}
	plain := &Info{Requires: "2.3", Profiles: []string{"tv"}}
	if g := plain.For("10.0"); g.Level != Fits {
		t.Error(g)
	}
	if g := (&Info{Requires: "2.3", Profiles: []string{"mobile"}}).For("6.0"); g.Level != Caution {
		t.Error(g)
	}
}
