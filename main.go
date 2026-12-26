// WGT Майстер: пошук телевізорів Samsung і перевірка програм .wgt.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"wgtmaster/cert"
	"wgtmaster/sign"
	"wgtmaster/tv"
	"wgtmaster/wgt"
)

const version = "0.7.3"

//go:embed ui/index.html
var page []byte

// presence ends the program once its window has been closed.
type presence struct {
	mu   sync.Mutex
	open int
	last time.Time
}

func (p *presence) add(n int) {
	p.mu.Lock()
	p.open += n
	p.last = time.Now()
	p.mu.Unlock()
}

func (p *presence) wait(grace time.Duration) {
	for range time.Tick(time.Second) {
		p.mu.Lock()
		gone := p.open == 0 && time.Since(p.last) > grace
		p.mu.Unlock()
		if gone {
			return
		}
		if grace > 6*time.Second && p.seen() {
			grace = 6 * time.Second // after the first window a short pause covers a reload
		}
	}
}

func (p *presence) seen() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.open > 0 }

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		v = map[string]string{"error": err.Error()}
	}
	json.NewEncoder(w).Encode(v)
}

const maxUpload = 1 << 30

// shelf holds the one chosen package; the user's own file is never touched.
type shelf struct {
	mu   sync.Mutex
	dir  string
	info *wgt.Info
	key  string // names the chosen file, so that one device cannot install what another one chose
	job  *tv.Job

	certs cert.Store
	login *login
}

// login follows one sign-in, from the browser window to the saved certificate.
type login struct {
	mu    sync.Mutex
	stop  context.CancelFunc
	Phase string `json:"phase"` // wait, request, done, failed
	Error string `json:"error"`
	URL   string `json:"url"`
}

func (l *login) set(phase, e string) { l.mu.Lock(); l.Phase, l.Error = phase, e; l.mu.Unlock() }

func (s *shelf) signIn(key, duid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.same(key); err != nil {
		return err
	}
	if s.login != nil {
		s.login.stop()
	}
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Minute)
	l, level, before := &login{stop: stop, Phase: "wait", URL: cert.LoginURL()}, level(s.info), s.login
	s.login = l
	go func() {
		defer stop()
		for i := 0; before != nil && i < 30; i++ { // the last attempt frees the port first
			before.mu.Lock()
			over := before.Phase == "done" || before.Phase == "failed"
			before.mu.Unlock()
			if over {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		acc, err := cert.Login(ctx, func() { openBrowser(cert.LoginURL()) })
		if err == nil {
			l.set("request", "")
			err = s.certs.Request(ctx, acc, duid, level)
		}
		if err != nil {
			l.set("failed", err.Error())
			return
		}
		l.set("done", "")
	}()
	return nil
}

// The window speaks Ukrainian unless the user has switched to English.
func (s *shelf) langFile() string { return filepath.Join(s.certs.Dir, "lang.txt") }

func (s *shelf) english() bool {
	b, _ := os.ReadFile(s.langFile())
	return string(b) == "en"
}

func (s *shelf) setEnglish(on bool) error {
	if !on {
		if err := os.Remove(s.langFile()); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(s.certs.Dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(s.langFile(), []byte("en"), 0o600)
}

func level(i *wgt.Info) string {
	if len(i.Partner) > 0 {
		return cert.Partner
	}
	return cert.Public
}

func (s *shelf) busy() bool { return s.job != nil && s.job.Running() }

// start begins an install; the package cannot be swapped while it runs.
func (s *shelf) start(key, ip, duid string, resign bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.same(key); err != nil {
		return err
	}
	switch {
	case s.busy():
		return errors.New("Встановлення вже триває")
	case !s.info.Signature.Present && !resign:
		return errors.New("У файлі немає підпису, тому ТВ його не прийме.")
	}
	info, job := s.info, tv.NewJob()
	s.job = job
	var prepare func(d tv.Details) (string, []byte, error)
	if resign {
		prepare = func(d tv.Details) (string, []byte, error) {
			c, err := s.certs.For(d.DUID, level(info))
			if err != nil {
				return "", nil, errors.New("Потрібен вхід в акаунт Samsung: " + err.Error() + ".")
			}
			out := filepath.Join(s.dir, "signed.wgt")
			if err := sign.Package(filepath.Join(s.dir, "app.wgt"), out, c.Author, c.Distributor); err != nil {
				return "", nil, errors.New("Не вдалося підписати файл: " + err.Error())
			}
			return out, c.Profile, nil
		}
	}
	go job.Install(context.Background(), ip, duid, filepath.Join(s.dir, "app.wgt"), info.Package, func(tizen string) error {
		if v := info.For(tizen); v.Level == wgt.NoFit {
			return errors.New(v.Notes[len(v.Notes)-1])
		}
		return nil
	}, prepare)
	return nil
}

func (s *shelf) put(r io.Reader) error {
	// Received and checked aside: a slow or broken upload disturbs nothing.
	f, err := os.CreateTemp(s.dir, "new-*")
	if err != nil {
		return errors.New("Не вдалося зберегти копію файлу: " + err.Error())
	}
	defer os.Remove(f.Name())
	n, err := io.Copy(f, r)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return errors.New("Не вдалося прочитати файл повністю. Можливо, він завеликий або на диску немає місця.")
	}
	if n == 0 {
		return errors.New("Файл порожній")
	}
	info, err := wgt.Open(f.Name())
	if err != nil {
		return err
	}
	info.Size = n
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy() {
		return errors.New("Зачекайте, доки завершиться встановлення")
	}
	if err := os.Rename(f.Name(), filepath.Join(s.dir, "app.wgt")); err != nil {
		return errors.New("Не вдалося зберегти копію файлу: " + err.Error())
	}
	s.info, s.key = info, rand.Text()
	return nil
}

// same tells whether a device still speaks about the chosen file. Needs s.mu.
func (s *shelf) same(key string) error {
	if s.info == nil {
		return errors.New("Файл ще не вибрано")
	}
	if key != s.key {
		return errors.New("Тим часом вибрали інший файл. Виберіть свій ще раз.")
	}
	return nil
}

func (s *shelf) view(tizen string) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.info == nil {
		return nil, errors.New("Файл ще не вибрано")
	}
	return map[string]any{"key": s.key, "app": s.info, "verdict": s.info.For(tizen)}, nil
}

func handler(host, token string, p *presence, box *shelf, ph *phone, onPhone bool) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'")
		page := page
		if box.english() {
			page = bytes.Replace(page, []byte(`<html lang="uk">`), []byte(`<html lang="uk" data-lang="en">`), 1)
		}
		if onPhone {
			w.Write(bytes.Replace(page, []byte(`<html lang="uk"`), []byte(`<html lang="uk" data-phone`), 1))
			return
		}
		w.Write(page)
	})
	m.HandleFunc("GET /api/scan", func(w http.ResponseWriter, r *http.Request) {
		ctx, stop := context.WithTimeout(r.Context(), 40*time.Second)
		defer stop()
		reply(w, tv.Scan(ctx), nil)
	})
	type ctxDUID struct{}
	type ctxKey struct{}
	withIP := func(f func(context.Context, string) (any, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			ip, err := tv.ParseIP(r.URL.Query().Get("ip"))
			if err != nil {
				reply(w, nil, err)
				return
			}
			c := context.WithValue(r.Context(), ctxDUID{}, r.URL.Query().Get("duid"))
			v, err := f(context.WithValue(c, ctxKey{}, r.URL.Query().Get("key")), ip)
			reply(w, v, err)
		}
	}
	m.HandleFunc("GET /api/tv", withIP(func(c context.Context, ip string) (any, error) { return tv.Read(c, ip) }))
	m.HandleFunc("GET /api/details", withIP(func(c context.Context, ip string) (any, error) {
		d, err := tv.ReadDetails(c, ip)
		return map[string]any{"details": d, "method": tv.MethodFor(d.Tizen)}, err
	}))
	m.HandleFunc("POST /api/package", func(w http.ResponseWriter, r *http.Request) {
		if err := box.put(http.MaxBytesReader(w, r.Body, maxUpload)); err != nil {
			reply(w, nil, err)
			return
		}
		v, err := box.view(r.URL.Query().Get("tizen"))
		reply(w, v, err)
	})
	m.HandleFunc("GET /api/package", func(w http.ResponseWriter, r *http.Request) {
		v, err := box.view(r.URL.Query().Get("tizen"))
		reply(w, v, err)
	})
	act := func(f func(ctx context.Context, ip, duid string, info *wgt.Info) error) http.HandlerFunc {
		return withIP(func(c context.Context, ip string) (any, error) {
			box.mu.Lock()
			info, busy, err := box.info, box.busy(), box.same(c.Value(ctxKey{}).(string))
			box.mu.Unlock()
			if err != nil {
				return nil, err
			}
			if busy {
				return nil, errors.New("Зачекайте, доки завершиться встановлення")
			}
			return map[string]bool{"ok": true}, f(c, ip, c.Value(ctxDUID{}).(string), info)
		})
	}
	m.HandleFunc("POST /api/install", func(w http.ResponseWriter, r *http.Request) {
		ip, err := tv.ParseIP(r.URL.Query().Get("ip"))
		if err == nil {
			err = box.start(r.URL.Query().Get("key"), ip, r.URL.Query().Get("duid"), r.URL.Query().Get("sign") == "1")
		}
		reply(w, map[string]bool{"ok": true}, err)
	})
	m.HandleFunc("GET /api/cert", func(w http.ResponseWriter, r *http.Request) {
		box.mu.Lock()
		info, err := box.info, box.same(r.URL.Query().Get("key"))
		box.mu.Unlock()
		if err != nil {
			reply(w, nil, err)
			return
		}
		v := map[string]any{"have": false}
		if c, err := box.certs.For(r.URL.Query().Get("duid"), level(info)); err == nil {
			v = map[string]any{"have": true, "until": c.Until}
		}
		reply(w, v, nil)
	})
	m.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]bool{"ok": true}, box.signIn(r.URL.Query().Get("key"), r.URL.Query().Get("duid")))
	})
	m.HandleFunc("GET /api/login", func(w http.ResponseWriter, r *http.Request) {
		box.mu.Lock()
		l := box.login
		box.mu.Unlock()
		if l == nil {
			reply(w, nil, errors.New("Вхід не починали"))
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		reply(w, l, nil)
	})
	m.HandleFunc("POST /api/login/stop", func(w http.ResponseWriter, r *http.Request) {
		box.mu.Lock()
		if box.login != nil {
			box.login.stop()
		}
		box.mu.Unlock()
		reply(w, map[string]bool{"ok": true}, nil)
	})
	m.HandleFunc("GET /api/job", func(w http.ResponseWriter, r *http.Request) {
		box.mu.Lock()
		job := box.job
		box.mu.Unlock()
		if job == nil {
			reply(w, nil, errors.New("Встановлення не запускали"))
			return
		}
		reply(w, job.State(), nil)
	})
	m.HandleFunc("POST /api/launch", act(func(c context.Context, ip, duid string, i *wgt.Info) error { return tv.Launch(c, ip, duid, i.ID) }))
	m.HandleFunc("POST /api/remove", act(func(c context.Context, ip, duid string, i *wgt.Info) error { return tv.Remove(c, ip, duid, i.Package) }))
	if !onPhone {
		m.HandleFunc("POST /api/lang", func(w http.ResponseWriter, r *http.Request) {
			reply(w, map[string]bool{"ok": true}, box.setEnglish(r.URL.Query().Get("l") == "en"))
		})
	}
	if !onPhone { // only the computer itself opens and closes the door
		m.HandleFunc("POST /api/phone", func(w http.ResponseWriter, r *http.Request) {
			err := ph.start(r.URL.Query().Get("ip"))
			if err != nil {
				reply(w, nil, err)
				return
			}
			v, err := ph.view()
			reply(w, v, err)
		})
		m.HandleFunc("GET /api/phone", func(w http.ResponseWriter, r *http.Request) {
			v, err := ph.view()
			reply(w, v, err)
		})
		m.HandleFunc("POST /api/phone/stop", func(w http.ResponseWriter, r *http.Request) {
			ph.stop()
			reply(w, map[string]bool{"ok": true}, nil)
		})
	}
	m.HandleFunc("GET /api/alive", func(w http.ResponseWriter, r *http.Request) {
		p.add(1)
		defer p.add(-1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("data: " + version + "\n\n"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Other sites and programs must not drive this server: exact host plus a secret.
		if r.Host != host || subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		m.ServeHTTP(w, r)
	})
}

// openWindow shows the page as an app window, or in the default browser.
func openWindow(url string) {
	if runtime.GOOS == "windows" {
		for _, dir := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles"), os.Getenv("LocalAppData")} {
			for _, exe := range []string{`Microsoft\Edge\Application\msedge.exe`, `Google\Chrome\Application\chrome.exe`} {
				path := filepath.Join(dir, exe)
				if _, err := os.Stat(path); dir != "" && err == nil && exec.Command(path, "--app="+url, "--window-size=1040,820").Start() == nil {
					return
				}
			}
		}
	}
	openBrowser(url)
}

func openBrowser(url string) {
	if os.Getenv("WGTMASTER_URL_FILE") != "" { // automated tests open it themselves
		return
	}
	if runtime.GOOS == "windows" {
		exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
		return
	}
	exec.Command("xdg-open", url).Start()
}

// sweep removes copies left behind by a program that was killed.
func sweep() {
	old, _ := filepath.Glob(filepath.Join(os.TempDir(), "wgtmaster-*"))
	for _, d := range old {
		if st, err := os.Stat(d); err == nil && st.IsDir() && time.Since(st.ModTime()) > 48*time.Hour {
			os.RemoveAll(d)
		}
	}
}

func main() {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fatal("Не вдалося запустити програму. The program could not start.\n\n" + err.Error())
	}
	sweep()
	home, err := os.UserConfigDir()
	if err != nil {
		fatal("Не вдалося знайти папку для налаштувань. The settings folder was not found.\n\n" + err.Error())
	}
	dir, err := os.MkdirTemp("", "wgtmaster-")
	if err != nil {
		fatal("Не вдалося створити тимчасову папку. A temporary folder could not be created.\n\n" + err.Error())
	}
	defer os.RemoveAll(dir)
	secret := make([]byte, 16)
	rand.Read(secret)
	token := hex.EncodeToString(secret)
	url := "http://" + l.Addr().String() + "/?t=" + token
	p, box := &presence{last: time.Now()}, &shelf{dir: dir, certs: cert.Store{Dir: filepath.Join(home, "WGT-Master")}}
	ph := &phone{}
	ph.handle = func(host, token string) http.Handler { return handler(host, token, p, box, ph, true) }
	go http.Serve(l, handler(l.Addr().String(), token, p, box, ph, false))
	if f := os.Getenv("WGTMASTER_URL_FILE"); f != "" { // for automated tests
		os.WriteFile(f, []byte(url), 0o600)
	} else {
		openWindow(url)
	}
	p.wait(90 * time.Second)
	for { // a closed window must not cut an install in half
		box.mu.Lock()
		busy := box.busy()
		box.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(time.Second)
	}
}
