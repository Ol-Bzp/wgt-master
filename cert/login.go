package cert

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// LoginPage is Samsung's own sign-in, the one Tizen Studio uses. It returns the
// result to this fixed local address.
var LoginPage = "https://account.samsung.com/accounts/be1dce529476c1a6d407c4c7578c31bd/signInGate"

const (
	callbackPort = "4794"
	callbackPath = "/signin/callback"
	state        = "accountcheckdogeneratedstatetext"
)

func LoginURL() string {
	return LoginPage + "?locale=&clientId=v285zxnl3h&redirect_uri=" + url.QueryEscape("http://localhost:"+callbackPort+callbackPath) + "&state=" + state + "&tokenType=TOKEN"
}

const donePage = `<!doctype html><html lang="uk"><meta charset="utf-8"><title>WGT Майстер</title><body style="font:18px/1.5 Segoe UI,sans-serif;max-width:34em;margin:15vh auto;padding:0 24px"><h1>Вхід виконано</h1><p>Закрийте цю вкладку й поверніться до WGT Майстра. Він продовжить сам.</p><p lang="en">Signed in. Close this tab and return to WGT Master, it will continue by itself.</p>`

func parseLogin(body string) (Account, bool) {
	var st, code string
	for _, p := range strings.Split(body, "&") {
		k, v, _ := strings.Cut(p, "=")
		if k == "state" {
			st, _ = url.QueryUnescape(v)
		}
		if k == "code" {
			code = v
		}
	}
	if st != state {
		return Account{}, false
	}
	// A form writes a space as "+"; if that turns an address into nonsense, the
	// plus was a real one.
	for _, decode := range []func(string) (string, error){url.QueryUnescape, url.PathUnescape} {
		var a Account
		if t, err := decode(code); err == nil && json.Unmarshal([]byte(t), &a) == nil && a.Token != "" && !strings.Contains(a.Email+a.Token, " ") {
			return a, true
		}
	}
	return Account{}, false
}

// Login waits for the result of a sign-in in the browser. ready is called once
// the program can receive it.
func Login(ctx context.Context, ready func()) (Account, error) {
	got := make(chan Account, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != callbackPath {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		a, ok := parseLogin(string(b))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if !ok {
			w.WriteHeader(400)
			io.WriteString(w, "Не вдалося прочитати відповідь Samsung. Спробуйте увійти ще раз. / Samsung’s answer could not be read, try signing in again.")
			return
		}
		io.WriteString(w, donePage)
		select {
		case got <- a:
		default:
		}
	})}
	defer func() {
		c, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		srv.Shutdown(c) // lets the browser receive the last page
	}()
	for _, h := range []string{"127.0.0.1", "::1"} { // "localhost" may mean either
		if l, err := net.Listen("tcp", net.JoinHostPort(h, callbackPort)); err == nil {
			go srv.Serve(l)
		} else if h == "127.0.0.1" {
			return Account{}, errors.New("Порт 4794 зайнятий іншою програмою. Закрийте Tizen Studio чи інший інсталятор для ТВ і спробуйте ще раз.")
		}
	}
	ready()
	select {
	case a := <-got:
		return a, nil
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Account{}, errors.New("Вхід не завершено за 10 хвилин. Спробуйте ще раз.")
		}
		return Account{}, errors.New("Вхід скасовано.")
	}
}
