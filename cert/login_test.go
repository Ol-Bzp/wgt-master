package cert

import "testing"

func TestParseLogin(t *testing.T) {
	for _, code := range []string{
		`%7B%22access_token%22%3A+%22t%22%2C+%22userId%22%3A%22u%22%2C%22inputEmailID%22%3A%22a%2Bb%40c.d%22%7D`,
		`%7B%22access_token%22%3A%22t%22%2C%22userId%22%3A%22u%22%2C%22inputEmailID%22%3A%22a+b%40c.d%22%7D`,
	} {
		if a, ok := parseLogin("state=" + state + "&code=" + code); !ok || a.Email != "a+b@c.d" || a.User != "u" {
			t.Errorf("%+v %v", a, ok)
		}
		if _, ok := parseLogin("state=x&code=" + code); ok {
			t.Error("foreign state accepted")
		}
	}
	if _, ok := parseLogin("state=" + state + "&code=oops"); ok {
		t.Error("garbage accepted")
	}
}
