package tv

import (
	"errors"
	"testing"
)

func TestJudge(t *testing.T) {
	for _, c := range []struct {
		out, was string
		link     error
		phase    string
		code     string
		remove   bool
	}{
		{"installing[100]\ninstall completed\ncmd_ret:0", "no", nil, PhaseDone, "", false},
		{"installing[100]\ninstall completed", "no", errors.New("x"), PhaseDone, "", false},
		{"install failed[118012]\ncmd_ret:0", "no", nil, PhaseFailed, "118012", false},
		{"install failed[118012]\ncmd_ret:0", "yes", nil, PhaseFailed, "118012", true},
		{"install failed[118, -12], reason: Check certificate error : :Certificate in signature is expired.:<-6>", "yes", nil, PhaseFailed, "118,-12", false},
		{"install failed[118, -12], reason: Check certificate error : :Package with the same id and different certificate has been already installed", "", nil, PhaseFailed, "118,-12", true},
		{"download failed[116]", "no", nil, PhaseFailed, "116", false},
		{"install start\ninstalling[8]", "no", errors.New("reset"), PhaseFailed, "", false},
		{"", "no", nil, PhaseFailed, "", false},
		{"install failed[999]", "no", nil, PhaseFailed, "999", false},
	} {
		if g := judge(c.out, c.link, c.was, false); g.Phase != c.phase || g.Code != c.code || g.Remove != c.remove {
			t.Errorf("%q: %+v", c.out, g)
		}
	}
}
