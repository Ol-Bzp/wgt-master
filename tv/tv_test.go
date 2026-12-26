package tv

import "testing"

func TestDiagnose(t *testing.T) {
	for _, c := range []struct {
		mode, dev, me string
		open          bool
		want          string
	}{
		{"off", "", "192.168.1.2", false, StateDevOff},
		{"on", "192.168.1.9", "192.168.1.2", true, StateWrongIP},
		{"on", "2.1.168.192", "192.168.1.2", true, StateReversed},
		{"on", "127.0.0.1", "192.168.1.2", false, StateLoopback},
		{"on", "192.168.1.2", "192.168.1.2", false, StateRestart},
		{"on", "192.168.1.2", "192.168.1.2", true, StateReady},
		{"unknown", "", "192.168.1.2", true, StateReady},
		{"unknown", "", "192.168.1.2", false, StateUnknown},
	} {
		if got := diagnose(&TV{DevMode: c.mode, DevIP: c.dev, MyIP: c.me, PortOpen: c.open}); got != c.want {
			t.Errorf("%+v: got %s", c, got)
		}
	}
}

func TestMethod(t *testing.T) {
	for v, want := range map[string]Method{
		"2.3": {true, false, true}, "2.4": {true, false, true}, "4.0": {true, false, true}, "5.0": {false, false, true},
		"6.5": {false, false, true}, "7.0": {false, true, true}, "10.0": {false, true, true}, "": {}, "2.2.1": {true, false, false},
	} {
		if got := MethodFor(v); got != want {
			t.Errorf("%q: %+v", v, got)
		}
	}
}

func TestParse(t *testing.T) {
	if y := yearOf("24_PONTUSM_UHD"); y != 2024 {
		t.Error(y)
	}
	// The length prefix may itself be a printable letter.
	if m := parseCapability("a\x01platform_version:9.0\nsdk_toolpath:/x/y\n"); m["platform_version"] != "9.0" && m["aplatform_version"] == "" {
		t.Error(m)
	}
	if _, err := ParseIP("8.8.8.8"); err == nil {
		t.Error("public address accepted")
	}
	if parseDUID("closed: error\n") != "" || parseDUID("ABCDEFGH12345\r\n") == "" {
		t.Error("duid")
	}
}
