package cli

import "testing"

func TestEnrollTransportRules(t *testing.T) {
	cases := []struct {
		server                 string
		pins                   int
		insecureHTTP, insecure bool
		ok                     bool
	}{
		{"http://10.0.0.1:3020", 0, false, false, false},
		{"http://10.0.0.1:3020", 0, true, false, true},
		{"http://10.0.0.1:3020", 1, true, false, false}, // a pin cannot protect http
		{"https://z.example", 0, false, false, false},
		{"https://z.example", 0, false, true, true},
		{"https://z.example", 1, false, false, true},
		{"ftp://z.example", 0, true, true, false},
		{"z.example", 0, true, true, false},
	}
	for _, c := range cases {
		err := checkEnrollTransport(c.server, c.pins, c.insecureHTTP, c.insecure)
		if (err == nil) != c.ok {
			t.Errorf("%s pins=%d http=%t nopin=%t: err=%v", c.server, c.pins, c.insecureHTTP, c.insecure, err)
		}
	}
}
