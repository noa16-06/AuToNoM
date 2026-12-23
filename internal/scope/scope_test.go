package scope

import "testing"

const text = `
program: test
authorized: yes   # comment
allow: *.example.com
allow: api.other.test
allow: 10.0.0.0/30
deny: admin.example.com
deny: *.internal.example.com
rate_limit: 300 req/min
`

func parsed(t *testing.T, text string) *Scope {
	t.Helper()
	s, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMatching(t *testing.T) {
	s := parsed(t, text)
	for _, host := range []string{"a.example.com", "x.y.example.com", "api.other.test", "10.0.0.1"} {
		if ok, _ := s.CheckHost(host); !ok {
			t.Errorf("%s refused", host)
		}
	}
	for _, host := range []string{
		"example.com", "evilexample.com", "a.example.com.evil.test", "admin.example.com",
		"internal.example.com", "db.internal.example.com", "10.0.0.9", "::ffff:10.0.0.1", "other.test",
	} {
		if ok, _ := s.CheckHost(host); ok {
			t.Errorf("%s allowed", host)
		}
	}
}

func TestRateAndAuthorization(t *testing.T) {
	s := parsed(t, text)
	if s.Rate != 5 || !s.Authorized {
		t.Errorf("rate %d, authorized %v", s.Rate, s.Authorized)
	}
	if got := parsed(t, "rate_limit: 99999999999999999999 req/s").Rate; got != MaxRate {
		t.Errorf("huge rate gave %d", got)
	}
	for _, text := range []string{"authorized: no", "authorized: y", ""} {
		if parsed(t, text).Authorized {
			t.Errorf("%q authorized", text)
		}
	}
}

func TestFailsClosed(t *testing.T) {
	for _, text := range []string{
		"denny: a.example.com",
		"deny: example.com/login",
		"deny: 10.0.0.1/24",
		"rate_limit: fast",
		"rate_limit: 10 req/min",
		"hours: nights",
		"type: pentest",
		"authorized: no\nauthorized: yes",
		"allow: \u0130.example.com", // strings.ToLower would make this "i"
		"l\u0130mit: 1",
		"allow: fe80::1%eth0",
		"allow: fe80::%eth0/64",
		"authorized: yes\xff",
		"\ufeffauthorized: yes",
	} {
		if _, err := Parse(text); err == nil {
			t.Errorf("%q accepted", text)
		}
	}
}

func TestTargets(t *testing.T) {
	got, err := ParseTarget("HTTPS://A.Example.com.:8443/x")
	if err != nil || got != (Target{Host: "a.example.com", Port: 8443, Scheme: "https"}) {
		t.Errorf("got %+v, %v", got, err)
	}
	for _, bad := range []string{
		"-oX", "a.com,b.com", "a b", "ftp://a.example.com", "https://a.example.com@evil.test",
		"https://evil.test\\@a.example.com", "127.1", "0x7f000001", "010.0.0.1", "a.example.com/path",
		"ａ.example.com", "a.example.com:65536", "a.example.com:+80", "[fe80::1%eth0]", "[1.2.3.4]", "",
	} {
		if got, err := ParseTarget(bad); err == nil {
			t.Errorf("%q accepted as %+v", bad, got)
		}
	}
	for _, bad := range []string{"\u0130.example.com", "\u212a.example.com"} {
		if got, err := NormalizeHost(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestEngagementNames(t *testing.T) {
	for _, bad := range []string{"..", "../x", "a/b", "-a", ""} {
		if _, err := EngagementDir("engagements", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWindowWrapsMidnight(t *testing.T) {
	s := parsed(t, "hours: 23:00-01:00 UTC")
	for hour, want := range map[int]int{0: 1800, 23: 5400, 12: 0} {
		if left, restricted := s.SecondsLeftAt(hour*3600 + 1800); !restricted || left != want {
			t.Errorf("hour %d: %d, %v", hour, left, restricted)
		}
	}
}

func TestEnumeration(t *testing.T) {
	s := parsed(t, text)
	for domain, want := range map[string]bool{
		"example.com": true, "other.test": false, "internal.example.com": false,
	} {
		if ok, _ := s.CheckEnumeration(domain); ok != want {
			t.Errorf("%s: %v", domain, ok)
		}
	}
}
