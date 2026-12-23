package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/noa16-06/autonome/internal/recon"
)

type fixture struct {
	t      *testing.T
	root   string
	calls  [][]string
	listed []string
	output []byte
	recon  *recon.Recon
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t: t, root: t.TempDir()}
	if err := os.Mkdir(filepath.Join(f.root, "demo"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.recon = recon.New(f.root, func(argv []string, _ time.Duration) ([]byte, string, error) {
		if i := slices.Index(argv, "-l"); i >= 0 {
			text, err := os.ReadFile(argv[i+1])
			if err != nil {
				t.Fatal(err)
			}
			f.listed = strings.Fields(string(text))
		}
		f.calls = append(f.calls, argv)
		return f.output, "", nil
	})
	f.scope("authorized: yes\nallow: *.example.com\ndeny: admin.example.com\n")
	return f
}

func (f *fixture) scope(text string) {
	if err := os.WriteFile(filepath.Join(f.root, "demo", "scope.txt"), []byte(text), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) call(name string, arguments object) (bool, string) {
	arguments["target"] = "demo"
	reply := Handle(f.recon, object{"id": 1, "method": "tools/call",
		"params": object{"name": name, "arguments": arguments}})
	result := reply["result"].(object)
	return result["isError"].(bool), result["content"].([]object)[0]["text"].(string)
}

func (f *fixture) result(name string, arguments object) object {
	failed, text := f.call(name, arguments)
	var result object
	if failed || json.Unmarshal([]byte(text), &result) != nil {
		f.t.Fatalf("%s: %s", name, text)
	}
	return result
}

func TestRefusalsRunNothing(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct {
		name      string
		arguments object
	}{
		{"scan", object{"url": "https://admin.example.com"}},
		{"scan", object{"url": "a.example.com", "severity": []any{"urgent"}}},
		{"fuzz", object{"url": "evil.test"}},
		{"probe", object{"hosts": []any{"evil.test"}}},
		{"probe", object{"hosts": []any{}}},
		{"subdomains", object{"domain": "evil.test"}},
		{"crawl", object{"url": "https://admin.example.com"}},
		{"crawl", object{"url": "https://evil.test/?u=a.example.com"}},
		{"crawl", object{"url": "ftp://a.example.com"}},
		{"ports", object{"host": "admin.example.com"}},
		{"ports", object{"host": "evil.test"}},
		{"ports", object{"host": "--script=vuln"}},
		{"ports", object{"host": "a.example.com evil.test"}},
		{"ports", object{"host": "10.0.0.1-50"}},
		{"ports", object{"url": "a.example.com"}},
		{"scan", object{"url": "a.example.com", "extra": 1}},
		{"load", object{}},
	} {
		if failed, text := f.call(c.name, c.arguments); !failed {
			t.Errorf("%s %v: %s", c.name, c.arguments, text)
		}
	}
	f.scope("authorized: no\nallow: *.example.com\n")
	for name, key := range map[string]string{"scan": "url", "crawl": "url", "ports": "host"} {
		if failed, _ := f.call(name, object{key: "a.example.com"}); !failed {
			t.Errorf("unauthorized %s ran", name)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("tools ran: %v", f.calls)
	}
}

func TestProbeSendsOnlyInScopeHosts(t *testing.T) {
	f := newFixture(t)
	result := f.result("probe", object{"hosts": []any{"a.example.com", "admin.example.com", "evil.test"}})
	if !slices.Equal(f.listed, []string{"a.example.com"}) || len(result["refused"].([]any)) != 2 {
		t.Errorf("listed %v, result %v", f.listed, result)
	}
}

func TestScanLimitsAndRawOutput(t *testing.T) {
	f := newFixture(t)
	f.output = []byte("{\"template-id\": \"t\"}\n")
	result := f.result("scan", object{"url": "https://a.example.com/x"})
	argv := f.calls[0]
	if argv[slices.Index(argv, "-rl")+1] != "5" {
		t.Errorf("rate: %v", argv)
	}
	for _, flag := range []string{"-ni", "-dr", "-etags"} {
		if !slices.Contains(argv, flag) {
			t.Errorf("%s missing", flag)
		}
	}
	saved := filepath.Base(result["raw_file"].(string))
	data, err := os.ReadFile(filepath.Join(f.root, "demo", "raw", saved))
	if err != nil || !bytes.Equal(data, f.output) {
		t.Errorf("raw file: %q, %v", data, err)
	}
}

func value(argv []string, flag string) string {
	if i := slices.Index(argv, flag); i >= 0 {
		return argv[i+1]
	}
	return ""
}

func TestCrawlStaysOnTheSite(t *testing.T) {
	f := newFixture(t)
	f.output = []byte(`{"request":{"endpoint":"https://a.example.com:8443/x"},"response":{"status_code":200}}
{"request":{"endpoint":"https://a.example.com:8443/logout"},"error":"out of scope"}
{"request":{"endpoint":"https://admin.example.com/"},"error":"out of scope"}
{"request":{"endpoint":"https://evil.test/"},"error":"out of scope"}
`)
	result := f.result("crawl", object{"url": "https://a.example.com:8443/start"})
	argv := f.calls[0]
	if value(argv, "-u") != "https://a.example.com:8443" || value(argv, "-rl") != "5" || value(argv, "-c") != "5" {
		t.Errorf("target or rate: %v", argv)
	}
	for _, flag := range []string{"-dr", "-ns"} {
		if !slices.Contains(argv, flag) {
			t.Errorf("%s missing", flag)
		}
	}
	inside, skip := regexp.MustCompile(value(argv, "-cs")), regexp.MustCompile(value(argv, "-cos"))
	if strings.Contains(value(argv, "-cs")+value(argv, "-cos"), ",") {
		t.Error("katana splits patterns at commas")
	}
	for link, want := range map[string]bool{
		"https://a.example.com:8443":                        true,
		"https://a.example.com:8443/api/v1":                 true,
		"https://a.example.com:8443?q=1":                    true,
		"https://a.example.com:84430/":                      false,
		"https://a.example.com:8443.evil.test/":             false,
		"https://a.example.com:8443@evil.test/":             false,
		"https://a.example.com/":                            false,
		"http://a.example.com:8443/":                        false,
		"https://aXexample.com:8443/":                       false,
		"https://evil.test/https://a.example.com:8443/":     false,
		"https://a.example.com:8443/logout":                 false,
		"https://a.example.com:8443/Sign-Out?next=/":        false,
		"https://a.example.com:8443/account?do=delete&id=1": false,
	} {
		if got := inside.MatchString(link) && !skip.MatchString(link); got != want {
			t.Errorf("%s: visited %v", link, got)
		}
	}
	if skip.MatchString("https://remove.example.com/about") {
		t.Error("a host name counted as a side effect")
	}
	got, _ := json.Marshal([]any{result["total"], result["found_not_visited"], result["out_of_scope_discovered"]})
	if string(got) != `[1,["https://a.example.com:8443/logout"],["admin.example.com","evil.test"]]` {
		t.Errorf("result: %s", got)
	}
}

func TestPorts(t *testing.T) {
	f := newFixture(t)
	f.output = []byte(`<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><address addr="192.0.2.1"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
<port protocol="tcp" portid="25"><state state="filtered"/></port></ports></host></nmaprun>`)
	result := f.result("ports", object{"host": "https://a.example.com:8443/x"})
	argv := f.calls[0]
	if argv[len(argv)-1] != "a.example.com" || value(argv, "--max-rate") != "5" || !slices.Contains(argv, "-sT") {
		t.Errorf("command: %v", argv)
	}
	got, _ := json.Marshal(result["results"])
	if string(got) != `[{"ip":"192.0.2.1","port":443,"protocol":"tcp","usual_service":"https"}]` {
		t.Errorf("results: %s", got)
	}
	// nmap exits with 0 on a name it cannot resolve: that is not "no open ports".
	for _, output := range []string{`<nmaprun></nmaprun>`, `<nmaprun><host>`, ``} {
		f.output = []byte(output)
		if failed, text := f.call("ports", object{"host": "a.example.com"}); !failed {
			t.Errorf("%q gave a result: %s", output, text)
		}
	}
}

func TestDiscoveryKeepsTheTestingWindow(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	f.scope("authorized: yes\nallow: *.example.com\nhours: " + now.Add(2*time.Hour).Format("15:04") + "-" +
		now.Add(3*time.Hour).Format("15:04") + " UTC\n")
	for name, key := range map[string]string{"crawl": "url", "ports": "host"} {
		if failed, _ := f.call(name, object{key: "a.example.com"}); !failed {
			t.Errorf("%s ran outside the testing window", name)
		}
	}
}

func TestRawMustNotBeASymlink(t *testing.T) {
	f := newFixture(t)
	if err := os.Symlink(t.TempDir(), filepath.Join(f.root, "demo", "raw")); err != nil {
		t.Fatal(err)
	}
	if failed, text := f.call("scan", object{"url": "a.example.com"}); !failed {
		t.Errorf("saved through a symlink: %s", text)
	}
}

func TestSubdomainsSplitByScope(t *testing.T) {
	f := newFixture(t)
	f.output = []byte("{\"host\":\"a.example.com\"}\n{\"host\":\"admin.example.com\"}\n")
	result := f.result("subdomains", object{"domain": "example.com"})
	inside, _ := json.Marshal(result["in_scope"])
	outside, _ := json.Marshal(result["out_of_scope_discovered"])
	if string(inside) != `["a.example.com"]` || string(outside) != `["admin.example.com"]` {
		t.Errorf("%s %s", inside, outside)
	}
}

func TestServe(t *testing.T) {
	in := strings.NewReader(`{"id": 12345678901234567, "method": "ping"}
{"method": "notifications/initialized"}

not json
{"id": 1} trailing
[1]`)
	var out bytes.Buffer
	Serve(newFixture(t).recon, in, &out)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{`"id":12345678901234567`, "-32700", "-32700", "-32600"}
	if len(lines) != len(want) {
		t.Fatalf("got %q", lines)
	}
	for i, part := range want {
		if !strings.Contains(lines[i], part) {
			t.Errorf("line %d: %s", i, lines[i])
		}
	}
}
