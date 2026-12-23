package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/noa16-06/AuToNoM/internal/recon"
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
		{"scan", object{"url": "a.example.com", "extra": 1}},
		{"load", object{}},
	} {
		if failed, text := f.call(c.name, c.arguments); !failed {
			t.Errorf("%s %v: %s", c.name, c.arguments, text)
		}
	}
	f.scope("authorized: no\nallow: *.example.com\n")
	if failed, _ := f.call("scan", object{"url": "a.example.com"}); !failed {
		t.Error("unauthorized scan ran")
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
