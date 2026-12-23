package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/noa16-06/autonome/internal/envfile"
	"github.com/noa16-06/autonome/internal/opencode"
	"github.com/noa16-06/autonome/internal/workspaces"
)

// The test binary doubles as the autonome command.
func TestMain(m *testing.M) {
	if os.Getenv("AUTONOME_TEST_CLI") == "1" {
		os.Exit(Run(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func home(t *testing.T) string {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "engagements"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func run(t *testing.T, dir, input string, args ...string) (int, string) {
	t.Helper()
	command := exec.Command(os.Args[0], args...)
	// No OpenCode on PATH: a refusal must happen before it is needed.
	command.Env = []string{"AUTONOME_TEST_CLI=1", "AUTONOME_HOME=" + dir, "PATH=/nonexistent"}
	command.Stdin = strings.NewReader(input)
	out, _ := command.CombinedOutput()
	return command.ProcessState.ExitCode(), string(out)
}

func TestNewThenList(t *testing.T) {
	dir := home(t)
	if code, out := run(t, dir, "ctf\n10.0.0.5\n\n\n\nyes\n", "new", "box"); code != 0 {
		t.Fatal(out)
	}
	_, out := run(t, dir, "", "list")
	if !slices.Equal(strings.Fields(out), []string{"box", "ctf", "authorized"}) {
		t.Errorf("listed %q", out)
	}
}

func TestOnlyYesAuthorizesAndUnauthorizedIsNotOpened(t *testing.T) {
	dir := home(t)
	run(t, dir, "ctf\n\n\n\n\ny\n", "new", "box")
	if _, out := run(t, dir, "", "list"); !strings.Contains(out, "not authorized") {
		t.Errorf("listed %q", out)
	}
	if code, out := run(t, dir, "", "open", "box"); code != 1 || !strings.Contains(out, "not authorized") {
		t.Errorf("%d %q", code, out)
	}
}

func TestBadNamesAndBadInputLeaveNothing(t *testing.T) {
	dir := home(t)
	for _, args := range [][]string{{"open", "missing"}, {"edit", "../x"}, {"new", "../x"}} {
		if code, out := run(t, dir, "", args...); code != 1 {
			t.Errorf("%v: %d %q", args, code, out)
		}
	}
	for _, input := range []string{
		"pentest\n\n\n\n\nyes\n",
		"ctf\na.test/path\n\n\n\nyes\n",
		"ctf\n\n\n\nx # authorized\nyes\n",
		"ctf\n\n\n\nx\u2028allow: a.test\nyes\n",
		"ctf\n",
	} {
		if code, out := run(t, dir, input, "new", "a"); code != 1 {
			t.Errorf("%q: %d %q", input, code, out)
		}
	}
	if code, _ := run(t, dir, "", "nonsense"); code != 2 {
		t.Errorf("unknown command: %d", code)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "engagements")); len(entries) != 0 {
		t.Errorf("left behind: %v", entries)
	}
}

func TestSessionIsCreatedThenReused(t *testing.T) {
	dir := home(t)
	root := filepath.Join(dir, "engagements")
	if err := workspaces.Create(root, []string{"box", "ctf", "", "", "", "", "yes"}); err != nil {
		t.Fatal(err)
	}
	item := workspaces.Describe(root, "box")
	var operations, arguments []string
	api := func(_, operation string, args ...string) (bool, string, error) {
		operations = append(operations, operation)
		arguments = append(arguments, strings.Join(args, " "))
		return true, `{"data": {"id": "ses_1"}}`, nil
	}
	for range 2 {
		session, err := opencode.SessionFor(dir, filepath.Join(root, "box"), item, opencode.Model{}, api)
		if err != nil || session != "ses_1" {
			t.Fatal(session, err)
		}
	}
	if !slices.Equal(operations, []string{"session.create", "session.synthetic", "session.get"}) {
		t.Errorf("operations: %v", operations)
	}
	if !strings.Contains(arguments[0], `"agent":"ctf"`) || !strings.Contains(arguments[1], `"resume":false`) {
		t.Errorf("arguments: %v", arguments)
	}
}

func TestEnvFileSettings(t *testing.T) {
	dir := home(t)
	path := filepath.Join(dir, ".env")
	text := "# note\nexport OPENROUTER_API_KEY=\"sk-or-test\"\r\n" +
		"AUTONOME_MODEL=openrouter/vendor/model\nOPENAI_API_KEY=\nPATH=/tmp/evil\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	values, err := envfile.Load(path)
	if err != nil || len(values) != 2 || values["OPENROUTER_API_KEY"] != "sk-or-test" {
		t.Errorf("%v %v", values, err)
	}
	if values, err := envfile.Load(filepath.Join(dir, "missing")); err != nil || len(values) != 0 {
		t.Errorf("missing file: %v %v", values, err)
	}
	provider, model, err := envfile.ModelRef("openrouter/vendor/model")
	if err != nil || provider != "openrouter" || model != "vendor/model" {
		t.Errorf("%s %s %v", provider, model, err)
	}
	if _, _, err := envfile.ModelRef("oc_sk_not_a_real_key"); err == nil || strings.Contains(err.Error(), "oc_sk") {
		t.Errorf("error: %v", err)
	}
}
