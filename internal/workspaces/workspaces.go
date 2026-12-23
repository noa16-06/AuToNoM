// Package workspaces manages the folders under engagements/; scope.txt is the
// only truth.
package workspaces

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/noa16-06/autonome/internal/scope"
)

// Questions for a new workspace, in the order Create expects the answers.
var Questions = []string{
	"Name (letters, digits, . _ -)",
	"Type: bounty or ctf",
	"Allowed hosts, IPs or CIDRs, comma separated (e.g. *.example.com)",
	"Off-limits hosts, comma separated (empty for none)",
	"Max requests per second (empty for 5)",
	"Program rules or notes (empty for none)",
	"Are you authorized to test these targets? Type yes to confirm",
}

// Workspace is one folder under engagements/. Kind is empty without a valid scope.
type Workspace struct {
	Name   string
	Kind   scope.Kind
	Status string
}

// Ready reports whether the workspace may be opened.
func (w Workspace) Ready() bool { return w.Status == "authorized" }

// KindName is the type, or "?".
func (w Workspace) KindName() string {
	if w.Kind == "" {
		return "?"
	}
	return string(w.Kind)
}

// Describe reads a workspace's status from its scope.txt.
func Describe(root, name string) Workspace {
	w := Workspace{Name: name}
	if _, err := os.Stat(filepath.Join(root, name, "scope.txt")); err != nil {
		w.Status = "scope missing"
		return w
	}
	s, err := scope.Load(root, name)
	switch {
	case err != nil:
		w.Status = "scope invalid"
	case s.Authorized:
		w.Kind, w.Status = s.Kind, "authorized"
	default:
		w.Kind, w.Status = s.Kind, "not authorized"
	}
	return w
}

// List describes every workspace, sorted by name.
func List(root string) []Workspace {
	entries, _ := os.ReadDir(root)
	var items []Workspace
	for _, entry := range entries {
		// IsDir does not follow symlinks.
		if _, err := scope.EngagementDir(root, entry.Name()); err == nil && entry.IsDir() {
			items = append(items, Describe(root, entry.Name()))
		}
	}
	return items
}

// Create makes a workspace from typed answers. Everything is validated first,
// and only a literal "yes" marks it authorized.
func Create(root string, answers []string) error {
	if len(answers) != len(Questions) {
		return errors.New("expected one answer per field")
	}
	name, kind, allow, deny := answers[0], strings.ToLower(answers[1]), answers[2], answers[3]
	rate, notes, authorized := strings.TrimSpace(answers[4]), answers[5], answers[6]
	path, err := scope.EngagementDir(root, name)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("workspace %q already exists", name)
	}
	for _, value := range []string{kind, allow, deny, rate, notes} {
		if strings.ContainsRune(value, '#') || strings.IndexFunc(value, scope.IsLineBreak) >= 0 {
			return errors.New("'#' and line breaks are not allowed")
		}
	}
	yes := "no"
	if strings.ToLower(strings.TrimSpace(authorized)) == "yes" {
		yes = "yes"
	}
	if rate == "" {
		rate = "5"
	}
	lines := []string{"type: " + kind, "program: " + name, "authorized: " + yes}
	for _, list := range [][2]string{{"allow", allow}, {"deny", deny}} {
		for _, item := range strings.Split(list[1], ",") {
			if item = strings.TrimSpace(item); item != "" {
				lines = append(lines, list[0]+": "+item)
			}
		}
	}
	lines = append(lines, "rate_limit: "+rate+" req/s", "hours: any", "notes: "+notes)
	text := strings.Join(lines, "\n") + "\n"
	if _, err := scope.Parse(text); err != nil {
		return err
	}
	for _, folder := range []string{"raw", "findings", "reports"} {
		if err := os.MkdirAll(filepath.Join(path, folder), 0o755); err != nil {
			return fmt.Errorf("cannot create the workspace: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(path, "scope.txt"), []byte(text), 0o644); err != nil {
		return fmt.Errorf("cannot create the workspace: %w", err)
	}
	return nil
}
