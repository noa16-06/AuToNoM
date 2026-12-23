// Package cli is the autonome command. Without a subcommand it opens the
// workspace screen.
package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/noa16-06/autonome/internal/mcp"
	"github.com/noa16-06/autonome/internal/recon"
	"github.com/noa16-06/autonome/internal/scope"
	"github.com/noa16-06/autonome/internal/tui"
	"github.com/noa16-06/autonome/internal/workspaces"
)

const usage = `Usage: autonome [command]

Bug bounty and CTF workspaces on OpenCode. Without a command, opens the
workspace screen.

Commands:
  list          show workspaces and their status
  new <name>    create a workspace (asks questions)
  open <name>   open a workspace in OpenCode
  edit <name>   edit a workspace's scope.txt
  mcp           run the recon MCP server on stdio`

func existing(name string) (workspaces.Workspace, error) {
	root := tui.Root()
	dir, err := scope.EngagementDir(root, name)
	if err != nil {
		return workspaces.Workspace{}, err
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return workspaces.Workspace{}, fmt.Errorf("no workspace named %q; see 'autonome list'", name)
	}
	return workspaces.Describe(root, name), nil
}

func create(name string) error {
	root := tui.Root()
	dir, err := scope.EngagementDir(root, name)
	if err != nil {
		return err
	}
	if _, err := os.Stat(dir); err == nil {
		return fmt.Errorf("workspace %q already exists", name)
	}
	answers := []string{name}
	lines := bufio.NewScanner(os.Stdin)
	for _, question := range workspaces.Questions[1:] {
		fmt.Printf("%s: ", question)
		if !lines.Scan() {
			return errors.New("cancelled")
		}
		answers = append(answers, strings.TrimSpace(lines.Text()))
	}
	if err := workspaces.Create(root, answers); err != nil {
		return err
	}
	fmt.Printf("created %s: %s\n", name, workspaces.Describe(root, name).Status)
	return nil
}

func list() {
	items := workspaces.List(tui.Root())
	for _, item := range items {
		fmt.Printf("%-28s %-8s %s\n", item.Name, item.KindName(), item.Status)
	}
	if len(items) == 0 {
		fmt.Println("no workspaces yet: autonome new <name>")
	}
}

func dispatch(args []string) (int, error) {
	switch {
	case len(args) == 0:
		return 0, tui.Run()
	case len(args) == 1 && (args[0] == "-h" || args[0] == "--help"):
		fmt.Println(usage)
	case len(args) == 1 && args[0] == "list":
		list()
	case len(args) == 1 && args[0] == "mcp":
		mcp.Serve(recon.FromEnv(), os.Stdin, os.Stdout)
	case len(args) == 2 && args[0] == "new":
		return 0, create(args[1])
	case len(args) == 2 && args[0] == "edit":
		item, err := existing(args[1])
		if err != nil {
			return 0, err
		}
		message, err := tui.EditWorkspace(item)
		if err != nil {
			return 0, err
		}
		fmt.Println(message)
	case len(args) == 2 && args[0] == "open":
		item, err := existing(args[1])
		if err != nil {
			return 0, err
		}
		return 0, tui.OpenWorkspace(tui.Project(), item.Name)
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2, nil
	}
	return 0, nil
}

// Run runs one command and returns the exit code.
func Run(args []string) int {
	code, err := dispatch(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "autonome:", err)
		return 1
	}
	return code
}
