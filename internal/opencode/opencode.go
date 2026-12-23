// Package opencode keeps one OpenCode session per workspace, on the agent that
// matches its type.
package opencode

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/noa16-06/autonome/internal/scope"
	"github.com/noa16-06/autonome/internal/workspaces"
)

// API calls "opencode api" and returns whether it succeeded and its stdout.
type API func(project, operation string, args ...string) (bool, string, error)

// Model picks a model; the zero value keeps OpenCode's default.
type Model struct{ Provider, ID string }

// Run is the real API.
func Run(project, operation string, args ...string) (bool, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "opencode", append([]string{"api", operation}, args...)...)
	command.Dir = project
	command.WaitDelay = time.Second
	out, err := command.Output()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return false, "", fmt.Errorf("opencode did not answer %s", operation)
	case err != nil && !errors.As(err, &exit):
		return false, "", errors.New("opencode is not installed or not on PATH")
	}
	return err == nil, string(out), nil
}

func head(text string) string {
	runes := []rune(text)
	return string(runes[:min(len(runes), 200)])
}

func body(value any) string {
	data, _ := json.Marshal(value) // maps of strings and bools cannot fail
	return string(data)
}

func setModel(project, session string, model Model, api API) error {
	if model == (Model{}) {
		return nil
	}
	ok, out, err := api(project, "session.switchModel", "--param", "sessionID="+session,
		"-d", body(map[string]any{"model": map[string]string{"providerID": model.Provider, "id": model.ID}}))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("could not select the model from .env: %s", head(out))
	}
	return nil
}

// SessionFor returns the workspace's session id, creating the session if needed.
func SessionFor(project, folder string, w workspaces.Workspace, model Model, api API) (string, error) {
	var agent string
	switch w.Kind {
	case scope.Bounty:
		agent = "bughunter"
	case scope.CTF:
		agent = "ctf"
	default:
		return "", errors.New("the workspace has no valid scope.txt")
	}
	marker := filepath.Join(folder, ".session")
	saved, _ := os.ReadFile(marker)
	if fields := strings.Fields(string(saved)); len(fields) == 2 &&
		fields[1] == agent && strings.HasPrefix(fields[0], "ses_") {
		ok, _, err := api(project, "session.get", "--param", "sessionID="+fields[0])
		if err != nil {
			return "", err
		}
		if ok {
			return fields[0], setModel(project, fields[0], model, api)
		}
	}

	_, out, err := api(project, "session.create", "-d", body(map[string]any{
		"agent":    agent,
		"title":    w.Name,
		"location": map[string]string{"directory": project},
	}))
	if err != nil {
		return "", err
	}
	var created struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(out), &created) != nil || created.Data.ID == "" {
		return "", fmt.Errorf("could not create a session: %s", head(out))
	}
	session := created.Data.ID

	// Queued without starting the agent, so opening a workspace costs nothing.
	note := fmt.Sprintf("Active workspace: %s (type: %s). Its folder is engagements/%s/. "+
		"Read scope.txt there before acting, and work on no other workspace.", w.Name, w.Kind, w.Name)
	ok, out, err := api(project, "session.synthetic", "--param", "sessionID="+session,
		"-d", body(map[string]any{"text": note, "resume": false}))
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("could not tell the agent its workspace: %s", head(out))
	}
	if err := os.WriteFile(marker, []byte(session+" "+agent+"\n"), 0o644); err != nil {
		return "", err
	}
	return session, setModel(project, session, model, api)
}
