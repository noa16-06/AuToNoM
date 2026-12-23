// Package tui has the screens: the workspace list and the new-workspace form.
package tui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/gdamore/tcell/v2"

	"github.com/noa16-06/autonome/internal/envfile"
	"github.com/noa16-06/autonome/internal/opencode"
	"github.com/noa16-06/autonome/internal/workspaces"
)

var reds = []int{52, 88, 124, 160, 196, 203, 217}

const help = "enter open   n new   e edit scope   q quit"

// Project is the checkout that holds .opencode/, opencode.json and engagements/.
func Project() string {
	dir, ok := os.LookupEnv("AUTONOME_HOME")
	if !ok {
		dir = "."
	}
	if absolute, err := filepath.Abs(dir); err == nil {
		return absolute
	}
	return dir
}

// Root is the folder that holds the workspaces.
func Root() string { return filepath.Join(Project(), "engagements") }

func newScreen() (tcell.Screen, error) {
	screen, err := tcell.NewScreen()
	if err != nil {
		return nil, err
	}
	return screen, screen.Init()
}

func red(shade int) tcell.Style {
	return tcell.StyleDefault.Foreground(tcell.PaletteColor(reds[shade]))
}

// put writes text at (x, y), cut to the screen.
func put(screen tcell.Screen, x, y int, text string, style tcell.Style) {
	width, height := screen.Size()
	if y >= height {
		return
	}
	for _, r := range text {
		if x >= width-1 {
			return
		}
		screen.SetContent(x, y, r, nil, style)
		x++
	}
}

func drawLogo(screen tcell.Screen, step int, stars []star) int {
	width, height := screen.Size()
	if width <= logoWidth || height < logoHeight+9 {
		put(screen, 2, 0, "autonome", red(4).Bold(true))
		return 2
	}
	for _, c := range cells(step, stars) {
		put(screen, c.x, c.y, string(c.char), red(c.shade))
	}
	return logoHeight + 1
}

type action int

const (
	quit action = iota
	create
	edit
	open
)

func listScreen(selected *int, message string) (action, workspaces.Workspace, error) {
	var none workspaces.Workspace
	screen, err := newScreen()
	if err != nil {
		return quit, none, err
	}
	defer screen.Fini()
	events, done := make(chan tcell.Event), make(chan struct{})
	defer close(done)
	go screen.ChannelEvents(events, done)
	tick := time.NewTicker(60 * time.Millisecond)
	defer tick.Stop()

	stars := makeStars(45)
	var items []workspaces.Workspace
	for step := 0; ; step += 2 {
		if step%40 == 0 {
			items = workspaces.List(Root())
		}
		*selected = max(0, min(*selected, len(items)-1))
		screen.Clear()
		top := drawLogo(screen, step, stars)
		put(screen, 2, top, "WORKSPACES", red(4).Bold(true))
		_, height := screen.Size()
		rows := max(1, height-top-5)
		first := max(0, *selected+1-rows)
		if len(items) == 0 {
			put(screen, 4, top+2, "none yet: press n", tcell.StyleDefault)
		}
		for line := first; line < min(len(items), first+rows); line++ {
			item := items[line]
			marker, style := ' ', tcell.StyleDefault
			if line == *selected {
				marker, style = '>', red(5).Bold(true)
			}
			text := fmt.Sprintf("%c %-28.28s %-8s %s", marker, item.Name, item.KindName(), item.Status)
			put(screen, 2, top+2+line-first, text, style)
		}
		put(screen, 2, max(0, height-2), message, red(5))
		put(screen, 2, max(0, height-1), help, tcell.StyleDefault.Dim(true))
		screen.Show()

		select {
		case <-tick.C:
		case event := <-events:
			key, ok := event.(*tcell.EventKey)
			if !ok {
				continue
			}
			switch {
			case key.Key() == tcell.KeyCtrlC || key.Key() == tcell.KeyEscape || key.Rune() == 'q':
				return quit, none, nil
			case key.Key() == tcell.KeyUp || key.Rune() == 'k':
				*selected--
			case key.Key() == tcell.KeyDown || key.Rune() == 'j':
				*selected++
			case key.Rune() == 'n':
				return create, none, nil
			case key.Rune() == 'e' && len(items) > 0:
				return edit, items[max(0, min(*selected, len(items)-1))], nil
			case key.Key() == tcell.KeyEnter && len(items) > 0:
				return open, items[max(0, min(*selected, len(items)-1))], nil
			}
		}
	}
}

// ask reads one line of text. ok is false if cancelled.
func ask(screen tcell.Screen, line int, question string) (answer string, ok bool) {
	put(screen, 2, line, question, red(5))
	var text []rune
	for {
		width, _ := screen.Size()
		shown := text[max(0, len(text)-max(0, width-6)):]
		for x := 4; x < width; x++ {
			screen.SetContent(x, line+1, ' ', nil, tcell.StyleDefault)
		}
		put(screen, 4, line+1, string(shown), tcell.StyleDefault)
		screen.ShowCursor(4+len(shown), line+1)
		screen.Show()
		switch event := screen.PollEvent().(type) {
		case nil:
			return "", false
		case *tcell.EventKey:
			switch event.Key() {
			case tcell.KeyCtrlC, tcell.KeyEscape:
				return "", false
			case tcell.KeyEnter:
				return strings.TrimSpace(string(text)), true
			case tcell.KeyBackspace, tcell.KeyBackspace2:
				if len(text) > 0 {
					text = text[:len(text)-1]
				}
			case tcell.KeyRune:
				if !unicode.IsControl(event.Rune()) && len(text) < 200 {
					text = append(text, event.Rune())
				}
			}
		}
	}
}

// newForm returns a message for the list screen.
func newForm() (string, error) {
	screen, err := newScreen()
	if err != nil {
		return "", err
	}
	defer screen.Fini()
	title := red(4).Bold(true)
	put(screen, 2, 0, "NEW WORKSPACE   (Esc cancels)", title)
	var answers []string
	line := 2
	for _, question := range workspaces.Questions {
		if _, height := screen.Size(); line+2 > height {
			screen.Clear()
			line = 0
		}
		answer, ok := ask(screen, line, question)
		if !ok {
			return "cancelled", nil
		}
		answers = append(answers, answer)
		line += 3
	}
	if err := workspaces.Create(Root(), answers); err != nil {
		return "not created: " + err.Error(), nil
	}
	return "created " + answers[0], nil
}

// interactive runs a program on the terminal. Its exit status is its own business.
func interactive(command *exec.Cmd) error {
	command.Stdin, command.Stdout, command.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := command.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return nil
	}
	return err
}

// EditWorkspace opens scope.txt in the user's editor.
func EditWorkspace(item workspaces.Workspace) (string, error) {
	path := filepath.Join(Root(), item.Name, "scope.txt")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := copyFile(filepath.Join(Root(), "scope.example.txt"), path); err != nil {
			return "", fmt.Errorf("cannot create scope.txt: %w", err)
		}
	}
	editor, ok := os.LookupEnv("VISUAL")
	if !ok {
		editor = os.Getenv("EDITOR")
	}
	words := strings.Fields(editor)
	if len(words) == 0 {
		words = []string{"vi"}
	}
	if err := interactive(exec.Command(words[0], append(words[1:], path)...)); err != nil {
		return "", fmt.Errorf("cannot start the editor: %w", err)
	}
	return item.Name + ": " + workspaces.Describe(Root(), item.Name).Status, nil
}

func copyFile(from, to string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(target, source)
	return errors.Join(err, target.Close())
}

// OpenWorkspace opens an authorized workspace in OpenCode.
func OpenWorkspace(project, name string) error {
	// Re-read: the list on screen may be a few seconds old.
	root := filepath.Join(project, "engagements")
	item := workspaces.Describe(root, name)
	if !item.Ready() {
		return fmt.Errorf("%s: %s. Edit its scope.txt first.", name, item.Status)
	}
	fmt.Printf("Opening %s in OpenCode...\n", name)
	settings, err := envfile.Load(filepath.Join(project, ".env"))
	if err != nil {
		return err
	}
	chosen := os.Getenv("AUTONOME_MODEL")
	if chosen == "" {
		chosen = settings["AUTONOME_MODEL"]
	}
	var model opencode.Model
	if chosen != "" {
		if model.Provider, model.ID, err = envfile.ModelRef(chosen); err != nil {
			return err
		}
	}
	session, err := opencode.SessionFor(project, filepath.Join(root, name), item, model, opencode.Run)
	if err != nil {
		return err
	}
	args := []string{"--session", session}
	if len(settings) > 0 {
		// The background service never sees our environment; a private one does.
		args = append(args, "--standalone")
	}
	command := exec.Command("opencode", args...)
	command.Dir = project
	command.Env = command.Environ()
	// Variables already set in the shell win over .env.
	for key, value := range settings {
		if _, set := os.LookupEnv(key); !set {
			command.Env = append(command.Env, key+"="+value)
		}
	}
	if err := interactive(command); err != nil {
		return fmt.Errorf("cannot start opencode: %w", err)
	}
	return nil
}

// Run shows the workspace screen until the user quits.
func Run() error {
	selected, message := 0, ""
	for {
		chosen, item, err := listScreen(&selected, message)
		if err != nil {
			return err
		}
		message = ""
		switch chosen {
		case quit:
			return nil
		case create:
			if message, err = newForm(); err != nil {
				return err
			}
		case edit:
			if message, err = EditWorkspace(item); err != nil {
				message = err.Error()
			}
		case open:
			if err := OpenWorkspace(Project(), item.Name); err != nil {
				message = err.Error()
			}
		}
	}
}
