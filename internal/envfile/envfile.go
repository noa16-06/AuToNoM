// Package envfile reads the settings autonome understands from .env. Other names
// are ignored.
package envfile

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

var keys = []string{
	"OPENCODE_API_KEY",
	"OPENROUTER_API_KEY",
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"AUTONOME_MODEL",
}

// Load returns the known settings in the file; a missing file has none.
func Load(path string) (map[string]string, error) {
	text, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("cannot read .env: %w", err)
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimLeft(string(text), "\ufeff"), "\n") {
		line = strings.TrimPrefix(strings.TrimSpace(line), "export ")
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		for _, quote := range []string{`"`, `'`} {
			if len(value) >= 2 && strings.HasPrefix(value, quote) && strings.HasSuffix(value, quote) {
				value = value[1 : len(value)-1]
				break
			}
		}
		if slices.Contains(keys, key) && value != "" {
			values[key] = value
		}
	}
	return values, nil
}

// ModelRef splits "provider/model".
func ModelRef(name string) (provider, model string, err error) {
	provider, model, _ = strings.Cut(name, "/")
	if provider == "" || model == "" {
		// Never repeat the value: a key pasted on the wrong line would be shown.
		return "", "", errors.New("AUTONOME_MODEL must be provider/model; keys go on the *_API_KEY lines")
	}
	return provider, model, nil
}
