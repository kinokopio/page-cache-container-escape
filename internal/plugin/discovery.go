// Package plugin discovers and executes kubectl-style external pcce-* plugins.
package plugin

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const binaryPrefix = "pcce-"

type Discovery struct {
	Name       string
	Source     string
	Executable bool
	Error      string
}

// Discover scans PATH for pcce-<name> executables.
func Discover() []Discovery {
	var found []Discovery
	seenPath := map[string]bool{}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, binaryPrefix) {
				continue
			}
			pluginName := strings.TrimPrefix(name, binaryPrefix)
			if pluginName == "" {
				continue
			}
			path := filepath.Join(dir, name)
			if seenPath[path] {
				continue
			}
			seenPath[path] = true
			info, err := os.Stat(path)
			if err != nil {
				found = append(found, Discovery{Name: pluginName, Source: path, Error: err.Error()})
				continue
			}
			if info.IsDir() {
				continue
			}
			d := Discovery{Name: pluginName, Source: path, Executable: info.Mode()&0111 != 0}
			if !d.Executable {
				d.Error = "not executable"
			}
			found = append(found, d)
		}
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].Name != found[j].Name {
			return found[i].Name < found[j].Name
		}
		return found[i].Source < found[j].Source
	})
	return found
}

// Lookup finds an executable plugin byte name on PATH.
func Lookup(name string) (string, bool) {
	path, err := exec.LookPath(binaryPrefix + name)
	if err != nil {
		return "", false
	}
	return path, true
}

type Streams struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Run executes an external plugin, forwarding stdio and exit code.
func Run(ctx context.Context, path string, args []string, streams Streams) (int, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = streams.Stdin
	cmd.Stdout = streams.Stdout
	cmd.Stderr = streams.Stderr
	cmd.Env = append(os.Environ(), "PCCE_PLUGIN=1")
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}
