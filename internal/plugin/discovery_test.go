package plugin

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverFindsExecutableAndInvalidPlugins(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "pcce-demo")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\necho demo\n"), 0755); err != nil {
		t.Fatal(err)
	}
	nonExecPath := filepath.Join(dir, "pcce-noexec")
	if err := os.WriteFile(nonExecPath, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	found := Discover()
	if len(found) != 2 {
		t.Fatalf("Discover returned %d plugins, want 2: %+v", len(found), found)
	}
	byName := map[string]Discovery{}
	for _, d := range found {
		byName[d.Name] = d
	}
	if d, ok := byName["demo"]; !ok || !d.Executable || d.Error != "" {
		t.Fatalf("unexpected demo plugin: %+v", d)
	}
	if d, ok := byName["noexec"]; !ok || d.Executable || d.Error == "" {
		t.Fatalf("unexpected noexec plugin: %+v", d)
	}
	path, ok := Lookup("demo")
	if !ok || path != execPath {
		t.Fatalf("Lookup = %q, %v; want %q", path, ok, execPath)
	}
	if _, ok := Lookup("missing"); ok {
		t.Fatalf("Lookup missing should fail")
	}
}
