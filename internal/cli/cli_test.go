package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"page-cache-container-escape/internal/cmdutil"
)

func runCLI(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	streams := cmdutil.IOStreams{In: strings.NewReader(""), Out: &out, ErrOut: &errOut}
	code := Execute(args, streams)
	return code, out.String(), errOut.String()
}

func TestVersionCommand(t *testing.T) {
	code, out, errOut := runCLI("version")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "Version:") || !strings.Contains(out, "Platform:") {
		t.Fatalf("unexpected version output:\n%s", out)
	}
}

func TestVersionJSONOutput(t *testing.T) {
	code, out, errOut := runCLI("version", "-o", "json")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%s", code, errOut)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if decoded["kind"] != "VersionReport" {
		t.Fatalf("kind = %v", decoded["kind"])
	}
}

func TestPrimitiveListTable(t *testing.T) {
	code, out, errOut := runCLI("primitive", "list")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%s", code, errOut)
	}
	for _, want := range []string{"NAME", "copyfail", "dirtywrap", "AF_ALG", "tls module"} {
		if !strings.Contains(out, want) {
			t.Fatalf("primitive list missing %q:\n%s", want, out)
		}
	}
}

func TestUnknownFlagIsUsageError(t *testing.T) {
	code, _, errOut := runCLI("primitive", "list", "--nope")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut, "error:") || !strings.Contains(errOut, "Hint:") {
		t.Fatalf("unexpected error output:\n%s", errOut)
	}
}

func TestInvalidOutputFormatIsUsageError(t *testing.T) {
	code, _, errOut := runCLI("version", "-o", "xml")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut, "error:") {
		t.Fatalf("unexpected error output:\n%s", errOut)
	}
}

func TestExecRequiresCommand(t *testing.T) {
	code, _, errOut := runCLI("escape", "exec")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut, "--cmd is required") {
		t.Fatalf("unexpected error output:\n%s", errOut)
	}
}

func TestLegacyExecAliasExists(t *testing.T) {
	code, _, errOut := runCLI("exec")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(errOut, "--cmd is required") {
		t.Fatalf("legacy alias missing or wrong error:\n%s", errOut)
	}
}

func TestPluginListShowsBuiltins(t *testing.T) {
	code, out, errOut := runCLI("plugin", "list")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr=%s", code, errOut)
	}
	for _, want := range []string{"NAME", "builtin", "exec", "copyfail", "dirtywrap"} {
		if !strings.Contains(out, want) {
			t.Fatalf("plugin list missing %q:\n%s", want, out)
		}
	}
}
