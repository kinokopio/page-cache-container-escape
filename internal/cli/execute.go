package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"page-cache-container-escape/internal/app"
	"page-cache-container-escape/internal/cmdutil"
	"page-cache-container-escape/internal/core"
	"page-cache-container-escape/internal/output"
	"page-cache-container-escape/internal/plugin"
)

func Execute(args []string, streams cmdutil.IOStreams) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	application := app.New()
	global := &cmdutil.GlobalOptions{
		Output: output.FormatText,
		Color:  output.ColorAuto,
	}
	rt := cmdutil.NewRuntime(application, streams, global)
	root := NewRoot(rt)

	// kubectl-style external plugin dispatch: pcce-<name> on PATH.
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") && !isBuiltinCommand(root, args[0]) {
		if path, ok := plugin.Lookup(args[0]); ok {
			code, err := plugin.Run(ctx, path, args[1:], plugin.Streams{
				Stdin:  streams.In,
				Stdout: streams.Out,
				Stderr: streams.ErrOut,
			})
			if err != nil {
				fmt.Fprintf(streams.ErrOut, "error: failed to run plugin %q: %v\n", args[0], err)
				return core.ExitFailure
			}
			return code
		}
	}

	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return core.ExitOK
	}

	var exitErr *core.ExitError
	if errors.As(err, &exitErr) {
		if !exitErr.Reported {
			printExitError(streams.ErrOut, exitErr)
		}
		if exitErr.Code != 0 {
			return exitErr.Code
		}
		return core.ExitFailure
	}

	// Cobra parse / unknown-command errors are usage errors.
	fmt.Fprintf(streams.ErrOut, "error: %v\n", err)
	fmt.Fprintln(streams.ErrOut, "Hint: Run 'pcce --help' for usage.")
	return core.ExitUsage
}

func isBuiltinCommand(root *cobra.Command, name string) bool {
	switch name {
	case "help", "completion":
		return true
	}
	for _, c := range root.Commands() {
		if c.Name() == name || c.HasAlias(name) {
			return true
		}
	}
	return false
}

func printExitError(w io.Writer, ee *core.ExitError) {
	msg := ee.Message
	if msg == "" && ee.Err != nil {
		msg = ee.Err.Error()
	}
	if msg == "" {
		msg = "command failed"
	}
	fmt.Fprintf(w, "error: %s\n", msg)
	for _, cause := range ee.Causes {
		fmt.Fprintf(w, "  cause: %s\n", cause)
	}
	if ee.Hint != "" {
		fmt.Fprintf(w, "Hint: %s\n", ee.Hint)
	}
}
