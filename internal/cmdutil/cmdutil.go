// Package cmdutil holds command runtime plumbing shared by all commands:
// IOStreams, global flags, rendering and flag validation.
package cmdutil

import (
	"fmt"
	"io"
	"os"
	"strings"

	"page-cache-container-escape/internal/app"
	"page-cache-container-escape/internal/core"
	"page-cache-container-escape/internal/output"
)

type IOStreams struct {
	In     io.Reader
	Out    io.Writer
	ErrOut io.Writer
}

func SystemIOStreams() IOStreams {
	return IOStreams{In: os.Stdin, Out: os.Stdout, ErrOut: os.Stderr}
}

type GlobalOptions struct {
	Output  string
	Color   string
	Verbose int
	DryRun  bool
}

type Runtime struct {
	App     *app.App
	Streams IOStreams
	Global  *GlobalOptions
}

func NewRuntime(a *app.App, streams IOStreams, global *GlobalOptions) *Runtime {
	if global == nil {
		global = &GlobalOptions{Output: output.FormatText, Color: output.ColorAlways}
	}
	return &Runtime{App: a, Streams: streams, Global: global}
}

func (r *Runtime) Renderer() (output.Renderer, error) {
	return output.New(output.Options{
		Format:  r.Global.Output,
		Color:   r.Global.Color,
		Verbose: r.Global.Verbose,
		Out:     r.Streams.Out,
		ErrOut:  r.Streams.ErrOut,
		IsTTY:   output.DetectIsTTY(r.Streams.Out),
	})
}

func (r *Runtime) Render(report any) error {
	renderer, err := r.Renderer()
	if err != nil {
		return err
	}
	return renderer.Render(report)
}

// RenderResult renders a command report (if any) and converts a returned error
// into a reported exit error so the root CLI does not print a duplicate error.
func (r *Runtime) RenderResult(report any, err error) error {
	if report != nil {
		if rerr := r.Render(report); rerr != nil {
			return core.NewExitError(core.ExitFailure, "failed to render report", "", rerr)
		}
		if err != nil {
			return core.MarkReported(err)
		}
		return nil
	}
	return err
}

func ValidatePrimitive(registry *core.PrimitiveRegistry, primitive string) error {
	p := strings.ToLower(strings.TrimSpace(primitive))
	if p == "" || p == "auto" {
		return nil
	}
	if _, ok := registry.Get(p); ok {
		return nil
	}
	return core.UsageError(
		fmt.Sprintf("unknown primitive %q", primitive),
		fmt.Sprintf("use auto, %s", strings.Join(registry.Names(), ", ")),
	)
}

func NormalizePrimitive(primitive string) string {
	p := strings.ToLower(strings.TrimSpace(primitive))
	if p == "" {
		return "auto"
	}
	return p
}
