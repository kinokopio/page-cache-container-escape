// Package output contains renderers for pcce reports.
//
// All commands build typed report objects from pkg/apis/pcce/v1alpha1 and pass
// them to a Renderer. Human text, JSON and YAML therefore always describe the
// same content.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"
)

const (
	FormatText = "text"
	FormatJSON = "json"
	FormatYAML = "yaml"

	ColorAuto   = "auto"
	ColorAlways = "always"
	ColorNever  = "never"
)

type Options struct {
	Format  string
	Color   string
	Verbose int
	Out     io.Writer
	ErrOut  io.Writer
	IsTTY   bool
}

type Renderer interface {
	Render(report any) error
}

func NormalizeFormat(format string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" {
		f = FormatText
	}
	switch f {
	case FormatText, FormatJSON, FormatYAML:
		return f, nil
	default:
		return "", fmt.Errorf("unknown output format %q (use text, json, or yaml)", format)
	}
}

func NormalizeColor(mode string) (string, error) {
	c := strings.ToLower(strings.TrimSpace(mode))
	if c == "" {
		c = ColorAuto
	}
	switch c {
	case ColorAuto, ColorAlways, ColorNever:
		return c, nil
	default:
		return "", fmt.Errorf("unknown color mode %q (use auto, always, or never)", mode)
	}
}

func DetectIsTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && (info.Mode()&os.ModeCharDevice) != 0
}

func New(opts Options) (Renderer, error) {
	format, err := NormalizeFormat(opts.Format)
	if err != nil {
		return nil, err
	}
	colorMode, err := NormalizeColor(opts.Color)
	if err != nil {
		return nil, err
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.ErrOut == nil {
		opts.ErrOut = os.Stderr
	}
	switch format {
	case FormatText:
		return &textRenderer{opts: opts, palette: newPalette(colorMode, opts)}, nil
	case FormatJSON:
		return &jsonRenderer{out: opts.Out}, nil
	case FormatYAML:
		return &yamlRenderer{out: opts.Out}, nil
	default:
		return nil, fmt.Errorf("unsupported output format %q", format)
	}
}

type jsonRenderer struct {
	out io.Writer
}

func (r *jsonRenderer) Render(report any) error {
	enc := json.NewEncoder(r.out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

type yamlRenderer struct {
	out io.Writer
}

func (r *yamlRenderer) Render(report any) error {
	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	var obj any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return err
	}
	out, err := yaml.Marshal(obj)
	if err != nil {
		return err
	}
	_, err = r.out.Write(out)
	return err
}

func ensureReportKind(report any) error {
	switch report.(type) {
	case *pccev1alpha1.EscapeReport,
		*pccev1alpha1.PreflightReport,
		*pccev1alpha1.ProbeReport,
		*pccev1alpha1.PrimitiveListReport,
		*pccev1alpha1.PluginListReport,
		*pccev1alpha1.VersionReport,
		*pccev1alpha1.InjectorVerifyReport:
		return nil
	default:
		return fmt.Errorf("unsupported report type %T", report)
	}
}
