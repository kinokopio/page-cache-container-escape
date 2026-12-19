package output

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"page-cache-container-escape/internal/core"
	pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"
)

type palette struct {
	enabled bool
}

func newPalette(mode string, opts Options) *palette {
	enabled := false
	switch mode {
	case ColorAlways:
		enabled = true
	case ColorNever:
		enabled = false
	default: // auto
		enabled = opts.IsTTY && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	}
	return &palette{enabled: enabled}
}

func (p *palette) color(code, s string) string {
	if !p.enabled || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p *palette) info(s string) string    { return p.color("36", s) }
func (p *palette) success(s string) string { return p.color("32", s) }
func (p *palette) warning(s string) string { return p.color("33", s) }
func (p *palette) failure(s string) string { return p.color("31", s) }

type textRenderer struct {
	opts    Options
	palette *palette
}

func (t *textRenderer) Render(report any) error {
	if err := ensureReportKind(report); err != nil {
		return err
	}
	w := t.opts.Out
	switch r := report.(type) {
	case *pccev1alpha1.EscapeReport:
		return t.renderEscape(w, r)
	case *pccev1alpha1.PreflightReport:
		return t.renderPreflight(w, r)
	case *pccev1alpha1.ProbeReport:
		return t.renderProbe(w, r)
	case *pccev1alpha1.PrimitiveListReport:
		return t.renderPrimitiveList(w, r)
	case *pccev1alpha1.PluginListReport:
		return t.renderPluginList(w, r)
	case *pccev1alpha1.VersionReport:
		return t.renderVersion(w, r)
	case *pccev1alpha1.InjectorVerifyReport:
		return t.renderInjectorVerify(w, r)
	default:
		return fmt.Errorf("unsupported report type %T", report)
	}
}

func writeTable(w io.Writer, indent string, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, row := range rows {
		// Trim trailing empty cells so lines never have trailing tabs/spaces.
		last := len(row) - 1
		for last > 0 && row[last] == "" {
			last--
		}
		fmt.Fprint(tw, indent)
		for i := 0; i <= last; i++ {
			if i > 0 {
				fmt.Fprint(tw, "\t")
			}
			fmt.Fprint(tw, row[i])
		}
		fmt.Fprintln(tw)
	}
	_ = tw.Flush()
}

func (t *textRenderer) renderEscape(w io.Writer, r *pccev1alpha1.EscapeReport) error {
	title := r.Spec.Mode
	if r.Spec.DryRun {
		title += " (dry run)"
	}
	fmt.Fprintf(w, "%s: %s\n", t.palette.info("Escape"), title)

	primitive := "none available"
	if r.Spec.PrimitiveSelected != "" {
		primitive = r.Spec.PrimitiveSelected
		if r.Spec.Primitive == "auto" || r.Spec.Primitive == "" {
			primitive += " (auto-selected)"
		}
	} else if r.Spec.Primitive != "" {
		primitive = "none available (" + r.Spec.Primitive + ")"
	}
	fmt.Fprintf(w, "  Primitive: %s\n", primitive)
	if r.Spec.Target != "" {
		fmt.Fprintf(w, "  Target: %s\n", r.Spec.Target)
	}
	if r.Spec.Entrypoint != "" {
		fmt.Fprintf(w, "  Entrypoint: %s\n", r.Spec.Entrypoint)
	}
	if r.Spec.LinkerTarget != "" {
		fmt.Fprintf(w, "  Linker target: %s\n", r.Spec.LinkerTarget)
	}
	if r.Spec.Payload != "" {
		fmt.Fprintf(w, "  Payload: %s\n", r.Spec.Payload)
	}
	if r.Spec.Restore != "" {
		fmt.Fprintf(w, "  Restore: %s\n", r.Spec.Restore)
	}

	if len(r.Spec.Probes) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Probe")
		rows := make([][]string, 0, len(r.Spec.Probes))
		for _, p := range r.Spec.Probes {
			rows = append(rows, []string{p.Name, p.Status, p.Detail})
		}
		writeTable(w, "  ", rows)
	}

	if len(r.Status.Steps) > 0 {
		fmt.Fprintln(w)
		section := "Steps"
		if r.Spec.DryRun {
			section = "Plan"
		}
		fmt.Fprintln(w, section)
		for _, step := range r.Status.Steps {
			line := fmt.Sprintf("  %d/%d %s", step.Index, step.Total, step.Title)
			if step.Status != "" && step.Status != "succeeded" && step.Status != "pending" {
				switch step.Status {
				case "failed":
					line += "  " + t.palette.failure(step.Status)
				case "skipped", "pending", "running":
					line += "  " + t.palette.warning(step.Status)
				default:
					line += "  " + step.Status
				}
			}
			fmt.Fprintln(w, line)
			if step.Summary != "" {
				fmt.Fprintf(w, "      %s\n", step.Summary)
			}
		}
	}

	if r.Status.State != "" {
		fmt.Fprintln(w)
		state := r.Status.State
		switch state {
		case "failed":
			state = t.palette.failure(state)
		case "armed", "triggered", "not executed":
			state = t.palette.success(state)
		default:
			state = t.palette.info(state)
		}
		fmt.Fprintf(w, "%s: %s\n", t.palette.info("Status"), state)
		if r.Status.FailedStep > 0 || r.Status.FailedTitle != "" {
			total := 0
			for _, s := range r.Status.Steps {
				if s.Index == r.Status.FailedStep {
					total = s.Total
					break
				}
			}
			if total > 0 {
				fmt.Fprintf(w, "  Failed step: %d/%d %s\n", r.Status.FailedStep, total, r.Status.FailedTitle)
			} else if r.Status.FailedTitle != "" {
				fmt.Fprintf(w, "  Failed step: %s\n", r.Status.FailedTitle)
			}
		}
		if r.Status.Cause != "" {
			fmt.Fprintf(w, "  Cause: %s\n", r.Status.Cause)
		}
		if r.Status.Hint != "" {
			fmt.Fprintf(w, "  Hint: %s\n", r.Status.Hint)
		}
		for _, warning := range r.Status.Warnings {
			fmt.Fprintf(w, "  %s %s\n", t.palette.warning("Warning:"), warning)
		}
		for _, errLine := range r.Status.Errors {
			fmt.Fprintf(w, "  Error: %s\n", errLine)
		}
		for _, line := range r.Status.Next {
			fmt.Fprintf(w, "  %s\n", line)
		}
		if r.Status.Restore != "" {
			fmt.Fprintf(w, "  Restore: %s\n", r.Status.Restore)
		}
	}

	t.renderDiagnostics(w, r.Status.Diagnostics)
	return nil
}

func (t *textRenderer) renderPreflight(w io.Writer, r *pccev1alpha1.PreflightReport) error {
	fmt.Fprintf(w, "%s: %s escape\n", t.palette.info("Preflight"), r.Spec.Mode)
	if len(r.Status.Facts) > 0 {
		rows := make([][]string, 0, len(r.Status.Facts))
		for _, f := range r.Status.Facts {
			rows = append(rows, []string{f.Name, f.Value, f.Detail})
		}
		writeTable(w, "  ", rows)
	}
	fmt.Fprintln(w)

	verdict := r.Status.Verdict
	switch verdict {
	case "viable":
		verdict = t.palette.success(verdict)
	case "viable with warnings":
		verdict = t.palette.warning(verdict)
	case "not viable":
		verdict = t.palette.failure(verdict)
	}
	fmt.Fprintf(w, "Verdict: %s\n", verdict)
	if r.Status.Mode != "" {
		fmt.Fprintf(w, "  Mode: %s\n", r.Status.Mode)
	}
	for _, warning := range r.Status.Warnings {
		fmt.Fprintf(w, "  %s %s\n", t.palette.warning("Warning:"), warning)
	}
	for _, blocker := range r.Status.Blockers {
		fmt.Fprintf(w, "  %s %s\n", t.palette.failure("Blocker:"), blocker)
	}
	if len(r.Status.Details) > 0 {
		fmt.Fprintln(w, "  Details:")
		for _, d := range r.Status.Details {
			fmt.Fprintf(w, "    %s\n", d)
		}
	}
	if r.Status.Hint != "" {
		fmt.Fprintf(w, "  Hint: %s\n", r.Status.Hint)
	}
	t.renderDiagnostics(w, r.Status.Diagnostics)
	return nil
}

func (t *textRenderer) renderProbe(w io.Writer, r *pccev1alpha1.ProbeReport) error {
	name := r.Spec.Name
	if name == "" {
		name = "auto"
	}
	fmt.Fprintf(w, "%s: %s\n", t.palette.info("Probe"), name)

	multi := name == "auto" || len(r.Status.Probes) > 1
	if multi {
		if r.Status.Selected != "" {
			fmt.Fprintf(w, "  Selected: %s\n", t.palette.success(r.Status.Selected))
		} else if r.Status.Result != "" {
			fmt.Fprintf(w, "  Result: %s\n", t.palette.failure(r.Status.Result))
		}
		if len(r.Status.Probes) > 0 {
			rows := make([][]string, 0, len(r.Status.Probes))
			for _, p := range r.Status.Probes {
				rows = append(rows, []string{p.Name, p.Status, p.Detail})
			}
			writeTable(w, "  ", rows)
		}
		if r.Status.Cause != "" {
			fmt.Fprintf(w, "  Cause: %s\n", r.Status.Cause)
		}
		if r.Status.Hint != "" {
			fmt.Fprintf(w, "  Hint: %s\n", r.Status.Hint)
		}
	} else {
		result := r.Status.Result
		colored := result
		switch result {
		case "available":
			colored = t.palette.success(result)
		case "unavailable", "error":
			colored = t.palette.failure(result)
		}
		fmt.Fprintf(w, "  Result: %s\n", colored)
		if r.Status.Route != "" {
			fmt.Fprintf(w, "  Route: %s\n", r.Status.Route)
		}
		if r.Status.DurationMs > 0 {
			fmt.Fprintf(w, "  Duration: %s\n", core.FormatDuration(time.Duration(r.Status.DurationMs)*time.Millisecond))
		}
		if r.Status.Evidence != "" {
			fmt.Fprintf(w, "  Evidence: %s\n", r.Status.Evidence)
		}
		if r.Status.Cause != "" {
			fmt.Fprintf(w, "  Cause: %s\n", r.Status.Cause)
		}
		if r.Status.Hint != "" {
			fmt.Fprintf(w, "  Hint: %s\n", r.Status.Hint)
		}
	}
	return nil
}

func (t *textRenderer) renderPrimitiveList(w io.Writer, r *pccev1alpha1.PrimitiveListReport) error {
	rows := [][]string{{"NAME", "ROUTES", "REQUIRES", "STATUS"}}
	for _, row := range r.Status.Primitives {
		routes := strings.Join(row.Routes, " | ")
		if routes == "" {
			routes = "-"
		}
		requires := strings.Join(row.Requires, ", ")
		if requires == "" {
			requires = "-"
		}
		status := row.Status
		if row.Status == "unknown" && row.Detail != "" {
			status = "unknown"
		}
		rows = append(rows, []string{row.Name, routes, requires, status})
	}
	writeTable(w, "", rows)
	return nil
}

func (t *textRenderer) renderPluginList(w io.Writer, r *pccev1alpha1.PluginListReport) error {
	if len(r.Status.Plugins) == 0 {
		fmt.Fprintln(w, "No plugins found.")
		return nil
	}
	rows := [][]string{{"NAME", "KIND", "SOURCE", "STATUS"}}
	for _, p := range r.Status.Plugins {
		status := p.Status
		if p.Error != "" {
			status = "invalid"
		}
		rows = append(rows, []string{p.Name, p.Kind, p.Source, status})
	}
	writeTable(w, "", rows)
	return nil
}

func (t *textRenderer) renderVersion(w io.Writer, r *pccev1alpha1.VersionReport) error {
	fmt.Fprintf(w, "%s: %s\n", t.palette.info("Version"), r.Status.Version)
	fmt.Fprintf(w, "  Go: %s\n", r.Status.GoVersion)
	fmt.Fprintf(w, "  Platform: %s\n", r.Status.Platform)
	if r.Status.GitCommit != "" {
		fmt.Fprintf(w, "  Commit: %s\n", r.Status.GitCommit)
	}
	if r.Status.BuildDate != "" {
		fmt.Fprintf(w, "  Built: %s\n", r.Status.BuildDate)
	}
	return nil
}

func (t *textRenderer) renderInjectorVerify(w io.Writer, r *pccev1alpha1.InjectorVerifyReport) error {
	fmt.Fprintf(w, "%s: %s\n", t.palette.info("Injector"), r.Spec.Platform)
	fmt.Fprintf(w, "  Size: %d bytes\n", r.Status.Size)
	fmt.Fprintf(w, "  Marker offset: %d\n", r.Status.MarkerOffset)
	fmt.Fprintf(w, "  Payload length: %d\n", r.Status.PayloadLength)
	fmt.Fprintf(w, "  LOAD segments: %d\n", r.Status.LoadSegments)
	if r.Status.ELFType != "" {
		fmt.Fprintf(w, "  ELF type: %s\n", r.Status.ELFType)
	}
	fmt.Fprintln(w)
	if r.Status.Valid {
		fmt.Fprintf(w, "Status: %s\n", t.palette.success("valid"))
	} else {
		fmt.Fprintf(w, "Status: %s\n", t.palette.failure("invalid"))
		for _, e := range r.Status.Errors {
			fmt.Fprintf(w, "  Error: %s\n", e)
		}
	}
	return nil
}

func (t *textRenderer) renderDiagnostics(w io.Writer, diagnostics []string) {
	if t.opts.Verbose <= 0 || len(diagnostics) == 0 {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Diagnostics")
	for _, d := range diagnostics {
		fmt.Fprintf(w, "  %s\n", d)
	}
}
