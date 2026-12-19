package output

import (
	"fmt"
	"io"
	"os"
	"strings"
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

func (p *palette) info(s string) string     { return p.color("1;36", s) }
func (p *palette) softInfo(s string) string { return p.color("36", s) }
func (p *palette) accent(s string) string   { return p.color("1;35", s) }
func (p *palette) success(s string) string  { return p.color("1;32", s) }
func (p *palette) warning(s string) string  { return p.color("1;33", s) }
func (p *palette) failure(s string) string  { return p.color("1;31", s) }
func (p *palette) bold(s string) string     { return p.color("1", s) }

func (t *textRenderer) tagInfo() string    { return t.palette.info("[*]") }
func (t *textRenderer) tagSuccess() string { return t.palette.success("[+]") }
func (t *textRenderer) tagFailure() string { return t.palette.failure("[-]") }
func (t *textRenderer) tagWarning() string { return t.palette.warning("[!]") }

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

// --- ANSI-aware table writer (tabwriter counts ANSI bytes as width). ---

func visibleWidth(s string) int {
	width := 0
	inEsc := false
	for _, r := range s {
		if r == '\x1b' {
			inEsc = true
			continue
		}
		if inEsc {
			if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
				inEsc = false
			}
			continue
		}
		if r == '\ufe0f' || (r >= 0x0300 && r <= 0x036f) {
			continue
		}
		if isWideRune(r) {
			width += 2
		} else {
			width++
		}
	}
	return width
}

func isWideRune(r rune) bool {
	return (r >= 0x1F000 && r <= 0x1FAFF) ||
		(r >= 0x2600 && r <= 0x27BF) ||
		(r >= 0x2E80 && r <= 0xA4CF) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE30 && r <= 0xFE4F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6)
}

func writeTable(w io.Writer, indent string, rows [][]string) {
	if len(rows) == 0 {
		return
	}
	cols := 0
	for _, row := range rows {
		if len(row) > cols {
			cols = len(row)
		}
	}
	widths := make([]int, cols)
	for _, row := range rows {
		for i, cell := range row {
			if cw := visibleWidth(cell); cw > widths[i] {
				widths[i] = cw
			}
		}
	}
	for _, row := range rows {
		last := len(row) - 1
		for last > 0 && row[last] == "" {
			last--
		}
		var b strings.Builder
		b.WriteString(indent)
		for i := 0; i <= last; i++ {
			cell := row[i]
			b.WriteString(cell)
			if i < last {
				pad := widths[i] - visibleWidth(cell) + 2
				if pad < 1 {
					pad = 1
				}
				b.WriteString(strings.Repeat(" ", pad))
			}
		}
		fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	}
}

func probeTableRows(p *palette, probes []pccev1alpha1.ProbeEntry) [][]string {
	rows := make([][]string, 0, len(probes))
	for _, probe := range probes {
		name := p.bold(probe.Name)
		var status string
		switch strings.ToLower(probe.Status) {
		case "available":
			status = p.success("[+] ✅ available")
		case "unavailable":
			status = p.failure("[-] ❌ unavailable")
		case "error":
			status = p.warning("[!] ⚠️ error")
		default:
			status = p.softInfo("[*] ⏳ " + probe.Status)
		}
		detail := probe.Detail
		if detail != "" {
			switch strings.ToLower(probe.Status) {
			case "available":
				detail = p.softInfo(detail)
			case "unavailable", "error":
				detail = p.failure(detail)
			default:
				detail = p.softInfo(detail)
			}
		}
		rows = append(rows, []string{name, status, detail})
	}
	return rows
}

func (t *textRenderer) renderEscape(w io.Writer, r *pccev1alpha1.EscapeReport) error {
	title := r.Spec.Mode
	if r.Spec.DryRun {
		title += " (dry run)"
	}
	fmt.Fprintf(w, "%s 🚀 %s: %s\n", t.tagInfo(), t.palette.info("Escape"), t.palette.accent(title))

	primitive := "none available"
	if r.Spec.PrimitiveSelected != "" {
		primitive = r.Spec.PrimitiveSelected
		if r.Spec.Primitive == "auto" || r.Spec.Primitive == "" {
			primitive += " (auto-selected)"
		}
	} else if r.Spec.Primitive != "" {
		primitive = "none available (" + r.Spec.Primitive + ")"
	}
	if r.Spec.PrimitiveSelected != "" {
		fmt.Fprintf(w, "  %s ⚡ %s %s\n", t.tagSuccess(), t.palette.info("Primitive:"), t.palette.success(primitive))
	} else {
		fmt.Fprintf(w, "  %s ⚡ %s %s\n", t.tagFailure(), t.palette.info("Primitive:"), t.palette.failure(primitive))
	}
	if r.Spec.Target != "" {
		fmt.Fprintf(w, "  %s 🎯 %s %s\n", t.tagInfo(), t.palette.info("Target:"), t.palette.accent(r.Spec.Target))
	}
	if r.Spec.Entrypoint != "" {
		fmt.Fprintf(w, "  %s 🚪 %s %s\n", t.tagInfo(), t.palette.info("Entrypoint:"), t.palette.accent(r.Spec.Entrypoint))
	}
	if r.Spec.LinkerTarget != "" {
		fmt.Fprintf(w, "  %s 🔗 %s %s\n", t.tagInfo(), t.palette.info("Linker target:"), t.palette.accent(r.Spec.LinkerTarget))
	}
	if r.Spec.Payload != "" {
		fmt.Fprintf(w, "  %s 💣 %s %s\n", t.tagInfo(), t.palette.info("Payload:"), t.palette.accent(r.Spec.Payload))
	}
	if r.Spec.Restore != "" {
		fmt.Fprintf(w, "  %s ♻️  %s %s\n", t.tagInfo(), t.palette.info("Restore:"), t.palette.softInfo(r.Spec.Restore))
	}

	if len(r.Spec.Probes) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "%s 🔍 %s\n", t.tagInfo(), t.palette.info("Probe"))
		writeTable(w, "  ", probeTableRows(t.palette, r.Spec.Probes))
	}

	if len(r.Status.Steps) > 0 {
		fmt.Fprintln(w)
		section := "Steps"
		icon := "🛠️"
		if r.Spec.DryRun {
			section = "Plan"
			icon = "📋"
		}
		fmt.Fprintf(w, "%s %s %s\n", t.tagInfo(), icon, t.palette.info(section))
		for _, step := range r.Status.Steps {
			stepStatus := strings.ToLower(step.Status)
			var stepIcon, stepTag string
			switch stepStatus {
			case "succeeded":
				stepIcon = t.palette.success("✅")
				stepTag = t.tagSuccess()
			case "failed":
				stepIcon = t.palette.failure("❌")
				stepTag = t.tagFailure()
			case "skipped":
				stepIcon = t.palette.warning("⏭️")
				stepTag = t.tagWarning()
			case "pending":
				stepIcon = t.palette.softInfo("⏳")
				stepTag = t.tagInfo()
			case "running":
				stepIcon = t.palette.softInfo("🔄")
				stepTag = t.tagInfo()
			default:
				stepIcon = t.palette.softInfo("•")
				stepTag = t.tagInfo()
			}
			line := fmt.Sprintf("  %s %s %s %s", stepTag, stepIcon, t.palette.softInfo(fmt.Sprintf("%d/%d", step.Index, step.Total)), t.palette.bold(step.Title))
			if stepStatus != "" && stepStatus != "succeeded" && stepStatus != "pending" {
				switch stepStatus {
				case "failed":
					line += "  " + t.palette.failure(step.Status)
				case "skipped", "running":
					line += "  " + t.palette.warning(step.Status)
				default:
					line += "  " + step.Status
				}
			}
			fmt.Fprintln(w, line)
			if step.Summary != "" {
				fmt.Fprintf(w, "      ↳ %s\n", t.palette.softInfo(step.Summary))
			}
		}
	}

	if r.Status.State != "" {
		fmt.Fprintln(w)
		state := r.Status.State
		icon := "📌"
		coloredState := state
		switch state {
		case "failed":
			icon = "❌"
			coloredState = t.palette.failure(state)
		case "armed":
			icon = "🚀"
			coloredState = t.palette.success(state)
		case "triggered":
			icon = "💥"
			coloredState = t.palette.warning(state)
		case "not executed":
			icon = "📝"
			coloredState = t.palette.softInfo(state)
		default:
			coloredState = t.palette.info(state)
		}
		stateTag := t.tagInfo()
		switch state {
		case "armed", "triggered":
			stateTag = t.tagSuccess()
		case "failed":
			stateTag = t.tagFailure()
		}
		fmt.Fprintf(w, "%s %s %s %s\n", stateTag, icon, t.palette.info("Status:"), coloredState)
		if r.Status.FailedStep > 0 || r.Status.FailedTitle != "" {
			total := 0
			for _, s := range r.Status.Steps {
				if s.Index == r.Status.FailedStep {
					total = s.Total
					break
				}
			}
			if total > 0 {
				fmt.Fprintf(w, "  %s ❌ %s %d/%d %s\n", t.tagFailure(), t.palette.failure("Failed step:"), r.Status.FailedStep, total, r.Status.FailedTitle)
			} else if r.Status.FailedTitle != "" {
				fmt.Fprintf(w, "  %s ❌ %s %s\n", t.tagFailure(), t.palette.failure("Failed step:"), r.Status.FailedTitle)
			}
		}
		if r.Status.Cause != "" {
			fmt.Fprintf(w, "  %s 🧨 %s %s\n", t.tagFailure(), t.palette.failure("Cause:"), r.Status.Cause)
		}
		if r.Status.Hint != "" {
			fmt.Fprintf(w, "  %s 💡 %s %s\n", t.tagInfo(), t.palette.info("Hint:"), t.palette.softInfo(r.Status.Hint))
		}
		for _, warning := range r.Status.Warnings {
			fmt.Fprintf(w, "  %s ⚠️  %s %s\n", t.tagWarning(), t.palette.warning("Warning:"), t.palette.warning(warning))
		}
		for _, errLine := range r.Status.Errors {
			fmt.Fprintf(w, "  %s ⛔ %s %s\n", t.tagFailure(), t.palette.failure("Error:"), errLine)
		}
		for _, line := range r.Status.Next {
			fmt.Fprintf(w, "  %s ▶ %s\n", t.tagInfo(), t.palette.softInfo(line))
		}
		if r.Status.Restore != "" {
			fmt.Fprintf(w, "  %s ♻️  %s %s\n", t.tagSuccess(), t.palette.info("Restore:"), t.palette.success(r.Status.Restore))
		}
	}

	t.renderDiagnostics(w, r.Status.Diagnostics)
	return nil
}

func factEmoji(name string) string {
	switch name {
	case "Primitive":
		return "⚡"
	case "Exec target":
		return "🎯"
	case "Exec route":
		return "🛣️"
	case "Entrypoint":
		return "🚪"
	case "Linker":
		return "🔗"
	case "Restart trigger":
		return "🔄"
	case "Privilege path":
		return "🛡️"
	default:
		return "•"
	}
}

func (t *textRenderer) colorFactValue(value string) string {
	v := strings.ToLower(value)
	switch {
	case strings.Contains(v, "blocked"), strings.Contains(v, "unavailable"), strings.Contains(v, "error"), strings.Contains(v, "invalid"):
		return t.palette.failure(value)
	case strings.Contains(v, "placeholder"), strings.Contains(v, "required"), strings.Contains(v, "uncertain"), strings.Contains(v, "ephemeral"):
		return t.palette.warning(value)
	case strings.Contains(v, "usable"), strings.Contains(v, "available"), strings.Contains(v, "patchable"),
		strings.Contains(v, "not required"), strings.Contains(v, "creatable"), strings.Contains(v, "writable"), strings.Contains(v, "loader-assisted"):
		return t.palette.success(value)
	default:
		return t.palette.accent(value)
	}
}

func (t *textRenderer) renderPreflight(w io.Writer, r *pccev1alpha1.PreflightReport) error {
	fmt.Fprintf(w, "%s 🛫 %s: %s\n", t.tagInfo(), t.palette.info("Preflight"), t.palette.accent(r.Spec.Mode+" escape"))
	if len(r.Status.Facts) > 0 {
		rows := make([][]string, 0, len(r.Status.Facts))
		for _, f := range r.Status.Facts {
			tag := t.tagInfo()
			v := strings.ToLower(f.Value)
			switch {
			case strings.Contains(v, "blocked"), strings.Contains(v, "unavailable"), strings.Contains(v, "error"), strings.Contains(v, "invalid"):
				tag = t.tagFailure()
			case strings.Contains(v, "placeholder"), strings.Contains(v, "required"), strings.Contains(v, "uncertain"), strings.Contains(v, "ephemeral"):
				tag = t.tagWarning()
			case strings.Contains(v, "usable"), strings.Contains(v, "available"), strings.Contains(v, "patchable"),
				strings.Contains(v, "not required"), strings.Contains(v, "creatable"), strings.Contains(v, "writable"), strings.Contains(v, "loader-assisted"):
				tag = t.tagSuccess()
			}
			name := fmt.Sprintf("%s %s %s", tag, factEmoji(f.Name), t.palette.bold(f.Name))
			value := t.colorFactValue(f.Value)
			detail := ""
			if f.Detail != "" {
				detail = t.palette.softInfo(f.Detail)
			}
			rows = append(rows, []string{name, value, detail})
		}
		writeTable(w, "  ", rows)
	}
	fmt.Fprintln(w)

	verdict := r.Status.Verdict
	icon := "📌"
	verdictTag := t.tagInfo()
	switch verdict {
	case "viable":
		icon = "✅"
		verdictTag = t.tagSuccess()
		verdict = t.palette.success(verdict)
	case "viable with warnings":
		icon = "⚠️"
		verdictTag = t.tagWarning()
		verdict = t.palette.warning(verdict)
	case "not viable":
		icon = "❌"
		verdictTag = t.tagFailure()
		verdict = t.palette.failure(verdict)
	}
	fmt.Fprintf(w, "%s %s %s %s\n", verdictTag, icon, t.palette.info("Verdict:"), verdict)
	if r.Status.Mode != "" {
		fmt.Fprintf(w, "  %s 🧭 %s %s\n", t.tagInfo(), t.palette.info("Mode:"), t.palette.accent(r.Status.Mode))
	}
	for _, warning := range r.Status.Warnings {
		fmt.Fprintf(w, "  %s ⚠️  %s %s\n", t.tagWarning(), t.palette.warning("Warning:"), t.palette.warning(warning))
	}
	for _, blocker := range r.Status.Blockers {
		fmt.Fprintf(w, "  %s ⛔ %s %s\n", t.tagFailure(), t.palette.failure("Blocker:"), t.palette.failure(blocker))
	}
	if len(r.Status.Details) > 0 {
		fmt.Fprintf(w, "  %s 📋 %s\n", t.tagInfo(), t.palette.info("Details:"))
		for _, d := range r.Status.Details {
			fmt.Fprintf(w, "    • %s\n", t.palette.softInfo(d))
		}
	}
	if r.Status.Hint != "" {
		fmt.Fprintf(w, "  %s 💡 %s %s\n", t.tagInfo(), t.palette.info("Hint:"), t.palette.softInfo(r.Status.Hint))
	}
	t.renderDiagnostics(w, r.Status.Diagnostics)
	return nil
}

func (t *textRenderer) renderProbe(w io.Writer, r *pccev1alpha1.ProbeReport) error {
	name := r.Spec.Name
	if name == "" {
		name = "auto"
	}
	fmt.Fprintf(w, "%s 🧪 %s: %s\n", t.tagInfo(), t.palette.info("Probe"), t.palette.accent(name))

	multi := name == "auto" || len(r.Status.Probes) > 1
	if multi {
		if r.Status.Selected != "" {
			fmt.Fprintf(w, "  %s 🎯 %s %s\n", t.tagSuccess(), t.palette.info("Selected:"), t.palette.success(r.Status.Selected))
		} else if r.Status.Result != "" {
			fmt.Fprintf(w, "  %s ❌ %s %s\n", t.tagFailure(), t.palette.info("Result:"), t.palette.failure(r.Status.Result))
		}
		if len(r.Status.Probes) > 0 {
			writeTable(w, "  ", probeTableRows(t.palette, r.Status.Probes))
		}
		if r.Status.Cause != "" {
			fmt.Fprintf(w, "  %s 🧨 %s %s\n", t.tagFailure(), t.palette.failure("Cause:"), r.Status.Cause)
		}
		if r.Status.Hint != "" {
			fmt.Fprintf(w, "  %s 💡 %s %s\n", t.tagInfo(), t.palette.info("Hint:"), t.palette.softInfo(r.Status.Hint))
		}
	} else {
		result := r.Status.Result
		icon := "⚠️"
		resultTag := t.tagWarning()
		colored := t.palette.warning(result)
		switch result {
		case "available":
			icon = "✅"
			resultTag = t.tagSuccess()
			colored = t.palette.success(result)
		case "unavailable", "error":
			icon = "❌"
			resultTag = t.tagFailure()
			colored = t.palette.failure(result)
		}
		fmt.Fprintf(w, "  %s %s %s %s\n", resultTag, icon, t.palette.info("Result:"), colored)
		if r.Status.Route != "" {
			fmt.Fprintf(w, "  %s 🛣️  %s %s\n", t.tagInfo(), t.palette.info("Route:"), t.palette.accent(r.Status.Route))
		}
		if r.Status.DurationMs > 0 {
			fmt.Fprintf(w, "  %s ⏱️  %s %s\n", t.tagInfo(), t.palette.info("Duration:"), t.palette.softInfo(core.FormatDuration(time.Duration(r.Status.DurationMs)*time.Millisecond)))
		}
		if r.Status.Evidence != "" {
			fmt.Fprintf(w, "  %s 📝 %s %s\n", t.tagSuccess(), t.palette.info("Evidence:"), t.palette.success(r.Status.Evidence))
		}
		if r.Status.Cause != "" {
			fmt.Fprintf(w, "  %s 🧨 %s %s\n", t.tagFailure(), t.palette.failure("Cause:"), r.Status.Cause)
		}
		if r.Status.Hint != "" {
			fmt.Fprintf(w, "  %s 💡 %s %s\n", t.tagInfo(), t.palette.info("Hint:"), t.palette.softInfo(r.Status.Hint))
		}
	}
	return nil
}

func (t *textRenderer) renderPrimitiveList(w io.Writer, r *pccev1alpha1.PrimitiveListReport) error {
	fmt.Fprintf(w, "%s 🧱 %s\n", t.tagInfo(), t.palette.info("Primitives"))
	rows := [][]string{{t.palette.info("NAME"), t.palette.info("ROUTES"), t.palette.info("REQUIRES"), t.palette.info("STATUS")}}
	for _, row := range r.Status.Primitives {
		routes := strings.Join(row.Routes, " | ")
		if routes == "" {
			routes = "-"
		}
		requires := strings.Join(row.Requires, ", ")
		if requires == "" {
			requires = "-"
		}
		var statusCell string
		switch strings.ToLower(row.Status) {
		case "available":
			statusCell = t.palette.success("[+] ✅ available")
		case "unavailable":
			statusCell = t.palette.failure("[-] ❌ unavailable")
		case "error":
			statusCell = t.palette.warning("[!] ⚠️ error")
		default:
			statusCell = t.palette.softInfo("[*] ❓ " + row.Status)
		}
		rows = append(rows, []string{
			t.palette.bold(row.Name),
			t.palette.softInfo(routes),
			t.palette.softInfo(requires),
			statusCell,
		})
	}
	writeTable(w, "", rows)
	return nil
}

func (t *textRenderer) renderPluginList(w io.Writer, r *pccev1alpha1.PluginListReport) error {
	if len(r.Status.Plugins) == 0 {
		fmt.Fprintln(w, "📭 No plugins found.")
		return nil
	}
	fmt.Fprintf(w, "%s 🔌 %s\n", t.tagInfo(), t.palette.info("Plugins"))
	rows := [][]string{{t.palette.info("NAME"), t.palette.info("KIND"), t.palette.info("SOURCE"), t.palette.info("STATUS")}}
	for _, p := range r.Status.Plugins {
		status := p.Status
		var statusCell string
		if p.Error != "" {
			statusCell = t.palette.failure("[-] ❌ invalid")
		} else if strings.EqualFold(status, "available") {
			statusCell = t.palette.success("[+] ✅ " + status)
		} else {
			statusCell = t.palette.warning("[!] ⚠️ " + status)
		}
		kind := p.Kind
		if kind == "builtin" {
			kind = t.palette.softInfo("⚙️ builtin")
		} else {
			kind = t.palette.accent("🧩 " + kind)
		}
		rows = append(rows, []string{t.palette.bold(p.Name), kind, t.palette.softInfo(p.Source), statusCell})
	}
	writeTable(w, "", rows)
	return nil
}

func (t *textRenderer) renderVersion(w io.Writer, r *pccev1alpha1.VersionReport) error {
	fmt.Fprintf(w, "%s 📌 %s %s\n", t.tagInfo(), t.palette.info("Version:"), t.palette.accent(r.Status.Version))
	fmt.Fprintf(w, "  %s 🐹 %s %s\n", t.tagInfo(), t.palette.info("Go:"), t.palette.softInfo(r.Status.GoVersion))
	fmt.Fprintf(w, "  %s 🖥️  %s %s\n", t.tagInfo(), t.palette.info("Platform:"), t.palette.softInfo(r.Status.Platform))
	if r.Status.GitCommit != "" {
		fmt.Fprintf(w, "  🔖 %s %s\n", t.palette.info("Commit:"), t.palette.softInfo(r.Status.GitCommit))
	}
	if r.Status.BuildDate != "" {
		fmt.Fprintf(w, "  🗓️  %s %s\n", t.palette.info("Built:"), t.palette.softInfo(r.Status.BuildDate))
	}
	return nil
}

func (t *textRenderer) renderInjectorVerify(w io.Writer, r *pccev1alpha1.InjectorVerifyReport) error {
	fmt.Fprintf(w, "%s 🧩 %s: %s\n", t.tagInfo(), t.palette.info("Injector"), t.palette.accent(r.Spec.Platform))
	for _, v := range r.Status.Variants {
		fmt.Fprintf(w, "  %s 🔹 %s %s\n", t.tagInfo(), t.palette.info("Variant:"), t.palette.bold(v.Primitive))
		fmt.Fprintf(w, "    %s 📏 %s %s\n", t.tagInfo(), t.palette.info("Size:"), t.palette.softInfo(fmt.Sprintf("%d bytes", v.Size)))
		fmt.Fprintf(w, "    %s 📍 %s %s\n", t.tagInfo(), t.palette.info("Marker offset:"), t.palette.softInfo(fmt.Sprintf("%d", v.MarkerOffset)))
		fmt.Fprintf(w, "    %s 💾 %s %s\n", t.tagInfo(), t.palette.info("Payload length:"), t.palette.softInfo(fmt.Sprintf("%d", v.PayloadLength)))
		fmt.Fprintf(w, "    %s 🧱 %s %s\n", t.tagInfo(), t.palette.info("LOAD segments:"), t.palette.softInfo(fmt.Sprintf("%d", v.LoadSegments)))
		if v.ELFType != "" {
			fmt.Fprintf(w, "    %s 🏷️  %s %s\n", t.tagInfo(), t.palette.info("ELF type:"), t.palette.softInfo(v.ELFType))
		}
		if v.Valid {
			fmt.Fprintf(w, "    %s ✅ %s %s\n", t.tagSuccess(), t.palette.info("Status:"), t.palette.success("valid"))
		} else {
			fmt.Fprintf(w, "    %s ❌ %s %s\n", t.tagFailure(), t.palette.info("Status:"), t.palette.failure("invalid"))
			for _, e := range v.Errors {
				fmt.Fprintf(w, "      %s ⛔ %s\n", t.tagFailure(), e)
			}
		}
	}
	fmt.Fprintln(w)
	if r.Status.Valid {
		fmt.Fprintf(w, "%s ✅ %s %s\n", t.tagSuccess(), t.palette.info("Status:"), t.palette.success("valid"))
	} else {
		fmt.Fprintf(w, "%s ❌ %s %s\n", t.tagFailure(), t.palette.info("Status:"), t.palette.failure("invalid"))
		for _, e := range r.Status.Errors {
			fmt.Fprintf(w, "  %s ⛔ %s\n", t.tagFailure(), e)
		}
	}
	return nil
}

func (t *textRenderer) renderDiagnostics(w io.Writer, diagnostics []string) {
	if t.opts.Verbose <= 0 || len(diagnostics) == 0 {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s 🔎 %s\n", t.tagInfo(), t.palette.info("Diagnostics"))
	for _, d := range diagnostics {
		fmt.Fprintf(w, "  • %s\n", t.palette.softInfo(d))
	}
}
