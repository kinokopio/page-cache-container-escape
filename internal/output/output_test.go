package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"
)

func sampleEscapeReport() *pccev1alpha1.EscapeReport {
	return &pccev1alpha1.EscapeReport{
		TypeMeta: pccev1alpha1.NewTypeMeta(pccev1alpha1.KindEscapeReport),
		Spec: pccev1alpha1.EscapeSpec{
			Command:           "escape",
			Mode:              "exec",
			Primitive:         "auto",
			PrimitiveSelected: "dirtywrap",
			Target:            "/bin/sh -> /usr/bin/dash",
			Payload:           "id > /tmp/pwned-dirtywrap",
			Restore:           "automatic after host payload",
			Probes: []pccev1alpha1.ProbeEntry{
				{Name: "copyfail", Status: "unavailable", Detail: "AF_ALG authencesn not available"},
				{Name: "dirtywrap", Status: "available", Detail: "race route; probe passed"},
			},
		},
		Status: pccev1alpha1.EscapeStatus{
			State: "armed",
			Steps: []pccev1alpha1.Step{
				{Index: 1, Total: 3, Title: "Patch exec target", Status: "succeeded", Summary: "wrote shebang to /usr/bin/dash page cache"},
				{Index: 2, Total: 3, Title: "Capture runtime process", Status: "succeeded", Summary: "captured runtime pid=250 fd=3"},
				{Index: 3, Total: 3, Title: "Patch runtime binary", Status: "succeeded", Summary: "wrote payload to runtime page cache"},
			},
			Next: []string{
				"The payload runs as host root on the next runtime invocation.",
				"Trigger: livenessProbe exec or another kubectl exec into this pod.",
			},
			Restore: "automatic via drop_caches after the payload runs.",
		},
	}
}

func TestTextEscapeReportMatchesUnifiedStyle(t *testing.T) {
	var out bytes.Buffer
	renderer, err := New(Options{Format: FormatText, Color: ColorNever, Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	if err := renderer.Render(sampleEscapeReport()); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	wants := []string{
		"[*] 🚀 Escape: exec",
		"[+] ⚡ Primitive: dirtywrap (auto-selected)",
		"[*] 🎯 Target: /bin/sh -> /usr/bin/dash",
		"[*] 💣 Payload: id > /tmp/pwned-dirtywrap",
		"[*] ♻️  Restore: automatic after host payload",
		"[*] 🔍 Probe",
		"copyfail",
		"[-] ❌ unavailable",
		"AF_ALG authencesn not available",
		"dirtywrap",
		"[+] ✅ available",
		"race route; probe passed",
		"[*] 🛠️ Steps",
		"[+] ✅ 1/3 Patch exec target",
		"↳ wrote shebang to /usr/bin/dash page cache",
		"[+] ✅ 2/3 Capture runtime process",
		"↳ captured runtime pid=250 fd=3",
		"[+] ✅ 3/3 Patch runtime binary",
		"[+] 🚀 Status: armed",
		"[*] ▶ The payload runs as host root on the next runtime invocation.",
		"[+] ♻️  Restore: automatic via drop_caches after the payload runs.",
	}
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Fatalf("text output missing %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{"Page Cache Container Escape", "[+] Done.", "Auto-restore: enabled", "[ESCAPE:"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("text output contains legacy wording %q:\n%s", forbidden, text)
		}
	}
}

func TestTextFailedEscapeReport(t *testing.T) {
	report := &pccev1alpha1.EscapeReport{
		TypeMeta: pccev1alpha1.NewTypeMeta(pccev1alpha1.KindEscapeReport),
		Spec: pccev1alpha1.EscapeSpec{
			Command: "escape", Mode: "exec", Primitive: "dirtywrap",
			PrimitiveSelected: "dirtywrap", Target: "/bin/sh", Payload: "id",
			Restore: "automatic after host payload",
		},
		Status: pccev1alpha1.EscapeStatus{
			State:       "failed",
			FailedStep:  2,
			FailedTitle: "Capture runtime process",
			Cause:       "no runtime process appeared within 60s",
			Hint:        "trigger a kubectl exec into the pod or configure an exec livenessProbe",
			Steps: []pccev1alpha1.Step{
				{Index: 1, Total: 3, Title: "Patch exec target", Status: "succeeded"},
				{Index: 2, Total: 3, Title: "Capture runtime process", Status: "failed"},
				{Index: 3, Total: 3, Title: "Patch runtime binary", Status: "skipped"},
			},
		},
	}
	var out bytes.Buffer
	renderer, _ := New(Options{Format: FormatText, Color: ColorNever, Out: &out})
	if err := renderer.Render(report); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"[-] ❌ 2/3 Capture runtime process  failed",
		"[!] ⏭️ 3/3 Patch runtime binary  skipped",
		"[-] ❌ Status: failed",
		"[-] ❌ Failed step: 2/3 Capture runtime process",
		"[-] 🧨 Cause: no runtime process appeared within 60s",
		"[*] 💡 Hint: trigger a kubectl exec",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("failed report missing %q:\n%s", want, text)
		}
	}
}

func TestJSONAndYAMLReportsAreStructured(t *testing.T) {
	var out bytes.Buffer
	renderer, _ := New(Options{Format: FormatJSON, Color: ColorNever, Out: &out})
	if err := renderer.Render(sampleEscapeReport()); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
	}
	if decoded["apiVersion"] != pccev1alpha1.APIVersion || decoded["kind"] != pccev1alpha1.KindEscapeReport {
		t.Fatalf("unexpected JSON metadata: %v", decoded)
	}

	out.Reset()
	renderer, _ = New(Options{Format: FormatYAML, Color: ColorNever, Out: &out})
	if err := renderer.Render(sampleEscapeReport()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "apiVersion: pcce/v1alpha1") || !strings.Contains(out.String(), "kind: EscapeReport") {
		t.Fatalf("unexpected YAML output:\n%s", out.String())
	}
}

func TestColorPolicyNeverDisablesANSI(t *testing.T) {
	var out bytes.Buffer
	renderer, _ := New(Options{Format: FormatText, Color: ColorNever, Out: &out, IsTTY: true})
	if err := renderer.Render(sampleEscapeReport()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("color=never output contains ANSI escapes")
	}

	out.Reset()
	renderer, _ = New(Options{Format: FormatText, Color: ColorAlways, Out: &out})
	if err := renderer.Render(sampleEscapeReport()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("color=always output should contain ANSI escapes")
	}
}
