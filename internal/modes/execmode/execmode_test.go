package execmode

import (
	"context"
	"errors"
	"testing"

	"page-cache-container-escape/internal/core"
)

type fakePrimitive struct {
	name   string
	status string
}

func (f *fakePrimitive) Name() string { return f.name }
func (f *fakePrimitive) Capabilities() core.Capabilities {
	return core.Capabilities{Routes: []string{"fake"}}
}
func (f *fakePrimitive) Probe(ctx context.Context) (*core.ProbeResult, error) {
	return &core.ProbeResult{Name: f.name, Status: f.status, Route: "race"}, nil
}
func (f *fakePrimitive) OpenWrite(ctx context.Context, target core.WriteTarget) (core.WriteSession, error) {
	return nil, errors.New("write not expected in dry-run")
}

func TestViaLinkerDryRunPlan(t *testing.T) {
	reg := core.NewPrimitiveRegistry(&fakePrimitive{name: "dirtywrap", status: "available"})
	report, err := New().Execute(context.Background(), core.EscapeRequest{
		Mode:        "exec",
		Primitive:   "auto",
		Command:     "id",
		Target:      "/bin/sh",
		AutoRestore: true,
		DryRun:      true,
		ViaLinker:   true,
	}, reg)
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if report.Status.State != "not executed" {
		t.Fatalf("state = %q, want not executed", report.Status.State)
	}
	if len(report.Status.Steps) != 2 || report.Status.Steps[0].Title != "Patch container dynamic linker" || report.Status.Steps[1].Title != "Patch exec target" {
		t.Fatalf("unexpected steps: %+v", report.Status.Steps)
	}
	if report.Spec.LinkerTarget == "" {
		t.Fatalf("expected planned linker target")
	}
	if report.Spec.PrimitiveSelected != "dirtywrap" {
		t.Fatalf("selected primitive = %q", report.Spec.PrimitiveSelected)
	}
}
