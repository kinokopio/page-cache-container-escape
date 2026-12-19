package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"page-cache-container-escape/internal/core"
)

type fakePrimitive struct {
	name   string
	status string
	cause  string
	route  string
}

func (f *fakePrimitive) Name() string { return f.name }
func (f *fakePrimitive) Capabilities() core.Capabilities {
	return core.Capabilities{Routes: []string{"fake"}}
}
func (f *fakePrimitive) Probe(ctx context.Context) (*core.ProbeResult, error) {
	return &core.ProbeResult{
		Name:   f.name,
		Status: f.status,
		Cause:  f.cause,
		Route:  f.route,
	}, nil
}
func (f *fakePrimitive) OpenWrite(ctx context.Context, target core.WriteTarget) (core.WriteSession, error) {
	return nil, errors.New("not implemented in fake")
}

func TestSelectPrimitiveAutoFallsBackInRegistrationOrder(t *testing.T) {
	reg := core.NewPrimitiveRegistry(
		&fakePrimitive{name: "copyfail", status: "unavailable", cause: "AF_ALG authencesn not available"},
		&fakePrimitive{name: "dirtywrap", status: "available", route: "race"},
	)
	sel, err := SelectPrimitive(context.Background(), reg, "auto")
	if err != nil {
		t.Fatalf("SelectPrimitive returned error: %v", err)
	}
	if sel.Selected == nil || sel.Selected.Name() != "dirtywrap" {
		t.Fatalf("selected = %v, want dirtywrap", sel.Selected)
	}
	if len(sel.Probes) != 2 {
		t.Fatalf("probes = %d, want 2", len(sel.Probes))
	}
	entries := ProbeEntries(sel.Probes)
	if entries[0].Status != "unavailable" || entries[0].Detail != "AF_ALG authencesn not available" {
		t.Fatalf("unexpected copyfail entry: %+v", entries[0])
	}
	if entries[1].Status != "available" || !strings.Contains(entries[1].Detail, "race route") {
		t.Fatalf("unexpected dirtywrap entry: %+v", entries[1])
	}
}

func TestSelectPrimitiveNoPrimitiveAvailable(t *testing.T) {
	reg := core.NewPrimitiveRegistry(
		&fakePrimitive{name: "copyfail", status: "unavailable", cause: "missing"},
	)
	sel, err := SelectPrimitive(context.Background(), reg, "auto")
	if err == nil {
		t.Fatalf("expected error")
	}
	if sel.Selected != nil {
		t.Fatalf("expected no selected primitive")
	}
	var ee *core.ExitError
	if !errors.As(err, &ee) || ee.Code != core.ExitPrimitive {
		t.Fatalf("expected ExitPrimitive error, got %v", err)
	}
}

func TestSelectPrimitiveRejectsUnknownExplicitName(t *testing.T) {
	reg := core.NewPrimitiveRegistry(&fakePrimitive{name: "dirtywrap", status: "available"})
	_, err := SelectPrimitive(context.Background(), reg, "nope")
	var ee *core.ExitError
	if !errors.As(err, &ee) || ee.Code != core.ExitUsage {
		t.Fatalf("expected ExitUsage error, got %v", err)
	}
}

func TestRunPreflightExecViable(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sh")
	if err := os.WriteFile(target, []byte("#!/bin/sh\necho present\n"), 0755); err != nil {
		t.Fatal(err)
	}
	reg := core.NewPrimitiveRegistry(&fakePrimitive{name: "dirtywrap", status: "available", route: "race"})
	report, err := RunPreflight(context.Background(), reg, PreflightOptions{
		Mode:      "exec",
		Primitive: "auto",
		Target:    target,
	})
	if err != nil {
		t.Fatalf("RunPreflight returned error: %v", err)
	}
	if report.Status.Verdict != "viable" || report.Status.Mode != "exec" {
		t.Fatalf("unexpected verdict: %+v", report.Status)
	}
	if len(report.Status.Facts) < 2 || report.Status.Facts[0].Name != "Primitive" {
		t.Fatalf("unexpected facts: %+v", report.Status.Facts)
	}
}

func TestRunPreflightExecNoPrimitiveNotViable(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sh")
	if err := os.WriteFile(target, []byte("#!/bin/sh\necho present\n"), 0755); err != nil {
		t.Fatal(err)
	}
	reg := core.NewPrimitiveRegistry(&fakePrimitive{name: "copyfail", status: "unavailable", cause: "AF_ALG authencesn not available"})
	report, err := RunPreflight(context.Background(), reg, PreflightOptions{
		Mode:      "exec",
		Primitive: "auto",
		Target:    target,
	})
	if err == nil {
		t.Fatalf("expected error")
	}
	var ee *core.ExitError
	if !errors.As(err, &ee) || ee.Code != core.ExitPrimitive {
		t.Fatalf("expected ExitPrimitive, got %v", err)
	}
	if report.Status.Verdict != "not viable" {
		t.Fatalf("verdict = %q, want not viable", report.Status.Verdict)
	}
	if len(report.Status.Blockers) == 0 || len(report.Status.Details) == 0 {
		t.Fatalf("expected blocker and details: %+v", report.Status)
	}
}
