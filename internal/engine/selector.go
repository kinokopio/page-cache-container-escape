// Package engine contains primitive selection, shared execution helpers and
// preflight assessment. It contains no concrete primitive or mode imports.
package engine

import (
	"context"
	"fmt"
	"strings"

	"page-cache-container-escape/internal/core"
	pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"
)

type Selection struct {
	Requested string
	Selected  core.Primitive
	Probes    []core.ProbeResult
}

// SelectPrimitive probes the requested primitive (or all registered
// primitives in registration order for auto) and returns the first available.
func SelectPrimitive(ctx context.Context, registry *core.PrimitiveRegistry, requested string) (*Selection, error) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" {
		req = "auto"
	}
	sel := &Selection{Requested: req}

	var candidates []core.Primitive
	switch req {
	case "auto":
		candidates = registry.All()
	default:
		p, ok := registry.Get(req)
		if !ok {
			return sel, core.UsageError(
				fmt.Sprintf("unknown primitive %q", requested),
				fmt.Sprintf("available primitives: %s", strings.Join(registry.Names(), ", ")),
			)
		}
		candidates = []core.Primitive{p}
	}
	if len(candidates) == 0 {
		return sel, &core.ExitError{
			Code:    core.ExitPrimitive,
			Message: "no page-cache write primitive is registered",
			Hint:    "check the build and registered primitives",
		}
	}

	for _, p := range candidates {
		res, err := p.Probe(ctx)
		if err != nil {
			res = &core.ProbeResult{
				Name:     p.Name(),
				Status:   "error",
				Cause:    "probe failed unexpectedly",
				RawError: err.Error(),
			}
		}
		if res == nil {
			res = &core.ProbeResult{Name: p.Name(), Status: "error", Cause: "probe returned no result"}
		}
		if res.Name == "" {
			res.Name = p.Name()
		}
		if res.Status == "" {
			res.Status = "error"
		}
		sel.Probes = append(sel.Probes, *res)
		if res.Status == "available" {
			sel.Selected = p
			break
		}
	}

	if sel.Selected == nil {
		return sel, &core.ExitError{
			Code:    core.ExitPrimitive,
			Message: "no page-cache write primitive is available",
			Hint:    "ensure the tls module is loaded on the host, or use a kernel affected by Copy Fail",
		}
	}
	return sel, nil
}

// ProbeEntries converts raw probe results into report entries with concise,
// user-facing detail text.
func ProbeEntries(results []core.ProbeResult) []pccev1alpha1.ProbeEntry {
	entries := make([]pccev1alpha1.ProbeEntry, 0, len(results))
	for _, r := range results {
		entry := pccev1alpha1.ProbeEntry{
			Name:     r.Name,
			Status:   r.Status,
			Route:    r.Route,
			Cause:    r.Cause,
			Hint:     r.Hint,
			RawError: r.RawError,
		}
		if r.Duration > 0 {
			entry.Duration = core.FormatDuration(r.Duration)
		}
		switch r.Status {
		case "available":
			route := strings.ToLower(r.Route)
			switch route {
			case "":
				entry.Detail = "probe passed"
			case "race":
				entry.Detail = "race route; probe passed"
			case "deterministic":
				entry.Detail = "deterministic route; probe passed"
			case "af-alg":
				entry.Detail = "AF_ALG route; probe passed"
			default:
				entry.Detail = route + " route; probe passed"
			}
		default:
			if r.Cause != "" {
				entry.Detail = r.Cause
			} else if r.RawError != "" {
				entry.Detail = "probe failed"
			} else {
				entry.Detail = "probe failed"
			}
		}
		entries = append(entries, entry)
	}
	return entries
}

func ProbeDetails(results []core.ProbeResult) []string {
	details := make([]string, 0, len(results))
	for _, r := range results {
		cause := r.Cause
		if cause == "" {
			cause = r.RawError
		}
		if cause == "" {
			cause = r.Status
		}
		details = append(details, fmt.Sprintf("%s: %s", r.Name, cause))
	}
	return details
}
