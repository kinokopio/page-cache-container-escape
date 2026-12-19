// Package primitive implements primitive list and probe commands.
package primitive

import (
	"context"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"page-cache-container-escape/internal/cmdutil"
	"page-cache-container-escape/internal/core"
	"page-cache-container-escape/internal/engine"
	pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"
)

func NewPrimitiveCmd(rt *cmdutil.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "primitive",
		Short: "Inspect page-cache write primitives",
	}
	cmd.AddCommand(newListCommand(rt))
	cmd.AddCommand(newProbeCommand(rt))
	return cmd
}

func newListCommand(rt *cmdutil.Runtime) *cobra.Command {
	var probe bool
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List registered page-cache write primitives",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			prims := rt.App.Primitives.All()
			probeCtx := cmd.Context()
			if probe && timeout > 0 {
				var cancel context.CancelFunc
				probeCtx, cancel = context.WithTimeout(probeCtx, timeout)
				defer cancel()
			}
			report := &pccev1alpha1.PrimitiveListReport{
				TypeMeta: pccev1alpha1.NewTypeMeta(pccev1alpha1.KindPrimitiveListReport),
			}
			report.Spec.Command = "primitive list"
			report.Spec.Probed = probe

			rows := make([]pccev1alpha1.PrimitiveRow, 0, len(prims))
			for _, p := range prims {
				caps := p.Capabilities()
				row := pccev1alpha1.PrimitiveRow{
					Name:          p.Name(),
					Routes:        caps.Routes,
					Requires:      caps.Requires,
					Status:        "unknown",
					Deterministic: caps.Deterministic,
					MinChunkBytes: caps.MinChunkSize,
					MaxChunkBytes: caps.MaxChunkSize,
				}
				if probe {
					res, err := p.Probe(probeCtx)
					if err != nil {
						row.Status = "error"
						row.Detail = err.Error()
					} else if res != nil {
						row.Status = res.Status
						row.Detail = res.Cause
						if row.Detail == "" {
							row.Detail = res.Evidence
						}
					}
				}
				rows = append(rows, row)
			}
			report.Status.Primitives = rows
			return rt.RenderResult(report, nil)
		},
	}
	cmd.Flags().BoolVar(&probe, "probe", false, "actually run probes for every primitive")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "overall probe timeout")
	return cmd
}

func newProbeCommand(rt *cmdutil.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "probe [auto|copyfail|dirtywrap]",
		Short: "Probe one primitive or auto-select the first available primitive",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := "auto"
			if len(args) == 1 {
				name = strings.ToLower(strings.TrimSpace(args[0]))
			}
			if name != "auto" {
				if err := cmdutil.ValidatePrimitive(rt.App.Primitives, name); err != nil {
					return err
				}
			}
			sel, selErr := engine.SelectPrimitive(cmd.Context(), rt.App.Primitives, name)
			report := &pccev1alpha1.ProbeReport{
				TypeMeta: pccev1alpha1.NewTypeMeta(pccev1alpha1.KindProbeReport),
				Spec: pccev1alpha1.ProbeSpec{
					Command: "primitive probe",
					Name:    name,
				},
			}
			report.Status.Probes = engine.ProbeEntries(sel.Probes)
			if name == "auto" {
				if sel.Selected != nil {
					report.Status.Result = "available"
					report.Status.Selected = sel.Selected.Name()
				} else {
					report.Status.Result = "unavailable"
					report.Status.Cause = "no page-cache write primitive is available"
					report.Status.Hint = "ensure the tls module is loaded on the host, or use a kernel affected by Copy Fail"
					if selErr == nil {
						selErr = &core.ExitError{Code: core.ExitPrimitive, Message: report.Status.Cause, Hint: report.Status.Hint}
					}
				}
				return rt.RenderResult(report, selErr)
			}

			var probeRes *core.ProbeResult
			for i := range sel.Probes {
				if sel.Probes[i].Name == name {
					probeRes = &sel.Probes[i]
					break
				}
			}
			if probeRes == nil {
				report.Status.Result = "error"
				report.Status.Cause = "probe did not run"
				return rt.RenderResult(report, &core.ExitError{Code: core.ExitPrimitive, Message: report.Status.Cause})
			}
			report.Status.Result = probeRes.Status
			report.Status.Route = probeRes.Route
			report.Status.DurationMs = probeRes.Duration.Milliseconds()
			report.Status.Evidence = probeRes.Evidence
			report.Status.Cause = probeRes.Cause
			report.Status.Hint = probeRes.Hint
			if probeRes.Status != "available" {
				if selErr == nil {
					selErr = &core.ExitError{
						Code:    core.ExitPrimitive,
						Message: probeRes.Cause,
						Hint:    probeRes.Hint,
					}
				} else {
					selErr = &core.ExitError{
						Code:    core.ExitPrimitive,
						Message: probeRes.Cause,
						Hint:    probeRes.Hint,
					}
				}
			} else {
				selErr = nil
			}
			return rt.RenderResult(report, selErr)
		},
	}
	return cmd
}
