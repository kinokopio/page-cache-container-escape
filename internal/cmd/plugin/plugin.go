// Package plugin implements plugin discovery commands.
package plugin

import (
	"github.com/spf13/cobra"

	"page-cache-container-escape/internal/cmdutil"
	"page-cache-container-escape/internal/plugin"
	pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"
)

func NewPluginCmd(rt *cmdutil.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "plugin",
		Short: "Inspect pcce plugins",
	}
	cmd.AddCommand(newListCommand(rt))
	return cmd
}

func newListCommand(rt *cmdutil.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List built-in extensions and external pcce-* plugins",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			report := &pccev1alpha1.PluginListReport{
				TypeMeta: pccev1alpha1.NewTypeMeta(pccev1alpha1.KindPluginListReport),
			}
			report.Spec.Command = "plugin list"

			rows := make([]pccev1alpha1.PluginRow, 0)
			for _, mode := range rt.App.Modes.All() {
				rows = append(rows, pccev1alpha1.PluginRow{
					Name:   mode.Name(),
					Kind:   "builtin",
					Source: "internal/app/builtins",
					Status: "available",
				})
			}
			for _, prim := range rt.App.Primitives.All() {
				rows = append(rows, pccev1alpha1.PluginRow{
					Name:   prim.Name(),
					Kind:   "builtin",
					Source: "internal/app/builtins",
					Status: "available",
				})
			}
			for _, d := range plugin.Discover() {
				status := "available"
				if !d.Executable {
					status = "invalid"
				}
				rows = append(rows, pccev1alpha1.PluginRow{
					Name:   d.Name,
					Kind:   "external",
					Source: d.Source,
					Status: status,
					Error:  d.Error,
				})
			}
			report.Status.Plugins = rows
			return rt.RenderResult(report, nil)
		},
	}
}
