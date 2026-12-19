// Package cli builds the pcce root command, handles global flags, external
// plugin dispatch, error rendering and process exit codes.
package cli

import (
	"github.com/spf13/cobra"

	"page-cache-container-escape/internal/cmd/escape"
	"page-cache-container-escape/internal/cmd/injector"
	"page-cache-container-escape/internal/cmd/plugin"
	preflightcmd "page-cache-container-escape/internal/cmd/preflight"
	"page-cache-container-escape/internal/cmd/primitive"
	versioncmd "page-cache-container-escape/internal/cmd/version"
	"page-cache-container-escape/internal/cmdutil"
	"page-cache-container-escape/internal/core"
	"page-cache-container-escape/internal/output"
	buildversion "page-cache-container-escape/internal/version"
)

func NewRoot(rt *cmdutil.Runtime) *cobra.Command {
	root := &cobra.Command{
		Use:   "pcce",
		Short: "Page Cache Container Escape",
		Long: "PCCE escapes a Linux container by writing a host payload into the page cache\n" +
			"of the host runtime (runc) through a pluggable page-cache write primitive.\n\n" +
			"Primitives: copyfail (AF_ALG), dirtywrap (kTLS).\n" +
			"Modes: exec, restart.",
		Version:       buildversion.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if _, err := output.NormalizeFormat(rt.Global.Output); err != nil {
				return core.UsageError(err.Error(), "use --output text, json, or yaml")
			}
			if _, err := output.NormalizeColor(rt.Global.Color); err != nil {
				return core.UsageError(err.Error(), "use --color auto, always, or never")
			}
			return nil
		},
	}
	root.SetVersionTemplate("pcce version {{.Version}}\n")
	root.SetOut(rt.Streams.Out)
	root.SetErr(rt.Streams.ErrOut)
	root.SetIn(rt.Streams.In)

	root.PersistentFlags().StringVarP(&rt.Global.Output, "output", "o", output.FormatText, "output format: text, json, or yaml")
	root.PersistentFlags().StringVar(&rt.Global.Color, "color", output.ColorAlways, "color output: auto, always, or never (default always)")
	root.PersistentFlags().CountVarP(&rt.Global.Verbose, "verbose", "v", "increase output verbosity (repeatable)")
	root.PersistentFlags().BoolVar(&rt.Global.DryRun, "dry-run", false, "plan the escape without writing page cache")

	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return core.UsageError(err.Error(), "Run '"+cmd.CommandPath()+" --help' for usage.")
	})

	root.AddCommand(
		escape.NewEscapeCmd(rt),
		preflightcmd.NewPreflightCmd(rt),
		primitive.NewPrimitiveCmd(rt),
		plugin.NewPluginCmd(rt),
		versioncmd.NewVersionCmd(rt),
		injector.NewInjectorCmd(rt),
		escape.NewExecCommand(rt, true),
		escape.NewRestartCommand(rt, true, true),
		NewInternalCrashCmd(),
	)
	return root
}
