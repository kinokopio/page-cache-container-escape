// Package preflight implements the preflight command.
package preflight

import (
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"page-cache-container-escape/internal/cmdutil"
	"page-cache-container-escape/internal/core"
	"page-cache-container-escape/internal/engine"
)

type Options struct {
	Mode          string
	Primitive     string
	Cmd           string
	Target        string
	PID           int
	RestartTarget string
	NoRestore     bool
}

func NewPreflightCmd(rt *cmdutil.Runtime) *cobra.Command {
	opts := &Options{}
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Check whether an escape mode is viable without modifying page cache",
		Long: "Probe page-cache write primitives and the container environment, then\n" +
			"report a decision-oriented verdict for exec or restart escape.",
		Example: "  pcce preflight --mode restart\n" +
			"  pcce preflight --mode restart --primitive dirtywrap\n" +
			"  pcce preflight --mode exec --target /bin/sh -o json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.Validate(rt); err != nil {
				return err
			}
			report, err := engine.RunPreflight(cmd.Context(), rt.App.Primitives, engine.PreflightOptions{
				Mode:          opts.Mode,
				Primitive:     opts.Primitive,
				Command:       opts.Cmd,
				Target:        opts.Target,
				PID:           opts.PID,
				RestartTarget: opts.RestartTarget,
				AutoRestore:   !opts.NoRestore,
			})
			return rt.RenderResult(report, err)
		},
	}
	cmd.Flags().StringVar(&opts.Mode, "mode", "restart", "escape mode to evaluate: exec or restart")
	cmd.Flags().StringVar(&opts.Primitive, "primitive", "auto", "page-cache write primitive: auto, copyfail, or dirtywrap")
	cmd.Flags().StringVarP(&opts.Cmd, "cmd", "c", "", "payload command used for size checks (default true)")
	cmd.Flags().StringVarP(&opts.Target, "target", "t", "/bin/sh", "exec target for --mode exec")
	cmd.Flags().IntVar(&opts.PID, "pid", 1, "container PID for --mode restart")
	cmd.Flags().StringVar(&opts.RestartTarget, "restart-target", "", "restart shebang target override")
	cmd.Flags().BoolVar(&opts.NoRestore, "no-restore", false, "evaluate payload without automatic restore")
	return cmd
}

func (o *Options) Validate(rt *cmdutil.Runtime) error {
	o.Mode = strings.ToLower(strings.TrimSpace(o.Mode))
	if o.Mode == "" {
		o.Mode = "restart"
	}
	if o.Mode != "exec" && o.Mode != "restart" {
		return core.UsageError("unknown preflight mode "+o.Mode, "use --mode exec or --mode restart")
	}
	if o.PID <= 0 {
		return core.UsageError("--pid must be positive", "")
	}
	if o.RestartTarget != "" && !filepath.IsAbs(o.RestartTarget) {
		return core.UsageError("--restart-target must be an absolute path", "")
	}
	if err := cmdutil.ValidatePrimitive(rt.App.Primitives, o.Primitive); err != nil {
		return err
	}
	return nil
}
