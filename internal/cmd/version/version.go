// Package version implements the version command.
package version

import (
	"github.com/spf13/cobra"

	"page-cache-container-escape/internal/cmdutil"
	buildversion "page-cache-container-escape/internal/version"
	pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"
)

func NewVersionCmd(rt *cmdutil.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print pcce version and platform information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			report := &pccev1alpha1.VersionReport{
				TypeMeta: pccev1alpha1.NewTypeMeta(pccev1alpha1.KindVersionReport),
			}
			report.Spec.Command = "version"
			report.Status.Version = buildversion.Version
			report.Status.GitCommit = buildversion.GitCommit
			report.Status.BuildDate = buildversion.BuildDate
			report.Status.GoVersion = buildversion.GoVersion()
			report.Status.Platform = buildversion.Platform()
			return rt.RenderResult(report, nil)
		},
	}
}
