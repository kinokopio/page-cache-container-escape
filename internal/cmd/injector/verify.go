// Package injector implements injector artifact inspection commands.
package injector

import (
	"github.com/spf13/cobra"

	"page-cache-container-escape/internal/cmdutil"
	"page-cache-container-escape/internal/core"
	"page-cache-container-escape/internal/injector"
	pccev1alpha1 "page-cache-container-escape/pkg/apis/pcce/v1alpha1"
)

func NewInjectorCmd(rt *cmdutil.Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "injector",
		Short: "Inspect the embedded C injector artifact",
	}
	cmd.AddCommand(newVerifyCommand(rt))
	return cmd
}

func newVerifyCommand(rt *cmdutil.Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "verify",
		Short: "Verify injector marker, payload length and ELF segment layout",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			res := injector.VerifyAll()
			report := &pccev1alpha1.InjectorVerifyReport{
				TypeMeta: pccev1alpha1.NewTypeMeta(pccev1alpha1.KindInjectorVerifyReport),
			}
			report.Spec.Command = "injector verify"
			report.Spec.Platform = injector.Platform()
			report.Status.Valid = res.Valid
			report.Status.Errors = res.Errors
			for _, v := range res.Variants {
				report.Status.Variants = append(report.Status.Variants, pccev1alpha1.InjectorVariantStatus{
					Primitive:     v.Primitive,
					Valid:         v.Valid,
					Size:          v.Size,
					MarkerOffset:  v.MarkerOffset,
					PayloadLength: v.PayloadLength,
					LoadSegments:  v.LoadSegments,
					ELFType:       v.ELFType,
					Errors:        v.Errors,
				})
			}
			var err error
			if !res.Valid {
				err = &core.ExitError{Code: core.ExitFailure, Message: "injector artifact verification failed"}
			}
			return rt.RenderResult(report, err)
		},
	}
}
