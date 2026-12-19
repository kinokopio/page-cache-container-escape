package cli

import (
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"page-cache-container-escape/internal/core"
	rtlinux "page-cache-container-escape/internal/runtime/linux"
)

// NewInternalCrashCmd is a hidden helper used by restart mode. It waits for
// the parent pcce process to exit so the parent report can be delivered before
// the container is stopped.
func NewInternalCrashCmd() *cobra.Command {
	var (
		pid       int
		parentPID int
		timeout   time.Duration
		delay     time.Duration
	)
	cmd := &cobra.Command{
		Use:    "__crash",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if pid <= 0 {
				return core.UsageError("--pid must be positive", "")
			}
			if parentPID > 0 {
				deadline := time.Now().Add(15 * time.Second)
				for time.Now().Before(deadline) {
					if err := syscall.Kill(parentPID, 0); errors.Is(err, syscall.ESRCH) {
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
				if err := syscall.Kill(parentPID, 0); err == nil {
					return core.NewExitError(core.ExitFailure, fmt.Sprintf("parent process %d did not exit in time", parentPID), "", nil)
				}
			}
			if delay > 0 {
				time.Sleep(delay)
			}
			_, err := rtlinux.CrashContainer(rtlinux.CrashOptions{PID: pid, Timeout: timeout})
			if err != nil {
				return core.NewExitError(core.ExitFailure, fmt.Sprintf("crash helper: %v", err), "", err)
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&pid, "pid", 1, "PID to stop")
	cmd.Flags().IntVar(&parentPID, "parent-pid", 0, "wait for this parent PID to exit first")
	cmd.Flags().DurationVar(&timeout, "timeout", 30*time.Second, "timeout waiting for container exit")
	cmd.Flags().DurationVar(&delay, "delay", 300*time.Millisecond, "extra delay after the parent exits")
	return cmd
}
