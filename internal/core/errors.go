package core

import (
	"errors"
	"fmt"
)

const (
	ExitOK          = 0
	ExitFailure     = 1
	ExitUsage       = 2
	ExitPrimitive   = 3
	ExitEnvironment = 4
)

// ExitError carries a process exit code and user-facing message/hint.
// Reported means the command already rendered a detailed report; the root CLI
// should only propagate the exit code without printing another error block.
type ExitError struct {
	Code     int
	Message  string
	Hint     string
	Causes   []string
	Reported bool
	Err      error
}

func (e *ExitError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit code %d", e.Code)
}

func (e *ExitError) Unwrap() error { return e.Err }

func UsageError(message, hint string) *ExitError {
	return &ExitError{Code: ExitUsage, Message: message, Hint: hint}
}

func NewExitError(code int, message, hint string, err error) *ExitError {
	return &ExitError{Code: code, Message: message, Hint: hint, Err: err}
}

// MarkReported returns the same ExitError with Reported set, or wraps an
// arbitrary error as a reported failure.
func MarkReported(err error) error {
	if err == nil {
		return nil
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		clone := *ee
		clone.Reported = true
		return &clone
	}
	return &ExitError{Code: ExitFailure, Message: err.Error(), Reported: true, Err: err}
}

// ReportedError creates a failure whose details were already rendered.
func ReportedError(code int, message string, err error) error {
	return &ExitError{Code: code, Message: message, Reported: true, Err: err}
}

func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		if ee.Code != 0 {
			return ee.Code
		}
		return ExitFailure
	}
	return ExitFailure
}

func IsReported(err error) bool {
	var ee *ExitError
	return errors.As(err, &ee) && ee.Reported
}
