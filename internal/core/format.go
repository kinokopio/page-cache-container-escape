package core

import (
	"fmt"
	"time"
)

// FormatDuration renders durations consistently across text reports.
func FormatDuration(d time.Duration) string {
	if d <= 0 {
		return "0ms"
	}
	if d >= time.Second {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	ms := float64(d) / float64(time.Millisecond)
	if ms < 1 {
		return "<1ms"
	}
	if ms >= 10 {
		return fmt.Sprintf("%.0fms", ms)
	}
	return fmt.Sprintf("%.1fms", ms)
}
