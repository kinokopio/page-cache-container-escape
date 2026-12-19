// Package version holds build metadata injected through -ldflags.
package version

import "runtime"

var (
	Version   = "dev"
	GitCommit = ""
	BuildDate = ""
)

func GoVersion() string { return runtime.Version() }

func Platform() string { return runtime.GOOS + "/" + runtime.GOARCH }
