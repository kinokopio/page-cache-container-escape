package main

import (
	"os"

	"page-cache-container-escape/internal/cli"
	"page-cache-container-escape/internal/cmdutil"
)

func main() {
	os.Exit(cli.Execute(os.Args[1:], cmdutil.SystemIOStreams()))
}
