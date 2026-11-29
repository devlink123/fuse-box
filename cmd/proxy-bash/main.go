package main

import (
	"os"

	"github.com/devlink123/fuse-box/internal/bashproxy"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--net-bridge" {
		os.Exit(bashproxy.RunNetBridge(os.Args[2:], os.Stderr))
	}
	cwd, _ := os.Getwd()
	runner := bashproxy.NewRunnerFromEnv()
	code := runner.RunEntrypoint(os.Args[0], os.Args[1:], cwd, os.Environ(), os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}
