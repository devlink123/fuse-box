package main

import (
	"os"

	"github.com/devlink123/fuse-box/internal/bashproxy"
)

func main() {
	cwd, _ := os.Getwd()
	runner := bashproxy.NewRunnerFromEnv()
	code := runner.RunEntrypoint(os.Args[0], os.Args[1:], cwd, os.Environ(), os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}
