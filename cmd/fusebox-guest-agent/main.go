package main

import (
	"fmt"
	"os"

	"github.com/devlink123/fuse-box/internal/sandbox"
)

func main() {
	if err := sandbox.RunFirecrackerGuestAgent(); err != nil {
		fmt.Fprintf(os.Stderr, "fusebox-guest-agent: %v\n", err)
		os.Exit(1)
	}
}
