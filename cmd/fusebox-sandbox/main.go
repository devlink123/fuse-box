package main

import (
	"context"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/devlink123/fuse-box/internal/sandbox"
)

func main() {
	// Re-exec hook for Linux namespace-init child process.
	sandbox.RunSandboxInitIfRequested()

	opts, err := parseSandboxCLIArgs(os.Args[1:])
	if err != nil {
		log.Fatalf("parse flags: %v", err)
	}

	pbashPath := opts.ProxyBash
	if pbashPath == "" {
		if self, err := os.Executable(); err == nil {
			candidate := filepath.Join(filepath.Dir(self), "proxy-bash")
			if _, sErr := os.Stat(candidate); sErr == nil {
				pbashPath = candidate
			}
		}
		if pbashPath == "" {
			if lp, err := exec.LookPath("proxy-bash"); err == nil {
				pbashPath = lp
			}
		}
	}
	opts.ProxyBash = pbashPath

	var rev *reverseSetup
	if opts.Listen != "" {
		rev, err = startReverseListener(&opts)
		if err != nil {
			log.Fatalf("%v", err)
		}
	}

	cfg, err := opts.OrchestratorConfig()
	if err != nil {
		log.Fatalf("%v", err)
	}
	if rev != nil {
		cfg.ReverseAcceptor = rev.Listener
		defer rev.Listener.Close()
		log.Printf("fusebox-sandbox: %s", rev.Banner)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if opts.PrintAgentPrompt {
		guide, err := sandbox.FetchAgentGuide(ctx, cfg)
		if err != nil {
			log.Fatalf("fetch agent prompt failed: %v", err)
		}
		_, _ = os.Stdout.WriteString(guide)
		return
	}

	sess, err := sandbox.StartManagedSession(ctx, cfg)
	if err != nil {
		log.Fatalf("start sandbox session failed: %v", err)
	}

	rc, execErr := sess.Instance.Exec(ctx, sandbox.ExecRequest{
		Command: opts.Command,
		Cwd:     "/workspace",
		Stdin:   os.Stdin,
		Stdout:  os.Stdout,
		Stderr:  os.Stderr,
	})
	_ = sess.Close()

	if execErr != nil {
		log.Fatalf("sandbox exec error: %v", execErr)
	}
	os.Exit(rc)
}
