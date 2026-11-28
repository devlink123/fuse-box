package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/audit"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/policy"
)

// approvalFlags holds the raw CLI values for the interactive approval channel.
type approvalFlags struct {
	Mode          string
	Timeout       time.Duration
	WebhookURL    string
	WebhookToken  string
	WebhookSecret string
	Command       string
}

// approvalScrubber removes host paths first (so HostRoot never leaves the agent), then secrets.
func approvalScrubber(mapper *pathmap.Mapper) func(string) string {
	return func(s string) string {
		if mapper != nil {
			s = mapper.SanitizeHostPaths(s)
		}
		return audit.ScrubSecrets(s)
	}
}

// buildApprovalOptions merges flags with FUSEBOX_APPROVAL_WEBHOOK_* environment fallbacks.
func buildApprovalOptions(f approvalFlags, getenv func(string) string, scrub func(string) string) policy.ApprovalOptions {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	pick := func(flagVal, env string) string {
		if strings.TrimSpace(flagVal) != "" {
			return flagVal
		}
		return strings.TrimSpace(getenv(env))
	}
	return policy.ApprovalOptions{
		Mode:          f.Mode,
		Timeout:       f.Timeout,
		WebhookURL:    pick(f.WebhookURL, "FUSEBOX_APPROVAL_WEBHOOK_URL"),
		WebhookToken:  pick(f.WebhookToken, "FUSEBOX_APPROVAL_WEBHOOK_TOKEN"),
		WebhookSecret: pick(f.WebhookSecret, "FUSEBOX_APPROVAL_WEBHOOK_SECRET"),
		Command:       strings.TrimSpace(f.Command),
		Scrubber:      scrub,
	}
}

// newApprover constructs the approver. Invalid configuration is an error; a requested interactive
// channel that is simply unavailable (no TTY, no dialog helper) degrades to fail-closed deny.
func newApprover(opts policy.ApprovalOptions, logf func(string, ...any)) (*policy.Approver, error) {
	a, err := policy.NewApprover(opts)
	if err == nil {
		return a, nil
	}
	if errors.Is(err, policy.ErrApprovalUnavailable) {
		if logf != nil {
			logf("approval mode %q unavailable (%v); RequireApproval operations will be denied", opts.Mode, err)
		}
		return policy.NewApprover(policy.ApprovalOptions{Mode: "deny"})
	}
	return nil, fmt.Errorf("approval configuration: %w", err)
}

func setupApprover(f approvalFlags, mapper *pathmap.Mapper) *policy.Approver {
	opts := buildApprovalOptions(f, os.Getenv, approvalScrubber(mapper))
	a, err := newApprover(opts, log.Printf)
	if err != nil {
		log.Fatalf("%v", err)
	}
	log.Printf("approval channel: %s (timeout=%s)", a.Mode(), effectiveApprovalTimeout(f.Timeout))
	return a
}

func effectiveApprovalTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return policy.DefaultApprovalTimeout
	}
	return d
}
