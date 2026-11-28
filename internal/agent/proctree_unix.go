//go:build !windows

package agent

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// procGuard is a no-op on Unix: process groups (Setpgid / Setsid) already scope tree termination.
type procGuard struct{}

func prepareGuardedStart(_ *exec.Cmd) {}

func attachProcessGuard(_ *os.Process) (*procGuard, error) { return nil, nil }

func (g *procGuard) release() {}

func buildShellCommand(shellPref, command string, argv []string) *exec.Cmd {
	cmd := buildUnixCommand(shellPref, command, argv)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

func buildUnixCommand(shellPref, command string, argv []string) *exec.Cmd {
	if shellPref == "none" && len(argv) > 0 {
		return exec.Command(argv[0], argv[1:]...)
	}
	sh := "/bin/bash"
	if _, err := exec.LookPath(sh); err != nil {
		sh = "/bin/sh"
	}
	return exec.Command(sh, "-c", command)
}

func parseUnixSignal(sigName string) syscall.Signal {
	switch strings.ToUpper(sigName) {
	case "SIGKILL", "KILL", "9":
		return syscall.SIGKILL
	case "SIGINT", "INT", "2":
		return syscall.SIGINT
	case "SIGHUP", "HUP", "1":
		return syscall.SIGHUP
	}
	return syscall.SIGTERM
}

func terminateProcessTree(proc *os.Process, _ *procGuard, sigName string, tree bool) error {
	if proc == nil {
		return nil
	}
	sig := parseUnixSignal(sigName)
	pid := proc.Pid
	if tree && pid > 0 {
		if err := syscall.Kill(-pid, sig); err == nil {
			return nil
		}
	}
	return proc.Signal(sig)
}

func supportedHostShells() []string {
	shells := []string{"bash", "sh"}
	if _, err := exec.LookPath("pwsh"); err == nil {
		shells = append(shells, "pwsh")
	}
	return shells
}
