//go:build !windows

package agent

import (
	"os/exec"
	"strings"
	"syscall"
)

func buildShellCommand(shellPref, command string, argv []string) *exec.Cmd {
	if shellPref == "none" && len(argv) > 0 {
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		return cmd
	}
	sh := "/bin/bash"
	if _, err := exec.LookPath(sh); err != nil {
		sh = "/bin/sh"
	}
	cmd := exec.Command(sh, "-c", command)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd
}

func terminateProcessTree(cmd *exec.Cmd, sigName string, tree bool) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	sig := syscall.SIGTERM
	switch strings.ToUpper(sigName) {
	case "SIGKILL", "KILL", "9":
		sig = syscall.SIGKILL
	case "SIGINT", "INT", "2":
		sig = syscall.SIGINT
	}
	pid := cmd.Process.Pid
	if tree && pid > 0 {
		if err := syscall.Kill(-pid, sig); err == nil {
			return nil
		}
	}
	return cmd.Process.Signal(sig)
}

func supportedHostShells() []string {
	shells := []string{"bash", "sh"}
	if _, err := exec.LookPath("pwsh"); err == nil {
		shells = append(shells, "pwsh")
	}
	return shells
}
