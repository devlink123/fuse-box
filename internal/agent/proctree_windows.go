//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func buildShellCommand(shellPref, command string, argv []string) *exec.Cmd {
	cmd := buildWindowsCommand(shellPref, command, argv, false)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}
	return cmd
}

// buildWindowsCommand resolves the host shell; interactive drops -NonInteractive so ConPTY REPLs can prompt.
func buildWindowsCommand(shellPref, command string, argv []string, interactive bool) *exec.Cmd {
	pwshArgs := func() []string {
		args := []string{"-NoLogo", "-NoProfile"}
		if !interactive {
			args = append(args, "-NonInteractive")
		}
		return append(args, "-Command", command)
	}
	switch {
	case shellPref == "none" && len(argv) > 0:
		return exec.Command(argv[0], argv[1:]...)
	case shellPref == "pwsh" || (shellPref == "" || shellPref == "auto") && prefersPowerShell(command):
		return exec.Command(findPowerShell(), pwshArgs()...)
	default:
		if gitBash := findGitBash(); gitBash != "" {
			return exec.Command(gitBash, "-lc", command)
		}
		return exec.Command(findPowerShell(), pwshArgs()...)
	}
}

func prefersPowerShell(command string) bool {
	trimmed := strings.TrimSpace(command)
	lower := strings.ToLower(trimmed)
	for _, pfx := range []string{
		"pwsh ", "powershell ", "get-service", "get-itemproperty", "get-childitem",
		"set-itemproperty", "msbuild ", "signtool ", "pnputil ",
	} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	return strings.Contains(trimmed, "HKLM:\\") || strings.Contains(trimmed, "HKCU:\\")
}

func findPowerShell() string {
	if p, err := exec.LookPath("pwsh.exe"); err == nil {
		return p
	}
	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return p
	}
	return "powershell.exe"
}

func findGitBash() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles"), "Git", "bin", "bash.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Git", "bin", "bash.exe"),
		filepath.Join(os.Getenv("LocalAppData"), "Programs", "Git", "bin", "bash.exe"),
	}
	for _, c := range candidates {
		if c != "" {
			if _, err := os.Stat(c); err == nil {
				return c
			}
		}
	}
	if p, err := exec.LookPath("bash.exe"); err == nil {
		return p
	}
	return ""
}

func supportedHostShells() []string {
	var out []string
	if findGitBash() != "" {
		out = append(out, "bash")
	}
	out = append(out, "pwsh")
	return out
}
