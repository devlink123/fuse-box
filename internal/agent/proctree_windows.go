//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func buildShellCommand(shellPref, command string, argv []string) *exec.Cmd {
	var cmd *exec.Cmd
	switch {
	case shellPref == "none" && len(argv) > 0:
		cmd = exec.Command(argv[0], argv[1:]...)
	case shellPref == "pwsh" || (shellPref == "" || shellPref == "auto") && prefersPowerShell(command):
		pwsh := findPowerShell()
		cmd = exec.Command(pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command)
	default:
		if gitBash := findGitBash(); gitBash != "" {
			cmd = exec.Command(gitBash, "-lc", command)
		} else {
			pwsh := findPowerShell()
			cmd = exec.Command(pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command)
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}
	return cmd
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

func terminateProcessTree(cmd *exec.Cmd, _ string, tree bool) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	pid := cmd.Process.Pid
	if tree && pid > 0 {
		// Use taskkill /T /F to kill the entire child process tree (holding serial ports, locks, sockets).
		tk := exec.Command("taskkill.exe", "/T", "/F", "/PID", strconv.Itoa(pid))
		if err := tk.Run(); err == nil {
			return nil
		}
	}
	return cmd.Process.Kill()
}

func supportedHostShells() []string {
	var out []string
	if findGitBash() != "" {
		out = append(out, "bash")
	}
	out = append(out, "pwsh")
	return out
}
