package bashproxy

import (
	"os"
	"path/filepath"
)

// DefaultShimNames lists commands placed at the front of sandbox PATH so tools, git, formatters,
// and system-info queries are routed through the exec-venue policy even when spawned without a shell.
var DefaultShimNames = []string{
	"bash", "sh",
	"git", "rg", "find", "dotnet", "npm", "pnpm", "yarn", "bun",
	"node", "npx", "python", "python3", "pip", "pip3", "pytest",
	"cargo", "rustc", "go",
	"prettier", "eslint", "clang-format",
	"openocd", "xsdb", "vivado", "dfu-util", "pyocd", "esptool", "esptool.py",
	"pwsh", "powershell",
	"uname", "ps", "kill", "df", "free", "nproc", "hostname", "whoami", "id", "date",
	"top", "htop", "fusebox-logs",
}

// PopulateShimDir creates symlinks to proxyBashBinary for all DefaultShimNames inside shimDir.
func PopulateShimDir(shimDir, proxyBashBinary string) error {
	if err := os.MkdirAll(shimDir, 0755); err != nil {
		return err
	}
	absBin, err := filepath.Abs(proxyBashBinary)
	if err != nil {
		return err
	}
	for _, name := range DefaultShimNames {
		dst := filepath.Join(shimDir, name)
		_ = os.Remove(dst)
		if err := os.Symlink(absBin, dst); err != nil {
			return err
		}
	}
	return nil
}
