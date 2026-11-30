//go:build !linux

package sandbox

import (
	"fmt"
	"os"
	"runtime"
)

func checkHostPathExecutableFS(_ string) error {
	return nil
}

func checkHostAgentPermissions(mountRoot, execPath string, _ int, _ int, _ bool) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	p := execPath
	if p == "" {
		p = mountRoot
	}
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	if !info.IsDir() && info.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("agent binary %q is not executable (mode %04o)", p, info.Mode().Perm())
	}
	return nil
}
