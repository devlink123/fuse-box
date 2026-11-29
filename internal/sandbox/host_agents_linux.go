//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const linuxSTNoExec = 0x08

func checkHostPathExecutableFS(hostPath string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(hostPath, &st); err != nil {
		return nil
	}
	if uint64(st.Flags)&linuxSTNoExec != 0 {
		return fmt.Errorf("host path %q resides on a noexec filesystem; move the agent installation to an executable filesystem (e.g. ~/.local/share/<agent> or /opt)", hostPath)
	}
	return nil
}

func checkHostAgentPermissions(mountRoot, execPath string, targetUID, targetGID int, checkOther bool) error {
	checkEntry := func(p string, wantExec bool) error {
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		perm := info.Mode().Perm()
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			if wantExec && perm&0111 == 0 {
				return fmt.Errorf("path %q is not executable (mode %04o); run `chmod -R a+rX %s`", p, perm, mountRoot)
			}
			return nil
		}

		needBits := os.FileMode(04) // read
		if wantExec || info.IsDir() {
			needBits = 05 // read + exec
		}

		var effectiveBits os.FileMode
		switch {
		case !checkOther && targetUID == 0:
			// Root inside host userns can read any file; for binaries still require at least one exec bit.
			if wantExec && perm&0111 == 0 {
				return fmt.Errorf("agent binary %q has no execute bit (mode %04o); run `chmod a+rx %s`", p, perm, p)
			}
			return nil
		case !checkOther && int(st.Uid) == targetUID:
			effectiveBits = (perm >> 6) & 07
		case !checkOther && int(st.Gid) == targetGID:
			effectiveBits = (perm >> 3) & 07
		default:
			effectiveBits = perm & 07
		}
		if effectiveBits&needBits != needBits {
			return fmt.Errorf(
				"host agent path %q (mode %04o, owner %d:%d) is not readable/executable by sandbox uid:gid %d:%d (userns_other=%v); run `chmod -R a+rX %s`",
				p, perm, st.Uid, st.Gid, targetUID, targetGID, checkOther, mountRoot,
			)
		}
		return nil
	}

	if err := checkEntry(mountRoot, false); err != nil {
		return err
	}
	if execPath != "" && !samePath(execPath, mountRoot) {
		// Check intermediate directories from mountRoot down to execPath, plus execPath itself.
		cur := execPath
		for {
			wantExec := samePath(cur, execPath)
			if err := checkEntry(cur, wantExec); err != nil {
				return err
			}
			if samePath(cur, mountRoot) {
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	} else if info, err := os.Stat(mountRoot); err == nil && !info.IsDir() {
		if err := checkEntry(mountRoot, true); err != nil {
			return err
		}
	}
	return nil
}
