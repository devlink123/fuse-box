//go:build !windows

package agent

import "syscall"

func diskUsage(path string) (total uint64, free uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	// Field signedness differs across Unix flavours (e.g. Bavail is int64 on FreeBSD).
	return uint64(st.Blocks) * bsize, uint64(st.Bavail) * bsize
}
