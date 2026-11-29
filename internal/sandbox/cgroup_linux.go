//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const cgroupV2Root = "/sys/fs/cgroup"

// parseProcSelfCgroupV2 extracts the unified cgroupv2 relative path from /proc/self/cgroup
// content (lines of the form `0::<relpath>`).
func parseProcSelfCgroupV2(content string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		rel := strings.TrimPrefix(line, "0::")
		rel = strings.TrimPrefix(rel, "/")
		return rel, true
	}
	return "", false
}

// formatCgroupV2Limits computes memory.max, cpu.max, and pids.max payloads for ResourceLimits.
func formatCgroupV2Limits(limits ResourceLimits) (memMax, cpuMax, pidsMax string) {
	if limits.MemoryMB > 0 {
		memMax = strconv.FormatInt(int64(limits.MemoryMB)*1024*1024, 10)
	}
	if limits.CPUs > 0 {
		const period = 100000
		quota := int64(math.Round(limits.CPUs * float64(period)))
		if quota < 1000 {
			quota = 1000
		}
		cpuMax = fmt.Sprintf("%d %d", quota, period)
	}
	if limits.MaxPIDs > 0 {
		pidsMax = strconv.Itoa(limits.MaxPIDs)
	}
	return memMax, cpuMax, pidsMax
}

// applyDelegatedCgroupV2Limits creates a per-session child cgroup under the current delegated
// cgroupv2 subtree, applies memory.max / cpu.max / pids.max where controllers are writable,
// and moves pid into cgroup.procs. When cgroupv2 is absent or not delegated for writing, it
// degrades cleanly with applied=false and leaves no stray directory.
func applyDelegatedCgroupV2Limits(sessionID string, pid int, limits ResourceLimits) (cgroupDir string, applied bool, note string) {
	if pid <= 0 {
		return "", false, "invalid pid"
	}
	memMax, cpuMax, pidsMax := formatCgroupV2Limits(limits)
	if memMax == "" && cpuMax == "" && pidsMax == "" {
		return "", false, "no resource limits requested"
	}
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", false, fmt.Sprintf("read /proc/self/cgroup: %v", err)
	}
	rel, ok := parseProcSelfCgroupV2(string(raw))
	if !ok {
		return "", false, "cgroupv2 unified hierarchy unavailable"
	}
	parent := cgroupV2Root
	if rel != "" {
		parent = filepath.Join(cgroupV2Root, filepath.FromSlash(rel))
	}
	if _, err := os.Stat(filepath.Join(cgroupV2Root, "cgroup.controllers")); err != nil {
		return "", false, "cgroupv2 mount unavailable"
	}

	safeID := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, sessionID)
	if safeID == "" {
		safeID = strconv.Itoa(pid)
	}

	// Try creating a child cgroup inside parent first; if parent cannot enable subtree_control
	// (no-internal-process rule), fall back to sibling under filepath.Dir(parent).
	candidates := []string{parent}
	if gp := filepath.Dir(parent); gp != parent && strings.HasPrefix(gp, cgroupV2Root) {
		candidates = append(candidates, gp)
	}

	var dir string
	var mkErr error
	for _, base := range candidates {
		tryDir := filepath.Join(base, "fusebox-"+safeID)
		if err := os.Mkdir(tryDir, 0o755); err == nil {
			// Best-effort enable controllers on base so memory/cpu/pids files appear in tryDir.
			_ = os.WriteFile(filepath.Join(base, "cgroup.subtree_control"), []byte("+memory +cpu +pids"), 0o644)
			if err := os.WriteFile(filepath.Join(tryDir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644); err == nil {
				dir = tryDir
				break
			}
			_ = os.Remove(tryDir)
		} else {
			mkErr = err
		}
	}
	if dir == "" {
		if mkErr != nil {
			return "", false, fmt.Sprintf("cgroupv2 not delegated (%v)", mkErr)
		}
		return "", false, "cgroupv2 not delegated"
	}

	var wrote []string
	if memMax != "" {
		if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte(memMax), 0o644); err == nil {
			wrote = append(wrote, "memory.max="+memMax)
		}
	}
	if cpuMax != "" {
		if err := os.WriteFile(filepath.Join(dir, "cpu.max"), []byte(cpuMax), 0o644); err == nil {
			wrote = append(wrote, "cpu.max="+cpuMax)
		}
	}
	if pidsMax != "" {
		if err := os.WriteFile(filepath.Join(dir, "pids.max"), []byte(pidsMax), 0o644); err == nil {
			wrote = append(wrote, "pids.max="+pidsMax)
		}
	}
	if len(wrote) == 0 {
		// Move process back to parent if possible and remove empty cgroup dir.
		_ = os.WriteFile(filepath.Join(parent, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644)
		_ = os.Remove(dir)
		return "", false, "no cgroupv2 resource controllers writable"
	}
	return dir, true, strings.Join(wrote, ", ")
}

func isWSLKernel() bool {
	b, err := os.ReadFile("/proc/version")
	if err != nil {
		return false
	}
	lower := strings.ToLower(string(b))
	return strings.Contains(lower, "microsoft") || strings.Contains(lower, "wsl")
}

// CheckRootlessNamespacePreflight returns a clear actionable warning/error message when
// NamespaceDriver is started as an unprivileged user on WSL2, where unprivileged read-only
// bind remounts are blocked by the kernel.
func CheckRootlessNamespacePreflight() error {
	if os.Geteuid() == 0 {
		return nil
	}
	if isWSLKernel() {
		return fmt.Errorf("rootless NamespaceDriver is not supported on WSL2 (kernel blocks unprivileged MS_REMOUNT|MS_RDONLY on bind mounts); run inside WSL2 as root (`wsl -u root`) or use `--driver docker` / `--driver kiri`")
	}
	return nil
}

func annotateRemountErr(dst string, err error) error {
	if err == nil {
		return nil
	}
	if (errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES)) && os.Geteuid() != 0 && isWSLKernel() {
		return fmt.Errorf("remount %s read-only: %w (hint: WSL2 blocks rootless read-only bind remounts; run as root with `wsl -u root` or use `--driver docker` / `--driver kiri`)", dst, err)
	}
	return fmt.Errorf("remount %s read-only: %w", dst, err)
}
