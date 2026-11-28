package vproc

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/devlink123/fuse-box/internal/pidmap"
	"github.com/devlink123/fuse-box/internal/protocol"
)

// RenderCPUInfo formats Host PC CPU specs in standard Linux /proc/cpuinfo layout.
func RenderCPUInfo(m protocol.HostMetrics) string {
	cores := m.CPUCores
	if cores <= 0 {
		cores = 4
	}
	model := m.CPUModel
	if model == "" {
		model = "FuseBox Virtualized Host CPU"
	}
	var b strings.Builder
	for i := 0; i < cores; i++ {
		fmt.Fprintf(&b, "processor\t: %d\n", i)
		fmt.Fprintf(&b, "vendor_id\t: GenuineIntel\n")
		fmt.Fprintf(&b, "model name\t: %s\n", model)
		fmt.Fprintf(&b, "cpu MHz\t\t: 3200.000\n")
		fmt.Fprintf(&b, "cache size\t: 16384 KB\n")
		fmt.Fprintf(&b, "physical id\t: 0\n")
		fmt.Fprintf(&b, "siblings\t: %d\n", cores)
		fmt.Fprintf(&b, "core id\t\t: %d\n", i)
		fmt.Fprintf(&b, "cpu cores\t: %d\n\n", cores)
	}
	return b.String()
}

// RenderMemInfo formats Host PC memory specs in standard Linux /proc/meminfo layout.
func RenderMemInfo(m protocol.HostMetrics) string {
	totalKB := m.TotalMemBytes / 1024
	if totalKB == 0 {
		totalKB = 16 * 1024 * 1024
	}
	freeKB := m.FreeMemBytes / 1024
	if freeKB == 0 || freeKB > totalKB {
		freeKB = totalKB / 2
	}
	buffersKB := totalKB / 32
	cachedKB := freeKB / 4

	var b strings.Builder
	fmt.Fprintf(&b, "MemTotal:       %8d kB\n", totalKB)
	fmt.Fprintf(&b, "MemFree:        %8d kB\n", freeKB)
	fmt.Fprintf(&b, "MemAvailable:   %8d kB\n", freeKB)
	fmt.Fprintf(&b, "Buffers:        %8d kB\n", buffersKB)
	fmt.Fprintf(&b, "Cached:         %8d kB\n", cachedKB)
	fmt.Fprintf(&b, "SwapTotal:             0 kB\n")
	fmt.Fprintf(&b, "SwapFree:              0 kB\n")
	return b.String()
}

// RenderUptime formats Host PC uptime in Linux /proc/uptime layout.
func RenderUptime(m protocol.HostMetrics) string {
	up := m.UptimeSeconds
	if up == 0 {
		up = 3600
	}
	cores := uint64(m.CPUCores)
	if cores == 0 {
		cores = 1
	}
	return fmt.Sprintf("%d.00 %d.00\n", up, up*cores*8/10)
}

// RenderLoadAvg formats synthetic Linux /proc/loadavg using active session vPIDs.
func RenderLoadAvg(pids *pidmap.Table) string {
	running := 1
	last := 1200
	if pids != nil {
		active := pids.ActiveEntries()
		running += len(active)
		if pids.LastVPID() >= 1200 {
			last = pids.LastVPID()
		}
	}
	return fmt.Sprintf("0.20 0.18 0.15 %d/%d %d\n", running, running+4, last)
}

// MaterializeOverlay writes synthetic /proc and /sys files to a host staging directory for sandbox bind-mounts.
func MaterializeOverlay(dir string, m protocol.HostMetrics, pids *pidmap.Table) error {
	procDir := filepath.Join(dir, "proc")
	sysCPU := filepath.Join(dir, "sys", "devices", "system", "cpu")
	if err := os.MkdirAll(procDir, 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(sysCPU, 0755); err != nil {
		return err
	}

	files := map[string]string{
		filepath.Join(procDir, "cpuinfo"): RenderCPUInfo(m),
		filepath.Join(procDir, "meminfo"): RenderMemInfo(m),
		filepath.Join(procDir, "uptime"):  RenderUptime(m),
		filepath.Join(procDir, "loadavg"): RenderLoadAvg(pids),
		filepath.Join(procDir, "version"): fmt.Sprintf("Linux version 6.12.0-fusebox (%s@%s) #1 SMP PREEMPT_DYNAMIC\n", m.Username, m.Hostname),
	}
	cores := m.CPUCores
	if cores <= 0 {
		cores = 1
	}
	online := "0\n"
	if cores > 1 {
		online = fmt.Sprintf("0-%d\n", cores-1)
	}
	files[filepath.Join(sysCPU, "online")] = online
	files[filepath.Join(sysCPU, "present")] = online

	for p, content := range files {
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			return err
		}
	}
	return nil
}
