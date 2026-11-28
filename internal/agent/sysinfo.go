package agent

import (
	"os"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

var agentStartTime = time.Now()

func collectHostMetrics(workspaceRoot string) protocol.HostMetrics {
	now := time.Now()
	zoneName, offsetSec := now.Zone()
	locName := now.Location().String()
	if locName == "" || locName == "Local" {
		locName = zoneName
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "fusebox-host"
	}

	username := os.Getenv("USER")
	if username == "" {
		username = os.Getenv("USERNAME")
	}
	homeDir, _ := os.UserHomeDir()
	uid := uint32(1000)
	gid := uint32(1000)
	if u, err := user.Current(); err == nil {
		if u.Username != "" {
			// On Windows DOMAIN\user -> user for POSIX translation cleanliness.
			parts := strings.Split(u.Username, `\`)
			username = parts[len(parts)-1]
		}
		if u.HomeDir != "" {
			homeDir = u.HomeDir
		}
		if v, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			uid = uint32(v)
		}
		if v, err := strconv.ParseUint(u.Gid, 10, 32); err == nil {
			gid = uint32(v)
		}
	}
	if username == "" {
		username = "developer"
	}

	totalDisk, freeDisk := diskUsage(workspaceRoot)
	cpuModel, totalMem, freeMem, uptimeSec := readOSHardwareStats()

	return protocol.HostMetrics{
		Hostname:       hostname,
		Username:       username,
		UID:            uid,
		GID:            gid,
		HomeDir:        homeDir,
		HostOS:         runtime.GOOS,
		HostArch:       runtime.GOARCH,
		CPUModel:       cpuModel,
		CPUCores:       runtime.NumCPU(),
		TotalMemBytes:  totalMem,
		FreeMemBytes:   freeMem,
		TotalDiskBytes: totalDisk,
		FreeDiskBytes:  freeDisk,
		UptimeSeconds:  uptimeSec,
		Timezone:       locName,
		UTCOffsetSec:   offsetSec,
		HostTimeUnixNs: now.UnixNano(),
	}
}

func readOSHardwareStats() (cpuModel string, totalMem uint64, freeMem uint64, uptimeSec uint64) {
	cpuModel = "FuseBox Host CPU (" + runtime.GOARCH + ")"
	totalMem = 16 * 1024 * 1024 * 1024
	freeMem = 8 * 1024 * 1024 * 1024
	uptimeSec = uint64(time.Since(agentStartTime).Seconds()) + 3600

	// On Linux hosts, parse real /proc/cpuinfo, /proc/meminfo, and /proc/uptime when available.
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "model name") {
				if idx := strings.IndexByte(line, ':'); idx >= 0 {
					v := strings.TrimSpace(line[idx+1:])
					if v != "" {
						cpuModel = v
						break
					}
				}
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		var memTotalKB, memAvailKB uint64
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				memTotalKB = val
			case "MemAvailable:":
				memAvailKB = val
			case "MemFree:":
				if memAvailKB == 0 {
					memAvailKB = val
				}
			}
		}
		if memTotalKB > 0 {
			totalMem = memTotalKB * 1024
			freeMem = memAvailKB * 1024
		}
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil && f > 0 {
				uptimeSec = uint64(f)
			}
		}
	}
	return cpuModel, totalMem, freeMem, uptimeSec
}
