package bashproxy

import (
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/fusefs"
)

func linuxArch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "386":
		return "i686"
	default:
		if goarch == "" {
			return "x86_64"
		}
		return goarch
	}
}

// HandleSystemCommand executes virtualized system inspection commands against HostMetrics and session vPIDs.
// Returns (handled, exitCode).
func HandleSystemCommand(exe string, args []string, snap *fusefs.SysSnapshotResult, killFn func(vpid int, sig string) error, stdout, stderr io.Writer) (bool, int) {
	switch exe {
	case "top", "htop":
		fmt.Fprintf(stderr, "fusebox: interactive full-screen '%s' is not supported; use one-shot 'ps aux' and 'df -h' instead\n", exe)
		return true, 1

	case "uname":
		return true, renderUname(args, snap, stdout)

	case "hostname":
		hn := snap.HostMetrics.Hostname
		if hn == "" {
			hn = "fusebox-host"
		}
		fmt.Fprintln(stdout, hn)
		return true, 0

	case "nproc":
		cores := snap.HostMetrics.CPUCores
		if cores <= 0 {
			cores = 4
		}
		fmt.Fprintln(stdout, cores)
		return true, 0

	case "whoami":
		u := snap.HostMetrics.Username
		if u == "" {
			u = "developer"
		}
		fmt.Fprintln(stdout, u)
		return true, 0

	case "id":
		u := snap.HostMetrics.Username
		if u == "" {
			u = "developer"
		}
		uid := snap.HostMetrics.UID
		gid := snap.HostMetrics.GID
		if len(args) > 0 && args[0] == "-u" {
			fmt.Fprintln(stdout, uid)
			return true, 0
		}
		if len(args) > 0 && args[0] == "-un" {
			fmt.Fprintln(stdout, u)
			return true, 0
		}
		fmt.Fprintf(stdout, "uid=%d(%s) gid=%d(%s) groups=%d(%s)\n", uid, u, gid, u, gid, u)
		return true, 0

	case "free":
		return true, renderFree(args, snap, stdout)

	case "df":
		return true, renderDF(args, snap, stdout)

	case "date":
		return true, renderDate(args, snap, stdout)

	case "ps":
		return true, renderPS(snap, stdout)

	case "kill":
		return true, handleKill(args, killFn, stderr)
	}
	return false, 0
}

func renderUname(args []string, snap *fusefs.SysSnapshotResult, stdout io.Writer) int {
	m := snap.HostMetrics
	arch := linuxArch(m.HostArch)
	hn := m.Hostname
	if hn == "" {
		hn = "fusebox-host"
	}
	rel := "6.12.0-fusebox"
	if len(args) == 0 {
		fmt.Fprintln(stdout, "Linux")
		return 0
	}
	for _, a := range args {
		switch a {
		case "-a", "--all":
			fmt.Fprintf(stdout, "Linux %s %s #1 SMP PREEMPT_DYNAMIC %s GNU/Linux\n", hn, rel, arch)
			return 0
		case "-m", "--machine":
			fmt.Fprintln(stdout, arch)
			return 0
		case "-n", "--nodename":
			fmt.Fprintln(stdout, hn)
			return 0
		case "-r", "--kernel-release":
			fmt.Fprintln(stdout, rel)
			return 0
		case "-s", "--kernel-name":
			fmt.Fprintln(stdout, "Linux")
			return 0
		}
	}
	fmt.Fprintf(stdout, "Linux %s %s %s GNU/Linux\n", hn, rel, arch)
	return 0
}

func renderFree(args []string, snap *fusefs.SysSnapshotResult, stdout io.Writer) int {
	total := snap.HostMetrics.TotalMemBytes
	free := snap.HostMetrics.FreeMemBytes
	if total == 0 {
		total = 16 * 1024 * 1024 * 1024
		free = 8 * 1024 * 1024 * 1024
	}
	used := uint64(0)
	if total > free {
		used = total - free
	}

	human := false
	div := uint64(1024) // default KiB
	for _, a := range args {
		switch a {
		case "-h", "--human":
			human = true
		case "-m":
			div = 1024 * 1024
		case "-g":
			div = 1024 * 1024 * 1024
		case "-b":
			div = 1
		}
	}
	if human {
		fmt.Fprintf(stdout, "               total        used        free      shared  buff/cache   available\n")
		fmt.Fprintf(stdout, "Mem:      %10s  %10s  %10s        0.0B        0.0B  %10s\n",
			humanBytes(total), humanBytes(used), humanBytes(free), humanBytes(free))
		fmt.Fprintf(stdout, "Swap:           0.0B        0.0B        0.0B\n")
		return 0
	}
	fmt.Fprintf(stdout, "               total        used        free      shared  buff/cache   available\n")
	fmt.Fprintf(stdout, "Mem:      %10d  %10d  %10d           0           0  %10d\n",
		total/div, used/div, free/div, free/div)
	fmt.Fprintf(stdout, "Swap:              0           0           0\n")
	return 0
}

func renderDF(args []string, snap *fusefs.SysSnapshotResult, stdout io.Writer) int {
	total := snap.HostMetrics.TotalDiskBytes
	free := snap.HostMetrics.FreeDiskBytes
	if total == 0 {
		total = 256 * 1024 * 1024 * 1024
		free = 128 * 1024 * 1024 * 1024
	}
	used := uint64(0)
	if total > free {
		used = total - free
	}
	pct := uint64(0)
	if total > 0 {
		pct = (used * 100) / total
	}
	ws := snap.WorkspaceMount
	if ws == "" {
		ws = "/workspace"
	}

	human := false
	for _, a := range args {
		if strings.Contains(a, "h") && strings.HasPrefix(a, "-") {
			human = true
		}
	}
	if human {
		fmt.Fprintf(stdout, "Filesystem      Size  Used Avail Use%% Mounted on\n")
		fmt.Fprintf(stdout, "fusebox:host  %6s %5s %5s %3d%% %s\n",
			humanBytes(total), humanBytes(used), humanBytes(free), pct, ws)
		return 0
	}
	fmt.Fprintf(stdout, "Filesystem     1K-blocks      Used Available Use%% Mounted on\n")
	fmt.Fprintf(stdout, "fusebox:host  %10d %9d %9d %3d%% %s\n",
		total/1024, used/1024, free/1024, pct, ws)
	return 0
}

func renderDate(args []string, snap *fusefs.SysSnapshotResult, stdout io.Writer) int {
	tsNs := snap.HostMetrics.HostTimeUnixNs
	var t time.Time
	if tsNs > 0 {
		t = time.Unix(0, tsNs)
	} else {
		t = time.Now()
	}
	tzName := snap.HostMetrics.Timezone
	if tzName == "" {
		tzName = "UTC"
	}
	loc := time.FixedZone(tzName, snap.HostMetrics.UTCOffsetSec)
	t = t.In(loc)

	for _, a := range args {
		if a == "-u" || a == "--utc" {
			t = t.UTC()
		}
		if a == "-R" || a == "--rfc-email" {
			fmt.Fprintln(stdout, t.Format(time.RFC1123Z))
			return 0
		}
		if strings.HasPrefix(a, "-I") {
			fmt.Fprintln(stdout, t.Format(time.RFC3339))
			return 0
		}
		if strings.HasPrefix(a, "+") {
			fmt.Fprintln(stdout, formatStrftimeSubset(t, a[1:]))
			return 0
		}
	}
	fmt.Fprintln(stdout, t.Format("Mon Jan _2 15:04:05 MST 2006"))
	return 0
}

func formatStrftimeSubset(t time.Time, f string) string {
	repl := strings.NewReplacer(
		"%Y", t.Format("2006"),
		"%m", t.Format("01"),
		"%d", t.Format("02"),
		"%H", t.Format("15"),
		"%M", t.Format("04"),
		"%S", t.Format("05"),
		"%Z", t.Format("MST"),
		"%z", t.Format("-0700"),
		"%s", strconv.FormatInt(t.Unix(), 10),
	)
	return repl.Replace(f)
}

func renderPS(snap *fusefs.SysSnapshotResult, stdout io.Writer) int {
	user := snap.HostMetrics.Username
	if user == "" {
		user = "developer"
	}
	loc := time.FixedZone(snap.HostMetrics.Timezone, snap.HostMetrics.UTCOffsetSec)

	fmt.Fprintf(stdout, "USER         PID %%CPU %%MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
	fmt.Fprintf(stdout, "%-10s %5d  0.0  0.1   8192  2048 ?        Ss   00:00   0:00 /bin/proxy-bash\n", user, 1)
	for _, p := range snap.Processes {
		startStr := "00:00"
		if p.StartedAtNs > 0 {
			startStr = time.Unix(0, p.StartedAtNs).In(loc).Format("15:04")
		}
		fmt.Fprintf(stdout, "%-10s %5d  1.0  0.5  65536 16384 ?        Rl   %s   0:00 %s\n",
			user, p.VPID, startStr, p.Command)
	}
	return 0
}

func handleKill(args []string, killFn func(vpid int, sig string) error, stderr io.Writer) int {
	sig := "SIGTERM"
	var targets []int
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-s" && i+1 < len(args) {
			sig = normalizeSignal(args[i+1])
			i++
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if _, err := strconv.Atoi(a); err != nil {
				sig = normalizeSignal(strings.TrimPrefix(a, "-"))
				continue
			}
			// Negative number like -9 means signal 9.
			n, _ := strconv.Atoi(strings.TrimPrefix(a, "-"))
			sig = normalizeSignal(strconv.Itoa(n))
			continue
		}
		pid, err := strconv.Atoi(a)
		if err != nil {
			fmt.Fprintf(stderr, "kill: %s: arguments must be process or job IDs\n", a)
			return 1
		}
		targets = append(targets, pid)
	}
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "kill: usage: kill [-s sigspec | -sigspec] pid ...")
		return 1
	}
	rc := 0
	for _, vpid := range targets {
		if err := killFn(vpid, sig); err != nil {
			fmt.Fprintln(stderr, err.Error())
			rc = 1
		}
	}
	return rc
}

func normalizeSignal(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "9", "KILL", "SIGKILL":
		return "SIGKILL"
	case "2", "INT", "SIGINT":
		return "SIGINT"
	default:
		return "SIGTERM"
	}
}

func humanBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ci", float64(b)/float64(div), "KMGTPE"[exp])
}

// NormalizeCommandBinary extracts the base binary name without path or .exe suffix.
func NormalizeCommandBinary(cmd0 string) string {
	base := path.Base(strings.ReplaceAll(cmd0, `\`, `/`))
	return strings.ToLower(strings.TrimSuffix(base, ".exe"))
}
