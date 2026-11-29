package bashproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/protocol"
)

// runFuseboxLogs handles the `fusebox-logs` shim for inspecting buffered stdout/stderr
// of background or recently completed session processes.
//
// Usage:
//
//	fusebox-logs                         # list session VPIDs
//	fusebox-logs <vpid|exec_id>          # show buffered stdout & stderr
//	fusebox-logs <vpid> --tail 4096      # show last 4096 bytes per stream
//	fusebox-logs <vpid> --stdout|--stderr
func (r *Runner) runFuseboxLogs(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		snap, err := r.fetchSnapshot()
		if err != nil {
			fmt.Fprintf(stderr, "fusebox-logs: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "VPID\tSTATE\tCOMMAND")
		for _, p := range snap.Processes {
			state := "exited"
			if p.Running {
				state = "running"
			}
			fmt.Fprintf(stdout, "%d\t%s\t%s\n", p.VPID, state, p.Command)
		}
		return 0
	}

	var (
		target    string
		tailBytes int
		stream    string
	)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			fmt.Fprintln(stdout, "usage: fusebox-logs [<vpid|exec_id>] [--tail BYTES] [--stdout|--stderr]")
			return 0
		case a == "--stdout":
			stream = "stdout"
		case a == "--stderr":
			stream = "stderr"
		case a == "--tail" || a == "-n":
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "fusebox-logs: %s requires a byte count\n", a)
				return 2
			}
			i++
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 0 {
				fmt.Fprintf(stderr, "fusebox-logs: invalid --tail %q\n", args[i])
				return 2
			}
			tailBytes = n
		case strings.HasPrefix(a, "--tail="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "--tail="))
			if err != nil || n < 0 {
				fmt.Fprintf(stderr, "fusebox-logs: invalid %q\n", a)
				return 2
			}
			tailBytes = n
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "fusebox-logs: unknown flag %q\n", a)
			return 2
		default:
			if target == "" {
				target = a
			}
		}
	}
	if target == "" {
		fmt.Fprintln(stderr, "fusebox-logs: missing <vpid|exec_id>")
		return 2
	}

	req := fusefs.ControlRequest{
		Op:        "exec_logs",
		TailBytes: tailBytes,
		Stream:    stream,
	}
	if vpid, err := strconv.Atoi(target); err == nil && vpid > 0 {
		req.VPID = vpid
	} else {
		req.ExecID = target
	}

	resp, err := r.fetchExecLogs(req)
	if err != nil {
		fmt.Fprintf(stderr, "fusebox-logs: %v\n", err)
		return 1
	}
	if !resp.Found {
		fmt.Fprintf(stderr, "fusebox-logs: process %q not found in current session\n", target)
		return 1
	}

	if stream == "stdout" {
		if len(resp.Stdout) > 0 {
			_, _ = stdout.Write(resp.Stdout)
		}
		return 0
	}
	if stream == "stderr" {
		if len(resp.Stderr) > 0 {
			_, _ = stderr.Write(resp.Stderr)
		}
		return 0
	}

	if len(resp.Stdout) > 0 {
		_, _ = stdout.Write(resp.Stdout)
	}
	if len(resp.Stderr) > 0 {
		_, _ = stderr.Write(resp.Stderr)
	}
	return 0
}

func (r *Runner) fetchExecLogs(req fusefs.ControlRequest) (*protocol.ExecLogsResponse, error) {
	conn, err := net.DialTimeout("unix", r.ControlSock, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return nil, err
		}
		return nil, io.EOF
	}
	var frame fusefs.ControlStreamFrame
	if err := json.Unmarshal(scanner.Bytes(), &frame); err != nil {
		return nil, err
	}
	if frame.Kind == "error" {
		return nil, fmt.Errorf("%s", frame.Message)
	}
	if frame.ExecLogs == nil {
		return nil, fmt.Errorf("empty exec_logs response")
	}
	return frame.ExecLogs, nil
}
