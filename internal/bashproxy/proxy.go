package bashproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/google/uuid"
)

const (
	EnvControlSock    = "FUSEBOX_CONTROL_SOCK"
	EnvWorkspaceMount = "FUSEBOX_WORKSPACE"
	EnvRealBash       = "FUSEBOX_REAL_BASH"
)

var alwaysPushDownTools = map[string]struct{}{
	"git": {}, "rg": {}, "dotnet": {}, "npm": {}, "pnpm": {}, "yarn": {},
	"cargo": {}, "rustc": {}, "go": {}, "python": {}, "python3": {}, "pytest": {},
	"node": {}, "npx": {}, "prettier": {}, "eslint": {}, "clang-format": {},
	"openocd": {}, "xsdb": {}, "vivado": {}, "dfu-util": {}, "pyocd": {},
	"esptool": {}, "esptool.py": {}, "pwsh": {}, "powershell": {},
}

type Runner struct {
	ControlSock    string
	WorkspaceMount string
	RealBash       string
}

func NewRunnerFromEnv() *Runner {
	ws := os.Getenv(EnvWorkspaceMount)
	if ws == "" {
		ws = "/workspace"
	}
	ws = path.Clean("/" + strings.TrimPrefix(ws, "/"))

	realBash := os.Getenv(EnvRealBash)
	if realBash == "" {
		for _, candidate := range []string{"/usr/bin/bash", "/bin/bash.real", "/bin/sh"} {
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				realBash = candidate
				break
			}
		}
	}
	return &Runner{
		ControlSock:    os.Getenv(EnvControlSock),
		WorkspaceMount: ws,
		RealBash:       realBash,
	}
}

// RunEntrypoint handles invocation as either bash/sh (-c / script) or a PATH-prepended tool shim (git, rg, ps, uname, etc.).
func (r *Runner) RunEntrypoint(argv0 string, args []string, cwd string, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	invokedAs := NormalizeCommandBinary(argv0)

	// If no control socket is configured, fall back cleanly to local bash.
	if r.ControlSock == "" {
		return r.execLocalBash(args, cwd, env, stdin, stdout, stderr)
	}

	switch invokedAs {
	case "bash", "sh", "proxy-bash":
		return r.runAsShell(args, cwd, env, stdin, stdout, stderr)
	default:
		// Invoked as a direct PATH shim (e.g. "git", "rg", "prettier", "ps", "kill", "uname", "python3").
		return r.runShimTool(invokedAs, args, cwd, env, stdin, stdout, stderr)
	}
}

func (r *Runner) runAsShell(args []string, cwd string, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Parse standard bash flags: -c "cmd", -lc "cmd", script.sh args...
	var commandStr string
	hasCmdFlag := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-c" || a == "-lc" || a == "-ic" {
			if i+1 < len(args) {
				commandStr = args[i+1]
				hasCmdFlag = true
				break
			}
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		// Script file execution: e.g., bash /workspace/scripts/build.sh arg1
		quoted := make([]string, 0, len(args[i:])+1)
		quoted = append(quoted, "bash")
		for _, part := range args[i:] {
			quoted = append(quoted, shellQuote(part))
		}
		commandStr = strings.Join(quoted, " ")
		hasCmdFlag = true
		break
	}

	if !hasCmdFlag {
		// Interactive or stdin-fed bash: read script from stdin if non-empty.
		b, err := io.ReadAll(stdin)
		if err != nil || len(strings.TrimSpace(string(b))) == 0 {
			return 0
		}
		commandStr = string(b)
	}

	return r.ExecuteCommandString(commandStr, cwd, env, stdout, stderr)
}

func (r *Runner) runShimTool(tool string, args []string, cwd string, env []string, _ io.Reader, stdout, stderr io.Writer) int {
	if isSystemVirtTool(tool) {
		snap, err := r.fetchSnapshot()
		if err == nil {
			handled, rc := HandleSystemCommand(tool, args, snap, r.sendKillVPID, stdout, stderr)
			if handled {
				return rc
			}
		}
	}

	// Build shell-quoted command and push down to host!
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, tool)
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	fullCmd := strings.Join(parts, " ")
	vCwd, inside := r.guestDirToVirtual(cwd)
	if !inside {
		vCwd = "/"
	}
	return r.execRemote(fullCmd, append([]string{tool}, args...), vCwd, env, stdout, stderr)
}

func (r *Runner) ExecuteCommandString(commandStr, cwd string, env []string, stdout, stderr io.Writer) int {
	trimmed := strings.TrimSpace(commandStr)
	if trimmed == "" {
		return 0
	}

	// Check simple single-command system virtualization first (when no pipes/redirections/chains).
	if !hasComplexShellSyntax(trimmed) {
		words := simpleFields(trimmed)
		if len(words) > 0 {
			exe := NormalizeCommandBinary(words[0])
			if isSystemVirtTool(exe) {
				snap, err := r.fetchSnapshot()
				if err == nil {
					if handled, rc := HandleSystemCommand(exe, words[1:], snap, r.sendKillVPID, stdout, stderr); handled {
						return rc
					}
				}
			}
		}
	}

	vCwd, insideWorkspace := r.guestDirToVirtual(cwd)
	shouldPush := insideWorkspace || strings.Contains(trimmed, r.WorkspaceMount) || leadingToolchainNeedsPushDown(trimmed)

	if !shouldPush {
		return r.execLocalBash([]string{"-c", commandStr}, cwd, env, strings.NewReader(""), stdout, stderr)
	}
	if !insideWorkspace {
		vCwd = "/"
	}
	return r.execRemote(commandStr, nil, vCwd, env, stdout, stderr)
}

func isSystemVirtTool(exe string) bool {
	switch exe {
	case "top", "htop", "uname", "hostname", "nproc", "whoami", "id", "free", "df", "date", "ps", "kill":
		return true
	default:
		return false
	}
}

func leadingToolchainNeedsPushDown(cmd string) bool {
	words := simpleFields(cmd)
	for _, w := range words {
		// Skip leading VAR=val assignments.
		if strings.Contains(w, "=") && !strings.HasPrefix(w, "-") && !strings.Contains(w, "/") {
			continue
		}
		exe := NormalizeCommandBinary(w)
		_, ok := alwaysPushDownTools[exe]
		return ok
	}
	return false
}

func (r *Runner) guestDirToVirtual(cwd string) (string, bool) {
	if cwd == "" {
		return "/", false
	}
	cleaned := path.Clean(filepath.ToSlash(cwd))
	if cleaned == r.WorkspaceMount {
		return "/", true
	}
	if strings.HasPrefix(cleaned, r.WorkspaceMount+"/") {
		return strings.TrimPrefix(cleaned, r.WorkspaceMount), true
	}
	return "/", false
}

func (r *Runner) fetchSnapshot() (*fusefs.SysSnapshotResult, error) {
	conn, err := net.Dial("unix", r.ControlSock)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := json.NewEncoder(conn).Encode(fusefs.ControlRequest{Op: "sys_snapshot"}); err != nil {
		return nil, err
	}
	var frame fusefs.ControlStreamFrame
	if err := json.NewDecoder(conn).Decode(&frame); err != nil {
		return nil, err
	}
	if frame.Kind == "error" || frame.Snapshot == nil {
		return nil, fmt.Errorf("%s", frame.Message)
	}
	return frame.Snapshot, nil
}

func (r *Runner) sendKillVPID(vpid int, sig string) error {
	conn, err := net.Dial("unix", r.ControlSock)
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := json.NewEncoder(conn).Encode(fusefs.ControlRequest{
		Op:     "kill_vpid",
		VPID:   vpid,
		Signal: sig,
	}); err != nil {
		return err
	}
	var frame fusefs.ControlStreamFrame
	if err := json.NewDecoder(conn).Decode(&frame); err != nil {
		return err
	}
	if frame.Kind == "error" {
		return fmt.Errorf("%s", frame.Message)
	}
	return nil
}

func (r *Runner) execRemote(commandStr string, argv []string, vCwd string, env []string, stdout, stderr io.Writer) int {
	conn, err := net.Dial("unix", r.ControlSock)
	if err != nil {
		fmt.Fprintf(stderr, "fusebox: host proxy unavailable (%v)\n", err)
		return 126
	}
	defer conn.Close()

	envMap := parseEnvSlice(env)
	req := fusefs.ControlRequest{
		Op:             "exec_run",
		Command:        commandStr,
		Argv:           argv,
		Cwd:            vCwd,
		Env:            envMap,
		Shell:          "auto",
		IdempotencyKey: "pbash-" + uuid.NewString(),
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		fmt.Fprintf(stderr, "fusebox: failed to send exec request: %v\n", err)
		return 126
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		var frame fusefs.ControlStreamFrame
		if err := json.Unmarshal(scanner.Bytes(), &frame); err != nil {
			continue
		}
		switch frame.Kind {
		case "stdout":
			_, _ = stdout.Write(frame.Data)
		case "stderr":
			_, _ = stderr.Write(frame.Data)
		case "timeout_notice":
			_, _ = stderr.Write([]byte(frame.Message))
		case "exit":
			return frame.ExitCode
		case "error":
			fmt.Fprintf(stderr, "%s\n", frame.Message)
			return 126
		}
	}
	fmt.Fprintln(stderr, "fusebox: connection to controller lost before command exit")
	return 125
}

func (r *Runner) execLocalBash(args []string, cwd string, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	sh := r.RealBash
	if sh == "" {
		sh = "/bin/sh"
	}
	// Prevent infinite recursion if RealBash accidentally points to proxy-bash itself.
	if selfPath, err := os.Executable(); err == nil {
		if realSelf, e1 := filepath.EvalSymlinks(selfPath); e1 == nil {
			if realTarget, e2 := filepath.EvalSymlinks(sh); e2 == nil && realSelf == realTarget {
				sh = "/bin/sh"
			}
		}
	}
	cmd := exec.Command(sh, args...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	if len(env) > 0 {
		cmd.Env = env
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState != nil {
			return cmd.ProcessState.ExitCode()
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				return ws.ExitStatus()
			}
		}
		fmt.Fprintf(stderr, "bash: %v\n", err)
		return 127
	}
	return 0
}

func parseEnvSlice(env []string) map[string]string {
	out := make(map[string]string)
	for _, kv := range env {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := kv[:idx]
		v := kv[idx+1:]
		if strings.HasPrefix(k, "FUSEBOX_") || strings.HasPrefix(k, "ANTHROPIC_") || strings.HasPrefix(k, "CLAUDE_") {
			// Keep Claude's own runtime/model credentials strictly inside the VM!
			continue
		}
		out[k] = v
	}
	return out
}

func hasComplexShellSyntax(s string) bool {
	for _, ch := range []string{"|", ";", "&&", "||", ">", "<", "$(", "`", "\n"} {
		if strings.Contains(s, ch) {
			return true
		}
	}
	return false
}

func simpleFields(s string) []string {
	var out []string
	var cur strings.Builder
	inS, inD := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inD {
			inS = !inS
			continue
		}
		if c == '"' && !inS {
			inD = !inD
			continue
		}
		if !inS && !inD && (c == ' ' || c == '\t') {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '/' || c == ':' || c == '=' || c == '+') {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
