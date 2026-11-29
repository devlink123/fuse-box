package bashproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/protocol"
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
	// ForcePTY runs every pushed-down command attached to a host pseudo-terminal (FUSEBOX_FORCE_PTY=1).
	ForcePTY bool
	// AllowLocalFallback permits running local bash when ControlSock is empty (opt-out of fail-closed).
	AllowLocalFallback bool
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
	allowLocal := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvAllowLocalFallback))) {
	case "1", "true", "yes", "on":
		allowLocal = true
	}
	return &Runner{
		ControlSock:        os.Getenv(EnvControlSock),
		WorkspaceMount:     ws,
		RealBash:           realBash,
		ForcePTY:           envForcesPTY(os.Environ()),
		AllowLocalFallback: allowLocal,
	}
}

// RunEntrypoint handles invocation as either bash/sh (-c / script) or a PATH-prepended tool shim (git, rg, ps, uname, etc.).
//
// Interactive invocations (bare `bash`, `-i`, debuggers/TUIs/REPLs) with a terminal on stdin and stdout run on
// the host inside a PTY; `--pty` or FUSEBOX_FORCE_PTY=1 forces PTY mode. Everything else keeps pipe mode with
// separate stdout/stderr.
func (r *Runner) RunEntrypoint(argv0 string, args []string, cwd string, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	invokedAs := NormalizeCommandBinary(argv0)
	isShell := invokedAs == "bash" || invokedAs == "sh" || invokedAs == "proxy-bash"

	forcePTY := r.ForcePTY || envForcesPTY(env)
	if isShell {
		var flagged bool
		args, flagged = stripPTYFlags(args)
		forcePTY = forcePTY || flagged
	}
	inv := newInvocation(forcePTY, stdin, stdout)

	if r.ControlSock == "" {
		if r.AllowLocalFallback || envTruthy(env, EnvAllowLocalFallback) {
			if isShell {
				return r.execLocalBash(args, cwd, env, stdin, stdout, stderr)
			}
			return r.execLocalTool(invokedAs, args, cwd, env, stdin, stdout, stderr)
		}
		fmt.Fprintln(stderr, "fusebox: FUSEBOX_CONTROL_SOCK is not set; refusing unrestricted local execution")
		return 126
	}

	if isShell {
		return r.runAsShell(args, cwd, env, inv, stdout, stderr)
	}
	// Invoked as a direct PATH shim (e.g. "git", "rg", "prettier", "ps", "kill", "uname", "python3").
	return r.runShimTool(invokedAs, args, cwd, env, inv, stdout, stderr)
}

func envTruthy(env []string, key string) bool {
	switch strings.ToLower(strings.TrimSpace(lookupEnv(env, key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

type parsedShellArgs struct {
	hasCmd          bool
	commandStr      string
	shellDirectives []string
	syntaxErr       string
}

func parseShellArgs(args []string) parsedShellArgs {
	var directives []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return buildScriptInvocation(args[:i], args[i+1:])
			}
			break
		}
		if strings.HasPrefix(a, "--") {
			if a == "--rcfile" || a == "--init-file" {
				if i+1 < len(args) {
					i++
				}
			}
			continue
		}
		if len(a) > 1 && (a[0] == '-' || a[0] == '+') {
			prefix := a[0]
			sawC := false
			for j := 1; j < len(a); j++ {
				ch := a[j]
				if ch == 'o' || ch == 'O' {
					var optVal string
					if j+1 < len(a) {
						optVal = a[j+1:]
					} else if i+1 < len(args) {
						i++
						optVal = args[i]
					} else {
						return parsedShellArgs{
							syntaxErr: fmt.Sprintf("bash: %c%c: option requires an argument", prefix, ch),
						}
					}
					if ch == 'o' {
						directives = append(directives, fmt.Sprintf("set %co %s", prefix, shellQuote(optVal)))
					} else {
						shoptMode := "-s"
						if prefix == '+' {
							shoptMode = "-u"
						}
						directives = append(directives, fmt.Sprintf("shopt %s %s", shoptMode, shellQuote(optVal)))
					}
					break
				}
				if ch == 'c' && prefix == '-' {
					sawC = true
					continue
				}
				switch ch {
				case 'e', 'u', 'x', 'v', 'f', 'n', 'C', 'a', 'b', 'm', 'p':
					directives = append(directives, fmt.Sprintf("set %c%c", prefix, ch))
				}
			}
			if sawC {
				if i+1 >= len(args) {
					return parsedShellArgs{
						syntaxErr: "bash: -c: option requires an argument",
					}
				}
				cmdStr := args[i+1]
				// In `bash -c 'cmd' arg0 arg1 arg2`, args[i+2] sets $0 and args[i+3:] become $1..$N.
				if i+3 < len(args) {
					posQuoted := make([]string, 0, len(args[i+3:]))
					for _, p := range args[i+3:] {
						posQuoted = append(posQuoted, shellQuote(p))
					}
					directives = append(directives, "set -- "+strings.Join(posQuoted, " "))
				}
				return parsedShellArgs{
					hasCmd:          true,
					commandStr:      cmdStr,
					shellDirectives: directives,
				}
			}
			continue
		}
		if a == "-" || a == "+" {
			if i+1 < len(args) {
				return buildScriptInvocation(args[:i], args[i+1:])
			}
			break
		}
		return buildScriptInvocation(args[:i], args[i:])
	}
	return parsedShellArgs{shellDirectives: directives}
}

func buildScriptInvocation(flagArgs, scriptAndArgs []string) parsedShellArgs {
	quoted := make([]string, 0, 1+len(flagArgs)+len(scriptAndArgs))
	quoted = append(quoted, "bash")
	for _, f := range flagArgs {
		quoted = append(quoted, shellQuote(f))
	}
	for _, part := range scriptAndArgs {
		quoted = append(quoted, shellQuote(part))
	}
	return parsedShellArgs{
		hasCmd:     true,
		commandStr: strings.Join(quoted, " "),
	}
}

func (r *Runner) runAsShell(args []string, cwd string, env []string, inv *invocation, stdout, stderr io.Writer) int {
	parsed := parseShellArgs(args)
	if parsed.syntaxErr != "" {
		fmt.Fprintln(stderr, parsed.syntaxErr)
		return 2
	}

	commandStr := parsed.commandStr
	if !parsed.hasCmd {
		if inv.interactiveTTY() || inv.forcePTY {
			return r.runInteractiveShell(args, cwd, env, inv, stdout, stderr)
		}
		// Stdin-fed bash: read script from stdin if non-empty.
		if inv.stdin == nil {
			return 0
		}
		b, err := io.ReadAll(inv.stdin)
		if err != nil || len(strings.TrimSpace(string(b))) == 0 {
			return 0
		}
		commandStr = string(b)
	}

	return r.executeWithDirectives(commandStr, parsed.shellDirectives, args, parsed.hasCmd, cwd, env, inv, hasInteractiveShellFlag(args), stdout, stderr)
}

// runInteractiveShell opens a host login-less interactive bash in a PTY when the cwd is inside the workspace,
// otherwise an interactive local shell on the guest terminal.
func (r *Runner) runInteractiveShell(args []string, cwd string, env []string, inv *invocation, stdout, stderr io.Writer) int {
	vCwd, inside := r.guestDirToVirtual(cwd)
	if !inside {
		return r.execLocalBash(args, cwd, env, inv.stdin, stdout, stderr)
	}
	return r.execRemotePTY("bash -i", nil, vCwd, env, inv, stdout, stderr)
}

func (r *Runner) resolveVenueConfig(env []string) VenueConfig {
	var remote *protocol.ExecVenueConfig
	if r.ControlSock != "" {
		if snap, err := r.fetchSnapshot(); err == nil && snap != nil {
			remote = snap.VenueConfig
		}
	}
	return MergeVenueConfig(r.WorkspaceMount, remote, env)
}

func (r *Runner) runShimTool(tool string, args []string, cwd string, env []string, inv *invocation, stdout, stderr io.Writer) int {
	if tool == "fusebox-logs" {
		return r.runFuseboxLogs(args, stdout, stderr)
	}
	if isSystemVirtTool(tool) {
		snap, err := r.fetchSnapshot()
		if err == nil {
			handled, rc := HandleSystemCommand(tool, args, snap, r.sendKillVPID, stdout, stderr)
			if handled {
				r.emitVirtualCmdAudit(tool, args, "", int64(outLen(stdout)), rc)
				return rc
			}
		}
	}

	venueCfg := r.resolveVenueConfig(env)
	decision := ClassifyVenue(VenueInput{
		Tool: tool,
		Argv: args,
		Cwd:  cwd,
		Env:  env,
	}, venueCfg)

	switch decision.Venue {
	case VenueReject:
		fmt.Fprintln(stderr, decision.RejectMessage)
		return 126
	case VenueContainer:
		var localStdin io.Reader
		if inv != nil {
			localStdin = inv.stdin
		}
		return r.execLocalTool(tool, args, cwd, env, localStdin, stdout, stderr)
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
	argv := decision.DirectArgv
	if len(argv) == 0 {
		argv = append([]string{tool}, args...)
	}
	shellMode := decision.PreferredShell
	if shellMode == "" {
		shellMode = "none"
	}
	envMap := FilterAndClassifyGuestEnv(env, venueCfg)
	if inv.wantsPTY(argv, false) {
		return r.execRemotePTYWithConfig(fullCmd, argv, vCwd, envMap, env, shellMode, inv, stdout, stderr)
	}
	var stdin io.Reader
	if inv != nil {
		stdin = inv.stdin
	}
	return r.execRemoteWithConfig(fullCmd, argv, vCwd, envMap, shellMode, stdin, stdout, stderr)
}

func (r *Runner) ExecuteCommandString(commandStr, cwd string, env []string, stdout, stderr io.Writer) int {
	return r.executeWithDirectives(commandStr, nil, nil, false, cwd, env, nil, false, stdout, stderr)
}

func (r *Runner) executeWithDirectives(commandStr string, directives []string, origArgs []string, fromArgs bool, cwd string, env []string, inv *invocation, interactiveHint bool, stdout, stderr io.Writer) int {
	trimmed := strings.TrimSpace(commandStr)
	if trimmed == "" {
		return 0
	}

	// Cross-OS virtualenv ergonomics: translate `source .venv/bin/activate && <cmd>` into
	// VIRTUAL_ENV=/workspace/.venv + <cmd> so direct argv execution works on Windows hosts
	// without requiring Git Bash.
	if venvPath, restCmd, ok := TranslateVenvActivation(trimmed, cwd, r.WorkspaceMount); ok {
		env = withEnvOverride(env, "VIRTUAL_ENV", venvPath)
		commandStr = restCmd
		trimmed = restCmd
		fromArgs = false
	}

	// Check simple single-command system virtualization first (when no pipes/redirections/chains).
	if !hasComplexShellSyntax(trimmed) {
		words := simpleFields(trimmed)
		if len(words) > 0 {
			exe := NormalizeCommandBinary(words[0])
			if exe == "fusebox-logs" {
				return r.runFuseboxLogs(words[1:], stdout, stderr)
			}
			if isSystemVirtTool(exe) {
				snap, err := r.fetchSnapshot()
				if err == nil {
					if handled, rc := HandleSystemCommand(exe, words[1:], snap, r.sendKillVPID, stdout, stderr); handled {
						r.emitVirtualCmdAudit(exe, words[1:], "", int64(outLen(stdout)), rc)
						return rc
					}
				}
			}
		}
	}

	venueCfg := r.resolveVenueConfig(env)
	hasMeta := hasComplexShellSyntax(trimmed)
	decision := ClassifyVenue(VenueInput{
		CommandStr:   trimmed,
		Cwd:          cwd,
		Env:          env,
		HasShellMeta: hasMeta,
		Directives:   directives,
	}, venueCfg)

	usePTY := inv.wantsPTY(simpleFields(trimmed), interactiveHint)

	switch decision.Venue {
	case VenueReject:
		fmt.Fprintln(stderr, decision.RejectMessage)
		return 126
	case VenueContainer:
		var localStdin io.Reader = strings.NewReader("")
		if inv != nil && inv.stdin != nil && (usePTY || !fromArgs) {
			localStdin = inv.stdin
		}
		if fromArgs && len(origArgs) > 0 {
			return r.execLocalBash(origArgs, cwd, env, localStdin, stdout, stderr)
		}
		localCmd := commandStr
		if len(directives) > 0 {
			localCmd = strings.Join(append(append([]string{}, directives...), commandStr), "\n")
		}
		return r.execLocalBash([]string{"-c", localCmd}, cwd, env, localStdin, stdout, stderr)
	}

	vCwd, insideWorkspace := r.guestDirToVirtual(cwd)
	if !insideWorkspace {
		vCwd = "/"
	}

	remoteCmd := commandStr
	if len(directives) > 0 && (hasMeta || hasNonErrexitDirective(directives)) {
		remoteCmd = strings.Join(append(append([]string{}, directives...), commandStr), "\n")
	}
	shellMode := decision.PreferredShell
	if shellMode == "" {
		shellMode = "auto"
	}
	var directArgv []string
	if decision.UseDirectArgv && len(decision.DirectArgv) > 0 {
		directArgv = decision.DirectArgv
		shellMode = "none"
	}
	envMap := FilterAndClassifyGuestEnv(env, venueCfg)
	if usePTY {
		return r.execRemotePTYWithConfig(remoteCmd, directArgv, vCwd, envMap, env, shellMode, inv, stdout, stderr)
	}
	var stdin io.Reader
	if inv != nil {
		stdin = inv.stdin
	}
	return r.execRemoteWithConfig(remoteCmd, directArgv, vCwd, envMap, shellMode, stdin, stdout, stderr)
}

func hasNonErrexitDirective(directives []string) bool {
	for _, d := range directives {
		if d != "set -e" {
			return true
		}
	}
	return false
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

func shouldForwardPipeStdin(r io.Reader) bool {
	if r == nil {
		return false
	}
	f, ok := r.(*os.File)
	if !ok {
		return true
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	mode := fi.Mode()
	if mode&os.ModeCharDevice != 0 {
		if isTerminal(f) {
			return false
		}
		name := fi.Name()
		return name != "/dev/null" && name != "NUL"
	}
	return mode&os.ModeNamedPipe != 0 || mode.IsRegular()
}

func (r *Runner) emitVirtualCmdAudit(tool string, args []string, vpath string, nbytes int64, rc int) {
	if r.ControlSock == "" {
		return
	}
	parts := append([]string{tool}, args...)
	conn, err := net.Dial("unix", r.ControlSock)
	if err != nil {
		return
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(fusefs.ControlRequest{
		Op: "audit_report",
		Report: &protocol.AuditReportNotification{
			Category:   "sys",
			Operation:  "sys.virtual_cmd",
			Path:       vpath,
			Command:    strings.Join(parts, " "),
			Detail:     fmt.Sprintf("exit=%d", rc),
			Bytes:      nbytes,
			DurationMs: 0,
		},
	}); err != nil {
		return
	}
	// Wait for the controller ack so the host-side audit.report Notify is in flight before we return.
	var frame fusefs.ControlStreamFrame
	_ = json.NewDecoder(conn).Decode(&frame)
}

func outLen(w io.Writer) int {
	type sizer interface {
		Len() int
	}
	if s, ok := w.(sizer); ok {
		return s.Len()
	}
	return 0
}

func (r *Runner) execRemote(commandStr string, argv []string, vCwd string, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	envMap := FilterAndClassifyGuestEnv(env, DefaultVenueConfig(r.WorkspaceMount))
	return r.execRemoteWithConfig(commandStr, argv, vCwd, envMap, "auto", stdin, stdout, stderr)
}

func (r *Runner) execRemoteWithConfig(commandStr string, argv []string, vCwd string, envMap map[string]string, shellMode string, stdin io.Reader, stdout, stderr io.Writer) int {
	if shellMode == "" {
		shellMode = "auto"
	}
	idemKey := "pbash-" + uuid.NewString()
	retryDelays := []time.Duration{0, 400 * time.Millisecond, 1200 * time.Millisecond}

	var stdinForwarded bool
	for attempt, delay := range retryDelays {
		if delay > 0 {
			time.Sleep(delay)
		}
		conn, err := net.Dial("unix", r.ControlSock)
		if err != nil {
			if attempt == len(retryDelays)-1 {
				fmt.Fprintf(stderr, "fusebox: host proxy unavailable (%v)\n", err)
				return 126
			}
			continue
		}

		var encMu sync.Mutex
		enc := json.NewEncoder(conn)
		send := func(m fusefs.ControlRequest) error {
			encMu.Lock()
			defer encMu.Unlock()
			return enc.Encode(m)
		}

		req := fusefs.ControlRequest{
			Op:             "exec_run",
			Command:        commandStr,
			Argv:           argv,
			Cwd:            vCwd,
			Env:            envMap,
			Shell:          shellMode,
			IdempotencyKey: idemKey,
		}
		if err := send(req); err != nil {
			_ = conn.Close()
			if attempt == len(retryDelays)-1 {
				fmt.Fprintf(stderr, "fusebox: failed to send exec request: %v\n", err)
				return 126
			}
			continue
		}

		if !stdinForwarded && shouldForwardPipeStdin(stdin) {
			stdinForwarded = true
			go func(sendFn func(fusefs.ControlRequest) error) {
				buf := make([]byte, 32*1024)
				for {
					n, rErr := stdin.Read(buf)
					if n > 0 {
						if sendFn(fusefs.ControlRequest{Op: "stdin", Data: append([]byte(nil), buf[:n]...)}) != nil {
							return
						}
					}
					if rErr != nil {
						if rErr == io.EOF {
							_ = sendFn(fusefs.ControlRequest{Op: "stdin", EOF: true})
						}
						return
					}
				}
			}(send)
		}

		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		stopSig := make(chan struct{})
		go func() {
			for {
				select {
				case <-stopSig:
					return
				case s, ok := <-sigCh:
					if !ok {
						return
					}
					name := s.String()
					switch s {
					case syscall.SIGINT:
						name = "SIGINT"
					case syscall.SIGTERM:
						name = "SIGTERM"
					}
					_ = send(fusefs.ControlRequest{Op: "signal", Signal: name})
				}
			}
		}()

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
				close(stopSig)
				signal.Stop(sigCh)
				_ = conn.Close()
				return frame.ExitCode
			case "error":
				close(stopSig)
				signal.Stop(sigCh)
				_ = conn.Close()
				fmt.Fprintf(stderr, "%s\n", frame.Message)
				return 126
			}
		}
		close(stopSig)
		signal.Stop(sigCh)
		_ = conn.Close()
	}
	fmt.Fprintln(stderr, "fusebox: connection to controller lost before command exit")
	return 125
}

func (r *Runner) execLocalTool(tool string, args []string, cwd string, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	filteredEnv, cleanPath := stripShimDirFromEnv(env)
	binPath := findExecutableInPath(tool, cleanPath)
	if binPath == "" {
		fmt.Fprintf(stderr, "%s: command not found\n", tool)
		return 127
	}
	cmd := exec.Command(binPath, args...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	cmd.Env = filteredEnv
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
		fmt.Fprintf(stderr, "%s: %v\n", tool, err)
		return 127
	}
	return 0
}

func stripShimDirFromEnv(env []string) ([]string, string) {
	if len(env) == 0 {
		env = os.Environ()
	}
	var selfDir string
	if selfPath, err := os.Executable(); err == nil {
		selfDir = filepath.Dir(selfPath)
		if evalPath, e2 := filepath.EvalSymlinks(selfPath); e2 == nil {
			_ = evalPath
		}
	}
	out := make([]string, 0, len(env))
	var cleanPath string
	foundPath := false
	for _, kv := range env {
		if val, ok := strings.CutPrefix(kv, "PATH="); ok {
			var kept []string
			for _, p := range filepath.SplitList(val) {
				if p == "" || p == "/opt/fusebox/shims" || (selfDir != "" && filepath.Clean(p) == filepath.Clean(selfDir)) {
					continue
				}
				kept = append(kept, p)
			}
			cleanPath = strings.Join(kept, string(os.PathListSeparator))
			out = append(out, "PATH="+cleanPath)
			foundPath = true
			continue
		}
		out = append(out, kv)
	}
	if !foundPath {
		cleanPath = "/usr/local/bin:/usr/bin:/bin"
		out = append(out, "PATH="+cleanPath)
	}
	return out, cleanPath
}

func findExecutableInPath(tool, pathEnv string) string {
	if strings.Contains(tool, "/") {
		if st, err := os.Stat(tool); err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
			return tool
		}
		return ""
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, tool)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
			return cand
		}
	}
	return ""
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
