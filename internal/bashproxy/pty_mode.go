package bashproxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/google/uuid"
)

const (
	EnvForcePTY = "FUSEBOX_FORCE_PTY"
	FlagPTY     = "--pty"
)

// interactiveTools always want a terminal when one is attached (debuggers, editors, pagers, TUIs, REPL clients).
var interactiveTools = map[string]struct{}{
	"gdb": {}, "gdb-multiarch": {}, "cgdb": {}, "lldb": {}, "dlv": {}, "pdb": {}, "rr": {},
	"vim": {}, "vi": {}, "nvim": {}, "nano": {}, "emacs": {}, "micro": {},
	"htop": {}, "top": {}, "btop": {}, "less": {}, "more": {}, "man": {},
	"tmux": {}, "screen": {}, "ssh": {}, "telnet": {}, "minicom": {}, "picocom": {},
	"irb": {}, "ghci": {}, "psql": {}, "mysql": {}, "sqlite3": {}, "redis-cli": {},
}

// invocation carries per-call terminal state so one Runner can serve concurrent invocations.
type invocation struct {
	forcePTY  bool
	stdin     io.Reader
	stdinTTY  *os.File
	stdoutTTY *os.File
}

func newInvocation(forcePTY bool, stdin io.Reader, stdout io.Writer) *invocation {
	inv := &invocation{forcePTY: forcePTY, stdin: stdin}
	if f, ok := stdin.(*os.File); ok && isTerminal(f) {
		inv.stdinTTY = f
	}
	if f, ok := stdout.(*os.File); ok && isTerminal(f) {
		inv.stdoutTTY = f
	}
	return inv
}

func (inv *invocation) interactiveTTY() bool {
	return inv != nil && inv.stdinTTY != nil && inv.stdoutTTY != nil
}

// wantsPTY keeps non-interactive automation (pipes, `bash -c` from agents) on the fast pipe path unless forced.
func (inv *invocation) wantsPTY(words []string, interactiveHint bool) bool {
	if inv == nil {
		return false
	}
	if inv.forcePTY {
		return true
	}
	return inv.interactiveTTY() && (interactiveHint || IsInteractiveCommand(words))
}

func envForcesPTY(env []string) bool {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, EnvForcePTY+"="); ok {
			switch strings.ToLower(v) {
			case "1", "true", "yes", "on":
				return true
			}
		}
	}
	return false
}

// stripPTYFlags removes leading --pty flags from a proxy-bash/bash argument list.
func stripPTYFlags(args []string) ([]string, bool) {
	forced := false
	for len(args) > 0 && args[0] == FlagPTY {
		forced = true
		args = args[1:]
	}
	return args, forced
}

// hasInteractiveShellFlag reports whether bash flags before -c / the script include -i.
func hasInteractiveShellFlag(args []string) bool {
	for _, a := range args {
		if strings.HasPrefix(a, "--") {
			if a == "--" {
				return false
			}
			continue
		}
		if len(a) < 2 || a[0] != '-' {
			return false
		}
		if strings.ContainsRune(a[1:], 'i') {
			return true
		}
		if strings.ContainsRune(a[1:], 'c') {
			return false
		}
	}
	return false
}

// IsInteractiveCommand classifies a command line (split into words) as needing a terminal:
// debuggers, editors, pagers, TUIs, and REPLs started without a script (python3, node, bash without -c).
func IsInteractiveCommand(words []string) bool {
	for _, seg := range splitCommandSegments(words) {
		if isInteractiveSegment(seg) {
			return true
		}
	}
	return false
}

func splitCommandSegments(words []string) [][]string {
	var segs [][]string
	var cur []string
	for _, w := range words {
		switch w {
		case "&&", "||", ";", "|", "&":
			if len(cur) > 0 {
				segs = append(segs, cur)
			}
			cur = nil
			continue
		}
		cur = append(cur, w)
	}
	if len(cur) > 0 {
		segs = append(segs, cur)
	}
	return segs
}

func isInteractiveSegment(words []string) bool {
	i := 0
skipPrefixes:
	for i < len(words) {
		w := words[i]
		if eq := strings.IndexByte(w, '='); eq > 0 && !strings.HasPrefix(w, "-") && !strings.Contains(w[:eq], "/") {
			i++
			continue
		}
		switch w {
		case "exec", "env", "sudo", "time", "nice", "command", "stdbuf":
			i++
		default:
			break skipPrefixes
		}
	}
	if i >= len(words) {
		return false
	}
	exe := NormalizeCommandBinary(words[i])
	rest := words[i+1:]
	if _, ok := interactiveTools[exe]; ok {
		return true
	}
	switch exe {
	case "python", "python3", "python2", "ipython", "ipython3", "pypy", "pypy3":
		for j, a := range rest {
			switch {
			case a == "-m":
				return j+1 < len(rest) && (rest[j+1] == "pdb" || rest[j+1] == "ipdb")
			case a == "-c":
				return false
			case a == "-i":
				return true
			case !strings.HasPrefix(a, "-"):
				return false
			}
		}
		return true
	case "node", "nodejs", "deno", "bun":
		if len(rest) > 0 && (rest[0] == "inspect" || rest[0] == "debug" || rest[0] == "repl") {
			return true
		}
		for _, a := range rest {
			switch {
			case a == "-i" || a == "--interactive":
				return true
			case a == "-e" || a == "-p" || a == "--eval" || a == "--print" || a == "run" || a == "test":
				return false
			case !strings.HasPrefix(a, "-"):
				return false
			}
		}
		return true
	case "bash", "sh", "zsh", "dash", "fish":
		for _, a := range rest {
			if strings.HasPrefix(a, "--") {
				continue
			}
			if !strings.HasPrefix(a, "-") {
				return false
			}
			if strings.ContainsRune(a[1:], 'i') {
				return true
			}
			if strings.ContainsRune(a[1:], 'c') {
				return false
			}
		}
		return true
	case "pwsh", "powershell":
		for _, a := range rest {
			switch strings.ToLower(a) {
			case "-c", "-command", "-f", "-file", "-encodedcommand", "-noninteractive":
				return false
			}
		}
		return true
	}
	return false
}

func lookupEnv(env []string, key string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], key+"="); ok {
			return v
		}
	}
	return ""
}

func (inv *invocation) terminalSize() (rows, cols uint16) {
	for _, f := range []*os.File{inv.stdoutTTY, inv.stdinTTY} {
		if f == nil {
			continue
		}
		if r, c, err := getWinsize(f); err == nil && r > 0 && c > 0 {
			return r, c
		}
	}
	return 24, 80
}

// execRemotePTY runs commandStr on the host attached to a pseudo-terminal: the local terminal is put in raw
// mode, keystrokes stream as exec.stdin, SIGWINCH becomes exec.resize, and output is written unmodified.
func (r *Runner) execRemotePTY(commandStr string, argv []string, vCwd string, env []string, inv *invocation, stdout, stderr io.Writer) int {
	envMap := FilterAndClassifyGuestEnv(env, DefaultVenueConfig(r.WorkspaceMount))
	return r.execRemotePTYWithConfig(commandStr, argv, vCwd, envMap, env, "auto", inv, stdout, stderr)
}

func (r *Runner) execRemotePTYWithConfig(commandStr string, argv []string, vCwd string, envMap map[string]string, rawEnv []string, shellMode string, inv *invocation, stdout, stderr io.Writer) int {
	if shellMode == "" {
		shellMode = "auto"
	}
	conn, err := net.Dial("unix", r.ControlSock)
	if err != nil {
		fmt.Fprintf(stderr, "fusebox: host proxy unavailable (%v)\n", err)
		return 126
	}
	defer conn.Close()

	term := lookupEnv(rawEnv, "TERM")
	if term == "" {
		term = os.Getenv("TERM")
	}
	rows, cols := inv.terminalSize()

	var encMu sync.Mutex
	enc := json.NewEncoder(conn)
	send := func(m fusefs.ControlRequest) error {
		encMu.Lock()
		defer encMu.Unlock()
		return enc.Encode(m)
	}

	if err := send(fusefs.ControlRequest{
		Op:             "exec_run",
		Command:        commandStr,
		Argv:           argv,
		Cwd:            vCwd,
		Env:            envMap,
		Shell:          shellMode,
		IdempotencyKey: "pbash-pty-" + uuid.NewString(),
		PTY:            &protocol.PTYOptions{Rows: rows, Cols: cols, Term: term},
	}); err != nil {
		fmt.Fprintf(stderr, "fusebox: failed to send exec request: %v\n", err)
		return 126
	}

	if inv.stdinTTY != nil {
		if restore, err := makeRaw(inv.stdinTTY); err == nil {
			defer restore()
		}
	}
	if tty := inv.stdoutTTY; tty != nil || inv.stdinTTY != nil {
		if tty == nil {
			tty = inv.stdinTTY
		}
		stop := watchResize(tty, func(rows, cols uint16) {
			_ = send(fusefs.ControlRequest{Op: "resize", Rows: rows, Cols: cols})
		})
		defer stop()
	}

	// Raw mode disables local ISIG, so only external termination signals arrive here; dropping the
	// connection makes the controller kill the host process tree, and the deferred restore resets the tty.
	termSig := make(chan os.Signal, 1)
	signal.Notify(termSig, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(termSig)
	var killedBy syscall.Signal
	var killedMu sync.Mutex
	go func() {
		if s, ok := <-termSig; ok {
			if sig, isSys := s.(syscall.Signal); isSys {
				killedMu.Lock()
				killedBy = sig
				killedMu.Unlock()
			}
			_ = conn.Close()
		}
	}()

	if inv.stdin != nil {
		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := inv.stdin.Read(buf)
				if n > 0 {
					if send(fusefs.ControlRequest{Op: "stdin", Data: append([]byte(nil), buf[:n]...)}) != nil {
						return
					}
				}
				if err != nil {
					if err == io.EOF {
						_ = send(fusefs.ControlRequest{Op: "stdin", EOF: true})
					}
					return
				}
			}
		}()
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		var frame fusefs.ControlStreamFrame
		if err := json.Unmarshal(scanner.Bytes(), &frame); err != nil {
			continue
		}
		switch frame.Kind {
		case "stdout", "stderr":
			_, _ = stdout.Write(frame.Data)
		case "exit":
			return frame.ExitCode
		case "error":
			fmt.Fprintf(stderr, "%s\r\n", frame.Message)
			return 126
		}
	}
	killedMu.Lock()
	sig := killedBy
	killedMu.Unlock()
	if sig != 0 {
		return 128 + int(sig)
	}
	fmt.Fprint(stderr, "fusebox: connection to controller lost before command exit\r\n")
	return 125
}
