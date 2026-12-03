package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

var translatedTargetEnvKeys = map[string]struct{}{
	"VIRTUAL_ENV":       {},
	"PYTHONPATH":        {},
	"PYTHONUSERBASE":    {},
	"PIP_TARGET":        {},
	"PIP_CACHE_DIR":     {},
	"NPM_CONFIG_PREFIX": {},
	"BUN_INSTALL":       {},
	"CARGO_HOME":        {},
	"GOPATH":            {},
}

func (a *Agent) translateWorkspaceToken(tok string) (string, error) {
	if runtime.GOOS == "windows" {
		if tok == "/dev/null" {
			return "NUL", nil
		}
		if tok == "/proc" || strings.HasPrefix(tok, "/proc/") {
			return "", protocol.NewErrnoError(protocol.ErrnoNOTSUP, fmt.Sprintf("%q has no Windows native equivalent", tok))
		}
	}
	ws := a.cfg.Mapper.WorkspacePrefix()
	hostRoot := a.cfg.Mapper.HostRoot()
	if ws == "" || ws == "/" {
		return tok, nil
	}
	if tok == ws {
		return hostRoot, nil
	}
	if strings.HasPrefix(tok, ws+"/") {
		rel := strings.TrimPrefix(tok, ws+"/")
		return filepath.Join(hostRoot, filepath.FromSlash(rel)), nil
	}
	return tok, nil
}

func (a *Agent) translateHostEnv(callerEnv map[string]string) map[string]string {
	if len(callerEnv) == 0 {
		return nil
	}
	out := make(map[string]string, len(callerEnv))
	ws := a.cfg.Mapper.WorkspacePrefix()
	isAllowedHostLocal := func(seg string) bool {
		if a.cfg.ExecVenue == nil {
			return false
		}
		normSeg := strings.ReplaceAll(seg, `\`, `/`)
		for _, pfx := range a.cfg.ExecVenue.HostLocalPrefixes {
			p := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(pfx), `\`, `/`), "/")
			if p == "" {
				continue
			}
			if runtime.GOOS == "windows" {
				if strings.EqualFold(normSeg, p) || (len(normSeg) > len(p) && strings.EqualFold(normSeg[:len(p)], p) && normSeg[len(p)] == '/') {
					return true
				}
			} else if normSeg == p || strings.HasPrefix(normSeg, p+"/") {
				return true
			}
		}
		return false
	}
	isAgentSegment := func(seg string) bool {
		if seg == "/home/sandbox" || strings.HasPrefix(seg, "/home/sandbox/") {
			return true
		}
		if a.cfg.ExecVenue == nil {
			return false
		}
		for _, pfx := range a.cfg.ExecVenue.AIAgentPrefixes {
			p := strings.TrimRight(strings.TrimSpace(pfx), "/")
			if p != "" && (seg == p || strings.HasPrefix(seg, p+"/")) {
				return true
			}
		}
		return false
	}
	for k, v := range callerEnv {
		upper := strings.ToUpper(strings.TrimSpace(k))
		if _, isTarget := translatedTargetEnvKeys[upper]; isTarget {
			var parts []string
			for _, seg := range strings.Split(v, ":") {
				if seg == "" || isAgentSegment(seg) {
					continue
				}
				if ws != "" && (seg == ws || strings.HasPrefix(seg, ws+"/")) {
					if tr, err := a.translateWorkspaceToken(seg); err == nil {
						parts = append(parts, tr)
					}
					continue
				}
				if isAllowedHostLocal(seg) {
					parts = append(parts, filepath.FromSlash(seg))
					continue
				}
				// Keep only relative segments; drop arbitrary guest absolute paths (/usr, /tmp, ...).
				if !strings.HasPrefix(seg, "/") && filepath.VolumeName(seg) == "" && !strings.HasPrefix(seg, `\`) {
					parts = append(parts, seg)
				}
			}
			if len(parts) > 0 {
				out[k] = strings.Join(parts, string(os.PathListSeparator))
			}
			continue
		}
		out[k] = v
	}
	return out
}

func (a *Agent) assembleExecEnv(sess *sessionState, callerEnv map[string]string) ([]string, error) {
	merged := make(map[string]string)
	canonical := make(map[string]string) // upper -> actual key name (avoids PATH/Path duplicate on Windows)
	setEnv := func(k, v string) {
		upper := strings.ToUpper(k)
		if runtime.GOOS == "windows" {
			if prev, exists := canonical[upper]; exists && prev != k {
				delete(merged, prev)
			}
			canonical[upper] = k
		}
		merged[k] = v
	}
	hasEnv := func(k string) (string, bool) {
		if runtime.GOOS == "windows" {
			if actual, ok := canonical[strings.ToUpper(k)]; ok {
				return merged[actual], true
			}
			return "", false
		}
		v, ok := merged[k]
		return v, ok
	}

	for _, key := range a.cfg.PassHostEnvKeys {
		if val, ok := os.LookupEnv(key); ok {
			setEnv(key, val)
		}
	}

	var sessHome, sessTmp string
	if a.isolateSessionHome() && sess != nil {
		var err error
		sessHome, sessTmp, err = a.ensureSessionDirs(sess)
		if err != nil {
			return nil, protocol.ClassifyOSError(err)
		}
		setEnv("HOME", sessHome)
		setEnv("TMPDIR", sessTmp)
		setEnv("TEMP", sessTmp)
		setEnv("TMP", sessTmp)
		setEnv("XDG_CACHE_HOME", filepath.Join(sessHome, ".cache"))
		setEnv("XDG_CONFIG_HOME", filepath.Join(sessHome, ".config"))
		setEnv("XDG_DATA_HOME", filepath.Join(sessHome, ".local", "share"))
		if runtime.GOOS == "windows" {
			setEnv("USERPROFILE", sessHome)
			setEnv("APPDATA", filepath.Join(sessHome, "AppData", "Roaming"))
			setEnv("LOCALAPPDATA", filepath.Join(sessHome, "AppData", "Local"))
			if vol := filepath.VolumeName(sessHome); vol != "" {
				setEnv("HOMEDRIVE", vol)
				setEnv("HOMEPATH", strings.TrimPrefix(sessHome, vol))
			}
		}
	}

	translatedCaller := a.translateHostEnv(callerEnv)
	for k, v := range a.cfg.Policy.FilterEnv(translatedCaller) {
		setEnv(k, v)
	}

	// When VIRTUAL_ENV points strictly inside the confined HostRoot workspace, prepend its host
	// bin/Scripts directory to PATH so direct argv execution resolves virtualenv tools on both
	// Windows (.venv\Scripts) and POSIX (.venv/bin). Paths escaping HostRoot are ignored.
	venvInWorkspace := false
	if venvDir, hasVenv := hasEnv("VIRTUAL_ENV"); hasVenv && strings.TrimSpace(venvDir) != "" {
		if isConfinedUnderHostRoot(venvDir, a.cfg.Mapper.HostRoot()) {
			venvInWorkspace = true
			venvBin := resolveHostVenvBinDir(venvDir)
			if venvBin != "" && isConfinedUnderHostRoot(venvBin, a.cfg.Mapper.HostRoot()) {
				curPath, _ := hasEnv("PATH")
				if curPath == "" {
					setEnv("PATH", venvBin)
				} else if !pathStartsWithDir(curPath, venvBin) {
					setEnv("PATH", venvBin+string(os.PathListSeparator)+curPath)
				}
			}
		} else {
			// Drop untrusted VIRTUAL_ENV escaping HostRoot so it cannot bypass PIP_REQUIRE_VIRTUALENV.
			delete(merged, "VIRTUAL_ENV")
			if runtime.GOOS == "windows" {
				if actual, ok := canonical["VIRTUAL_ENV"]; ok {
					delete(merged, actual)
					delete(canonical, "VIRTUAL_ENV")
				}
			}
		}
	}

	if !a.cfg.AllowGlobalPkgInstall {
		pipTarget, hasPipTarget := hasEnv("PIP_TARGET")
		targetInWorkspace := hasPipTarget && isConfinedUnderHostRoot(pipTarget, a.cfg.Mapper.HostRoot())
		if !venvInWorkspace && !targetInWorkspace {
			setEnv("PIP_REQUIRE_VIRTUALENV", "1")
		}
		if _, hasPipCache := hasEnv("PIP_CACHE_DIR"); !hasPipCache && sessHome != "" {
			setEnv("PIP_CACHE_DIR", filepath.Join(sessHome, ".cache", "pip"))
		}
	}

	for k, v := range a.cfg.FixedEnv {
		setEnv(k, v)
	}

	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	return out, nil
}

func resolveHostVenvBinDir(venvDir string) string {
	venvDir = filepath.Clean(venvDir)
	if runtime.GOOS == "windows" {
		scripts := filepath.Join(venvDir, "Scripts")
		if st, err := os.Stat(scripts); err == nil && st.IsDir() {
			return scripts
		}
		bin := filepath.Join(venvDir, "bin")
		if st, err := os.Stat(bin); err == nil && st.IsDir() {
			return bin
		}
		return scripts
	}
	bin := filepath.Join(venvDir, "bin")
	if st, err := os.Stat(bin); err == nil && st.IsDir() {
		return bin
	}
	scripts := filepath.Join(venvDir, "Scripts")
	if st, err := os.Stat(scripts); err == nil && st.IsDir() {
		return scripts
	}
	return bin
}

func pathStartsWithDir(pathVal, dir string) bool {
	parts := filepath.SplitList(pathVal)
	if len(parts) == 0 {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(parts[0]), filepath.Clean(dir))
	}
	return filepath.Clean(parts[0]) == filepath.Clean(dir)
}

// isConfinedUnderHostRoot returns true only when candidate resolves strictly inside hostRoot
// (after cleaning and symlink/junction evaluation of existing path prefixes).
//
// Non-existent candidates under a symlinked/junctioned HostRoot (common on Windows TEMP)
// must still compare correctly: EvalSymlinks fails for missing leaf paths, so we resolve
// the longest existing ancestor and rejoin the missing suffix before Rel.
func isConfinedUnderHostRoot(candidate, hostRoot string) bool {
	if strings.TrimSpace(candidate) == "" || strings.TrimSpace(hostRoot) == "" {
		return false
	}
	absRoot, err := filepath.Abs(hostRoot)
	if err != nil {
		return false
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	absRoot = evalSymlinksExistingPrefix(absRoot)
	absCand = evalSymlinksExistingPrefix(absCand)
	if runtime.GOOS == "windows" {
		absRoot = strings.ToLower(absRoot)
		absCand = strings.ToLower(absCand)
	}
	rel, err := filepath.Rel(absRoot, absCand)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// evalSymlinksExistingPrefix resolves symlinks/junctions on the longest existing ancestor
// of path and rejoins any missing trailing components. Falls back to the cleaned path when
// no ancestor can be resolved.
func evalSymlinksExistingPrefix(path string) string {
	path = filepath.Clean(path)
	if eval, err := filepath.EvalSymlinks(path); err == nil {
		return eval
	}
	var missing []string
	cur := path
	for {
		base := filepath.Base(cur)
		dir := filepath.Dir(cur)
		if dir == cur {
			break
		}
		missing = append([]string{base}, missing...)
		if eval, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(append([]string{eval}, missing...)...)
		}
		cur = dir
	}
	return path
}

// resolveArgvInVenv resolves a bare executable name in execArgv[0] against VIRTUAL_ENV's host
// bin/Scripts directory (confined strictly inside hostRoot) so direct argv execution (`shell="none"`)
// uses the virtualenv binary even when Go's os/exec LookPath inspects the parent process PATH.
func resolveArgvInVenv(execEnv []string, argv []string, hostRoot string) []string {
	if len(argv) == 0 || strings.ContainsAny(argv[0], `/\`) {
		return argv
	}
	var venvDir string
	for _, kv := range execEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if (runtime.GOOS == "windows" && strings.EqualFold(k, "VIRTUAL_ENV")) || k == "VIRTUAL_ENV" {
			venvDir = strings.TrimSpace(v)
			break
		}
	}
	if venvDir == "" || !isConfinedUnderHostRoot(venvDir, hostRoot) {
		return argv
	}
	binDir := resolveHostVenvBinDir(venvDir)
	if !isConfinedUnderHostRoot(binDir, hostRoot) {
		return argv
	}
	candidates := []string{argv[0]}
	if runtime.GOOS == "windows" {
		lower := strings.ToLower(argv[0])
		if lower == "python3" {
			candidates = append(candidates, "python.exe", "python3.exe")
		} else if lower == "pip3" {
			candidates = append(candidates, "pip.exe", "pip3.exe")
		}
		if !strings.HasSuffix(lower, ".exe") && !strings.HasSuffix(lower, ".cmd") && !strings.HasSuffix(lower, ".bat") {
			candidates = append(candidates, argv[0]+".exe", argv[0]+".cmd", argv[0]+".bat")
		}
	}
	for _, cand := range candidates {
		full := filepath.Join(binDir, cand)
		st, err := os.Stat(full)
		if err != nil || st.IsDir() || !isConfinedUnderHostRoot(full, hostRoot) {
			continue
		}
		if runtime.GOOS != "windows" && st.Mode()&0o111 == 0 {
			continue
		}
		out := append([]string(nil), argv...)
		out[0] = full
		return out
	}
	return argv
}

func isWorkspaceBoundaryBefore(ch byte) bool {
	switch ch {
	case ' ', '\t', '\n', '\r', '"', '\'', '=', ':', ';', '(', '>', '<', ',', '|', '&':
		return true
	default:
		return false
	}
}

func isWorkspaceBoundaryAfter(ch byte) bool {
	switch ch {
	case '/', ' ', '\t', '\n', '\r', '"', '\'', '=', ':', ';', ')', '>', '<', ',', '|', '&':
		return true
	default:
		return false
	}
}

func (a *Agent) translateArgToken(tok string, isExe bool) (string, error) {
	ws := a.cfg.Mapper.WorkspacePrefix()
	hostRoot := a.cfg.Mapper.HostRoot()

	// Check KEY=VAL or --flag=VAL.
	if eq := strings.IndexByte(tok, '='); eq > 0 && !strings.HasPrefix(tok, "=") {
		lhs := tok[:eq+1]
		rhs := tok[eq+1:]
		trRHS, err := a.translateArgToken(rhs, false)
		if err != nil {
			return "", err
		}
		return lhs + trRHS, nil
	}

	// Check -I/workspace/... or -L/workspace/...
	if (strings.HasPrefix(tok, "-I") || strings.HasPrefix(tok, "-L")) && len(tok) > 2 {
		trVal, err := a.translateArgToken(tok[2:], false)
		if err != nil {
			return "", err
		}
		return tok[:2] + trVal, nil
	}

	// Check colon-separated path lists (e.g. /workspace/a:/workspace/b).
	if strings.Contains(tok, ":") && strings.HasPrefix(tok, "/") {
		segs := strings.Split(tok, ":")
		changed := false
		for i, seg := range segs {
			trSeg, err := a.translateWorkspaceToken(seg)
			if err != nil {
				return "", err
			}
			if trSeg != seg {
				changed = true
			}
			segs[i] = trSeg
		}
		if changed {
			return strings.Join(segs, string(os.PathListSeparator)), nil
		}
	}

	tr, err := a.translateWorkspaceToken(tok)
	if err != nil {
		return "", err
	}

	// Windows host: map /workspace/.venv/bin/<tool> -> <hostRoot>\.venv\Scripts\<tool>.exe if bin/<tool> doesn't exist.
	if isExe && runtime.GOOS == "windows" && ws != "" && strings.HasPrefix(tok, ws+"/") {
		if _, sErr := os.Stat(tr); sErr != nil {
			rel := strings.TrimPrefix(tok, ws+"/")
			if strings.HasPrefix(rel, ".venv/bin/") {
				toolName := strings.TrimPrefix(rel, ".venv/bin/")
				candidates := []string{
					filepath.Join(hostRoot, ".venv", "Scripts", toolName+".exe"),
					filepath.Join(hostRoot, ".venv", "Scripts", toolName+".cmd"),
					filepath.Join(hostRoot, ".venv", "Scripts", toolName+".bat"),
					filepath.Join(hostRoot, ".venv", "Scripts", toolName),
				}
				if toolName == "python3" {
					candidates = append(candidates, filepath.Join(hostRoot, ".venv", "Scripts", "python.exe"))
				}
				for _, cand := range candidates {
					if _, cErr := os.Stat(cand); cErr == nil {
						return cand, nil
					}
				}
			}
		}
	}
	return tr, nil
}

func (a *Agent) translateGuestWorkspaceRefs(cmdStr string, argv []string) (string, []string, error) {
	ws := a.cfg.Mapper.WorkspacePrefix()
	hostRootSlash := filepath.ToSlash(a.cfg.Mapper.HostRoot())
	if ws == "" || ws == "/" {
		return cmdStr, argv, nil
	}

	var outArgv []string
	if len(argv) > 0 {
		outArgv = make([]string, len(argv))
		for i, arg := range argv {
			tr, err := a.translateArgToken(arg, i == 0)
			if err != nil {
				return "", nil, err
			}
			outArgv[i] = tr
		}
	}

	if ws == hostRootSlash || cmdStr == "" {
		return cmdStr, outArgv, nil
	}

	var b strings.Builder
	b.Grow(len(cmdStr))
	for i := 0; i < len(cmdStr); {
		if strings.HasPrefix(cmdStr[i:], ws) {
			beforeOK := i == 0 || isWorkspaceBoundaryBefore(cmdStr[i-1])
			afterIdx := i + len(ws)
			afterOK := afterIdx == len(cmdStr) || isWorkspaceBoundaryAfter(cmdStr[afterIdx])
			if beforeOK && afterOK {
				b.WriteString(hostRootSlash)
				i = afterIdx
				continue
			}
		}
		b.WriteByte(cmdStr[i])
		i++
	}
	return b.String(), outArgv, nil
}

type namedStream struct {
	name string
	r    io.Reader
}

func (a *Agent) handleExecStart(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.ExecStartRequest](env.Params)
	if err != nil {
		return nil, err
	}

	// Idempotent reconciliation: if disconnect retry arrives for an already-started command, reattach instead of re-running!
	if env.IdempotencyKey != "" {
		sess.mu.Lock()
		existing, ok := sess.procsByIdem[env.IdempotencyKey]
		sess.mu.Unlock()
		if ok {
			existing.mu.Lock()
			running := existing.running
			exitCode := existing.exitCode
			existing.mu.Unlock()
			return protocol.ExecStartResponse{
				ExecID:      existing.execID,
				HostPID:     existing.pid,
				Reattached:  true,
				StartedAtNs: existing.startedAtNs,
				AlreadyDone: !running,
				ExitCode:    exitCode,
				PTY:         existing.pty != nil,
			}, nil
		}
	}

	sanitizedCmd := a.cfg.Mapper.SanitizeHostPaths(req.Command)
	var sanitizedArgv []string
	if len(req.Argv) > 0 {
		sanitizedArgv = make([]string, len(req.Argv))
		for i, arg := range req.Argv {
			sanitizedArgv[i] = a.cfg.Mapper.SanitizeHostPaths(arg)
		}
	}

	cwdArg := req.Cwd
	if cwdArg == "" {
		cwdArg = "/"
	}
	normCwd, hostCwd, err := a.cfg.Mapper.ToHost(cwdArg)
	if err != nil {
		a.recordAudit(sess.id, "exec", "exec.start", cwdArg, sanitizedCmd, err, time.Since(start))
		return nil, err
	}

	rewrittenCmd, err := a.cfg.Policy.CheckExec(ctx, sess.id, sanitizedCmd, sanitizedArgv, normCwd)
	if err != nil {
		a.recordAudit(sess.id, "exec", "exec.start", normCwd, sanitizedCmd, err, time.Since(start))
		return nil, err
	}
	if rewrittenCmd == "" {
		rewrittenCmd = sanitizedCmd
	} else {
		rewrittenCmd = a.cfg.Mapper.SanitizeHostPaths(rewrittenCmd)
	}
	execCmdStr, execArgv, tErr := a.translateGuestWorkspaceRefs(rewrittenCmd, sanitizedArgv)
	if tErr != nil {
		a.recordAudit(sess.id, "exec", "exec.start", normCwd, rewrittenCmd, tErr, time.Since(start))
		return nil, tErr
	}
	execEnv, envErr := a.assembleExecEnv(sess, req.Env)
	if envErr != nil {
		a.recordAudit(sess.id, "exec", "exec.start", normCwd, rewrittenCmd, envErr, time.Since(start))
		return nil, envErr
	}
	if len(execArgv) > 0 && strings.EqualFold(strings.TrimSpace(req.Shell), "none") {
		execArgv = resolveArgvInVenv(execEnv, execArgv, a.cfg.Mapper.HostRoot())
	}

	execID := a.nextExec()
	mp := &managedProc{
		execID:    execID,
		idemKey:   env.IdempotencyKey,
		sessionID: sess.id,
		command:   rewrittenCmd,
		cwd:       normCwd,
		stdoutBuf: newRingBuffer(protocol.DefaultExecLogRingBytes),
		stderrBuf: newRingBuffer(protocol.DefaultExecLogRingBytes),
		running:   true,
		doneCh:    make(chan struct{}),
	}
	var (
		streams    []namedStream
		readCloser []io.Closer
		wait       func() (*os.ProcessState, error)
	)

	if req.PTY != nil {
		rows, cols := normalizePTYSize(req.PTY.Rows, req.PTY.Cols)
		pp, pErr := startPTYProcess(req.Shell, execCmdStr, execArgv, hostCwd, withTermEnv(execEnv, req.PTY.Term), rows, cols)
		switch {
		case pErr == nil:
			mp.process = pp.process
			mp.guard = pp.guard
			mp.pty = pp.pty
			mp.stdin = pp.pty
			wait = pp.wait
			streams = []namedStream{{name: "stdout", r: pp.pty}}
		case errors.Is(pErr, errPTYUnsupported):
			// Fall back to plain pipes; the response reports pty=false.
		default:
			a.recordAudit(sess.id, "exec", "exec.start", normCwd, rewrittenCmd, pErr, time.Since(start))
			return nil, protocol.AsRPCError(pErr)
		}
	}

	if mp.process == nil {
		cmd := buildShellCommand(req.Shell, execCmdStr, execArgv)
		if cmd.Err != nil {
			a.recordAudit(sess.id, "exec", "exec.start", normCwd, rewrittenCmd, cmd.Err, time.Since(start))
			return nil, protocol.AsRPCError(cmd.Err)
		}
		cmd.Dir = hostCwd
		cmd.Env = execEnv
		prepareGuardedStart(cmd)

		outR, outW, err := os.Pipe()
		if err != nil {
			return nil, protocol.ClassifyOSError(err)
		}
		errR, errW, err := os.Pipe()
		if err != nil {
			_ = outR.Close()
			_ = outW.Close()
			return nil, protocol.ClassifyOSError(err)
		}
		cmd.Stdout = outW
		cmd.Stderr = errW
		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			_ = outR.Close()
			_ = outW.Close()
			_ = errR.Close()
			_ = errW.Close()
			return nil, protocol.ClassifyOSError(err)
		}

		if err := cmd.Start(); err != nil {
			_ = outR.Close()
			_ = outW.Close()
			_ = errR.Close()
			_ = errW.Close()
			a.recordAudit(sess.id, "exec", "exec.start", normCwd, rewrittenCmd, err, time.Since(start))
			return nil, protocol.ClassifyOSError(err)
		}
		// Close child write-ends in parent immediately so pipe EOF coincides with child exit,
		// while keeping read-ends independent of cmd.Wait() so wait() can precede bounded drain.
		_ = outW.Close()
		_ = errW.Close()

		guard, gErr := attachProcessGuard(cmd.Process)
		if gErr != nil {
			_ = outR.Close()
			_ = errR.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			a.recordAudit(sess.id, "exec", "exec.start", normCwd, rewrittenCmd, gErr, time.Since(start))
			return nil, protocol.ClassifyOSError(gErr)
		}
		mp.process = cmd.Process
		mp.guard = guard
		mp.stdin = stdinPipe
		wait = func() (*os.ProcessState, error) {
			err := cmd.Wait()
			return cmd.ProcessState, err
		}
		streams = []namedStream{{name: "stdout", r: outR}, {name: "stderr", r: errR}}
		readCloser = []io.Closer{outR, errR}
	}
	mp.pid = mp.process.Pid
	mp.startedAtNs = time.Now().UnixNano()

	sess.mu.Lock()
	if len(sess.procsByIdem) > 1024 {
		cutoff := time.Now().Add(-10 * time.Minute)
		for k, v := range sess.procsByIdem {
			v.mu.Lock()
			doneOld := !v.running && !v.completedAt.IsZero() && v.completedAt.Before(cutoff)
			v.mu.Unlock()
			if doneOld {
				delete(sess.procsByIdem, k)
			}
		}
	}
	sess.procs[execID] = mp
	if env.IdempotencyKey != "" {
		sess.procsByIdem[env.IdempotencyKey] = mp
	}
	sess.mu.Unlock()

	a.recordAuditDetailed(sess.id, "exec", "exec.start", normCwd, rewrittenCmd, "", 0, nil, time.Since(start))

	var seq uint64
	streamDone := make(chan struct{}, len(streams))
	for _, s := range streams {
		go a.pumpExecStream(sess, mp, s.name, s.r, &seq, streamDone)
	}

	// Optional hard timeout enforcement on host side.
	if req.TimeoutMs > 0 {
		go func(timeout time.Duration) {
			select {
			case <-mp.doneCh:
			case <-time.After(timeout):
				_ = mp.terminate("SIGKILL", true)
			}
		}(time.Duration(req.TimeoutMs) * time.Millisecond)
	}

	go func() {
		var (
			state   *os.ProcessState
			waitErr error
		)
		if mp.pty != nil {
			// The terminal may stay open after the root exits (descendants, or ConPTY which only reports EOF
			// once the console is closed), so wait for the process first and then drain for a bounded time.
			state, waitErr = wait()
			drained := false
			select {
			case <-streamDone:
				drained = true
			case <-time.After(ptyDrainGrace):
			}
			mp.guard.release()
			_ = mp.pty.Close()
			if !drained {
				select {
				case <-streamDone:
				case <-time.After(2 * time.Second):
				}
			}
		} else {
			// Wait for the root process first, then allow a bounded drain so a daemonized grandchild
			// holding an inherited stdout/stderr fd cannot hang exec.complete indefinitely.
			state, waitErr = wait()
			const nonPTYDrainGrace = 500 * time.Millisecond
			timer := time.NewTimer(nonPTYDrainGrace)
			remaining := len(streams)
			for remaining > 0 {
				select {
				case <-streamDone:
					remaining--
				case <-timer.C:
					remaining = 0
				}
			}
			timer.Stop()
			for _, rc := range readCloser {
				_ = rc.Close()
			}
			mp.guard.release()
		}

		code := 0
		errStr := ""
		if waitErr != nil {
			errStr = waitErr.Error()
			code = 1
			if state != nil {
				code = state.ExitCode()
			}
		} else if state != nil {
			code = state.ExitCode()
		}

		mp.mu.Lock()
		mp.running = false
		mp.exitCode = code
		mp.exitErr = errStr
		mp.completedAt = time.Now()
		mp.mu.Unlock()
		close(mp.doneCh)

		dur := time.Duration(time.Now().UnixNano() - mp.startedAtNs)
		a.recordAudit(sess.id, "exec", "exec.complete", normCwd, rewrittenCmd, waitErr, dur)

		sess.mu.Lock()
		peer := sess.peer
		sess.mu.Unlock()
		if peer != nil {
			_ = peer.Notify(context.Background(), sess.id, protocol.MethodExecExit, protocol.ExecExitNotification{
				ExecID:     execID,
				ExitCode:   code,
				Error:      a.cfg.Auditor.ScrubString(a.cfg.Mapper.SanitizeHostPaths(errStr)),
				Cwd:        normCwd,
				DurationMs: dur.Milliseconds(),
			})
		}
	}()

	return protocol.ExecStartResponse{
		ExecID:      execID,
		HostPID:     mp.pid,
		Reattached:  false,
		StartedAtNs: mp.startedAtNs,
		PTY:         mp.pty != nil,
	}, nil
}

// terminate delivers a signal to the process (tree). Graceful interrupts of a ConPTY child are sent as Ctrl-C
// input because the child is attached to the pseudo console, not to the agent's console group.
func (p *managedProc) terminate(sig string, tree bool) error {
	if p.pty != nil && runtime.GOOS == "windows" && !tree {
		switch strings.ToUpper(sig) {
		case "", "SIGINT", "INT", "2", "SIGTERM", "TERM", "15":
			if _, err := p.pty.Write([]byte{0x03}); err == nil {
				return nil
			}
		}
	}
	return terminateProcessTree(p.process, p.guard, sig, tree)
}

func (a *Agent) pumpExecStream(sess *sessionState, mp *managedProc, streamName string, r io.Reader, seq *uint64, done chan<- struct{}) {
	defer func() { done <- struct{}{} }()
	ring := mp.stdoutBuf
	if streamName == "stderr" {
		ring = mp.stderrBuf
	}
	a.pumpStreamWithRing(r, ring, func(data []byte, truncated bool) {
		sess.mu.Lock()
		peer := sess.peer
		sess.mu.Unlock()
		if peer != nil {
			_ = peer.Notify(context.Background(), sess.id, protocol.MethodExecOutput, protocol.ExecOutputNotification{
				ExecID:    mp.execID,
				Stream:    streamName,
				Seq:       atomic.AddUint64(seq, 1),
				Data:      data,
				Truncated: truncated,
			})
		}
	})
}

// pumpStream reads r until EOF/error, enforcing the output cap, scrubbing secrets, and sanitizing UTF-8.
// Incomplete multi-byte sequences at a read boundary are carried into the next chunk.
func (a *Agent) pumpStream(r io.Reader, emit func(data []byte, truncated bool)) {
	a.pumpStreamWithRing(r, nil, emit)
}

// pumpStreamWithRing streams output up to MaxExecOutputBytes while continuing to feed the latest
// scrubbed output into ring (when non-nil) so long-running background processes keep fresh logs.
func (a *Agent) pumpStreamWithRing(r io.Reader, ring *ringBuffer, emit func(data []byte, truncated bool)) {
	buf := make([]byte, 16*1024)
	totalSent := 0
	capped := false
	var carry []byte

	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if capped {
				if ring != nil {
					data := make([]byte, 0, len(carry)+len(chunk))
					data = append(append(data, carry...), chunk...)
					carry = nil
					data, carry = splitIncompleteUTF8(data)
					if len(data) > 0 {
						ring.Write(sanitizeUTF8(a.cfg.Auditor.ScrubBytes(data)))
					}
				}
			} else {
				truncated := false
				if totalSent+len(chunk) > a.cfg.MaxExecOutputBytes {
					remain := a.cfg.MaxExecOutputBytes - totalSent
					if remain < 0 {
						remain = 0
					}
					chunk = append([]byte(nil), chunk[:remain]...)
					chunk = append(chunk, []byte("\n[fusebox: output truncated after reaching cap]\n")...)
					truncated = true
					capped = true
				} else {
					totalSent += len(chunk)
				}

				data := make([]byte, 0, len(carry)+len(chunk))
				data = append(append(data, carry...), chunk...)
				carry = nil
				if !truncated {
					data, carry = splitIncompleteUTF8(data)
				}
				if len(data) > 0 {
					scrubbed := sanitizeUTF8(a.cfg.Auditor.ScrubBytes(data))
					if ring != nil {
						ring.Write(scrubbed)
					}
					emit(scrubbed, truncated)
				}
			}
		}
		if err != nil {
			if len(carry) > 0 {
				scrubbed := sanitizeUTF8(a.cfg.Auditor.ScrubBytes(carry))
				if ring != nil {
					ring.Write(scrubbed)
				}
				if !capped {
					emit(scrubbed, false)
				}
			}
			return
		}
	}
}

func (a *Agent) handleExecStatus(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.ExecStatusRequest](env.Params)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	var mp *managedProc
	if req.ExecID != "" {
		mp = sess.procs[req.ExecID]
	}
	if mp == nil && req.IdempotencyKey != "" {
		mp = sess.procsByIdem[req.IdempotencyKey]
	}
	sess.mu.Unlock()

	if mp == nil {
		return protocol.ExecStatusResponse{Found: false}, nil
	}
	mp.mu.Lock()
	running := mp.running
	exitCode := mp.exitCode
	mp.mu.Unlock()
	resp := protocol.ExecStatusResponse{
		Found:       true,
		ExecID:      mp.execID,
		HostPID:     mp.pid,
		Running:     running,
		ExitCode:    exitCode,
		StartedAtNs: mp.startedAtNs,
		Command:     a.cfg.Auditor.ScrubString(mp.command),
		Cwd:         mp.cwd,
	}
	a.recordAuditDetailed(sess.id, "exec", "exec.status", mp.cwd, mp.command, fmt.Sprintf("running=%v", running), 0, nil, time.Since(start))
	return resp, nil
}

func (a *Agent) handleExecLogs(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.ExecLogsRequest](env.Params)
	if err != nil {
		return nil, err
	}

	sess.mu.Lock()
	var mp *managedProc
	if req.ExecID != "" {
		mp = sess.procs[req.ExecID]
	}
	if mp == nil && req.HostPID > 0 {
		for _, cand := range sess.procs {
			if cand.pid == req.HostPID {
				mp = cand
				break
			}
		}
	}
	sess.mu.Unlock()

	if mp == nil {
		return protocol.ExecLogsResponse{Found: false}, nil
	}

	mp.mu.Lock()
	running := mp.running
	exitCode := mp.exitCode
	mp.mu.Unlock()

	stream := strings.ToLower(strings.TrimSpace(req.Stream))
	var (
		outBytes, errBytes []byte
		outTrunc, errTrunc bool
	)
	if stream == "" || stream == "both" || stream == "stdout" {
		outBytes, outTrunc = mp.stdoutBuf.Tail(req.TailBytes)
	}
	if stream == "" || stream == "both" || stream == "stderr" {
		errBytes, errTrunc = mp.stderrBuf.Tail(req.TailBytes)
	}

	resp := protocol.ExecLogsResponse{
		Found:           true,
		ExecID:          mp.execID,
		HostPID:         mp.pid,
		Running:         running,
		ExitCode:        exitCode,
		Command:         a.cfg.Auditor.ScrubString(mp.command),
		Cwd:             mp.cwd,
		Stdout:          outBytes,
		Stderr:          errBytes,
		StdoutTruncated: outTrunc,
		StderrTruncated: errTrunc,
	}
	a.recordAuditDetailed(sess.id, "exec", "exec.logs", mp.cwd, mp.command, fmt.Sprintf("running=%v", running), int64(len(outBytes)+len(errBytes)), nil, time.Since(start))
	return resp, nil
}

func (a *Agent) handleExecStdin(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	req, err := decodeParams[protocol.ExecStdinRequest](env.Params)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	mp, ok := sess.procs[req.ExecID]
	sess.mu.Unlock()
	if !ok {
		return nil, protocol.NewErrnoError(protocol.ErrnoNOENT, "unknown exec_id")
	}
	if len(req.Data) > 0 {
		if _, err := mp.stdin.Write(req.Data); err != nil {
			return nil, protocol.ClassifyOSError(err)
		}
	}
	if req.EOF {
		if mp.pty != nil {
			// Closing the master would hang up the whole terminal; send the EOF character instead.
			_, _ = mp.pty.Write([]byte{0x04})
		} else {
			_ = mp.stdin.Close()
		}
	}
	a.recordAuditDetailed(sess.id, "exec", "exec.stdin", mp.cwd, mp.command,
		fmt.Sprintf("eof=%v", req.EOF), int64(len(req.Data)), nil, 0)
	return map[string]bool{"ok": true}, nil
}

func (a *Agent) handleExecResize(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	req, err := decodeParams[protocol.ExecResizeRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if err := a.resizeExec(sess, req); err != nil {
		return nil, err
	}
	a.recordAuditDetailed(sess.id, "exec", "exec.resize", "", "",
		fmt.Sprintf("%dx%d", req.Rows, req.Cols), 0, nil, 0)
	return map[string]bool{"ok": true}, nil
}

func (a *Agent) resizeExec(sess *sessionState, req protocol.ExecResizeRequest) error {
	sess.mu.Lock()
	mp, ok := sess.procs[req.ExecID]
	sess.mu.Unlock()
	if !ok {
		return protocol.NewErrnoError(protocol.ErrnoNOENT, fmt.Sprintf("process %s not found", req.ExecID))
	}
	if mp.pty == nil {
		return protocol.NewErrnoError(protocol.ErrnoINVAL, "exec is not attached to a pty")
	}
	mp.mu.Lock()
	running := mp.running
	mp.mu.Unlock()
	if !running {
		return nil
	}
	rows, cols := normalizePTYSize(req.Rows, req.Cols)
	if err := mp.pty.Resize(rows, cols); err != nil {
		return protocol.ClassifyOSError(err)
	}
	return nil
}

func (a *Agent) handleExecSignal(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	req, err := decodeParams[protocol.ExecSignalRequest](env.Params)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	mp, ok := sess.procs[req.ExecID]
	sess.mu.Unlock()
	if !ok {
		return nil, protocol.NewErrnoError(protocol.ErrnoNOENT, fmt.Sprintf("process %s not found", req.ExecID))
	}
	mp.mu.Lock()
	running := mp.running
	mp.mu.Unlock()
	if !running {
		return map[string]bool{"signaled": false}, nil
	}
	if err := mp.terminate(req.Signal, req.Tree); err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	a.recordAuditDetailed(sess.id, "exec", "exec.signal", mp.cwd, mp.command, req.Signal, 0, nil, 0)
	return map[string]bool{"signaled": true}, nil
}

func (a *Agent) handleExecList(_ context.Context, sess *sessionState, _ *protocol.Envelope) (any, error) {
	start := time.Now()
	sess.mu.Lock()
	procs := make([]*managedProc, 0, len(sess.procs))
	for _, p := range sess.procs {
		procs = append(procs, p)
	}
	sess.mu.Unlock()

	var out []protocol.ProcessInfo
	for _, p := range procs {
		p.mu.Lock()
		running := p.running
		p.mu.Unlock()
		if !running {
			continue
		}
		out = append(out, protocol.ProcessInfo{
			ExecID:      p.execID,
			HostPID:     p.pid,
			Command:     a.cfg.Auditor.ScrubString(p.command),
			Cwd:         p.cwd,
			StartedAtNs: p.startedAtNs,
			Running:     true,
		})
	}
	resp := protocol.ExecListResponse{Processes: out}
	a.recordAuditDetailed(sess.id, "exec", "exec.list", "", "",
		fmt.Sprintf("procs=%d", len(out)), 0, nil, time.Since(start))
	return resp, nil
}
