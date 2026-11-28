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

func (a *Agent) assembleExecEnv(callerEnv map[string]string) []string {
	merged := make(map[string]string)
	for _, key := range a.cfg.PassHostEnvKeys {
		if val, ok := os.LookupEnv(key); ok {
			merged[key] = val
		}
	}
	for k, v := range a.cfg.Policy.FilterEnv(callerEnv) {
		merged[k] = v
	}
	for k, v := range a.cfg.FixedEnv {
		merged[k] = v
	}
	out := make([]string, 0, len(merged))
	for k, v := range merged {
		out = append(out, k+"="+v)
	}
	return out
}

func (a *Agent) translateGuestWorkspaceRefs(cmdStr string, argv []string) (string, []string) {
	ws := a.cfg.Mapper.WorkspacePrefix()
	hostRootSlash := filepath.ToSlash(a.cfg.Mapper.HostRoot())
	if ws == "" || ws == "/" || ws == hostRootSlash {
		return cmdStr, argv
	}

	replaceRef := func(s string) string {
		if s == ws {
			return hostRootSlash
		}
		if strings.HasPrefix(s, ws+"/") {
			return hostRootSlash + strings.TrimPrefix(s, ws)
		}
		// Replace boundary occurrences like " /workspace/" or '"/workspace/'
		s = strings.ReplaceAll(s, ws+"/", hostRootSlash+"/")
		if strings.HasSuffix(s, " "+ws) {
			s = strings.TrimSuffix(s, ws) + hostRootSlash
		}
		return s
	}

	var outArgv []string
	if len(argv) > 0 {
		outArgv = make([]string, len(argv))
		for i, a := range argv {
			outArgv[i] = replaceRef(a)
		}
	}
	return replaceRef(cmdStr), outArgv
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
	execCmdStr, execArgv := a.translateGuestWorkspaceRefs(rewrittenCmd, sanitizedArgv)
	execEnv := a.assembleExecEnv(req.Env)

	execID := a.nextExec()
	mp := &managedProc{
		execID:    execID,
		idemKey:   env.IdempotencyKey,
		sessionID: sess.id,
		command:   rewrittenCmd,
		cwd:       normCwd,
		running:   true,
		doneCh:    make(chan struct{}),
	}
	var (
		streams []namedStream
		wait    func() (*os.ProcessState, error)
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
			return nil, protocol.ClassifyOSError(pErr)
		}
	}

	if mp.process == nil {
		cmd := buildShellCommand(req.Shell, execCmdStr, execArgv)
		cmd.Dir = hostCwd
		cmd.Env = execEnv
		prepareGuardedStart(cmd)

		stdoutPipe, err := cmd.StdoutPipe()
		if err != nil {
			return nil, protocol.ClassifyOSError(err)
		}
		stderrPipe, err := cmd.StderrPipe()
		if err != nil {
			return nil, protocol.ClassifyOSError(err)
		}
		stdinPipe, err := cmd.StdinPipe()
		if err != nil {
			return nil, protocol.ClassifyOSError(err)
		}

		if err := cmd.Start(); err != nil {
			a.recordAudit(sess.id, "exec", "exec.start", normCwd, rewrittenCmd, err, time.Since(start))
			return nil, protocol.ClassifyOSError(err)
		}
		guard, gErr := attachProcessGuard(cmd.Process)
		if gErr != nil {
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
		streams = []namedStream{{name: "stdout", r: stdoutPipe}, {name: "stderr", r: stderrPipe}}
	}
	mp.pid = mp.process.Pid
	mp.startedAtNs = time.Now().UnixNano()

	sess.mu.Lock()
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
			for range streams {
				<-streamDone
			}
			state, waitErr = wait()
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
	a.pumpStream(r, func(data []byte, truncated bool) {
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
	buf := make([]byte, 16*1024)
	totalSent := 0
	capped := false
	var carry []byte

	for {
		n, err := r.Read(buf)
		if n > 0 && !capped {
			chunk := buf[:n]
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
				emit(sanitizeUTF8(a.cfg.Auditor.ScrubBytes(data)), truncated)
			}
		}
		if err != nil {
			if len(carry) > 0 {
				emit(sanitizeUTF8(a.cfg.Auditor.ScrubBytes(carry)), false)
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
