package agent

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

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
				HostPID:     existing.cmd.Process.Pid,
				Reattached:  true,
				StartedAtNs: existing.startedAtNs,
				AlreadyDone: !running,
				ExitCode:    exitCode,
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

	cmd := buildShellCommand(req.Shell, execCmdStr, execArgv)
	cmd.Dir = hostCwd
	cmd.Env = a.assembleExecEnv(req.Env)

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

	execID := a.nextExec()
	mp := &managedProc{
		execID:      execID,
		idemKey:     env.IdempotencyKey,
		sessionID:   sess.id,
		command:     rewrittenCmd,
		cwd:         normCwd,
		cmd:         cmd,
		stdin:       stdinPipe,
		startedAtNs: time.Now().UnixNano(),
		running:     true,
		doneCh:      make(chan struct{}),
	}

	sess.mu.Lock()
	sess.procs[execID] = mp
	if env.IdempotencyKey != "" {
		sess.procsByIdem[env.IdempotencyKey] = mp
	}
	sess.mu.Unlock()

	var seq uint64
	streamDone := make(chan struct{}, 2)
	go a.pumpExecStream(sess, mp, "stdout", stdoutPipe, &seq, streamDone)
	go a.pumpExecStream(sess, mp, "stderr", stderrPipe, &seq, streamDone)

	// Optional hard timeout enforcement on host side.
	if req.TimeoutMs > 0 {
		go func(timeout time.Duration) {
			select {
			case <-mp.doneCh:
			case <-time.After(timeout):
				_ = terminateProcessTree(mp.cmd, "SIGKILL", true)
			}
		}(time.Duration(req.TimeoutMs) * time.Millisecond)
	}

	go func() {
		<-streamDone
		<-streamDone
		waitErr := cmd.Wait()
		code := 0
		errStr := ""
		if waitErr != nil {
			if exitErr, ok := waitErr.(*os.PathError); ok {
				errStr = exitErr.Error()
				code = 1
			} else if cmd.ProcessState != nil {
				code = cmd.ProcessState.ExitCode()
			} else {
				code = 1
			}
			errStr = waitErr.Error()
		} else if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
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
		HostPID:     cmd.Process.Pid,
		Reattached:  false,
		StartedAtNs: mp.startedAtNs,
	}, nil
}

func (a *Agent) pumpExecStream(sess *sessionState, mp *managedProc, streamName string, r io.Reader, seq *uint64, done chan<- struct{}) {
	defer func() { done <- struct{}{} }()
	buf := make([]byte, 16*1024)
	totalSent := 0
	capped := false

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

			cleanChunk := sanitizeUTF8(a.cfg.Auditor.ScrubBytes(chunk))
			sess.mu.Lock()
			peer := sess.peer
			sess.mu.Unlock()
			if peer != nil {
				_ = peer.Notify(context.Background(), sess.id, protocol.MethodExecOutput, protocol.ExecOutputNotification{
					ExecID:    mp.execID,
					Stream:    streamName,
					Seq:       atomic.AddUint64(seq, 1),
					Data:      cleanChunk,
					Truncated: truncated,
				})
			}
		}
		if err != nil {
			return
		}
	}
}

func sanitizeUTF8(b []byte) []byte {
	if utf8.Valid(b) {
		return append([]byte(nil), b...)
	}
	return []byte(stringsToValidUTF8(string(b)))
}

func stringsToValidUTF8(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r == utf8.RuneError {
			out = append(out, '?')
		} else {
			out = append(out, r)
		}
	}
	return string(out)
}

func (a *Agent) handleExecStatus(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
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
	return protocol.ExecStatusResponse{
		Found:       true,
		ExecID:      mp.execID,
		HostPID:     mp.cmd.Process.Pid,
		Running:     running,
		ExitCode:    exitCode,
		StartedAtNs: mp.startedAtNs,
		Command:     a.cfg.Auditor.ScrubString(mp.command),
		Cwd:         mp.cwd,
	}, nil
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
		_ = mp.stdin.Close()
	}
	return map[string]bool{"ok": true}, nil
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
	if err := terminateProcessTree(mp.cmd, req.Signal, req.Tree); err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	a.recordAudit(sess.id, "exec", "exec.signal", mp.cwd, mp.command+" ["+req.Signal+"]", nil, 0)
	return map[string]bool{"signaled": true}, nil
}

func (a *Agent) handleExecList(_ context.Context, sess *sessionState, _ *protocol.Envelope) (any, error) {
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
			HostPID:     p.cmd.Process.Pid,
			Command:     a.cfg.Auditor.ScrubString(p.command),
			Cwd:         p.cwd,
			StartedAtNs: p.startedAtNs,
			Running:     true,
		})
	}
	return protocol.ExecListResponse{Processes: out}, nil
}
