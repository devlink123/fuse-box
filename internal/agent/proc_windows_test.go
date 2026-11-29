//go:build windows

package agent

import (
	"bufio"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/devlink123/fuse-box/internal/protocol"
)

// grandchildScript starts a hidden, console-detached grandchild (outside the parent's console process group,
// so CTRL_BREAK and taskkill on a dead parent would miss it), reports its PID, then idles.
const grandchildScript = `$p = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 60' -WindowStyle Hidden -PassThru; ` +
	`[Console]::Out.WriteLine("GRANDCHILD=" + $p.Id); [Console]::Out.Flush(); Start-Sleep -Seconds 60`

var grandchildRe = regexp.MustCompile(`GRANDCHILD=(\d+)`)

func readGrandchildPID(t *testing.T, r io.Reader) uint32 {
	t.Helper()
	found := make(chan uint32, 1)
	go func() {
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if m := grandchildRe.FindStringSubmatch(sc.Text()); m != nil {
				pid, _ := strconv.Atoi(m[1])
				found <- uint32(pid)
				break
			}
		}
		_, _ = io.Copy(io.Discard, r)
	}()
	select {
	case pid := <-found:
		return pid
	case <-time.After(60 * time.Second):
		t.Fatalf("timed out waiting for grandchild PID")
	}
	return 0
}

func openForWait(t *testing.T, pid uint32) windows.Handle {
	t.Helper()
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatalf("OpenProcess(%d): %v", pid, err)
	}
	return h
}

func assertDeadWithin(t *testing.T, name string, h windows.Handle, d time.Duration) {
	t.Helper()
	ev, err := windows.WaitForSingleObject(h, uint32(d.Milliseconds()))
	if err != nil || ev != windows.WAIT_OBJECT_0 {
		t.Fatalf("%s still alive after %v (wait=%#x err=%v)", name, d, ev, err)
	}
}

var procIsProcessInJob = modKernel32.NewProc("IsProcessInJob")

func isInJob(t *testing.T, h windows.Handle) bool {
	t.Helper()
	var in int32
	if r, _, err := procIsProcessInJob.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&in))); r == 0 {
		t.Fatalf("IsProcessInJob: %v", err)
	}
	return in != 0
}

func startGuardedGrandchildTree(t *testing.T) (*exec.Cmd, *procGuard, windows.Handle, windows.Handle) {
	t.Helper()
	cmd := buildShellCommand("pwsh", grandchildScript, nil)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	prepareGuardedStart(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	guard, err := attachProcessGuard(cmd.Process)
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("attachProcessGuard: %v", err)
	}
	if guard == nil {
		_ = cmd.Process.Kill()
		t.Fatalf("expected a Job Object guard on Windows 8+")
	}
	gpid := readGrandchildPID(t, stdout)
	parentH := openForWait(t, uint32(cmd.Process.Pid))
	childH := openForWait(t, gpid)
	if !isInJob(t, childH) {
		t.Fatalf("grandchild %d escaped the job", gpid)
	}
	return cmd, guard, parentH, childH
}

func TestJobObjectTerminateKillsDetachedGrandchild(t *testing.T) {
	cmd, guard, parentH, childH := startGuardedGrandchildTree(t)
	defer windows.CloseHandle(parentH)
	defer windows.CloseHandle(childH)
	defer guard.release()

	if err := terminateProcessTree(cmd.Process, guard, "SIGKILL", true); err != nil {
		t.Fatalf("terminateProcessTree: %v", err)
	}
	assertDeadWithin(t, "parent", parentH, 2*time.Second)
	assertDeadWithin(t, "grandchild", childH, 2*time.Second)
	_ = cmd.Wait()
}

// Simulates fusebox-agent.exe crashing: the kernel closes the last job handle, and
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE must reap the whole tree.
func TestJobObjectCloseKillsTreeLikeAgentCrash(t *testing.T) {
	cmd, guard, parentH, childH := startGuardedGrandchildTree(t)
	defer windows.CloseHandle(parentH)
	defer windows.CloseHandle(childH)

	guard.release()
	assertDeadWithin(t, "parent", parentH, 2*time.Second)
	assertDeadWithin(t, "grandchild", childH, 2*time.Second)
	_ = cmd.Wait()
}

func TestExecSignalTreeKillsDetachedGrandchildViaAgent(t *testing.T) {
	h := newExecHarness(t)
	resp := h.start(protocol.ExecStartRequest{Command: grandchildScript, Cwd: "/", Shell: "pwsh"})
	h.waitOutput(resp.ExecID, "GRANDCHILD=", 60*time.Second)
	m := grandchildRe.FindStringSubmatch(h.output(resp.ExecID))
	if m == nil {
		t.Fatalf("no grandchild pid in %q", h.output(resp.ExecID))
	}
	gpid, _ := strconv.Atoi(m[1])
	childH := openForWait(t, uint32(gpid))
	defer windows.CloseHandle(childH)
	parentH := openForWait(t, uint32(resp.HostPID))
	defer windows.CloseHandle(parentH)

	if err := h.call(protocol.MethodExecSignal, protocol.ExecSignalRequest{ExecID: resp.ExecID, Signal: "SIGKILL", Tree: true}, nil); err != nil {
		t.Fatalf("exec.signal: %v", err)
	}
	assertDeadWithin(t, "parent", parentH, 2*time.Second)
	assertDeadWithin(t, "grandchild", childH, 2*time.Second)
	h.waitExit(resp.ExecID, 10*time.Second)
}

func TestConPTYExecStartAndResize(t *testing.T) {
	if !ptySupported() {
		t.Skip("ConPTY unavailable on this Windows build")
	}
	h := newExecHarness(t)
	if !h.caps.SupportsPTY {
		t.Fatalf("expected supports_pty capability")
	}
	script := `[Console]::Out.WriteLine("REDIR=" + [Console]::IsOutputRedirected + "/" + [Console]::IsInputRedirected); ` +
		`[Console]::Out.WriteLine("W1=" + [Console]::WindowWidth + "x" + [Console]::WindowHeight); ` +
		`for ($i = 0; $i -lt 300 -and [Console]::WindowWidth -eq 100; $i++) { Start-Sleep -Milliseconds 100 }; ` +
		`[Console]::Out.WriteLine("W2=" + [Console]::WindowWidth + "x" + [Console]::WindowHeight); ` +
		`$line = [Console]::ReadLine(); [Console]::Out.WriteLine("ECHO=" + $line); exit 3`
	resp := h.start(protocol.ExecStartRequest{
		Shell: "none",
		Argv:  []string{"powershell.exe", "-NoLogo", "-NoProfile", "-Command", script},
		Cwd:   "/",
		PTY:   &protocol.PTYOptions{Rows: 30, Cols: 100, Term: "xterm-256color"},
	})
	if !resp.PTY {
		t.Fatalf("expected ConPTY-backed exec, got %+v", resp)
	}
	h.waitOutput(resp.ExecID, "W1=100x30", 60*time.Second)
	if !regexp.MustCompile(`REDIR=False/False`).MatchString(h.output(resp.ExecID)) {
		t.Fatalf("child does not see a console: %q", h.output(resp.ExecID))
	}

	if err := h.call(protocol.MethodExecResize, protocol.ExecResizeRequest{ExecID: resp.ExecID, Rows: 45, Cols: 132}, nil); err != nil {
		t.Fatalf("exec.resize: %v", err)
	}
	h.waitOutput(resp.ExecID, "W2=132x45", 60*time.Second)

	if err := h.call(protocol.MethodExecStdin, protocol.ExecStdinRequest{ExecID: resp.ExecID, Data: []byte("hello-conpty\r")}, nil); err != nil {
		t.Fatalf("exec.stdin: %v", err)
	}
	h.waitOutput(resp.ExecID, "ECHO=hello-conpty", 20*time.Second)
	if ex := h.waitExit(resp.ExecID, 20*time.Second); ex.ExitCode != 3 {
		t.Fatalf("exit code %d, want 3; output %q", ex.ExitCode, h.output(resp.ExecID))
	}
}
