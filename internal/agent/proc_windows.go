//go:build windows

package agent

// Windows process-tree containment.
//
// Every host process is placed in its own Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and
// without JOB_OBJECT_LIMIT_BREAKAWAY_OK, so descendants (including ones that detach from the console group via
// Start-Process / DETACHED_PROCESS) can never leave the job. The job handle is owned solely by fusebox-agent.exe:
// when the root process exits we close it (reaping leftovers), and if the agent crashes the kernel closes it for us.
//
// Startup is race-free: os/exec.Cmd does not expose the primary thread handle, so pipe-mode children are created
// with CREATE_SUSPENDED, assigned to the job, and then resumed by enumerating their threads with a Toolhelp32
// snapshot. ConPTY children are spawned with CreateProcessW directly and resumed via ProcessInformation.Thread.
// Because the child has executed no user code before AssignProcessToJobObject, it cannot spawn an escaping
// grandchild. Nested jobs work on Windows 8 / Server 2012+ even when the agent itself runs inside a CI/service job;
// any job failure is non-fatal and falls back to CREATE_NEW_PROCESS_GROUP + taskkill /T /F.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errNoJob = errors.New("process is not contained in a job object")

type procGuard struct {
	mu  sync.Mutex
	job windows.Handle
}

func newKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// assignProcessHandleToJob requires a handle with PROCESS_SET_QUOTA|PROCESS_TERMINATE access.
func assignProcessHandleToJob(process windows.Handle) (*procGuard, error) {
	job, err := newKillOnCloseJob()
	if err != nil {
		return nil, err
	}
	if err := windows.AssignProcessToJobObject(job, process); err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}
	return &procGuard{job: job}, nil
}

func prepareGuardedStart(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
}

// attachProcessGuard must be called right after cmd.Start() for commands prepared with prepareGuardedStart.
// Job errors yield a nil guard (taskkill fallback); a resume failure is returned because the child would hang.
func attachProcessGuard(proc *os.Process) (*procGuard, error) {
	if proc == nil {
		return nil, nil
	}
	pid := uint32(proc.Pid)
	var guard *procGuard
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err == nil {
		guard, _ = assignProcessHandleToJob(h)
		_ = windows.CloseHandle(h)
	}
	if err := resumeProcessThreads(pid); err != nil {
		guard.release()
		return nil, err
	}
	return guard, nil
}

func resumeProcessThreads(pid uint32) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return fmt.Errorf("thread snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	resumed := 0
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != pid {
			continue
		}
		th, oErr := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if oErr != nil {
			continue
		}
		if _, rErr := windows.ResumeThread(th); rErr == nil {
			resumed++
		}
		_ = windows.CloseHandle(th)
	}
	if resumed == 0 {
		return fmt.Errorf("resume pid %d: no suspended threads found", pid)
	}
	return nil
}

func (g *procGuard) terminate() error {
	if g == nil {
		return errNoJob
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.job == 0 {
		return errNoJob
	}
	return windows.TerminateJobObject(g.job, 1)
}

// release closes the job handle; KILL_ON_JOB_CLOSE then reaps any descendants still alive.
func (g *procGuard) release() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.job != 0 {
		_ = windows.CloseHandle(g.job)
		g.job = 0
	}
}

func terminateProcessTree(proc *os.Process, guard *procGuard, sigName string, tree bool) error {
	if proc == nil {
		return nil
	}
	pid := proc.Pid
	switch strings.ToUpper(sigName) {
	case "SIGKILL", "KILL", "9":
		tree = true
	}
	if !tree {
		if pid > 0 {
			if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(pid)); err == nil {
				return nil
			}
		}
		return proc.Kill()
	}
	if err := guard.terminate(); err == nil {
		return nil
	}
	if pid > 0 {
		tk := exec.Command("taskkill.exe", "/T", "/F", "/PID", strconv.Itoa(pid))
		if err := tk.Run(); err == nil {
			return nil
		}
	}
	return proc.Kill()
}
