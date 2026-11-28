//go:build windows

package agent

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ConPTY entry points are resolved lazily so the agent still runs (with pipe fallback) on Windows builds
// older than 10 1809 where CreatePseudoConsole does not exist.
var (
	modKernel32                           = windows.NewLazySystemDLL("kernel32.dll")
	procCreatePseudoConsole               = modKernel32.NewProc("CreatePseudoConsole")
	procResizePseudoConsole               = modKernel32.NewProc("ResizePseudoConsole")
	procClosePseudoConsole                = modKernel32.NewProc("ClosePseudoConsole")
	procInitializeProcThreadAttributeList = modKernel32.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttribute         = modKernel32.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttributeList     = modKernel32.NewProc("DeleteProcThreadAttributeList")
)

const procThreadAttributePseudoConsole = 0x00020016

type startupInfoEx struct {
	windows.StartupInfo
	attributeList *byte
}

func ptySupported() bool {
	for _, p := range []*windows.LazyProc{
		procCreatePseudoConsole, procResizePseudoConsole, procClosePseudoConsole,
		procInitializeProcThreadAttributeList, procUpdateProcThreadAttribute, procDeleteProcThreadAttributeList,
	} {
		if p.Find() != nil {
			return false
		}
	}
	return true
}

// packCoord passes a COORD by value (X in the low word, Y in the high word), matching the x64/arm64 ABI.
func packCoord(rows, cols uint16) uintptr {
	return uintptr(uint32(cols) | uint32(rows)<<16)
}

type conPTY struct {
	mu        sync.Mutex
	hpc       windows.Handle
	in        *os.File
	out       *os.File
	closeOnce sync.Once
}

func (p *conPTY) Read(b []byte) (int, error)  { return p.out.Read(b) }
func (p *conPTY) Write(b []byte) (int, error) { return p.in.Write(b) }

func (p *conPTY) Resize(rows, cols uint16) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hpc == 0 {
		return os.ErrClosed
	}
	if hr, _, _ := procResizePseudoConsole.Call(uintptr(p.hpc), packCoord(rows, cols)); hr != 0 {
		return fmt.Errorf("ResizePseudoConsole: HRESULT 0x%08x", uint32(hr))
	}
	return nil
}

// Close must run while another goroutine is still draining out: older ConPTY builds block in
// ClosePseudoConsole until pending output is consumed, and the read side only sees EOF afterwards.
func (p *conPTY) Close() error {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		hpc := p.hpc
		p.hpc = 0
		p.mu.Unlock()
		if hpc != 0 {
			_, _, _ = procClosePseudoConsole.Call(uintptr(hpc))
		}
		_ = p.in.Close()
		_ = p.out.Close()
	})
	return nil
}

func createEnvBlock(env []string) *uint16 {
	if len(env) == 0 {
		return nil
	}
	var block []uint16
	for _, kv := range env {
		if strings.IndexByte(kv, 0) >= 0 {
			continue
		}
		block = append(block, utf16.Encode([]rune(kv))...)
		block = append(block, 0)
	}
	block = append(block, 0)
	return &block[0]
}

func composeCommandLine(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	return strings.Join(quoted, " ")
}

func newPseudoConsole(rows, cols uint16) (hpc windows.Handle, in, out *os.File, err error) {
	var inRead, inWrite, outRead, outWrite windows.Handle
	if err = windows.CreatePipe(&inRead, &inWrite, nil, 0); err != nil {
		return 0, nil, nil, err
	}
	if err = windows.CreatePipe(&outRead, &outWrite, nil, 0); err != nil {
		_ = windows.CloseHandle(inRead)
		_ = windows.CloseHandle(inWrite)
		return 0, nil, nil, err
	}
	hr, _, _ := procCreatePseudoConsole.Call(
		packCoord(rows, cols),
		uintptr(inRead),
		uintptr(outWrite),
		0,
		uintptr(unsafe.Pointer(&hpc)),
	)
	// The pseudo console duplicated its ends of the pipes.
	_ = windows.CloseHandle(inRead)
	_ = windows.CloseHandle(outWrite)
	if hr != 0 {
		_ = windows.CloseHandle(inWrite)
		_ = windows.CloseHandle(outRead)
		return 0, nil, nil, fmt.Errorf("CreatePseudoConsole: HRESULT 0x%08x", uint32(hr))
	}
	return hpc, os.NewFile(uintptr(inWrite), "conpty-in"), os.NewFile(uintptr(outRead), "conpty-out"), nil
}

func newPseudoConsoleAttributeList(hpc windows.Handle) ([]byte, error) {
	var size uintptr
	_, _, _ = procInitializeProcThreadAttributeList.Call(0, 1, 0, uintptr(unsafe.Pointer(&size)))
	if size == 0 {
		return nil, fmt.Errorf("InitializeProcThreadAttributeList: zero size")
	}
	list := make([]byte, size)
	if r, _, e := procInitializeProcThreadAttributeList.Call(uintptr(unsafe.Pointer(&list[0])), 1, 0, uintptr(unsafe.Pointer(&size))); r == 0 {
		return nil, fmt.Errorf("InitializeProcThreadAttributeList: %v", e)
	}
	if r, _, e := procUpdateProcThreadAttribute.Call(
		uintptr(unsafe.Pointer(&list[0])),
		0,
		procThreadAttributePseudoConsole,
		uintptr(hpc),
		unsafe.Sizeof(hpc),
		0,
		0,
	); r == 0 {
		_, _, _ = procDeleteProcThreadAttributeList.Call(uintptr(unsafe.Pointer(&list[0])))
		return nil, fmt.Errorf("UpdateProcThreadAttribute: %v", e)
	}
	return list, nil
}

func startPTYProcess(shellPref, command string, argv []string, dir string, env []string, rows, cols uint16) (*ptyProcess, error) {
	if !ptySupported() {
		return nil, errPTYUnsupported
	}
	cmd := buildWindowsCommand(shellPref, command, argv, true)
	if cmd.Err != nil {
		return nil, cmd.Err
	}

	hpc, in, out, err := newPseudoConsole(rows, cols)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errPTYUnsupported, err)
	}
	pty := &conPTY{hpc: hpc, in: in, out: out}

	attrList, err := newPseudoConsoleAttributeList(hpc)
	if err != nil {
		_ = pty.Close()
		return nil, fmt.Errorf("%w: %v", errPTYUnsupported, err)
	}
	defer func() {
		_, _, _ = procDeleteProcThreadAttributeList.Call(uintptr(unsafe.Pointer(&attrList[0])))
		runtime.KeepAlive(attrList)
	}()

	appName, err := windows.UTF16PtrFromString(cmd.Path)
	if err != nil {
		_ = pty.Close()
		return nil, err
	}
	cmdLine, err := windows.UTF16PtrFromString(composeCommandLine(cmd.Args))
	if err != nil {
		_ = pty.Close()
		return nil, err
	}
	var cwd *uint16
	if dir != "" {
		if cwd, err = windows.UTF16PtrFromString(dir); err != nil {
			_ = pty.Close()
			return nil, err
		}
	}

	si := startupInfoEx{attributeList: &attrList[0]}
	si.Cb = uint32(unsafe.Sizeof(si))
	// Null std handles force the child onto the pseudo console instead of inheriting the agent's redirected stdio.
	si.Flags = windows.STARTF_USESTDHANDLES

	var pi windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED)
	if err := windows.CreateProcess(appName, cmdLine, nil, nil, false, flags, createEnvBlock(env), cwd, &si.StartupInfo, &pi); err != nil {
		_ = pty.Close()
		return nil, err
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)

	guard, _ := assignProcessHandleToJob(pi.Process)

	proc, err := os.FindProcess(int(pi.ProcessId))
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		guard.release()
		_ = pty.Close()
		return nil, err
	}
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		guard.release()
		_ = proc.Release()
		_ = pty.Close()
		return nil, err
	}

	return &ptyProcess{
		pty:     pty,
		process: proc,
		guard:   guard,
		wait:    proc.Wait,
	}, nil
}
