//go:build linux || darwin

package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type unixPTY struct {
	master *os.File
}

func (p *unixPTY) Read(b []byte) (int, error) {
	n, err := p.master.Read(b)
	// Once every slave fd is closed the master reports EIO instead of EOF.
	if err != nil && errors.Is(err, syscall.EIO) {
		err = io.EOF
	}
	return n, err
}

func (p *unixPTY) Write(b []byte) (int, error) { return p.master.Write(b) }

func (p *unixPTY) Resize(rows, cols uint16) error { return setWinsize(p.master, rows, cols) }

func (p *unixPTY) Close() error { return p.master.Close() }

// withFd runs fn on the raw descriptor without f.Fd(), which would switch the file to blocking mode
// and stop Close from unblocking a concurrent Read.
func withFd(f *os.File, fn func(fd int) error) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := rc.Control(func(fd uintptr) { opErr = fn(int(fd)) }); err != nil {
		return err
	}
	return opErr
}

func setWinsize(f *os.File, rows, cols uint16) error {
	return withFd(f, func(fd int) error {
		return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
	})
}

func ptySupported() bool {
	_, err := os.Stat("/dev/ptmx")
	return err == nil
}

func startPTYProcess(shellPref, command string, argv []string, dir string, env []string, rows, cols uint16) (*ptyProcess, error) {
	master, slave, err := openPTY()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errPTYUnsupported, err)
	}
	if err := setWinsize(master, rows, cols); err != nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, fmt.Errorf("%w: TIOCSWINSZ: %v", errPTYUnsupported, err)
	}

	cmd := buildUnixCommand(shellPref, command, argv)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	// Stdin is the slave, so child fd 0 becomes the controlling terminal of the new session.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, err
	}
	_ = slave.Close()

	return &ptyProcess{
		pty:     &unixPTY{master: master},
		process: cmd.Process,
		wait: func() (*os.ProcessState, error) {
			err := cmd.Wait()
			return cmd.ProcessState, err
		},
	}, nil
}
