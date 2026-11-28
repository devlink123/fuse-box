//go:build linux

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// vsockConn wraps a raw Linux AF_VSOCK stream file descriptor as a net.Conn
// with explicit CloseWrite/CloseRead half-close support via shutdown(2).
type vsockConn struct {
	f      *os.File
	local  VsockAddr
	remote VsockAddr
}

func (c *vsockConn) Read(p []byte) (int, error)         { return c.f.Read(p) }
func (c *vsockConn) Write(p []byte) (int, error)        { return c.f.Write(p) }
func (c *vsockConn) Close() error                       { return c.f.Close() }
func (c *vsockConn) LocalAddr() net.Addr                { return c.local }
func (c *vsockConn) RemoteAddr() net.Addr               { return c.remote }
func (c *vsockConn) SetDeadline(t time.Time) error      { return c.f.SetDeadline(t) }
func (c *vsockConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c *vsockConn) SetWriteDeadline(t time.Time) error { return c.f.SetWriteDeadline(t) }

// CloseWrite half-closes the write direction of the AF_VSOCK stream so peer EOF
// framing works cleanly without closing the read side.
func (c *vsockConn) CloseWrite() error {
	return c.shutdown(unix.SHUT_WR)
}

// CloseRead half-closes the read direction of the AF_VSOCK stream.
func (c *vsockConn) CloseRead() error {
	return c.shutdown(unix.SHUT_RD)
}

func (c *vsockConn) shutdown(how int) error {
	rc, err := c.f.SyscallConn()
	if err != nil {
		return err
	}
	var shutErr error
	if err := rc.Control(func(fd uintptr) {
		shutErr = unix.Shutdown(int(fd), how)
	}); err != nil {
		return err
	}
	if errors.Is(shutErr, unix.ENOTCONN) {
		return nil
	}
	return shutErr
}

// DialVsock opens a Linux AF_VSOCK stream connection to the given CID and port
// (for example, VsockHostCID=2, port=5001 from inside a Firecracker microVM).
func DialVsock(cid, port uint32) (net.Conn, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socket(AF_VSOCK): %w", err)
	}

	sa := &unix.SockaddrVM{
		CID:  cid,
		Port: port,
	}
	for {
		err = unix.Connect(fd, sa)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("connect vsock(%d:%d): %w", cid, port, err)
		}
		break
	}

	// Enable non-blocking mode so os.NewFile integrates with Go's netpoller
	// for deadlines and concurrent read/write/close without pinning OS threads.
	_ = unix.SetNonblock(fd, true)

	var localAddr VsockAddr
	if lsa, gErr := unix.Getsockname(fd); gErr == nil {
		if vm, ok := lsa.(*unix.SockaddrVM); ok {
			localAddr = VsockAddr{CID: vm.CID, Port: vm.Port}
		}
	}

	f := os.NewFile(uintptr(fd), fmt.Sprintf("vsock-%d:%d", cid, port))
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wrap vsock fd %d: nil file", fd)
	}
	return &vsockConn{
		f:      f,
		local:  localAddr,
		remote: VsockAddr{CID: cid, Port: port},
	}, nil
}

// RunFirecrackerGuestAgent listens on AF_VSOCK port 5000 inside the Firecracker microVM
// and executes guest commands requested by the host over Firecracker's vsock bridge.
func RunFirecrackerGuestAgent() error {
	return RunFirecrackerGuestExecServer(context.Background(), DefaultVsockExecPort)
}

// RunFirecrackerGuestExecServer listens on AF_VSOCK on the specified port inside the
// Firecracker microVM until ctx is canceled or a fatal accept error occurs.
func RunFirecrackerGuestExecServer(ctx context.Context, port uint32) error {
	if port == 0 {
		port = DefaultVsockExecPort
	}
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket(AF_VSOCK): %w", err)
	}

	var closeOnce sync.Once
	closeFD := func() {
		closeOnce.Do(func() {
			_ = unix.Shutdown(fd, unix.SHUT_RDWR)
			_ = unix.Close(fd)
		})
	}
	defer closeFD()

	sa := &unix.SockaddrVM{
		CID:  unix.VMADDR_CID_ANY,
		Port: port,
	}
	if err := unix.Bind(fd, sa); err != nil {
		return fmt.Errorf("bind vsock :%d: %w", port, err)
	}
	if err := unix.Listen(fd, 64); err != nil {
		return fmt.Errorf("listen vsock :%d: %w", port, err)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			closeFD()
		case <-done:
		}
	}()

	for {
		nfd, _, err := unix.Accept4(fd, unix.SOCK_CLOEXEC)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		connFile := os.NewFile(uintptr(nfd), "vsock-exec-conn")
		go handleFirecrackerGuestExec(connFile)
	}
}
