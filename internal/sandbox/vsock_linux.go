//go:build linux

package sandbox

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// RunFirecrackerGuestAgent listens on AF_VSOCK port 5000 inside the Firecracker microVM
// and executes guest commands requested by the host over Firecracker's vsock bridge.
func RunFirecrackerGuestAgent() error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket(AF_VSOCK): %w", err)
	}
	defer unix.Close(fd)

	sa := &unix.SockaddrVM{
		CID:  unix.VMADDR_CID_ANY,
		Port: fcGuestExecPort,
	}
	if err := unix.Bind(fd, sa); err != nil {
		return fmt.Errorf("bind vsock :%d: %w", fcGuestExecPort, err)
	}
	if err := unix.Listen(fd, 64); err != nil {
		return fmt.Errorf("listen vsock :%d: %w", fcGuestExecPort, err)
	}

	for {
		nfd, _, err := unix.Accept4(fd, unix.SOCK_CLOEXEC)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return err
		}
		connFile := os.NewFile(uintptr(nfd), "vsock-exec-conn")
		go handleFirecrackerGuestExec(connFile)
	}
}
