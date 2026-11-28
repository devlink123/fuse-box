//go:build !linux

package sandbox

import (
	"context"
	"fmt"
	"net"
)

// DialVsock is only supported on Linux kernels with AF_VSOCK.
func DialVsock(cid, port uint32) (net.Conn, error) {
	return nil, fmt.Errorf("AF_VSOCK dial (%d:%d) requires a Linux kernel", cid, port)
}

func RunFirecrackerGuestAgent() error {
	return fmt.Errorf("firecracker guest vsock agent requires a Linux guest kernel")
}

func RunFirecrackerGuestExecServer(_ context.Context, _ uint32) error {
	return fmt.Errorf("firecracker guest vsock agent requires a Linux guest kernel")
}
