//go:build !linux

package sandbox

import "fmt"

func RunFirecrackerGuestAgent() error {
	return fmt.Errorf("firecracker guest vsock agent requires a Linux guest kernel")
}
