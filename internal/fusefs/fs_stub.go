//go:build !linux

package fusefs

import (
	"fmt"
	"log"
)

type MountHandle struct {
	MountPoint string
}

func (m *MountHandle) Unmount() error { return nil }

type MountOptions struct {
	AllowOther bool
	Debug      bool
	UID        uint32
	GID        uint32
	Logger     *log.Logger
}

func MountFUSE(_ string, _ *Controller, _ MountOptions) (*MountHandle, error) {
	return nil, fmt.Errorf("kernel FUSE mount requires Linux guest/sandbox host")
}
