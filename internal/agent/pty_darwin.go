//go:build darwin

package agent

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

// <sys/ttycom.h>
const (
	darwinTIOCPTYGRANT = 0x20007454
	darwinTIOCPTYUNLK  = 0x20007452
	darwinTIOCPTYGNAME = 0x40807453
)

func darwinIoctl(fd int, req uintptr, arg uintptr) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, arg); errno != 0 {
		return errno
	}
	return nil
}

// openPTY allocates a pseudo-terminal pair via /dev/ptmx using the grantpt/unlockpt/ptsname ioctls, without cgo.
func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var name string
	err = withFd(master, func(fd int) error {
		if err := darwinIoctl(fd, darwinTIOCPTYGRANT, 0); err != nil {
			return err
		}
		if err := darwinIoctl(fd, darwinTIOCPTYUNLK, 0); err != nil {
			return err
		}
		buf := make([]byte, 128)
		if err := darwinIoctl(fd, darwinTIOCPTYGNAME, uintptr(unsafe.Pointer(&buf[0]))); err != nil {
			return err
		}
		if i := bytes.IndexByte(buf, 0); i >= 0 {
			buf = buf[:i]
		}
		name = string(buf)
		return nil
	})
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	slave, err = os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}
