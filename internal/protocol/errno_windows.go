//go:build windows

package protocol

import (
	"context"
	"errors"
	"os"
	"syscall"
)

const (
	winErrorFileNotFound     syscall.Errno = 2
	winErrorPathNotFound     syscall.Errno = 3
	winErrorAccessDenied     syscall.Errno = 5
	winErrorSharingViolation syscall.Errno = 32
	winErrorLockViolation    syscall.Errno = 33
	winErrorFileExists       syscall.Errno = 80
	winErrorDiskFull         syscall.Errno = 112
	winErrorInvalidName      syscall.Errno = 123
	winErrorDirNotEmpty      syscall.Errno = 145
	winErrorAlreadyExists    syscall.Errno = 183
	winErrorFilenameExcedRng syscall.Errno = 206
	winErrorDirectory        syscall.Errno = 267
)

func ClassifyOSError(err error) *RPCError {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return NewErrnoError(ErrnoCANCELED, err.Error())
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case winErrorSharingViolation, winErrorLockViolation:
			// Preserve mandatory Windows file lock semantics rather than generic EIO.
			return NewErrnoError(ErrnoBUSY, err.Error())
		case winErrorFileNotFound, winErrorPathNotFound:
			return NewErrnoError(ErrnoNOENT, err.Error())
		case winErrorFileExists, winErrorAlreadyExists:
			return NewErrnoError(ErrnoEXIST, err.Error())
		case winErrorAccessDenied:
			return NewErrnoError(ErrnoACCES, err.Error())
		case winErrorDiskFull:
			return NewErrnoError(ErrnoNOSPC, err.Error())
		case winErrorInvalidName:
			return NewErrnoError(ErrnoINVAL, err.Error())
		case winErrorFilenameExcedRng:
			return NewErrnoError(ErrnoNAMETOOLONG, err.Error())
		case winErrorDirNotEmpty:
			return NewErrnoError(ErrnoNOTEMPTY, err.Error())
		case winErrorDirectory:
			return NewErrnoError(ErrnoNOTDIR, err.Error())
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return NewErrnoError(ErrnoNOENT, err.Error())
	}
	if errors.Is(err, os.ErrExist) {
		return NewErrnoError(ErrnoEXIST, err.Error())
	}
	if errors.Is(err, os.ErrPermission) {
		return NewErrnoError(ErrnoACCES, err.Error())
	}
	return NewErrnoError(ErrnoIO, err.Error())
}
