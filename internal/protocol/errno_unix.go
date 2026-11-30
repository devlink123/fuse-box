//go:build !windows

package protocol

import (
	"context"
	"errors"
	"os"
	"syscall"
)

func ClassifyOSError(err error) *RPCError {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return NewErrnoError(ErrnoCANCELED, err.Error())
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

	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.ENOENT:
			return NewErrnoError(ErrnoNOENT, err.Error())
		case syscall.EEXIST:
			return NewErrnoError(ErrnoEXIST, err.Error())
		case syscall.EACCES:
			return NewErrnoError(ErrnoACCES, err.Error())
		case syscall.EPERM:
			return NewErrnoError(ErrnoPERM, err.Error())
		case syscall.EBUSY, syscall.ETXTBSY:
			return NewErrnoError(ErrnoBUSY, err.Error())
		case syscall.EAGAIN:
			return NewErrnoError(ErrnoAGAIN, err.Error())
		case syscall.EINVAL:
			return NewErrnoError(ErrnoINVAL, err.Error())
		case syscall.ENAMETOOLONG:
			return NewErrnoError(ErrnoNAMETOOLONG, err.Error())
		case syscall.EISDIR:
			return NewErrnoError(ErrnoISDIR, err.Error())
		case syscall.ENOTDIR:
			return NewErrnoError(ErrnoNOTDIR, err.Error())
		case syscall.ENOTEMPTY:
			return NewErrnoError(ErrnoNOTEMPTY, err.Error())
		case syscall.EFBIG:
			return NewErrnoError(ErrnoFBIG, err.Error())
		case syscall.ESTALE:
			return NewErrnoError(ErrnoSTALE, err.Error())
		case syscall.ENOTCONN:
			return NewErrnoError(ErrnoNOTCONN, err.Error())
		case syscall.ENOSPC:
			return NewErrnoError(ErrnoNOSPC, err.Error())
		case syscall.ECANCELED:
			return NewErrnoError(ErrnoCANCELED, err.Error())
		case syscall.EXDEV:
			return NewErrnoError(ErrnoEXDEV, err.Error())
		}
		if errno == syscall.ENOTSUP || errno == syscall.EOPNOTSUPP {
			return NewErrnoError(ErrnoNOTSUP, err.Error())
		}
	}
	return NewErrnoError(ErrnoIO, err.Error())
}

func ToSyscallErrno(err error) syscall.Errno {
	if err == nil {
		return 0
	}
	rpcErr := AsRPCError(err)
	switch rpcErr.Errno {
	case ErrnoNOENT:
		return syscall.ENOENT
	case ErrnoEXIST:
		return syscall.EEXIST
	case ErrnoACCES:
		return syscall.EACCES
	case ErrnoPERM:
		return syscall.EPERM
	case ErrnoBUSY:
		return syscall.EBUSY
	case ErrnoAGAIN:
		return syscall.EAGAIN
	case ErrnoINVAL:
		return syscall.EINVAL
	case ErrnoNAMETOOLONG:
		return syscall.ENAMETOOLONG
	case ErrnoISDIR:
		return syscall.EISDIR
	case ErrnoNOTDIR:
		return syscall.ENOTDIR
	case ErrnoNOTEMPTY:
		return syscall.ENOTEMPTY
	case ErrnoFBIG:
		return syscall.EFBIG
	case ErrnoSTALE:
		return syscall.ESTALE
	case ErrnoNOTCONN:
		return syscall.ENOTCONN
	case ErrnoNOSPC:
		return syscall.ENOSPC
	case ErrnoCANCELED:
		// Linux FUSE expects EINTR for interrupted requests (FUSE_INTERRUPT, e.g. Go SIGURG preemption)
		// so SA_RESTART / ignoringEINTR retries transparently instead of surfacing ECANCELED.
		return syscall.EINTR
	case ErrnoNOTSUP:
		return syscall.EOPNOTSUPP
	case ErrnoEXDEV:
		return syscall.EXDEV
	default:
		return syscall.EIO
	}
}
