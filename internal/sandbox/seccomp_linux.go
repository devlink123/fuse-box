//go:build linux && (amd64 || arm64)

package sandbox

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	prSetNoNewPrivs   = 38
	seccompSetModeFlt = 1
	sysSeccompAMD64   = 317
	sysSeccompARM64   = 277

	bpfLD  = 0x00
	bpfW   = 0x00
	bpfABS = 0x20
	bpfJMP = 0x05
	bpfJEQ = 0x10
	bpfK   = 0x00
	bpfRET = 0x06

	seccompRetAllow = 0x7fff0000
	seccompRetErrno = 0x00050000
	seccompRetKill  = 0x80000000

	auditArchX86_64  = 0xc000003e
	auditArchAArch64 = 0xc00000b7

	afVsock = 40
)

func bpfStmt(code uint16, k uint32) syscall.SockFilter {
	return syscall.SockFilter{Code: code, K: k}
}

func bpfJump(code uint16, k uint32, jt, jf uint8) syscall.SockFilter {
	return syscall.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

// InstallSandboxSeccomp locks down privilege escalation and blocks dangerous container-escape syscalls
// including mount/umount2, the new mount API (fsopen/fsmount/move_mount/open_tree/...), pivot_root,
// ptrace, kexec, io_uring_*, and socket(AF_VSOCK, ...).
func InstallSandboxSeccomp() error {
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %v", errno)
	}

	var (
		expectedArch uint32
		sysSeccomp   uintptr
		sysSocket    uint32
		deniedNums   []uint32
	)

	switch runtime.GOARCH {
	case "amd64":
		expectedArch = auditArchX86_64
		sysSeccomp = sysSeccompAMD64
		sysSocket = 41
		deniedNums = []uint32{
			101, // ptrace
			155, // pivot_root
			165, // mount
			166, // umount2
			167, // swapon
			168, // swapoff
			169, // reboot
			175, // init_module
			176, // delete_module
			313, // finit_module
			246, // kexec_load
			320, // kexec_file_load
			425, // io_uring_setup
			426, // io_uring_enter
			427, // io_uring_register
			// New Linux mount API (util-linux mount(8) on 5.2+ uses these instead of mount(2)).
			428, // open_tree
			429, // move_mount
			430, // fsopen
			431, // fsconfig
			432, // fsmount
			433, // fspick
			442, // mount_setattr
			467, // open_tree_attr
		}
	case "arm64":
		expectedArch = auditArchAArch64
		sysSeccomp = sysSeccompARM64
		sysSocket = 198
		deniedNums = []uint32{
			117, // ptrace
			41,  // pivot_root
			40,  // mount
			39,  // umount2
			224, // swapon
			225, // swapoff
			142, // reboot
			105, // init_module
			106, // delete_module
			273, // finit_module
			104, // kexec_load
			294, // kexec_file_load
			425, // io_uring_setup
			426, // io_uring_enter
			427, // io_uring_register
			// New Linux mount API (numbers are architecture-generic in this range).
			428, // open_tree
			429, // move_mount
			430, // fsopen
			431, // fsconfig
			432, // fsmount
			433, // fspick
			442, // mount_setattr
			467, // open_tree_attr
		}
	default:
		return nil
	}

	// seccomp_data offsets: nr = 0, arch = 4, args[0] = 16 (low 32 bits on little-endian).
	var insns []syscall.SockFilter
	// 1. Validate syscall architecture to block x32 / ia32 ABI bypasses.
	insns = append(insns,
		bpfStmt(bpfLD|bpfW|bpfABS, 4),
		bpfJump(bpfJMP|bpfJEQ|bpfK, expectedArch, 1, 0),
		bpfStmt(bpfRET|bpfK, seccompRetKill),
	)

	// 2. Load syscall number.
	insns = append(insns, bpfStmt(bpfLD|bpfW|bpfABS, 0))

	// 3. Deny each dangerous syscall with EPERM (1).
	for _, nr := range deniedNums {
		insns = append(insns,
			bpfJump(bpfJMP|bpfJEQ|bpfK, nr, 0, 1),
			bpfStmt(bpfRET|bpfK, seccompRetErrno|uint32(syscall.EPERM)),
		)
	}

	// 4. Refuse socket(AF_VSOCK, ...) with EAFNOSUPPORT so sandboxed processes cannot reach hypervisor vsock channels.
	insns = append(insns,
		bpfJump(bpfJMP|bpfJEQ|bpfK, sysSocket, 0, 3),
		bpfStmt(bpfLD|bpfW|bpfABS, 16),
		bpfJump(bpfJMP|bpfJEQ|bpfK, afVsock, 0, 1),
		bpfStmt(bpfRET|bpfK, seccompRetErrno|uint32(syscall.EAFNOSUPPORT)),
	)

	// 5. Allow everything else.
	insns = append(insns, bpfStmt(bpfRET|bpfK, seccompRetAllow))

	prog := syscall.SockFprog{
		Len:    uint16(len(insns)),
		Filter: &insns[0],
	}
	if _, _, errno := syscall.Syscall(sysSeccomp, seccompSetModeFlt, 0, uintptr(unsafe.Pointer(&prog))); errno != 0 {
		return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER): %v", errno)
	}
	return nil
}
