//go:build !linux && !darwin && !windows

package agent

func ptySupported() bool { return false }

func startPTYProcess(_, _ string, _ []string, _ string, _ []string, _, _ uint16) (*ptyProcess, error) {
	return nil, errPTYUnsupported
}
