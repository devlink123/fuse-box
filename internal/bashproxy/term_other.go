//go:build !linux

package bashproxy

import (
	"errors"
	"os"
)

var errNoTerminal = errors.New("terminal control unsupported on this platform")

func isTerminal(_ *os.File) bool { return false }

func getWinsize(_ *os.File) (uint16, uint16, error) { return 0, 0, errNoTerminal }

func makeRaw(_ *os.File) (func(), error) { return nil, errNoTerminal }

func watchResize(_ *os.File, _ func(rows, cols uint16)) func() { return func() {} }
