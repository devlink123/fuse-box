package agent

import (
	"errors"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

// ptySession is the host side of a pseudo-terminal: reads yield merged stdout/stderr, writes are keystrokes.
type ptySession interface {
	io.ReadWriteCloser
	Resize(rows, cols uint16) error
}

type ptyProcess struct {
	pty     ptySession
	process *os.Process
	wait    func() (*os.ProcessState, error)
	guard   *procGuard
}

// errPTYUnsupported means the host cannot allocate a terminal; exec.start then falls back to pipes.
var errPTYUnsupported = errors.New("pty unsupported on this host")

const (
	defaultPTYRows = 24
	defaultPTYCols = 80
	defaultPTYTerm = "xterm-256color"

	// ptyDrainGrace bounds how long output is drained after the root process exits while a descendant
	// still holds the terminal open (or ConPTY, which never reports EOF until the console is closed).
	ptyDrainGrace = 500 * time.Millisecond
)

func normalizePTYSize(rows, cols uint16) (uint16, uint16) {
	if rows == 0 {
		rows = defaultPTYRows
	}
	if cols == 0 {
		cols = defaultPTYCols
	}
	return rows, cols
}

func sanitizeTerm(term string) string {
	if len(term) == 0 || len(term) > 64 {
		return ""
	}
	for i := 0; i < len(term); i++ {
		c := term[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '+') {
			return ""
		}
	}
	return term
}

// withTermEnv sets TERM from the PTY options, or the default when neither the options nor the caller's env provide one.
func withTermEnv(env []string, term string) []string {
	term = sanitizeTerm(term)
	out := make([]string, 0, len(env)+1)
	hasTerm := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "TERM=") {
			if term != "" {
				continue
			}
			hasTerm = true
		}
		out = append(out, kv)
	}
	switch {
	case term != "":
		out = append(out, "TERM="+term)
	case !hasTerm:
		out = append(out, "TERM="+defaultPTYTerm)
	}
	return out
}

// splitIncompleteUTF8 holds back a trailing, not-yet-complete multi-byte sequence so it can be joined
// with the next read instead of being replaced by '?'.
func splitIncompleteUTF8(b []byte) (complete, rest []byte) {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		c := b[i]
		if c < 0x80 {
			break
		}
		if c < 0xC0 {
			continue
		}
		need := 0
		switch {
		case c >= 0xF0:
			need = 4
		case c >= 0xE0:
			need = 3
		default:
			need = 2
		}
		if len(b)-i < need {
			return b[:i], b[i:]
		}
		break
	}
	return b, nil
}

// sanitizeUTF8 replaces only invalid bytes with '?'; ESC and other C0 controls are valid UTF-8 and pass through.
func sanitizeUTF8(b []byte) []byte {
	if utf8.Valid(b) {
		return append([]byte(nil), b...)
	}
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size <= 1 {
			out = append(out, '?')
			b = b[1:]
			continue
		}
		out = append(out, b[:size]...)
		b = b[size:]
	}
	return out
}
