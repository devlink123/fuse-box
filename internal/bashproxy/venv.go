package bashproxy

import (
	"path"
	"path/filepath"
	"strings"
)

// TranslateVenvActivation recognizes leading POSIX virtualenv activation chains such as:
//
//	source .venv/bin/activate && pytest -q
//	. /workspace/.venv/bin/activate && python -m unittest
//	source ".venv/bin/activate"; pip list
//
// When the referenced virtualenv resides inside workspaceMount, it returns the normalized
// guest workspace path to the virtualenv root (e.g. "/workspace/.venv"), the remaining command
// string, and ok=true. This allows proxy-bash to set VIRTUAL_ENV and run the remaining command
// directly (shell="none") on Windows hosts even when Git Bash is unavailable.
func TranslateVenvActivation(commandStr, cwd, workspaceMount string) (venvPath, restCmd string, ok bool) {
	s := strings.TrimSpace(commandStr)
	if s == "" {
		return "", "", false
	}
	if workspaceMount == "" {
		workspaceMount = "/workspace"
	}
	ws := path.Clean("/" + strings.TrimPrefix(filepath.ToSlash(workspaceMount), "/"))

	// Must begin with `source <ws>` or `. <ws>`.
	var afterKw string
	switch {
	case strings.HasPrefix(s, "source ") || strings.HasPrefix(s, "source\t"):
		afterKw = strings.TrimLeft(s[len("source"):], " \t")
	case strings.HasPrefix(s, ". ") || strings.HasPrefix(s, ".\t"):
		afterKw = strings.TrimLeft(s[1:], " \t")
	default:
		return "", "", false
	}

	// Read the script path token (supporting single or double quotes).
	scriptTok, tail, parsed := readFirstShellToken(afterKw)
	if !parsed || scriptTok == "" {
		return "", "", false
	}

	// Must be followed by `&&` or `;` and a non-empty command.
	tail = strings.TrimLeft(tail, " \t")
	switch {
	case strings.HasPrefix(tail, "&&"):
		tail = strings.TrimSpace(tail[2:])
	case strings.HasPrefix(tail, ";"):
		tail = strings.TrimSpace(tail[1:])
	default:
		return "", "", false
	}
	if tail == "" {
		return "", "", false
	}

	// Check that scriptTok ends with /bin/activate or /Scripts/activate.
	cleanTok := strings.ReplaceAll(scriptTok, `\`, "/")
	var venvRel string
	switch {
	case strings.HasSuffix(cleanTok, "/bin/activate"):
		venvRel = strings.TrimSuffix(cleanTok, "/bin/activate")
	case strings.HasSuffix(cleanTok, "/Scripts/activate"):
		venvRel = strings.TrimSuffix(cleanTok, "/Scripts/activate")
	case strings.HasSuffix(cleanTok, "/scripts/activate"):
		venvRel = strings.TrimSuffix(cleanTok, "/scripts/activate")
	default:
		return "", "", false
	}
	if venvRel == "" {
		return "", "", false
	}

	// Resolve venvRel against cwd and verify confinement inside workspaceMount.
	var resolved string
	if strings.HasPrefix(venvRel, "/") {
		resolved = path.Clean(venvRel)
	} else {
		base := cwd
		if base == "" {
			base = ws
		}
		resolved = path.Clean(path.Join(filepath.ToSlash(base), venvRel))
	}
	if resolved != ws && !strings.HasPrefix(resolved, ws+"/") {
		return "", "", false
	}
	return resolved, tail, true
}

func readFirstShellToken(s string) (token, rest string, ok bool) {
	if s == "" {
		return "", "", false
	}
	var b strings.Builder
	var quote byte
	i := 0
	for i < len(s) {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
				i++
				continue
			}
			if quote == '"' && ch == '\\' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
				i++
				continue
			}
			b.WriteByte(ch)
			i++
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			i++
			continue
		}
		if ch == ' ' || ch == '\t' || ch == ';' || ch == '&' || ch == '|' {
			break
		}
		if ch == '\\' && i+1 < len(s) {
			i++
			b.WriteByte(s[i])
			i++
			continue
		}
		b.WriteByte(ch)
		i++
	}
	if quote != 0 {
		return "", "", false
	}
	return b.String(), s[i:], true
}

func withEnvOverride(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			out = append(out, prefix+value)
			replaced = true
		} else {
			out = append(out, kv)
		}
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return out
}
