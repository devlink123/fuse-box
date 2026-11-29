package pathmap

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/devlink123/fuse-box/internal/protocol"
)

var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"CONIN$": {}, "CONOUT$": {}, "CLOCK$": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

var defaultExecExtensions = map[string]struct{}{
	".sh": {}, ".bash": {}, ".zsh": {}, ".py": {}, ".pl": {},
	".exe": {}, ".bat": {}, ".cmd": {}, ".ps1": {}, ".com": {},
}

type Config struct {
	WorkspacePrefix  string   // Guest mount prefix, default "/workspace"
	HostRoot         string   // Canonical host directory, e.g. D:\Projects\Scope or /srv/repo
	WindowsSemantics bool     // Enforce NTFS reserved names, illegal chars, case-collision rules
	CaseSensitive    bool     // Host filesystem case sensitivity
	MaxPathChars     int      // Maximum translated path length (default 4096; Windows long-path enabled)
	ReadOnly         bool     // Mount whole root read-only
	ExecExtensions   []string // File extensions synthesized as executable
	ExcludedDirs     []string // Optional excluded top/nested directories
}

// Mapper performs bidirectional guest <-> host path translation and semantic validation.
type Mapper struct {
	workspacePrefix  string
	hostRoot         string
	hostRootEval     string
	windowsSemantics bool
	caseSensitive    bool
	maxPathChars     int
	readOnly         bool
	execExts         map[string]struct{}
	excluded         map[string]struct{}
}

func NewMapper(cfg Config) (*Mapper, error) {
	if cfg.HostRoot == "" {
		return nil, fmt.Errorf("host root is required")
	}
	absRoot, err := filepath.Abs(cfg.HostRoot)
	if err != nil {
		return nil, fmt.Errorf("abs host root: %w", err)
	}
	evalRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		if os.IsNotExist(err) {
			evalRoot = absRoot
		} else {
			return nil, fmt.Errorf("eval symlinks host root: %w", err)
		}
	}

	wsPrefix := strings.TrimSpace(cfg.WorkspacePrefix)
	if wsPrefix == "" {
		wsPrefix = "/workspace"
	}
	wsPrefix = path.Clean("/" + strings.TrimPrefix(wsPrefix, "/"))

	maxChars := cfg.MaxPathChars
	if maxChars <= 0 {
		maxChars = 4096
	}

	exts := make(map[string]struct{}, len(defaultExecExtensions)+len(cfg.ExecExtensions))
	for k := range defaultExecExtensions {
		exts[k] = struct{}{}
	}
	for _, ext := range cfg.ExecExtensions {
		if ext == "" {
			continue
		}
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		exts[strings.ToLower(ext)] = struct{}{}
	}

	excl := make(map[string]struct{}, len(cfg.ExcludedDirs))
	for _, d := range cfg.ExcludedDirs {
		d = strings.Trim(d, "/\\ ")
		if d != "" {
			excl[d] = struct{}{}
		}
	}

	return &Mapper{
		workspacePrefix:  wsPrefix,
		hostRoot:         absRoot,
		hostRootEval:     evalRoot,
		windowsSemantics: cfg.WindowsSemantics,
		caseSensitive:    cfg.CaseSensitive,
		maxPathChars:     maxChars,
		readOnly:         cfg.ReadOnly,
		execExts:         exts,
		excluded:         excl,
	}, nil
}

func DefaultHostConfig(hostRoot string) Config {
	isWin := runtime.GOOS == "windows"
	isDarwin := runtime.GOOS == "darwin"
	return Config{
		WorkspacePrefix:  "/workspace",
		HostRoot:         hostRoot,
		WindowsSemantics: isWin,
		CaseSensitive:    !isWin && !isDarwin,
		MaxPathChars:     4096,
	}
}

func (m *Mapper) WorkspacePrefix() string { return m.workspacePrefix }
func (m *Mapper) HostRoot() string        { return m.hostRoot }
func (m *Mapper) WindowsSemantics() bool  { return m.windowsSemantics }
func (m *Mapper) CaseSensitive() bool     { return m.caseSensitive }
func (m *Mapper) IsReadOnly() bool        { return m.readOnly }

// NormalizeVirtual validates and canonicalizes a workspace-relative or /workspace-prefixed guest path to "/..." form.
func (m *Mapper) NormalizeVirtual(guestPath string) (string, error) {
	if guestPath == "" {
		return "/", nil
	}
	if strings.ContainsRune(guestPath, 0) {
		return "", protocol.NewErrnoError(protocol.ErrnoINVAL, "null byte in path")
	}
	// Reject raw backslashes in guest virtual paths so callers cannot smuggle Windows separators.
	if strings.Contains(guestPath, `\`) {
		return "", protocol.NewErrnoError(protocol.ErrnoINVAL, "backslash not allowed in guest virtual path")
	}

	raw := guestPath
	if raw == m.workspacePrefix {
		raw = "/"
	} else if strings.HasPrefix(raw, m.workspacePrefix+"/") {
		raw = strings.TrimPrefix(raw, m.workspacePrefix)
	}

	// Reject explicit ".." segments before cleaning so escapes are never silently folded.
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", protocol.NewErrnoError(protocol.ErrnoACCES, "parent directory traversal '..' is forbidden")
		}
	}

	cleaned := path.Clean("/" + strings.TrimPrefix(raw, "/"))
	if cleaned == "/" {
		return "/", nil
	}

	segments := strings.Split(strings.TrimPrefix(cleaned, "/"), "/")
	for _, seg := range segments {
		if _, isExcl := m.excluded[seg]; isExcl {
			return "", protocol.NewErrnoError(protocol.ErrnoNOENT, fmt.Sprintf("directory %q is excluded", seg))
		}
		if m.windowsSemantics {
			if err := ValidateWindowsComponent(seg); err != nil {
				return "", err
			}
		}
	}

	return cleaned, nil
}

// GuestToVirtual strips WorkspacePrefix ("/workspace/foo" -> "/foo") and rejects paths outside WorkspacePrefix.
func (m *Mapper) GuestToVirtual(guestAbsPath string) (string, bool, error) {
	if strings.ContainsRune(guestAbsPath, 0) {
		return "", false, protocol.NewErrnoError(protocol.ErrnoINVAL, "null byte in path")
	}
	for _, seg := range strings.Split(guestAbsPath, "/") {
		if seg == ".." {
			return "", false, protocol.NewErrnoError(protocol.ErrnoACCES, "path traversal '..' forbidden")
		}
	}
	cleaned := path.Clean(guestAbsPath)
	if cleaned == m.workspacePrefix {
		return "/", true, nil
	}
	if strings.HasPrefix(cleaned, m.workspacePrefix+"/") {
		rel := strings.TrimPrefix(cleaned, m.workspacePrefix)
		v, err := m.NormalizeVirtual(rel)
		return v, true, err
	}
	return cleaned, false, nil
}

// VirtualToGuest converts "/src/a.go" -> "/workspace/src/a.go".
func (m *Mapper) VirtualToGuest(vpath string) string {
	if vpath == "" || vpath == "/" {
		return m.workspacePrefix
	}
	return path.Join(m.workspacePrefix, strings.TrimPrefix(vpath, "/"))
}

// ValidateWindowsComponent enforces NTFS reserved device names and illegal filename characters.
func ValidateWindowsComponent(name string) error {
	if name == "" || name == "." || name == ".." {
		return protocol.NewErrnoError(protocol.ErrnoINVAL, "invalid filename component")
	}
	if len(name) > 255 {
		return protocol.NewErrnoError(protocol.ErrnoNAMETOOLONG, "filename component exceeds 255 characters")
	}
	last := name[len(name)-1]
	if last == ' ' || last == '.' {
		return protocol.NewErrnoError(protocol.ErrnoINVAL, fmt.Sprintf("Windows forbids trailing space or dot in %q", name))
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 {
			return protocol.NewErrnoError(protocol.ErrnoINVAL, fmt.Sprintf("control character in %q", name))
		}
		switch c {
		case '<', '>', ':', '"', '/', '\\', '|', '?', '*':
			return protocol.NewErrnoError(protocol.ErrnoINVAL, fmt.Sprintf("Windows illegal character %q in %q", c, name))
		}
	}

	// Windows treats "CON", "NUL.txt", "COM1.tar.gz" as reserved device names.
	stem := name
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	stem = strings.TrimRight(stem, " ")
	if _, reserved := windowsReservedNames[strings.ToUpper(stem)]; reserved {
		return protocol.NewErrnoError(protocol.ErrnoINVAL, fmt.Sprintf("Windows reserved device name %q", name))
	}
	return nil
}

// ToHost translates a virtual path ("/sub/file.txt") to a confined host OS path and checks symlink escapes.
func (m *Mapper) ToHost(vpath string) (string, string, error) {
	norm, err := m.NormalizeVirtual(vpath)
	if err != nil {
		return "", "", err
	}
	var hostPath string
	if norm == "/" {
		hostPath = m.hostRoot
	} else {
		relOS := filepath.FromSlash(strings.TrimPrefix(norm, "/"))
		hostPath = filepath.Join(m.hostRoot, relOS)
	}

	if len(hostPath) > m.maxPathChars {
		return "", "", protocol.NewErrnoError(protocol.ErrnoNAMETOOLONG, "translated host path exceeds max length")
	}

	if !m.isWithinRoot(hostPath, m.hostRoot) {
		return "", "", protocol.NewErrnoError(protocol.ErrnoACCES, "path escapes workspace root")
	}

	if err := m.verifyNoSymlinkEscape(hostPath); err != nil {
		return "", "", err
	}

	return norm, WithWindowsLongPath(hostPath), nil
}

// ToHostNoFollowFinal resolves parent symlinks for confinement while leaving the leaf symlink unfollowed (for lstat/unlink/readlink).
func (m *Mapper) ToHostNoFollowFinal(vpath string) (string, string, error) {
	norm, err := m.NormalizeVirtual(vpath)
	if err != nil {
		return "", "", err
	}
	if norm == "/" {
		return "/", WithWindowsLongPath(m.hostRoot), nil
	}
	relOS := filepath.FromSlash(strings.TrimPrefix(norm, "/"))
	hostPath := filepath.Join(m.hostRoot, relOS)
	if len(hostPath) > m.maxPathChars {
		return "", "", protocol.NewErrnoError(protocol.ErrnoNAMETOOLONG, "translated host path exceeds max length")
	}
	parent := filepath.Dir(hostPath)
	if err := m.verifyNoSymlinkEscape(parent); err != nil {
		return "", "", err
	}
	return norm, WithWindowsLongPath(hostPath), nil
}

// FromHost converts a host path inside HostRoot back to a virtual path ("/sub/file.txt").
func (m *Mapper) FromHost(hostPath string) (string, bool) {
	cleanHost := StripWindowsLongPath(filepath.Clean(hostPath))
	for _, root := range []string{m.hostRoot, m.hostRootEval} {
		if root == "" {
			continue
		}
		if m.equalPath(cleanHost, root) {
			return "/", true
		}
		prefix := root + string(filepath.Separator)
		if m.hasPathPrefix(cleanHost, prefix) {
			rel := cleanHost[len(prefix):]
			return "/" + filepath.ToSlash(rel), true
		}
	}
	return "", false
}

// InoKey computes a stable inode identity key, folding case when the host is case-insensitive.
func (m *Mapper) InoKey(normVirtualPath string) string {
	if !m.caseSensitive || m.windowsSemantics {
		return strings.ToLower(normVirtualPath)
	}
	return normVirtualPath
}

// CheckCaseCollision detects case-variant collisions inside parentHostDir when WindowsSemantics is enabled.
// Returns matchedRealName if an exact or case-folded entry exists, or an EEXIST error on ambiguous/conflicting casing.
func (m *Mapper) CheckCaseCollision(parentHostDir, leafName string, forCreate bool) (string, error) {
	if !m.windowsSemantics {
		return leafName, nil
	}
	entries, err := os.ReadDir(parentHostDir)
	if err != nil {
		if os.IsNotExist(err) {
			return leafName, nil
		}
		return "", protocol.ClassifyOSError(err)
	}

	var matches []string
	for _, ent := range entries {
		if strings.EqualFold(ent.Name(), leafName) {
			matches = append(matches, ent.Name())
		}
	}

	// Multiple case-colliding files already exist on disk (e.g. WSL / git checkout on case-sensitive dir).
	if len(matches) > 1 {
		return "", protocol.NewErrnoError(
			protocol.ErrnoEXIST,
			fmt.Sprintf("case-sensitivity collision in directory for %q (%v)", leafName, matches),
		)
	}
	if len(matches) == 1 {
		existing := matches[0]
		if existing != leafName {
			if forCreate {
				return "", protocol.NewErrnoError(
					protocol.ErrnoEXIST,
					fmt.Sprintf("cannot create %q: case-colliding file %q already exists", leafName, existing),
				)
			}
			// Lookup of wrong-case variant: return ENOENT rather than silently merging A.cs and a.cs,
			// allowing VFS case-only rename(a.cs -> A.cs) to proceed while keeping Create(A.cs) blocked with EEXIST.
			return "", protocol.NewErrnoError(
				protocol.ErrnoNOENT,
				fmt.Sprintf("case mismatch on lookup: requested %q but on-disk file is %q", leafName, existing),
			)
		}
		return existing, nil
	}
	return leafName, nil
}

// SynthesizeMode produces deterministic POSIX mode bits from host FileInfo and configured executable extensions.
func (m *Mapper) SynthesizeMode(name string, info os.FileInfo) (mode uint32, readOnly bool) {
	fm := info.Mode()
	hostRO := (fm.Perm() & 0200) == 0
	if m.readOnly {
		hostRO = true
	}

	const (
		sIFDIR = 0040000
		sIFLNK = 0120000
		sIFREG = 0100000
	)

	if fm&os.ModeSymlink != 0 {
		return sIFLNK | 0777, false
	}
	if info.IsDir() {
		if hostRO {
			return sIFDIR | 0555, true
		}
		return sIFDIR | 0755, false
	}

	if runtime.GOOS != "windows" && !m.windowsSemantics {
		// On POSIX hosts with native permissions, preserve real execute/read bits
		// instead of synthesizing +x on .py/.sh source files (which dirties git diffs on edit).
		perm := uint32(fm.Perm())
		if perm == 0 {
			perm = 0644
		}
		if hostRO {
			perm &^= 0222
		}
		return sIFREG | perm, hostRO
	}

	perm := uint32(0644)
	if hostRO {
		perm = 0444
	}
	ext := strings.ToLower(filepath.Ext(name))
	_, isExecExt := m.execExts[ext]
	// Honor real execute bits on POSIX hosts even when Windows path rules
	// (reserved names, case folding) are enabled. Otherwise chmod +x on a
	// Linux-hosted workspace is invisible through FUSE getattr (e.g. .venv/bin/pip).
	if runtime.GOOS != "windows" && (fm.Perm()&0111 != 0) {
		isExecExt = true
	}
	if isExecExt {
		perm |= 0111
	}
	return sIFREG | perm, hostRO
}

// ValidateSymlinkTarget ensures a symlink target resolved relative to linkVirtualPath stays inside WorkspacePrefix.
func (m *Mapper) ValidateSymlinkTarget(linkVirtualPath, rawTarget string) (string, error) {
	targetSlash := filepath.ToSlash(rawTarget)
	if path.IsAbs(targetSlash) || filepath.VolumeName(rawTarget) != "" {
		// Only allow absolute targets if they explicitly start with WorkspacePrefix.
		v, inside, err := m.GuestToVirtual(targetSlash)
		if err != nil || !inside {
			return "", protocol.NewErrnoError(protocol.ErrnoACCES, "symlink points outside workspace root")
		}
		return m.VirtualToGuest(v), nil
	}

	baseDir := path.Dir(linkVirtualPath)
	combined := path.Clean(path.Join(baseDir, targetSlash))
	if !strings.HasPrefix(combined, "/") || combined == ".." || strings.HasPrefix(combined, "../") {
		return "", protocol.NewErrnoError(protocol.ErrnoACCES, "relative symlink escapes workspace root")
	}
	// Check whether walking ".. " in rawTarget escaped above "/" before path.Clean clamped at "/".
	cur := strings.TrimPrefix(baseDir, "/")
	var depth int
	if cur != "" {
		depth = len(strings.Split(cur, "/"))
	}
	for _, seg := range strings.Split(targetSlash, "/") {
		switch seg {
		case "", ".":
		case "..":
			depth--
			if depth < 0 {
				return "", protocol.NewErrnoError(protocol.ErrnoACCES, "relative symlink escapes workspace root")
			}
		default:
			depth++
		}
	}
	return targetSlash, nil
}

func (m *Mapper) verifyNoSymlinkEscape(hostPath string) error {
	// Walk upward to the deepest existing ancestor and resolve symlinks.
	cur := StripWindowsLongPath(hostPath)
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			if !m.isWithinRoot(resolved, m.hostRootEval) && !m.isWithinRoot(resolved, m.hostRoot) {
				return protocol.NewErrnoError(protocol.ErrnoACCES, "symlink escapes host workspace root")
			}
			return nil
		}
		if !os.IsNotExist(err) {
			return protocol.ClassifyOSError(err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

func (m *Mapper) isWithinRoot(candidate, root string) bool {
	c := StripWindowsLongPath(filepath.Clean(candidate))
	r := StripWindowsLongPath(filepath.Clean(root))
	if m.equalPath(c, r) {
		return true
	}
	return m.hasPathPrefix(c, r+string(filepath.Separator))
}

func (m *Mapper) equalPath(a, b string) bool {
	if !m.caseSensitive {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func (m *Mapper) hasPathPrefix(s, prefix string) bool {
	if !m.caseSensitive {
		if len(s) < len(prefix) {
			return false
		}
		return strings.EqualFold(s[:len(prefix)], prefix)
	}
	return strings.HasPrefix(s, prefix)
}

// WithWindowsLongPath adds the \\?\ extended-length prefix on Windows for paths >= 240 chars.
func WithWindowsLongPath(p string) string {
	if runtime.GOOS != "windows" || len(p) < 240 || strings.HasPrefix(p, `\\?\`) {
		return p
	}
	if strings.HasPrefix(p, `\\`) {
		return `\\?\UNC\` + strings.TrimPrefix(p, `\\`)
	}
	return `\\?\` + p
}

func StripWindowsLongPath(p string) string {
	if strings.HasPrefix(p, `\\?\UNC\`) {
		return `\\` + strings.TrimPrefix(p, `\\?\UNC\`)
	}
	return strings.TrimPrefix(p, `\\?\`)
}

type hostRootVariant struct {
	prefix       string
	backslashSep bool
	escapedSep   bool
}

func isWindowsDriveOrUNC(p string) bool {
	if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return strings.HasPrefix(p, `\\`)
}

func isHostRootBoundaryChar(ch byte) bool {
	switch ch {
	case '/', '\\', ' ', '\t', '\n', '\r', '"', '\'', ';', ',', '=', '|', '&', '(', ')', '[', ']', '{', '}', '<', '>', '`', ':':
		return true
	default:
		return false
	}
}

func isShellPathStopChar(ch byte) bool {
	switch ch {
	case ' ', '\t', '\n', '\r', '"', '\'', ';', '|', '&', '(', ')', '<', '>', '`':
		return true
	default:
		return false
	}
}

// ReplaceHostRootWithWorkspace rewrites literal occurrences of hostRoot inside a command string,
// path, or error message to workspacePrefix (default "/workspace"), handling POSIX paths,
// Windows drive/UNC/extended-length (\\?\) paths, forward/backslash/escaped separators, and case folding.
func ReplaceHostRootWithWorkspace(text, hostRoot, workspacePrefix string, caseInsensitive bool) string {
	if text == "" || strings.TrimSpace(hostRoot) == "" {
		return text
	}
	ws := strings.TrimSpace(workspacePrefix)
	if ws == "" {
		ws = "/workspace"
	}
	ws = path.Clean("/" + strings.TrimPrefix(ws, "/"))

	cleanRoot := StripWindowsLongPath(strings.TrimSpace(hostRoot))
	isWinRoot := isWindowsDriveOrUNC(cleanRoot)
	if isWinRoot {
		caseInsensitive = true
		cleanRoot = strings.TrimRight(cleanRoot, `/\`)
		// Do not rewrite bare drive root like "C:".
		if len(cleanRoot) <= 2 {
			return text
		}
	} else {
		cleanRoot = strings.TrimRight(filepath.ToSlash(cleanRoot), "/")
		if cleanRoot == "" {
			return text
		}
	}

	if (!caseInsensitive && cleanRoot == ws) || (caseInsensitive && strings.EqualFold(cleanRoot, ws)) {
		return text
	}

	var variants []hostRootVariant
	if isWinRoot {
		slashRoot := strings.ReplaceAll(cleanRoot, `\`, `/`)
		backRoot := strings.ReplaceAll(cleanRoot, `/`, `\`)
		escBackRoot := strings.ReplaceAll(backRoot, `\`, `\\`)

		if strings.HasPrefix(backRoot, `\\`) {
			uncTail := strings.TrimPrefix(backRoot, `\\`)
			escUNCTail := strings.ReplaceAll(uncTail, `\`, `\\`)
			variants = append(variants,
				hostRootVariant{prefix: `\\\\?\\UNC\\` + escUNCTail, backslashSep: true, escapedSep: true},
				hostRootVariant{prefix: `\\?\UNC\` + uncTail, backslashSep: true},
			)
		} else {
			variants = append(variants,
				hostRootVariant{prefix: `\\\\?\\` + escBackRoot, backslashSep: true, escapedSep: true},
				hostRootVariant{prefix: `\\?\` + backRoot, backslashSep: true},
			)
		}
		variants = append(variants,
			hostRootVariant{prefix: escBackRoot, backslashSep: true, escapedSep: true},
			hostRootVariant{prefix: backRoot, backslashSep: true},
			hostRootVariant{prefix: slashRoot},
		)
		if len(slashRoot) >= 3 && slashRoot[1] == ':' && slashRoot[2] == '/' {
			msysRoot := "/" + strings.ToLower(slashRoot[:1]) + slashRoot[2:]
			variants = append(variants, hostRootVariant{prefix: msysRoot})
		}
	} else {
		variants = append(variants, hostRootVariant{prefix: cleanRoot})
	}

	var out strings.Builder
	out.Grow(len(text))
	i := 0
	for i < len(text) {
		matched := false
		for _, v := range variants {
			plen := len(v.prefix)
			if plen == 0 || i+plen > len(text) {
				continue
			}
			seg := text[i : i+plen]
			var eq bool
			if caseInsensitive {
				eq = strings.EqualFold(seg, v.prefix)
			} else {
				eq = seg == v.prefix
			}
			if !eq {
				continue
			}

			afterIdx := i + plen
			if afterIdx < len(text) && !isHostRootBoundaryChar(text[afterIdx]) {
				continue
			}

			out.WriteString(ws)
			i = afterIdx

			// If followed by path separators, normalize relative subpath separators to '/'.
			if i < len(text) && (text[i] == '/' || (v.backslashSep && text[i] == '\\')) {
				end := i
				for end < len(text) && !isShellPathStopChar(text[end]) {
					if !v.backslashSep && text[end] == ':' {
						break
					}
					end++
				}
				sub := text[i:end]
				if v.escapedSep {
					sub = strings.ReplaceAll(sub, `\\`, `/`)
				}
				if v.backslashSep {
					sub = strings.ReplaceAll(sub, `\`, `/`)
				}
				for strings.Contains(sub, "//") {
					sub = strings.ReplaceAll(sub, "//", "/")
				}
				out.WriteString(sub)
				i = end
			}
			matched = true
			break
		}
		if !matched {
			out.WriteByte(text[i])
			i++
		}
	}
	return out.String()
}

// SanitizeHostPaths rewrites any literal HostRoot (and symlink-resolved HostRoot) references
// in commands, paths, or error strings to WorkspacePrefix so audit logs never leak host paths.
func (m *Mapper) SanitizeHostPaths(raw string) string {
	if raw == "" {
		return raw
	}
	ci := !m.caseSensitive || m.windowsSemantics
	out := ReplaceHostRootWithWorkspace(raw, m.hostRoot, m.workspacePrefix, ci)
	if m.hostRootEval != "" && m.hostRootEval != m.hostRoot {
		out = ReplaceHostRootWithWorkspace(out, m.hostRootEval, m.workspacePrefix, ci)
	}
	return out
}
