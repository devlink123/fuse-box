package sandbox

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// DefaultGuestAgentRoot is the read-only executable mount root inside the sandbox
// for host-installed coding agent binaries and runtimes (never under noexec /tmp).
const DefaultGuestAgentRoot = "/opt/fusebox/agents"

// HostAgentBind requests binding a specific host-installed agent path into the sandbox.
type HostAgentBind struct {
	Name     string
	HostPath string
}

// ResolvedHostAgent describes a validated read-only host agent bind and the
// session-private symlink(s) to expose inside /home/sandbox/.local/bin.
type ResolvedHostAgent struct {
	Name       string
	Bind       BindMount
	HostExec   string            // Resolved executable path on host
	GuestExec  string            // Resolved executable path inside the sandbox
	BinLinks   map[string]string // link name in /home/sandbox/.local/bin -> guest target path
	ExtraBinds []BindMount       // e.g. companion Node runtime bind
	Warnings   []string
}

// HostAgentResolveOptions controls discovery and permission validation of host-installed agents.
type HostAgentResolveOptions struct {
	AutoDiscover bool
	HostHome     string
	PathEnv      string
	Explicit     []HostAgentBind
	Existing     []BindMount
	OCIUser      string
	OCIUserns    string
	DriverName   string
}

type knownHostAgent struct {
	name      string
	aliases   []string
	shareDirs []string // relative to hostHome, e.g. ".local/share/claude"
}

var defaultKnownHostAgents = []knownHostAgent{
	{name: "claude", shareDirs: []string{filepath.Join(".local", "share", "claude")}},
	{name: "cursor-agent", aliases: []string{"agent"}, shareDirs: []string{filepath.Join(".local", "share", "cursor-agent")}},
	{name: "codex", shareDirs: []string{".bun"}},
	{name: "agy", shareDirs: nil},
}

// ValidateUserExtraBinds ensures caller-supplied ExtraBinds do not accidentally mount
// the host's entire $HOME or share host ~/.claude read-write into /home/sandbox.
func ValidateUserExtraBinds(binds []BindMount, hostHome string) error {
	cleanHome := cleanAbsPath(hostHome)
	hostClaude := ""
	if cleanHome != "" {
		hostClaude = filepath.Join(cleanHome, ".claude")
	}
	for _, b := range binds {
		if strings.TrimSpace(b.Host) == "" || strings.TrimSpace(b.Guest) == "" {
			continue
		}
		cleanHost := cleanAbsPath(b.Host)
		cleanGuest := cleanGuestSlash(b.Guest)
		if cleanHome != "" && samePath(cleanHost, cleanHome) {
			return fmt.Errorf("refusing to bind-mount host $HOME (%s) into sandbox; mount narrow version directories or use --claude-dir instead", b.Host)
		}
		if hostClaude != "" && samePath(cleanHost, hostClaude) && (cleanGuest == "/home/sandbox/.claude" || strings.HasPrefix(cleanGuest, "/home/sandbox/.claude/")) {
			return fmt.Errorf("refusing to live-bind host ~/.claude (%s) into %s; use --claude-dir for isolated per-session copy", b.Host, b.Guest)
		}
		if cleanGuest == "/home/sandbox" && cleanHome != "" && samePath(cleanHost, cleanHome) {
			return fmt.Errorf("refusing to bind host $HOME onto /home/sandbox")
		}
	}
	return nil
}

// ResolveHostAgentBinds discovers and validates host-installed coding agent binaries/version
// directories so they can be bind-mounted read-only into /opt/fusebox/agents/<name> while
// keeping /home/sandbox and /home/sandbox/.claude strictly isolated per session.
func ResolveHostAgentBinds(opts HostAgentResolveOptions) (binds []BindMount, binLinks map[string]string, guestPathDirs []string, warnings []string, err error) {
	binLinks = make(map[string]string)
	hostHome := opts.HostHome
	if hostHome == "" {
		hostHome, _ = os.UserHomeDir()
	}
	cleanHome := cleanAbsPath(hostHome)
	pathEnv := opts.PathEnv
	if pathEnv == "" {
		pathEnv = os.Getenv("PATH")
	}

	usedGuest := make(map[string]bool)
	for _, b := range opts.Existing {
		usedGuest[cleanGuestSlash(b.Guest)] = true
	}

	targetUID, targetGID, checkOther := effectiveContainerIdentity(opts.DriverName, opts.OCIUser, opts.OCIUserns)
	needNodeRuntime := false

	addResolved := func(name, hostCandidate string, aliases []string, explicit bool) error {
		cleanName := sanitizeAgentName(name)
		if cleanName == "" {
			if explicit {
				return fmt.Errorf("invalid agent bind name %q", name)
			}
			return nil
		}
		resolved, rErr := resolveOneHostAgent(cleanName, hostCandidate, cleanHome, targetUID, targetGID, checkOther)
		if rErr != nil {
			if explicit {
				return fmt.Errorf("agent %q (%s): %w", cleanName, hostCandidate, rErr)
			}
			warnings = append(warnings, fmt.Sprintf("skipping auto-mounted host agent %q (%s): %v", cleanName, hostCandidate, rErr))
			return nil
		}
		if resolved == nil {
			if explicit {
				return fmt.Errorf("agent %q path not found: %s", cleanName, hostCandidate)
			}
			return nil
		}
		warnings = append(warnings, resolved.Warnings...)
		guestMount := cleanGuestSlash(resolved.Bind.Guest)
		if !usedGuest[guestMount] {
			binds = append(binds, resolved.Bind)
			usedGuest[guestMount] = true
		}
		if resolved.GuestExec != "" {
			binLinks[cleanName] = resolved.GuestExec
			for _, alias := range aliases {
				if _, exists := binLinks[alias]; !exists {
					binLinks[alias] = resolved.GuestExec
				}
			}
			if resolved.HostExec != "" && executableNeedsNode(resolved.HostExec) {
				needNodeRuntime = true
			}
		}
		return nil
	}

	explicitNames := make(map[string]bool)
	for _, exp := range opts.Explicit {
		n := sanitizeAgentName(exp.Name)
		if n != "" {
			explicitNames[n] = true
		}
		if err := addResolved(exp.Name, exp.HostPath, nil, true); err != nil {
			return nil, nil, nil, warnings, err
		}
	}

	if opts.AutoDiscover {
		for _, known := range defaultKnownHostAgents {
			if explicitNames[known.name] {
				continue
			}
			cand := discoverHostAgentExecutable(known, cleanHome, pathEnv)
			if cand == "" {
				continue
			}
			if err := addResolved(known.name, cand, known.aliases, false); err != nil {
				return nil, nil, nil, warnings, err
			}
		}
	}

	// If any mounted agent is a Node.js script and host `node` lives outside /usr/bin (e.g. nvm or /usr/local/lib/nodejs),
	// bind-mount the Node runtime read-only under /opt/fusebox/agents/node so #!/usr/bin/env node works in the container.
	if needNodeRuntime {
		nodeBind, nodeBinDir, nodeWarn := discoverCompanionNodeRuntime(cleanHome, pathEnv, targetUID, targetGID, checkOther)
		if nodeWarn != "" {
			warnings = append(warnings, nodeWarn)
		}
		if nodeBind != nil {
			g := cleanGuestSlash(nodeBind.Guest)
			if !usedGuest[g] {
				binds = append(binds, *nodeBind)
				usedGuest[g] = true
			}
			if nodeBinDir != "" {
				guestPathDirs = append(guestPathDirs, nodeBinDir)
			}
		}
	}

	sort.Strings(guestPathDirs)
	return binds, binLinks, guestPathDirs, warnings, nil
}

// StageHostAgentLinks creates session-private symlinks inside <homeDir>/.local/bin
// pointing to the read-only executables mounted under /opt/fusebox/agents/...
// Existing entries (e.g. caller-staged wrappers) are never overwritten.
func StageHostAgentLinks(homeDir string, binLinks map[string]string, existingBinds []BindMount) error {
	if len(binLinks) == 0 || homeDir == "" {
		return nil
	}
	boundLocalBins := make(map[string]bool)
	for _, b := range existingBinds {
		g := cleanGuestSlash(b.Guest)
		if strings.HasPrefix(g, "/home/sandbox/.local/bin/") {
			boundLocalBins[strings.TrimPrefix(g, "/home/sandbox/.local/bin/")] = true
		}
	}
	localBinDir := filepath.Join(homeDir, ".local", "bin")
	if err := os.MkdirAll(localBinDir, 0755); err != nil {
		return err
	}
	names := make([]string, 0, len(binLinks))
	for name := range binLinks {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if boundLocalBins[name] {
			continue
		}
		dst := filepath.Join(localBinDir, name)
		if _, err := os.Lstat(dst); err == nil {
			continue
		}
		if err := os.Symlink(binLinks[name], dst); err != nil {
			return fmt.Errorf("symlink agent %s -> %s: %w", name, binLinks[name], err)
		}
	}
	return nil
}

func resolveOneHostAgent(name, hostCandidate, cleanHome string, targetUID, targetGID int, checkOther bool) (*ResolvedHostAgent, error) {
	if strings.TrimSpace(hostCandidate) == "" {
		return nil, nil
	}
	absCand := cleanAbsPath(hostCandidate)
	if _, err := os.Stat(absCand); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	realPath, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		realPath = absCand
	}
	realPath = cleanAbsPath(realPath)
	realInfo, err := os.Stat(realPath)
	if err != nil {
		return nil, err
	}

	var mountHost, guestMount, hostExec, guestExec string
	if realInfo.IsDir() {
		if isForbiddenAgentBindRoot(realPath, cleanHome) {
			return nil, fmt.Errorf("refusing to bind broad directory %q (never bind host $HOME or system roots)", realPath)
		}
		mountHost = realPath
		guestMount = DefaultGuestAgentRoot + "/" + name
		if exe := findExecutableInsideDir(realPath, name); exe != "" {
			hostExec = exe
			rel, rErr := filepath.Rel(realPath, exe)
			if rErr == nil && !strings.HasPrefix(rel, "..") {
				guestExec = guestMount + "/" + filepath.ToSlash(rel)
			}
		}
	} else {
		hostExec = realPath
		mountHost = chooseNarrowBindRoot(name, realPath, cleanHome)
		if isForbiddenAgentBindRoot(mountHost, cleanHome) {
			// Fall back to binding the single executable file directly so we never expose $HOME or ~/.local/bin.
			mountHost = realPath
		}
		if samePath(mountHost, realPath) {
			guestMount = DefaultGuestAgentRoot + "/" + name + "/" + filepath.Base(realPath)
			guestExec = guestMount
		} else {
			guestMount = DefaultGuestAgentRoot + "/" + name
			rel, rErr := filepath.Rel(mountHost, realPath)
			if rErr != nil || strings.HasPrefix(rel, "..") {
				mountHost = realPath
				guestMount = DefaultGuestAgentRoot + "/" + name + "/" + filepath.Base(realPath)
				guestExec = guestMount
			} else {
				guestExec = guestMount + "/" + filepath.ToSlash(rel)
			}
		}
	}

	if err := checkHostPathExecutableFS(mountHost); err != nil {
		return nil, err
	}
	if err := checkHostAgentPermissions(mountHost, hostExec, targetUID, targetGID, checkOther); err != nil {
		return nil, err
	}
	if strings.HasPrefix(cleanGuestSlash(guestMount), "/tmp") {
		return nil, fmt.Errorf("agent mount %q cannot live under noexec /tmp", guestMount)
	}

	return &ResolvedHostAgent{
		Name: name,
		Bind: BindMount{
			Host:     mountHost,
			Guest:    guestMount,
			ReadOnly: true,
		},
		HostExec:  hostExec,
		GuestExec: guestExec,
	}, nil
}

// chooseNarrowBindRoot selects the narrowest self-contained version/package root for an
// agent executable (e.g. ~/.local/share/claude, ~/.local/share/cursor-agent, ~/.bun,
// ~/.nvm/versions/node/<ver>, or a package prefix containing node_modules), never $HOME.
func chooseNarrowBindRoot(name, realExecPath, cleanHome string) string {
	slashPath := filepath.ToSlash(realExecPath)

	// 1. Known per-agent version roots: ~/.local/share/<name> (e.g. claude, cursor-agent)
	if cleanHome != "" {
		shareRoot := filepath.Join(cleanHome, ".local", "share", name)
		if isSubpath(realExecPath, shareRoot) {
			return shareRoot
		}
		bunRoot := filepath.Join(cleanHome, ".bun")
		if isSubpath(realExecPath, bunRoot) {
			return bunRoot
		}
	}

	// 2. NVM version root: .../.nvm/versions/node/<ver>/...
	if idx := strings.Index(slashPath, "/.nvm/versions/node/"); idx >= 0 {
		rest := slashPath[idx+len("/.nvm/versions/node/"):]
		if ver, _, ok := strings.Cut(rest, "/"); ok && ver != "" {
			return filepath.FromSlash(slashPath[:idx+len("/.nvm/versions/node/")] + ver)
		}
	}

	// 3. Package prefix with node_modules (e.g. /opt/claude-pkg/node_modules/@anthropic-ai/claude-code/...)
	if idx := strings.Index(slashPath, "/node_modules/"); idx > 0 {
		prefix := filepath.FromSlash(slashPath[:idx])
		if !isForbiddenAgentBindRoot(prefix, cleanHome) {
			return prefix
		}
	}

	// 4. Versioned directory layout: .../versions/<ver>/<exe> or .../versions/<ver>
	dir := filepath.Dir(realExecPath)
	if filepath.Base(dir) == "versions" {
		parent := filepath.Dir(dir)
		if !isForbiddenAgentBindRoot(parent, cleanHome) {
			return parent
		}
	}
	if filepath.Base(filepath.Dir(dir)) == "versions" {
		grandparent := filepath.Dir(filepath.Dir(dir))
		if !isForbiddenAgentBindRoot(grandparent, cleanHome) {
			return grandparent
		}
	}

	// 5. Standalone binary (e.g. ~/.local/bin/agy or /usr/local/bin/claude): bind the single file read-only.
	return realExecPath
}

func isForbiddenAgentBindRoot(p, cleanHome string) bool {
	c := cleanAbsPath(p)
	if c == "" {
		return true
	}
	slash := filepath.ToSlash(c)
	switch slash {
	case "/", "/home", "/root", "/etc", "/var", "/usr", "/usr/local", "/usr/bin", "/bin", "/tmp", "/opt":
		return true
	}
	if cleanHome != "" {
		if samePath(c, cleanHome) {
			return true
		}
		for _, broad := range []string{
			filepath.Join(cleanHome, ".local"),
			filepath.Join(cleanHome, ".local", "bin"),
			filepath.Join(cleanHome, ".local", "share"),
			filepath.Join(cleanHome, ".claude"),
			filepath.Join(cleanHome, ".config"),
		} {
			if samePath(c, broad) {
				return true
			}
		}
	}
	return false
}

func discoverHostAgentExecutable(known knownHostAgent, cleanHome, pathEnv string) string {
	// 1. Check ~/.local/bin/<name> first (standard Claude/Cursor/Codex/Agy install location).
	if cleanHome != "" {
		cand := filepath.Join(cleanHome, ".local", "bin", known.name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
		if known.name == "codex" {
			bunCand := filepath.Join(cleanHome, ".bun", "bin", "codex")
			if st, err := os.Stat(bunCand); err == nil && !st.IsDir() {
				return bunCand
			}
		}
	}

	// 2. Check PATH (excluding Windows mount paths on WSL like /mnt/c/...).
	if found := lookupInPathEnv(known.name, pathEnv); found != "" {
		if !strings.HasPrefix(filepath.ToSlash(found), "/mnt/") {
			return found
		}
	}

	// 3. Check ~/.local/share/<name>/versions/<latest> if symlink in ~/.local/bin is missing.
	if cleanHome != "" {
		for _, relDir := range known.shareDirs {
			base := filepath.Join(cleanHome, relDir)
			if exe := findExecutableInsideDir(base, known.name); exe != "" {
				return exe
			}
		}
	}
	return ""
}

func findExecutableInsideDir(root, name string) string {
	// Common direct candidates: <root>/bin/<name>, <root>/node_modules/.bin/<name>, <root>/<name>
	for _, cand := range []string{
		filepath.Join(root, "bin", name),
		filepath.Join(root, "node_modules", ".bin", name),
		filepath.Join(root, name),
	} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	// Versioned layout: <root>/versions/<ver> (file) or <root>/versions/<ver>/<name> (file inside dir).
	versionsDir := filepath.Join(root, "versions")
	entries, err := os.ReadDir(versionsDir)
	if err != nil || len(entries) == 0 {
		return ""
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for i := len(names) - 1; i >= 0; i-- {
		verPath := filepath.Join(versionsDir, names[i])
		st, sErr := os.Stat(verPath)
		if sErr != nil {
			continue
		}
		if !st.IsDir() {
			return verPath
		}
		inner := filepath.Join(verPath, name)
		if ist, iErr := os.Stat(inner); iErr == nil && !ist.IsDir() {
			return inner
		}
	}
	return ""
}

func executableNeedsNode(path string) bool {
	realPath, err := filepath.EvalSymlinks(path)
	if err == nil {
		path = realPath
	}
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".cjs") {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var buf [128]byte
	n, _ := f.Read(buf[:])
	head := string(buf[:n])
	if !strings.HasPrefix(head, "#!") {
		return false
	}
	line, _, _ := strings.Cut(head, "\n")
	return strings.Contains(line, "node")
}

func discoverCompanionNodeRuntime(cleanHome, pathEnv string, targetUID, targetGID int, checkOther bool) (*BindMount, string, string) {
	nodePath := lookupInPathEnv("node", pathEnv)
	if nodePath != "" && strings.HasPrefix(filepath.ToSlash(nodePath), "/mnt/") {
		nodePath = ""
	}
	if nodePath == "" && cleanHome != "" {
		// Check latest nvm node installation (~/.nvm/versions/node/*/bin/node).
		nvmBase := filepath.Join(cleanHome, ".nvm", "versions", "node")
		if entries, err := os.ReadDir(nvmBase); err == nil && len(entries) > 0 {
			vers := make([]string, 0, len(entries))
			for _, e := range entries {
				if e.IsDir() {
					vers = append(vers, e.Name())
				}
			}
			sort.Strings(vers)
			for i := len(vers) - 1; i >= 0; i-- {
				cand := filepath.Join(nvmBase, vers[i], "bin", "node")
				if st, sErr := os.Stat(cand); sErr == nil && !st.IsDir() {
					nodePath = cand
					break
				}
			}
		}
	}
	if nodePath == "" {
		return nil, "", ""
	}
	realNode, err := filepath.EvalSymlinks(nodePath)
	if err != nil {
		realNode = nodePath
	}
	realNode = cleanAbsPath(realNode)
	// /usr/bin/node is already inside the container's read-only /usr bind (namespace) or base image.
	if strings.HasPrefix(filepath.ToSlash(realNode), "/usr/bin/") {
		return nil, "", ""
	}
	root := filepath.Dir(filepath.Dir(realNode)) // .../bin/node -> ...
	if isForbiddenAgentBindRoot(root, cleanHome) {
		root = realNode
	}
	if err := checkHostPathExecutableFS(root); err != nil {
		return nil, "", fmt.Sprintf("skipping companion node runtime (%s): %v", root, err)
	}
	if err := checkHostAgentPermissions(root, realNode, targetUID, targetGID, checkOther); err != nil {
		return nil, "", fmt.Sprintf("skipping companion node runtime (%s): %v", root, err)
	}
	if samePath(root, realNode) {
		return &BindMount{
			Host:     realNode,
			Guest:    DefaultGuestAgentRoot + "/node/bin/node",
			ReadOnly: true,
		}, DefaultGuestAgentRoot + "/node/bin", ""
	}
	return &BindMount{
		Host:     root,
		Guest:    DefaultGuestAgentRoot + "/node",
		ReadOnly: true,
	}, DefaultGuestAgentRoot + "/node/bin", ""
}

func lookupInPathEnv(binName, pathEnv string) string {
	if pathEnv == "" {
		p, err := exec.LookPath(binName)
		if err != nil {
			return ""
		}
		return p
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, binName)
		st, err := os.Stat(cand)
		if err == nil && !st.IsDir() {
			if runtime.GOOS == "windows" || st.Mode().Perm()&0111 != 0 {
				return cand
			}
		}
	}
	return ""
}

func effectiveContainerIdentity(driverName, ociUser, ociUserns string) (uid, gid int, checkOther bool) {
	uid = os.Getuid()
	gid = os.Getgid()
	if strings.TrimSpace(ociUser) != "" {
		uStr, gStr, hasG := strings.Cut(strings.TrimSpace(ociUser), ":")
		if parsedU, err := strconv.Atoi(uStr); err == nil {
			uid = parsedU
		}
		if hasG {
			if parsedG, err := strconv.Atoi(gStr); err == nil {
				gid = parsedG
			}
		}
	}
	// Under OCI private userns, container UIDs are remapped onto subordinate host UIDs,
	// so host bind-mounted files are accessed via world ("other") permission bits.
	if ociUserns == "private" {
		checkOther = true
	}
	return uid, gid, checkOther
}

func sanitizeAgentName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "." || s == ".." {
		return ""
	}
	var b bytes.Buffer
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			return ""
		}
	}
	return b.String()
}

func cleanAbsPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(p)
}

func cleanGuestSlash(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = filepath.ToSlash(filepath.Clean(filepath.FromSlash(p)))
	if p != "/" {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func isSubpath(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
