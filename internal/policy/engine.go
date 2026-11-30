package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/protocol"
	"gopkg.in/yaml.v3"
)

type AccessLevel string

const (
	AccessRW   AccessLevel = "rw"
	AccessRO   AccessLevel = "ro"
	AccessDeny AccessLevel = "deny"
)

type PathRule struct {
	Prefix string      `yaml:"prefix" json:"prefix"`
	Access AccessLevel `yaml:"access" json:"access"`
}

type CommandTemplate struct {
	Name            string   `yaml:"name" json:"name"`
	Executable      string   `yaml:"executable" json:"executable"`
	AllowedSubcmds  []string `yaml:"allowed_subcommands,omitempty" json:"allowed_subcommands,omitempty"`
	DeniedFlags     []string `yaml:"denied_flags,omitempty" json:"denied_flags,omitempty"`
	AllowShellMeta  bool     `yaml:"allow_shell_meta,omitempty" json:"allow_shell_meta,omitempty"`
	RewriteTo       string   `yaml:"rewrite_to,omitempty" json:"rewrite_to,omitempty"`
	RequireApproval bool     `yaml:"require_approval,omitempty" json:"require_approval,omitempty"`
}

type PluginHooks struct {
	OnRead        string `yaml:"on_read,omitempty" json:"on_read,omitempty"`
	OnWrite       string `yaml:"on_write,omitempty" json:"on_write,omitempty"`
	OnExec        string `yaml:"on_exec,omitempty" json:"on_exec,omitempty"`
	TimeoutMillis int    `yaml:"timeout_ms,omitempty" json:"timeout_ms,omitempty"`
}

type Config struct {
	// StrictTemplates requires every executed command to match AllowedTemplates.
	// When false, workspace commands are allowed unless blocked by DeniedFlags/RequireApproval.
	// Optional HostRoot / WorkspacePrefix used to normalize literal host-root paths out of
	// Path, Cwd, and RawCommand before policy evaluation, hooks, and audit logging.
	HostRoot               string            `yaml:"host_root,omitempty" json:"host_root,omitempty"`
	WorkspacePrefix        string            `yaml:"workspace_prefix,omitempty" json:"workspace_prefix,omitempty"`
	CaseInsensitivePaths   bool              `yaml:"case_insensitive_paths,omitempty" json:"case_insensitive_paths,omitempty"`
	StrictTemplates        bool              `yaml:"strict_templates" json:"strict_templates"`
	BlockInlineEval        *bool             `yaml:"block_inline_eval,omitempty" json:"block_inline_eval,omitempty"`
	RequireDeleteAppr      bool              `yaml:"require_delete_approval" json:"require_delete_approval"`
	AllowAllEnvVars        bool              `yaml:"allow_all_env_vars,omitempty" json:"allow_all_env_vars,omitempty"`
	PathRules              []PathRule        `yaml:"path_rules" json:"path_rules"`
	HostPathRules          []PathRule        `yaml:"host_path_rules,omitempty" json:"host_path_rules,omitempty"`
	AllowedTemplates       []CommandTemplate `yaml:"allowed_templates" json:"allowed_templates"`
	AllowedEnvVars         []string          `yaml:"allowed_env_vars" json:"allowed_env_vars"`
	AllowedPorts           []int             `yaml:"allowed_ports" json:"allowed_ports"`
	AllowAllLocalPorts     bool              `yaml:"allow_all_local_ports" json:"allow_all_local_ports"`
	LargeFileGuardBytes    int64             `yaml:"large_file_guard_bytes,omitempty" json:"large_file_guard_bytes,omitempty"`
	LargeFileGuardExtBytes map[string]int64  `yaml:"large_file_guard_ext_bytes,omitempty" json:"large_file_guard_ext_bytes,omitempty"`
	// AllowLANSources defaults to true when nil (LAN / RFC1918 / link-local /
	// ULA / 100.64.0.0/10 overlay peers are accepted). Set false to require
	// allowed_sources for every non-loopback client.
	AllowLANSources *bool                    `yaml:"allow_lan_sources,omitempty" json:"allow_lan_sources,omitempty"`
	AllowedSources  []string                 `yaml:"allowed_sources,omitempty" json:"allowed_sources,omitempty"`
	ExecVenue       protocol.ExecVenueConfig `yaml:"exec_venue,omitempty" json:"exec_venue,omitempty"`
	Hooks           PluginHooks              `yaml:"hooks" json:"hooks"`
}

// ApprovalFunc optionally prompts a human operator or approval channel for irreversible operations (e.g. Flash erase/program).
type ApprovalFunc func(ctx context.Context, sessionID, kind, detail string) (bool, error)

type Engine struct {
	cfg          Config
	allowedEnv   map[string]struct{}
	ports        map[int]struct{}
	extraSources []*net.IPNet
	approver     ApprovalFunc
}

func DefaultConfig() Config {
	return Config{
		StrictTemplates: false,
		PathRules: []PathRule{
			{Prefix: "/", Access: AccessRW},
		},
		AllowedTemplates: []CommandTemplate{
			{Name: "git", Executable: "git", DeniedFlags: []string{"--upload-pack"}},
			{Name: "rg", Executable: "rg"},
			{Name: "find", Executable: "find"},
			{Name: "dotnet", Executable: "dotnet"},
			{Name: "go", Executable: "go"},
			{Name: "cargo", Executable: "cargo"},
			{Name: "rustc", Executable: "rustc"},
			{Name: "npm", Executable: "npm"},
			{Name: "pnpm", Executable: "pnpm"},
			{Name: "yarn", Executable: "yarn"},
			{Name: "bun", Executable: "bun"},
			{Name: "pip", Executable: "pip"},
			{Name: "pip3", Executable: "pip3"},
			{Name: "node", Executable: "node", DeniedFlags: []string{"-e", "--eval", "-p", "--print"}},
			{Name: "python", Executable: "python", DeniedFlags: []string{"-c"}},
			{Name: "python3", Executable: "python3", DeniedFlags: []string{"-c"}},
			{Name: "pytest", Executable: "pytest"},
			{Name: "vivado", Executable: "vivado"},
			{Name: "xsdb", Executable: "xsdb"},
			// Irreversible hardware programming operations require explicit approval.
			{Name: "openocd-flash", Executable: "openocd", RequireApproval: true},
			{Name: "dfu-util", Executable: "dfu-util", RequireApproval: true},
			{Name: "esptool", Executable: "esptool.py", RequireApproval: true},
			{Name: "esptool-bin", Executable: "esptool", RequireApproval: true},
		},
		AllowedEnvVars: []string{
			"CI", "TERM", "COLORTERM", "NO_COLOR", "RUST_LOG", "RUST_BACKTRACE",
			"GOOS", "GOARCH", "NODE_ENV", "DOTNET_CLI_TELEMETRY_OPTOUT",
			"PYTHONDONTWRITEBYTECODE", "TZ", "LANG", "LC_ALL",
			// Validated workspace target-path variables (rewritten/confined by host agent before FilterEnv).
			"VIRTUAL_ENV", "PYTHONPATH", "PYTHONUSERBASE", "PIP_TARGET", "PIP_CACHE_DIR",
			"NPM_CONFIG_PREFIX", "BUN_INSTALL", "CARGO_HOME", "GOPATH",
		},
		AllowAllLocalPorts:     false,
		AllowLANSources:        boolPtr(true),
		LargeFileGuardBytes:    protocol.DefaultLargeFileGuardBytes,
		LargeFileGuardExtBytes: protocol.DefaultLargeFileGuardExtBytes(),
		Hooks: PluginHooks{
			TimeoutMillis: 3000,
		},
	}
}

func LoadFile(filePath string) (Config, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return Config{}, err
	}
	cfg := DefaultConfig()
	defaultExt := cfg.LargeFileGuardExtBytes
	cfg.LargeFileGuardExtBytes = nil
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse policy yaml: %w", err)
	}
	mergedExt := make(map[string]int64, len(defaultExt)+len(cfg.LargeFileGuardExtBytes))
	for k, v := range defaultExt {
		mergedExt[k] = v
	}
	for k, v := range protocol.NormalizeExtGuardMap(cfg.LargeFileGuardExtBytes) {
		mergedExt[k] = v
	}
	cfg.LargeFileGuardExtBytes = mergedExt
	if _, err := parseSourceList(cfg.AllowedSources); err != nil {
		return Config{}, fmt.Errorf("policy allowed_sources: %w", err)
	}
	return cfg, nil
}

func NewEngine(cfg Config, approver ApprovalFunc) *Engine {
	envMap := make(map[string]struct{}, len(cfg.AllowedEnvVars))
	for _, k := range cfg.AllowedEnvVars {
		envMap[strings.ToUpper(strings.TrimSpace(k))] = struct{}{}
	}
	portMap := make(map[int]struct{}, len(cfg.AllowedPorts))
	for _, p := range cfg.AllowedPorts {
		portMap[p] = struct{}{}
	}
	if cfg.Hooks.TimeoutMillis <= 0 {
		cfg.Hooks.TimeoutMillis = 3000
	}
	if strings.TrimSpace(cfg.WorkspacePrefix) == "" {
		cfg.WorkspacePrefix = "/workspace"
	}
	extraSources, _ := parseSourceList(cfg.AllowedSources)
	return &Engine{
		cfg:          cfg,
		allowedEnv:   envMap,
		ports:        portMap,
		extraSources: extraSources,
		approver:     approver,
	}
}

// AllowedPorts returns a sorted copy of configured localhost forward ports.
func (e *Engine) AllowedPorts() []int {
	if e == nil || len(e.cfg.AllowedPorts) == 0 {
		return nil
	}
	out := append([]int(nil), e.cfg.AllowedPorts...)
	sort.Ints(out)
	return out
}

// AllowAllLocalPorts reports whether forwarding to any localhost TCP port is enabled.
func (e *Engine) AllowAllLocalPorts() bool {
	return e != nil && e.cfg.AllowAllLocalPorts
}

// NormalizeHostPaths rewrites literal HostRoot references (POSIX or Windows separators/casing)
// to WorkspacePrefix so policy hooks, approval prompts, and audit Command/Path/Cwd columns do not leak host paths.
func (e *Engine) NormalizeHostPaths(raw string) string {
	if raw == "" || strings.TrimSpace(e.cfg.HostRoot) == "" {
		return raw
	}
	return pathmap.ReplaceHostRootWithWorkspace(raw, e.cfg.HostRoot, e.cfg.WorkspacePrefix, e.cfg.CaseInsensitivePaths)
}

func (e *Engine) normalizeVirtualForPolicy(vpath string) string {
	norm := e.NormalizeHostPaths(vpath)
	ws := path.Clean("/" + strings.TrimPrefix(e.cfg.WorkspacePrefix, "/"))
	if norm == ws {
		return "/"
	}
	if strings.HasPrefix(norm, ws+"/") {
		return strings.TrimPrefix(norm, ws)
	}
	return norm
}

func (e *Engine) resolvePathAccess(vpath string) AccessLevel {
	cleaned := path.Clean("/" + strings.TrimPrefix(vpath, "/"))
	bestLen := -1
	bestAccess := AccessRW
	if len(e.cfg.PathRules) > 0 {
		bestAccess = AccessDeny
	}
	for _, r := range e.cfg.PathRules {
		pfx := path.Clean("/" + strings.TrimPrefix(r.Prefix, "/"))
		matched := pfx == "/" || cleaned == pfx || strings.HasPrefix(cleaned, pfx+"/")
		if matched && len(pfx) > bestLen {
			bestLen = len(pfx)
			bestAccess = r.Access
		}
	}
	return bestAccess
}

func (e *Engine) CheckRead(ctx context.Context, sessionID, vpath string) error {
	vpath = e.normalizeVirtualForPolicy(vpath)
	acc := e.resolvePathAccess(vpath)
	if acc == AccessDeny {
		return protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("read denied by policy for %s", vpath))
	}
	if e.cfg.Hooks.OnRead != "" {
		if _, err := e.runHook(ctx, e.cfg.Hooks.OnRead, hookInput{
			Hook:      "on_read",
			SessionID: sessionID,
			Path:      vpath,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) CheckWrite(ctx context.Context, sessionID, vpath string, size int64) error {
	vpath = e.normalizeVirtualForPolicy(vpath)
	acc := e.resolvePathAccess(vpath)
	if acc != AccessRW {
		return protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("write denied by policy (%s) for %s", acc, vpath))
	}
	if e.cfg.Hooks.OnWrite != "" {
		if _, err := e.runHook(ctx, e.cfg.Hooks.OnWrite, hookInput{
			Hook:      "on_write",
			SessionID: sessionID,
			Path:      vpath,
			Size:      size,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) CheckDelete(ctx context.Context, sessionID, vpath string) error {
	vpath = e.normalizeVirtualForPolicy(vpath)
	acc := e.resolvePathAccess(vpath)
	if acc != AccessRW {
		return protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("delete denied by policy (%s) for %s", acc, vpath))
	}
	if e.cfg.RequireDeleteAppr {
		// Show operators the workspace-qualified path (never a host path).
		display := path.Join("/", e.cfg.WorkspacePrefix, vpath)
		actx := WithApprovalInfo(ctx, ApprovalInfo{Command: display, Cwd: path.Join("/", e.cfg.WorkspacePrefix)})
		if err := e.requireApproval(actx, sessionID, "delete", display); err != nil {
			return err
		}
	}
	return nil
}

func executableBaseName(tok string) string {
	norm := strings.ReplaceAll(tok, `\`, `/`)
	return strings.ToLower(strings.TrimSuffix(path.Base(norm), ".exe"))
}

// Config returns a copy of the engine's configuration.
func (e *Engine) Config() Config {
	return e.cfg
}

func (e *Engine) enforceInlineEval() bool {
	if e.cfg.BlockInlineEval != nil {
		return *e.cfg.BlockInlineEval
	}
	return e.cfg.StrictTemplates
}

func (e *Engine) CheckExec(ctx context.Context, sessionID, command string, argv []string, cwd string) (string, error) {
	trimmed := e.NormalizeHostPaths(strings.TrimSpace(command))
	cwd = e.NormalizeHostPaths(cwd)
	var tokens []string
	if len(argv) > 0 {
		tokens = make([]string, len(argv))
		for i, a := range argv {
			tokens[i] = e.NormalizeHostPaths(a)
		}
	}
	if trimmed == "" && len(tokens) == 0 {
		return "", protocol.NewErrnoError(protocol.ErrnoINVAL, "empty command")
	}

	if len(tokens) == 0 {
		var parseErr error
		tokens, parseErr = splitShellWords(trimmed)
		if parseErr != nil {
			return "", protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("command parse rejected: %v", parseErr))
		}
	}
	if len(tokens) == 0 {
		return "", protocol.NewErrnoError(protocol.ErrnoINVAL, "empty command tokens")
	}

	hasMeta := containsShellMetachars(trimmed)
	cmdTokens, unwrappedMeta := stripLeadingEnvAndWrappers(tokens)
	if len(cmdTokens) == 0 {
		cmdTokens = tokens
	}
	hasMeta = hasMeta || unwrappedMeta
	exeBase := executableBaseName(cmdTokens[0])

	// Approval context carries already-normalized (host-path free) command/argv/cwd.
	approvalCtx := WithApprovalInfo(ctx, ApprovalInfo{Command: trimmed, Argv: tokens, Cwd: cwd})

	// Evaluate every command segment separated by shell operators so compound commands
	// (e.g. `echo hi && openocd -c program` or `true; pip install --user foo`) cannot bypass checks.
	segments := splitCommandSegments(cmdTokens)
	if len(segments) == 0 {
		segments = [][]string{cmdTokens}
	}
	var rewrittenFromTpl string
	for segIdx, seg := range segments {
		segStripped, segMeta := stripLeadingEnvAndWrappers(seg)
		if len(segStripped) == 0 {
			continue
		}
		hasMeta = hasMeta || segMeta
		segExe := executableBaseName(segStripped[0])
		segArgs := segStripped[1:]
		alreadyApproved := false

		if !e.cfg.ExecVenue.AllowGlobalPkgInstall {
			if err := checkPkgInstallGuard(segExe, segArgs, e.cfg.WorkspacePrefix); err != nil {
				return "", err
			}
		}

		// Built-in irreversible hardware / destructive safety detection even in non-strict mode.
		if isIrreversibleHardwareCmd(segExe, segArgs) {
			if err := e.requireApproval(approvalCtx, sessionID, "hardware_flash_or_reset", trimmed); err != nil {
				return "", err
			}
			alreadyApproved = true
		}

		matchedTpl := e.findTemplate(segExe)
		if e.cfg.StrictTemplates {
			if matchedTpl == nil {
				return "", protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("executable %q is not in policy allowlist", segExe))
			}
			if hasMeta && !matchedTpl.AllowShellMeta {
				return "", protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("shell chaining/metacharacters disallowed for template %q", matchedTpl.Name))
			}
		}

		if matchedTpl != nil {
			if err := validateAgainstTemplate(matchedTpl, segArgs, e.enforceInlineEval()); err != nil {
				return "", err
			}
			// A human who just approved this exact command as a hardware flash is not prompted twice.
			if matchedTpl.RequireApproval && !alreadyApproved {
				if err := e.requireApproval(approvalCtx, sessionID, "template:"+matchedTpl.Name, trimmed); err != nil {
					return "", err
				}
			}
			if segIdx == 0 && matchedTpl.RewriteTo != "" {
				rewrittenFromTpl = e.NormalizeHostPaths(matchedTpl.RewriteTo)
			}
		}
	}
	if rewrittenFromTpl != "" {
		trimmed = rewrittenFromTpl
	}
	_ = exeBase

	if e.cfg.Hooks.OnExec != "" {
		out, err := e.runHook(ctx, e.cfg.Hooks.OnExec, hookInput{
			Hook:      "on_exec",
			SessionID: sessionID,
			Command:   trimmed,
			Argv:      tokens,
			Cwd:       cwd,
		})
		if err != nil {
			return "", err
		}
		if out.RewriteCommand != "" {
			trimmed = e.NormalizeHostPaths(out.RewriteCommand)
		}
	}

	return trimmed, nil
}

func (e *Engine) FilterEnv(callerEnv map[string]string) map[string]string {
	out := make(map[string]string)
	for k, v := range callerEnv {
		upper := strings.ToUpper(strings.TrimSpace(k))
		if upper == "" {
			continue
		}
		// Never allow guest to override dynamic linker, path injection, or agent credential variables.
		if upper == "PATH" || upper == "NODE_OPTIONS" || upper == "PYTHONHOME" ||
			strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") ||
			strings.HasPrefix(upper, "FUSEBOX_") || strings.HasPrefix(upper, "CLAUDE_") ||
			strings.HasPrefix(upper, "ANTHROPIC_") || strings.HasPrefix(upper, "OPENAI_") ||
			strings.HasPrefix(upper, "CODEX_") || strings.HasPrefix(upper, "CURSOR_") ||
			strings.HasPrefix(upper, "GEMINI_") {
			continue
		}
		if len(e.allowedEnv) == 0 {
			if e.cfg.AllowAllEnvVars {
				out[k] = v
			}
			continue
		}
		if _, ok := e.allowedEnv[upper]; ok {
			out[k] = v
		}
	}
	return out
}

func (e *Engine) IsPortAllowed(host string, port int) bool {
	// Callers without a peer address are treated as loopback (local agent use).
	return e.IsPortAllowedFrom(host, port, net.IPv4(127, 0, 0, 1))
}

// IsSourceAllowed reports whether a tunnel client IP may connect. Loopback is
// always allowed. Private/LAN/overlay ranges are allowed unless
// allow_lan_sources is false. Additional CIDRs come from allowed_sources.
// FUSEBOX_TOKEN is still required by fusebox-agent; this is a source filter.
func (e *Engine) IsSourceAllowed(src net.IP) bool {
	if src == nil {
		return false
	}
	if src.IsLoopback() {
		return true
	}
	if lanSourcesEnabled(e.cfg.AllowLANSources) && IsPrivateLAN(src) {
		return true
	}
	for _, n := range e.extraSources {
		if n.Contains(src) {
			return true
		}
	}
	return false
}

// IsPortAllowedFrom checks a net.open target. Destinations must be loopback.
// A non-empty allowed_ports list is a whitelist for every peer. When the list
// is empty, LAN/private and extra allowed_sources peers may forward any
// localhost port; public-internet sources cannot.
func (e *Engine) IsPortAllowedFrom(host string, port int, src net.IP) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	if !isLoopbackHost(host) {
		return false
	}
	if !e.IsSourceAllowed(src) {
		return false
	}
	if e.cfg.AllowAllLocalPorts {
		return true
	}
	if len(e.ports) == 0 {
		return true
	}
	_, ok := e.ports[port]
	return ok
}

func (e *Engine) findTemplate(exeBase string) *CommandTemplate {
	for i := range e.cfg.AllowedTemplates {
		tpl := &e.cfg.AllowedTemplates[i]
		tplExe := executableBaseName(tpl.Executable)
		if tplExe == exeBase {
			return tpl
		}
	}
	return nil
}

func isEnvAssignmentToken(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
				return false
			}
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func splitCommandSegments(tokens []string) [][]string {
	var segments [][]string
	var cur []string
	for _, tok := range tokens {
		switch tok {
		case "&&", "||", ";", "|", "&":
			if len(cur) > 0 {
				segments = append(segments, cur)
				cur = nil
			}
		default:
			cur = append(cur, tok)
		}
	}
	if len(cur) > 0 {
		segments = append(segments, cur)
	}
	return segments
}

func stripLeadingEnvAndWrappers(tokens []string) ([]string, bool) {
	cur := tokens
	sawShellMeta := false
	for depth := 0; depth < 16 && len(cur) > 0; depth++ {
		if isEnvAssignmentToken(cur[0]) {
			cur = cur[1:]
			continue
		}
		base := executableBaseName(cur[0])
		switch base {
		case "env":
			cur = cur[1:]
			for len(cur) > 0 {
				t := cur[0]
				if t == "--" {
					cur = cur[1:]
					break
				}
				if t == "-u" || t == "--unset" || t == "-C" || t == "--chdir" || t == "-S" || t == "--split-string" {
					if len(cur) >= 2 {
						cur = cur[2:]
						continue
					}
					return nil, sawShellMeta
				}
				if strings.HasPrefix(t, "-") || isEnvAssignmentToken(t) {
					cur = cur[1:]
					continue
				}
				break
			}
			continue
		case "sudo":
			cur = cur[1:]
			for len(cur) > 0 {
				t := cur[0]
				if t == "--" {
					cur = cur[1:]
					break
				}
				if t == "-u" || t == "-g" || t == "-h" || t == "-p" || t == "-C" || t == "-T" || t == "-D" || t == "-R" {
					if len(cur) >= 2 {
						cur = cur[2:]
						continue
					}
					return nil, sawShellMeta
				}
				if strings.HasPrefix(t, "-") {
					cur = cur[1:]
					continue
				}
				break
			}
			continue
		case "time", "nohup", "command", "exec":
			cur = cur[1:]
			for len(cur) > 0 && strings.HasPrefix(cur[0], "-") {
				if cur[0] == "--" {
					cur = cur[1:]
					break
				}
				cur = cur[1:]
			}
			continue
		case "nice":
			cur = cur[1:]
			for len(cur) > 0 {
				if cur[0] == "--" {
					cur = cur[1:]
					break
				}
				if cur[0] == "-n" && len(cur) >= 2 {
					cur = cur[2:]
					continue
				}
				if strings.HasPrefix(cur[0], "-") {
					cur = cur[1:]
					continue
				}
				break
			}
			continue
		case "bash", "sh":
			if inner, ok := unwrapShellCommandTokens(cur[1:]); ok {
				if containsShellMetachars(inner) {
					sawShellMeta = true
				}
				if innerToks, err := splitShellWords(inner); err == nil && len(innerToks) > 0 {
					cur = innerToks
					continue
				}
			}
			return cur, sawShellMeta
		}
		break
	}
	return cur, sawShellMeta
}

func unwrapShellCommandTokens(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return "", false
		}
		if a == "-o" || a == "+o" || a == "-O" || a == "+O" || a == "--rcfile" || a == "--init-file" {
			i++
			continue
		}
		if len(a) > 1 && a[0] == '-' && a[1] != '-' {
			if strings.ContainsRune(a[1:], 'c') {
				if i+1 < len(args) {
					return args[i+1], true
				}
				return "", false
			}
			continue
		}
		return "", false
	}
	return "", false
}

func matchesDeniedFlag(arg, denied string) bool {
	if arg == denied {
		return true
	}
	if strings.HasPrefix(denied, "--") {
		return strings.HasPrefix(arg, denied+"=")
	}
	// Single-dash short flag (e.g. "-e", "-p", "-c"): match attached value ("-p1+1")
	// and combined short-option clusters ("-pe", "-uc") while ignoring "--long" options
	// and options whose attached value consumes the rest of the token ("-mcompileall").
	if len(denied) == 2 && denied[0] == '-' && denied[1] != '-' {
		if len(arg) > 2 && arg[0] == '-' && arg[1] != '-' {
			target := denied[1]
			cluster := arg[1:]
			for i := 0; i < len(cluster); i++ {
				ch := cluster[i]
				if ch == target {
					return true
				}
				switch ch {
				case 'm', 'W', 'X', 'r', 'C', 'o':
					return false
				}
				if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
					return false
				}
			}
		}
	}
	return false
}

func isInlineEvalFlag(exeBase, flag string) bool {
	switch exeBase {
	case "node":
		return flag == "-e" || flag == "--eval" || flag == "-p" || flag == "--print"
	case "python", "python3":
		return flag == "-c"
	default:
		return false
	}
}

func validateAgainstTemplate(tpl *CommandTemplate, args []string, enforceInlineEval bool) error {
	exeBase := executableBaseName(tpl.Executable)
	afterDoubleDash := false
	for _, arg := range args {
		if arg == "--" {
			afterDoubleDash = true
			continue
		}
		if afterDoubleDash {
			// Positional filename args after `--` (e.g. `git diff -- file`) are allowed unless
			// a strict denied flag is explicitly passed as a flag before `--`.
			continue
		}
		for _, denied := range tpl.DeniedFlags {
			if !enforceInlineEval && isInlineEvalFlag(exeBase, denied) {
				continue
			}
			if matchesDeniedFlag(arg, denied) {
				return protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("argument %q is forbidden for %q", arg, tpl.Executable))
			}
		}
	}
	if len(tpl.AllowedSubcmds) > 0 {
		if len(args) == 0 {
			return protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("%q requires an allowed subcommand", tpl.Executable))
		}
		sub := args[0]
		allowed := false
		for _, s := range tpl.AllowedSubcmds {
			if sub == s {
				allowed = true
				break
			}
		}
		if !allowed {
			return protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("subcommand %q is not allowed for %q", sub, tpl.Executable))
		}
	}
	return nil
}

func checkPkgInstallGuard(exeBase string, args []string, wsPrefix string) error {
	ws := path.Clean("/" + strings.TrimPrefix(wsPrefix, "/"))
	isUnderWS := func(val string) bool {
		c := path.Clean(strings.ReplaceAll(val, `\`, `/`))
		return c == ws || strings.HasPrefix(c, ws+"/")
	}

	isPip := exeBase == "pip" || exeBase == "pip3"
	pipStart := 0
	if !isPip && (exeBase == "python" || exeBase == "python3") {
		for i := 0; i < len(args); i++ {
			if args[i] == "-m" && i+1 < len(args) && args[i+1] == "pip" {
				isPip = true
				pipStart = i + 2
				break
			}
			if strings.HasPrefix(args[i], "-mpip") {
				isPip = true
				pipStart = i + 1
				break
			}
		}
	}
	if isPip {
		subArgs := args[pipStart:]
		for i := 0; i < len(subArgs); i++ {
			a := subArgs[i]
			if a == "--user" {
				return protocol.NewErrnoError(protocol.ErrnoACCES, "pip --user is blocked in task phase; install into /workspace/.venv or pass --target=/workspace/...")
			}
			if strings.HasPrefix(a, "--target=") {
				if !isUnderWS(strings.TrimPrefix(a, "--target=")) {
					return protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("pip %s targets outside %s", a, ws))
				}
			} else if (a == "--target" || a == "-t") && i+1 < len(subArgs) {
				if !isUnderWS(subArgs[i+1]) {
					return protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("pip %s %s targets outside %s", a, subArgs[i+1], ws))
				}
				i++
			}
		}
		return nil
	}

	switch exeBase {
	case "npm", "pnpm", "yarn", "bun":
		hasGlobal := false
		hasWorkspacePrefix := false
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "-g" || a == "--global" {
				hasGlobal = true
			}
			if strings.HasPrefix(a, "--prefix=") && isUnderWS(strings.TrimPrefix(a, "--prefix=")) {
				hasWorkspacePrefix = true
			} else if a == "--prefix" && i+1 < len(args) && isUnderWS(args[i+1]) {
				hasWorkspacePrefix = true
				i++
			}
		}
		if hasGlobal && !hasWorkspacePrefix {
			return protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("%s global install (-g/--global) is blocked in task phase without --prefix=%s/...", exeBase, ws))
		}
	}
	return nil
}

func isIrreversibleHardwareCmd(exeBase string, args []string) bool {
	hasActionToken := func(tok string, kws ...string) bool {
		lower := strings.ToLower(tok)
		for _, kw := range kws {
			if lower == kw {
				return true
			}
			for _, field := range strings.FieldsFunc(lower, func(r rune) bool {
				return r == ';' || r == ' ' || r == '\t' || r == '\n'
			}) {
				if field == kw {
					return true
				}
			}
		}
		return false
	}

	switch exeBase {
	case "openocd":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if (a == "-c" || a == "--command") && i+1 < len(args) {
				if hasActionToken(args[i+1], "program", "flash", "erase", "mass_erase", "reset", "init") {
					if hasActionToken(args[i+1], "program", "flash", "erase", "mass_erase", "reset") {
						return true
					}
				}
				i++
				continue
			}
			if strings.HasPrefix(a, "-c") && len(a) > 2 {
				if hasActionToken(a[2:], "program", "flash", "erase", "mass_erase", "reset") {
					return true
				}
			}
			if hasActionToken(a, "program", "flash", "erase", "mass_erase") {
				return true
			}
		}
	case "dfu-util":
		for _, a := range args {
			if a == "-D" || a == "--download" || strings.HasPrefix(a, "--download=") || a == "-R" || a == "--reset" {
				return true
			}
		}
	case "esptool", "esptool.py":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			switch strings.ToLower(a) {
			case "write_flash", "erase_flash", "erase_region":
				return true
			}
		}
	case "pyocd":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			switch strings.ToLower(a) {
			case "flash", "erase", "reset":
				return true
			}
		}
	case "stm32_programmer_cli":
		for _, a := range args {
			low := strings.ToLower(a)
			if low == "-w" || low == "-d" || low == "-e" || strings.HasPrefix(low, "--write") || strings.HasPrefix(low, "--erase") {
				return true
			}
		}
	}
	return false
}

func (e *Engine) requireApproval(ctx context.Context, sessionID, kind, detail string) error {
	// Defense in depth: callers already normalize, but never let a literal host root
	// reach an approval channel (terminal, desktop dialog, webhook).
	detail = e.NormalizeHostPaths(detail)
	if info, ok := ApprovalInfoFromContext(ctx); ok {
		info.Command = e.NormalizeHostPaths(info.Command)
		info.Cwd = e.NormalizeHostPaths(info.Cwd)
		if len(info.Argv) > 0 {
			argv := make([]string, len(info.Argv))
			for i, a := range info.Argv {
				argv[i] = e.NormalizeHostPaths(a)
			}
			info.Argv = argv
		}
		ctx = WithApprovalInfo(ctx, info)
	}
	if e.approver == nil {
		return protocol.NewErrnoError(
			protocol.ErrnoPERM,
			fmt.Sprintf("operation %q (%s) requires human approval before execution", kind, detail),
		)
	}
	ok, err := e.approver(ctx, sessionID, kind, detail)
	if err != nil {
		return protocol.NewErrnoError(protocol.ErrnoPERM, fmt.Sprintf("approval check failed: %v", err))
	}
	if !ok {
		return protocol.NewErrnoError(protocol.ErrnoPERM, fmt.Sprintf("operation %q rejected by operator", kind))
	}
	return nil
}

type hookInput struct {
	Hook      string   `json:"hook"`
	SessionID string   `json:"session_id"`
	Path      string   `json:"path,omitempty"`
	Size      int64    `json:"size,omitempty"`
	Command   string   `json:"command,omitempty"`
	Argv      []string `json:"argv,omitempty"`
	Cwd       string   `json:"cwd,omitempty"`
}

type hookOutput struct {
	Allow          bool   `json:"allow"`
	Reason         string `json:"reason,omitempty"`
	RewriteCommand string `json:"rewrite_command,omitempty"`
}

// runHook executes a configured plugin script with timeout, secret scrubbing, and fail-closed semantics.
func (e *Engine) runHook(ctx context.Context, hookCmd string, in hookInput) (hookOutput, error) {
	timeout := time.Duration(e.cfg.Hooks.TimeoutMillis) * time.Millisecond
	hCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	in.Path = ScrubSecrets(in.Path)
	in.Command = ScrubSecrets(in.Command)
	in.Cwd = ScrubSecrets(in.Cwd)
	if len(in.Argv) > 0 {
		scrubbedArgv := make([]string, len(in.Argv))
		for i, a := range in.Argv {
			scrubbedArgv[i] = ScrubSecrets(a)
		}
		in.Argv = scrubbedArgv
	}

	payload, err := json.Marshal(in)
	if err != nil {
		return hookOutput{}, protocol.NewErrnoError(protocol.ErrnoACCES, "marshal hook input failed")
	}

	var cmd *exec.Cmd
	if !containsShellMetachars(hookCmd) {
		if parts, splitErr := splitCommandLine(hookCmd, filepath.Separator == '\\'); splitErr == nil && len(parts) > 0 {
			cmd = exec.CommandContext(hCtx, parts[0], parts[1:]...)
		}
	}
	if cmd == nil {
		if filepath.Separator == '\\' {
			cmd = exec.CommandContext(hCtx, "cmd.exe", "/C", hookCmd)
		} else {
			cmd = exec.CommandContext(hCtx, "/bin/sh", "-c", hookCmd)
		}
	}
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		// Fail-closed on plugin timeout or non-zero exit.
		return hookOutput{}, protocol.NewErrnoError(
			protocol.ErrnoACCES,
			fmt.Sprintf("policy plugin %s denied/failed: %v (%s)", in.Hook, err, strings.TrimSpace(stderr.String())),
		)
	}

	trimmed := bytes.TrimSpace(stdout.Bytes())
	if len(trimmed) == 0 {
		return hookOutput{Allow: true}, nil
	}
	var out hookOutput
	if err := json.Unmarshal(trimmed, &out); err != nil {
		// Fail-closed on malformed plugin output.
		return hookOutput{}, protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("invalid JSON from %s plugin", in.Hook))
	}
	if !out.Allow {
		reason := out.Reason
		if reason == "" {
			reason = "rejected by policy plugin"
		}
		return hookOutput{}, protocol.NewErrnoError(protocol.ErrnoACCES, reason)
	}
	return out, nil
}

func containsShellMetachars(s string) bool {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle {
			continue
		}
		if inDouble {
			if c == '`' || (c == '$' && i+1 < len(s) && s[i+1] == '(') {
				return true
			}
			continue
		}
		switch c {
		case '|', ';', '&', '>', '<', '`', '\n', '\r':
			return true
		case '$':
			if i+1 < len(s) && s[i+1] == '(' {
				return true
			}
		}
	}
	return false
}

func splitShellWords(s string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			inToken = true
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			inToken = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			inToken = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			inToken = true
			continue
		}
		if !inSingle && !inDouble && (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
			if inToken {
				words = append(words, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}
	if inSingle || inDouble || escaped {
		return nil, fmt.Errorf("unterminated quote or escape")
	}
	if inToken {
		words = append(words, cur.String())
	}
	return words, nil
}
