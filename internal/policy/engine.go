package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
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
	HostRoot             string            `yaml:"host_root,omitempty" json:"host_root,omitempty"`
	WorkspacePrefix      string            `yaml:"workspace_prefix,omitempty" json:"workspace_prefix,omitempty"`
	CaseInsensitivePaths bool              `yaml:"case_insensitive_paths,omitempty" json:"case_insensitive_paths,omitempty"`
	StrictTemplates      bool              `yaml:"strict_templates" json:"strict_templates"`
	RequireDeleteAppr    bool              `yaml:"require_delete_approval" json:"require_delete_approval"`
	PathRules            []PathRule        `yaml:"path_rules" json:"path_rules"`
	AllowedTemplates     []CommandTemplate `yaml:"allowed_templates" json:"allowed_templates"`
	AllowedEnvVars       []string          `yaml:"allowed_env_vars" json:"allowed_env_vars"`
	AllowedPorts         []int             `yaml:"allowed_ports" json:"allowed_ports"`
	AllowAllLocalPorts   bool              `yaml:"allow_all_local_ports" json:"allow_all_local_ports"`
	Hooks                PluginHooks       `yaml:"hooks" json:"hooks"`
}

// ApprovalFunc optionally prompts a human operator or approval channel for irreversible operations (e.g. Flash erase/program).
type ApprovalFunc func(ctx context.Context, sessionID, kind, detail string) (bool, error)

type Engine struct {
	cfg        Config
	allowedEnv map[string]struct{}
	ports      map[int]struct{}
	approver   ApprovalFunc
}

func DefaultConfig() Config {
	return Config{
		StrictTemplates: false,
		PathRules: []PathRule{
			{Prefix: "/", Access: AccessRW},
		},
		AllowedTemplates: []CommandTemplate{
			{Name: "git", Executable: "git"},
			{Name: "rg", Executable: "rg"},
			{Name: "find", Executable: "find"},
			{Name: "dotnet", Executable: "dotnet"},
			{Name: "go", Executable: "go"},
			{Name: "cargo", Executable: "cargo"},
			{Name: "npm", Executable: "npm"},
			{Name: "pnpm", Executable: "pnpm"},
			{Name: "node", Executable: "node", DeniedFlags: []string{"-e", "--eval", "-p", "--print"}},
			{Name: "python", Executable: "python", DeniedFlags: []string{"-c"}},
			{Name: "python3", Executable: "python3", DeniedFlags: []string{"-c"}},
			{Name: "pytest", Executable: "pytest"},
			// Irreversible hardware programming operations require explicit approval.
			{Name: "openocd-flash", Executable: "openocd", RequireApproval: true},
			{Name: "dfu-util", Executable: "dfu-util", RequireApproval: true},
			{Name: "esptool", Executable: "esptool.py", RequireApproval: true},
		},
		AllowedEnvVars: []string{
			"CI", "TERM", "COLORTERM", "NO_COLOR", "RUST_LOG", "RUST_BACKTRACE",
			"GOFLAGS", "CGO_ENABLED", "GOOS", "GOARCH", "NODE_ENV", "DOTNET_CLI_TELEMETRY_OPTOUT",
			"PYTHONPATH", "PYTHONDONTWRITEBYTECODE", "TZ",
		},
		AllowAllLocalPorts: true,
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
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse policy yaml: %w", err)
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
	return &Engine{
		cfg:        cfg,
		allowedEnv: envMap,
		ports:      portMap,
		approver:   approver,
	}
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
	cmdTokens := stripLeadingEnvAndWrappers(tokens)
	if len(cmdTokens) == 0 {
		cmdTokens = tokens
	}
	exeBase := executableBaseName(cmdTokens[0])

	// Approval context carries already-normalized (host-path free) command/argv/cwd.
	approvalCtx := WithApprovalInfo(ctx, ApprovalInfo{Command: trimmed, Argv: tokens, Cwd: cwd})
	alreadyApproved := false

	// Built-in irreversible hardware / destructive safety detection even in non-strict mode.
	if isIrreversibleHardwareCmd(exeBase, cmdTokens[1:], trimmed) {
		if err := e.requireApproval(approvalCtx, sessionID, "hardware_flash_or_reset", trimmed); err != nil {
			return "", err
		}
		alreadyApproved = true
	}

	matchedTpl := e.findTemplate(exeBase)
	if e.cfg.StrictTemplates {
		if matchedTpl == nil {
			return "", protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("executable %q is not in policy allowlist", exeBase))
		}
		if hasMeta && !matchedTpl.AllowShellMeta {
			return "", protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("shell chaining/metacharacters disallowed for template %q", matchedTpl.Name))
		}
	}

	if matchedTpl != nil {
		if err := validateAgainstTemplate(matchedTpl, cmdTokens[1:]); err != nil {
			return "", err
		}
		// A human who just approved this exact command as a hardware flash is not prompted twice.
		if matchedTpl.RequireApproval && !alreadyApproved {
			if err := e.requireApproval(approvalCtx, sessionID, "template:"+matchedTpl.Name, trimmed); err != nil {
				return "", err
			}
		}
		if matchedTpl.RewriteTo != "" {
			trimmed = e.NormalizeHostPaths(matchedTpl.RewriteTo)
		}
	}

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
		// Never allow guest to override dynamic linker or path injection variables.
		switch upper {
		case "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "PATH", "NODE_OPTIONS":
			continue
		}
		if len(e.allowedEnv) == 0 {
			out[k] = v
			continue
		}
		if _, ok := e.allowedEnv[upper]; ok {
			out[k] = v
		}
	}
	return out
}

func (e *Engine) IsPortAllowed(host string, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if !isLoopback {
		return false
	}
	if e.cfg.AllowAllLocalPorts {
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

func stripLeadingEnvAndWrappers(tokens []string) []string {
	cur := tokens
	for len(cur) > 0 {
		if isEnvAssignmentToken(cur[0]) {
			cur = cur[1:]
			continue
		}
		base := executableBaseName(cur[0])
		if base == "env" {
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
					return nil
				}
				if strings.HasPrefix(t, "-") || isEnvAssignmentToken(t) {
					cur = cur[1:]
					continue
				}
				break
			}
			continue
		}
		break
	}
	return cur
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

func validateAgainstTemplate(tpl *CommandTemplate, args []string) error {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		for _, denied := range tpl.DeniedFlags {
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

func isIrreversibleHardwareCmd(exeBase string, _ []string, raw string) bool {
	lower := strings.ToLower(raw)
	switch exeBase {
	case "openocd", "dfu-util", "esptool", "esptool.py", "pyocd", "stm32_programmer_cli":
		for _, kw := range []string{"program", "flash", "erase", "write_flash", "erase_flash", "mass_erase", "reset"} {
			if strings.Contains(lower, kw) {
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

// runHook executes a configured plugin script with timeout and fail-closed semantics.
func (e *Engine) runHook(ctx context.Context, hookCmd string, in hookInput) (hookOutput, error) {
	timeout := time.Duration(e.cfg.Hooks.TimeoutMillis) * time.Millisecond
	hCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload, err := json.Marshal(in)
	if err != nil {
		return hookOutput{}, protocol.NewErrnoError(protocol.ErrnoACCES, "marshal hook input failed")
	}

	var cmd *exec.Cmd
	if filepath.Separator == '\\' {
		cmd = exec.CommandContext(hCtx, "cmd.exe", "/C", hookCmd)
	} else {
		cmd = exec.CommandContext(hCtx, "/bin/sh", "-c", hookCmd)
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
