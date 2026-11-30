//! Exec venue classification and 4-category env filtering (parity with Go `internal/bashproxy/venue.go`).

use std::collections::BTreeMap;

use fusebox_protocol::ExecVenueConfig;

use crate::runner::Env;
use crate::shell;

pub const ENV_PHASE: &str = "FUSEBOX_PHASE";
pub const ENV_AGENT_PREFIXES: &str = "FUSEBOX_AGENT_PREFIXES";
pub const ENV_HOST_LOCAL_PREFIXES: &str = "FUSEBOX_HOST_LOCAL_PREFIXES";
pub const ENV_HOST_LOCAL_TOOLS: &str = "FUSEBOX_HOST_LOCAL_TOOLS";
pub const ENV_CONTAINER_ONLY_TOOLS: &str = "FUSEBOX_CONTAINER_ONLY_TOOLS";
pub const ENV_ALLOW_LOCAL_FALLBACK: &str = "FUSEBOX_ALLOW_LOCAL_FALLBACK";
pub const DEFAULT_SESSION_HOME: &str = "/home/sandbox";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VenueKind {
    Host,
    Container,
    Reject,
}

#[derive(Debug, Clone)]
pub struct VenueConfig {
    pub phase: String,
    pub workspace_mount: String,
    pub session_home: String,
    pub ai_agent_prefixes: Vec<String>,
    pub container_only_tools: Vec<String>,
    pub container_only_prefixes: Vec<String>,
    pub host_local_tools: Vec<String>,
    pub host_local_prefixes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VenueInput<'a> {
    pub tool: Option<&'a str>,
    pub argv: &'a [String],
    pub command_str: &'a str,
    pub cwd: &'a str,
    pub env: &'a Env,
    pub has_shell_meta: bool,
    pub directives: &'a [String],
}

#[derive(Debug, Clone)]
pub struct VenueDecision {
    pub venue: VenueKind,
    pub reject_message: String,
    pub use_direct_argv: bool,
    pub direct_argv: Vec<String>,
    pub preferred_shell: String,
}

const TARGET_PATH_ENV_KEYS: &[&str] = &[
    "VIRTUAL_ENV",
    "PYTHONPATH",
    "PYTHONUSERBASE",
    "PIP_TARGET",
    "PIP_CACHE_DIR",
    "NPM_CONFIG_PREFIX",
    "BUN_INSTALL",
    "CARGO_HOME",
    "GOPATH",
];

const GENERIC_CONTAINER_FILE_UTILS: &[&str] = &[
    "cp",
    "mv",
    "cat",
    "head",
    "tail",
    "diff",
    "sed",
    "awk",
    "grep",
    "wc",
    "sort",
    "tee",
    "ls",
    "stat",
    "touch",
    "mkdir",
    "rm",
    "tar",
    "gzip",
    "gunzip",
    "sha256sum",
    "md5sum",
    "cmp",
    "uniq",
    "find",
    "readlink",
    "realpath",
    "dirname",
    "basename",
];

impl VenueConfig {
    pub fn defaults(workspace_mount: &str) -> Self {
        let cleaned = shell::clean_path(&format!("/{}", workspace_mount.trim_start_matches('/')));
        let ws = if cleaned.is_empty() || cleaned == "/" {
            "/workspace".to_string()
        } else {
            cleaned
        };
        VenueConfig {
            phase: "task".into(),
            workspace_mount: ws,
            session_home: DEFAULT_SESSION_HOME.into(),
            ai_agent_prefixes: vec![
                "/opt/fusebox/agents".into(),
                "/home/sandbox/.claude".into(),
                "/home/sandbox/.codex".into(),
                "/home/sandbox/.cursor".into(),
                "/home/sandbox/.gemini".into(),
                "/home/sandbox/.local/share/claude".into(),
                "/home/sandbox/.local/share/cursor-agent".into(),
                "/home/sandbox/.bun".into(),
            ],
            container_only_tools: vec![
                "apt",
                "apt-get",
                "apt-cache",
                "dpkg",
                "dpkg-query",
                "apk",
                "yum",
                "dnf",
                "systemctl",
                "service",
                "mount",
                "umount",
                "claude",
                "claude-glm",
                "claude-headless",
                "codex",
                "codex-deepseek",
                "agy",
                "agy-headless",
                "cursor-agent",
                "agent",
                "bakeoff-gate",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            container_only_prefixes: vec![
                "/etc",
                "/usr",
                "/var",
                "/lib",
                "/lib64",
                "/sbin",
                "/bin",
                "/opt/fusebox",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            host_local_tools: vec![
                "openocd",
                "xsdb",
                "vivado",
                "dfu-util",
                "pyocd",
                "esptool",
                "esptool.py",
                "stm32_programmer_cli",
                "pwsh",
                "powershell",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            host_local_prefixes: Vec::new(),
        }
    }

    pub fn merge(workspace_mount: &str, remote: Option<&ExecVenueConfig>, env: &Env) -> Self {
        let mut cfg = Self::defaults(workspace_mount);
        if let Some(r) = remote {
            if let Some(p) = normalize_phase(&r.default_phase) {
                cfg.phase = p.to_string();
            }
            append_unique(&mut cfg.ai_agent_prefixes, &r.ai_agent_prefixes);
            append_unique(&mut cfg.container_only_tools, &r.container_only_tools);
            append_unique(&mut cfg.container_only_prefixes, &r.container_only_prefixes);
            append_unique(&mut cfg.host_local_tools, &r.host_local_tools);
            append_unique(&mut cfg.host_local_prefixes, &r.host_local_prefixes);
        }
        if let Some(raw_p) = shell::lookup_env(env, ENV_PHASE) {
            if let Some(p) = normalize_phase(raw_p) {
                cfg.phase = p.to_string();
            }
        }
        if let Some(v) = shell::lookup_env(env, ENV_AGENT_PREFIXES) {
            append_unique(&mut cfg.ai_agent_prefixes, &split_list(v));
        }
        if let Some(v) = shell::lookup_env(env, ENV_HOST_LOCAL_PREFIXES) {
            append_unique(&mut cfg.host_local_prefixes, &split_list(v));
        }
        if let Some(v) = shell::lookup_env(env, ENV_HOST_LOCAL_TOOLS) {
            append_unique(&mut cfg.host_local_tools, &split_list(v));
        }
        if let Some(v) = shell::lookup_env(env, ENV_CONTAINER_ONLY_TOOLS) {
            append_unique(&mut cfg.container_only_tools, &split_list(v));
        }
        cfg
    }
}

fn normalize_phase(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "setup" => Some("setup"),
        "task" => Some("task"),
        _ => None,
    }
}

fn split_list(raw: &str) -> Vec<String> {
    raw.split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn append_unique(dst: &mut Vec<String>, items: &[String]) {
    for it in items {
        let t = it.trim();
        if !t.is_empty() && !dst.iter().any(|x| x == t) {
            dst.push(t.to_string());
        }
    }
}

fn is_windows_drive_or_unc(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\'))
        || p.starts_with(r"\\")
}

fn has_path_boundary_prefix(candidate: &str, prefix: &str) -> bool {
    if candidate.is_empty() || prefix.is_empty() {
        return false;
    }
    if is_windows_drive_or_unc(prefix) {
        let c = candidate.replace('\\', "/").to_ascii_lowercase();
        let p = prefix
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase();
        return c == p || c.starts_with(&format!("{p}/"));
    }
    let c = shell::clean_path(&format!("/{}", candidate.trim_start_matches('/')));
    let p = shell::clean_path(&format!("/{}", prefix.trim_start_matches('/')));
    if p == "/" {
        return true;
    }
    c == p || c.starts_with(&format!("{p}/"))
}

fn matches_any_prefix(val: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|pfx| has_path_boundary_prefix(val, pfx))
}

fn is_agent_path(val: &str, cfg: &VenueConfig) -> bool {
    matches_any_prefix(val, &cfg.ai_agent_prefixes)
        || has_path_boundary_prefix(val, &cfg.session_home)
}

fn is_host_device_arg(a: &str) -> bool {
    if let Some(rest) = a
        .strip_prefix("COM")
        .or_else(|| a.strip_prefix("com"))
        .filter(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
    {
        let _ = rest;
        return true;
    }
    [
        "/dev/ttyUSB",
        "/dev/ttyACM",
        "/dev/ttyS",
        "/dev/bus/usb/",
        "/dev/hidraw",
    ]
    .iter()
    .any(|p| a.starts_with(p))
}

fn extract_token_paths(tok: &str) -> Vec<&str> {
    let mut val = tok;
    if let Some(eq) = tok.find('=') {
        if eq > 0 {
            val = &tok[eq + 1..];
        }
    }
    if val.is_empty() {
        return Vec::new();
    }
    if (val.starts_with("-I") || val.starts_with("-L")) && val.len() > 2 {
        val = &val[2..];
    }
    if is_windows_drive_or_unc(val) {
        return vec![val];
    }
    if val.contains(':') && val.starts_with('/') {
        return val.split(':').filter(|s| !s.is_empty()).collect();
    }
    vec![val]
}

fn is_shell_builtin(cmd: &str) -> bool {
    matches!(
        cmd,
        "cd" | "export"
            | "unset"
            | "set"
            | "shopt"
            | "source"
            | "."
            | "eval"
            | "exec"
            | "exit"
            | "return"
            | "true"
            | "false"
            | "test"
            | "["
            | "[["
            | "echo"
            | "printf"
            | "read"
            | "pwd"
            | "alias"
            | "unalias"
            | "command"
            | "builtin"
            | "type"
            | "which"
    )
}

fn split_words_respecting_quotes(s: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut cur = Vec::new();
    let (mut in_tok, mut in_s, mut in_d, mut esc) = (false, false, false, false);
    for &c in s.as_bytes() {
        if esc {
            cur.push(c);
            in_tok = true;
            esc = false;
            continue;
        }
        if c == b'\\' && !in_s {
            esc = true;
            in_tok = true;
            continue;
        }
        if c == b'\'' && !in_d {
            in_s = !in_s;
            in_tok = true;
            continue;
        }
        if c == b'"' && !in_s {
            in_d = !in_d;
            in_tok = true;
            continue;
        }
        if !in_s && !in_d && matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            if in_tok {
                words.push(String::from_utf8_lossy(&cur).into_owned());
                cur.clear();
                in_tok = false;
            }
            continue;
        }
        cur.push(c);
        in_tok = true;
    }
    if in_s || in_d || esc {
        return None;
    }
    if in_tok {
        words.push(String::from_utf8_lossy(&cur).into_owned());
    }
    Some(words)
}

fn has_shell_expansion_or_control(s: &str) -> bool {
    if shell::has_complex_shell_syntax(s) {
        return true;
    }
    let mut in_s = false;
    for &c in s.as_bytes() {
        if c == b'\'' {
            in_s = !in_s;
            continue;
        }
        if !in_s && matches!(c, b'*' | b'?' | b'[' | b']' | b'$' | b'~') {
            return true;
        }
    }
    false
}

fn prefers_powershell(tokens: &[String], raw_cmd: &str) -> bool {
    if let Some(first) = tokens.first() {
        let exe = shell::normalize_command_binary(first);
        if exe == "pwsh" || exe == "powershell" {
            return true;
        }
    }
    let lower = raw_cmd.trim().to_ascii_lowercase();
    [
        "pwsh ",
        "powershell ",
        "get-service",
        "get-itemproperty",
        "get-childitem",
        "set-itemproperty",
        "msbuild ",
        "signtool ",
        "pnputil ",
    ]
    .iter()
    .any(|p| lower.starts_with(p))
        || raw_cmd.contains("HKLM:\\")
        || raw_cmd.contains("HKCU:\\")
}

pub fn classify_venue(in_: &VenueInput<'_>, cfg: &VenueConfig) -> VenueDecision {
    let stay = || VenueDecision {
        venue: VenueKind::Container,
        reject_message: String::new(),
        use_direct_argv: false,
        direct_argv: Vec::new(),
        preferred_shell: String::new(),
    };
    if cfg.phase == "setup" {
        return stay();
    }

    let tokens: Vec<String> = if let Some(t) = in_.tool {
        let mut v = Vec::with_capacity(1 + in_.argv.len());
        v.push(t.to_string());
        v.extend(in_.argv.iter().cloned());
        v
    } else if !in_.argv.is_empty() {
        in_.argv.to_vec()
    } else {
        split_words_respecting_quotes(in_.command_str)
            .unwrap_or_else(|| shell::simple_fields(in_.command_str))
    };

    let mut inline_target_env = Vec::new();
    let mut cmd_start = 0;
    while cmd_start < tokens.len() {
        let tok = &tokens[cmd_start];
        if let Some(eq) = tok.find('=') {
            if eq > 0 && !tok.starts_with('-') && !tok[..eq].contains('/') {
                inline_target_env.push((tok[..eq].to_ascii_uppercase(), tok[eq + 1..].to_string()));
                cmd_start += 1;
                continue;
            }
        }
        if shell::normalize_command_binary(tok) == "env" {
            cmd_start += 1;
            continue;
        }
        break;
    }

    let targets_agent = |k: &str, v: &str| {
        if !TARGET_PATH_ENV_KEYS.contains(&k.to_ascii_uppercase().as_str()) {
            return false;
        }
        v.split(':')
            .any(|seg| !seg.is_empty() && is_agent_path(seg, cfg))
    };
    if in_.env.iter().any(|(k, v)| targets_agent(k, v))
        || inline_target_env.iter().any(|(k, v)| targets_agent(k, v))
    {
        return stay();
    }

    let cmd_tokens = &tokens[cmd_start.min(tokens.len())..];
    if cmd_tokens.is_empty() {
        return stay();
    }
    let exe_raw = &cmd_tokens[0];
    let exe_base = shell::normalize_command_binary(exe_raw);

    if exe_raw.starts_with('/') && is_agent_path(exe_raw, cfg) {
        return stay();
    }
    if cfg
        .container_only_tools
        .iter()
        .any(|t| t.eq_ignore_ascii_case(&exe_base))
    {
        return stay();
    }
    if exe_raw.starts_with('/')
        && exe_base != "bash"
        && exe_base != "sh"
        && matches_any_prefix(exe_raw, &cfg.container_only_prefixes)
    {
        return stay();
    }

    let mut has_ws_ref = false;
    let mut has_agent_ref = false;
    let mut has_host_local_ref = false;
    let mut has_tmp_ref = false;
    let mut tmp_sample = String::new();
    let mut has_container_only_ref = false;

    if !in_.cwd.is_empty() {
        let cleaned = shell::clean_path(&format!("/{}", in_.cwd.trim_start_matches('/')));
        if has_path_boundary_prefix(&cleaned, &cfg.workspace_mount) {
            has_ws_ref = true;
        } else if is_agent_path(&cleaned, cfg) {
            has_agent_ref = true;
        } else if has_path_boundary_prefix(&cleaned, "/tmp") {
            has_tmp_ref = true;
            tmp_sample = cleaned;
        } else if matches_any_prefix(&cleaned, &cfg.container_only_prefixes) {
            has_container_only_ref = true;
        }
    }

    if cfg
        .host_local_tools
        .iter()
        .any(|t| t.eq_ignore_ascii_case(&exe_base))
        || matches_any_prefix(exe_raw, &cfg.host_local_prefixes)
        || is_windows_drive_or_unc(exe_raw)
    {
        has_host_local_ref = true;
    }

    for tok in &cmd_tokens[1..] {
        if matches!(tok.as_str(), "&&" | "||" | ";" | "|" | "&") {
            continue;
        }
        for p in extract_token_paths(tok) {
            if is_agent_path(p, cfg) {
                has_agent_ref = true;
            }
            if has_path_boundary_prefix(p, &cfg.workspace_mount) {
                has_ws_ref = true;
            }
            if has_path_boundary_prefix(p, "/tmp") {
                has_tmp_ref = true;
                if tmp_sample.is_empty() {
                    tmp_sample = p.to_string();
                }
            }
            if is_windows_drive_or_unc(p)
                || is_host_device_arg(p)
                || matches_any_prefix(p, &cfg.host_local_prefixes)
            {
                has_host_local_ref = true;
            }
            if p.starts_with('/')
                && !has_path_boundary_prefix(p, &cfg.workspace_mount)
                && !has_path_boundary_prefix(p, "/tmp")
                && !is_host_device_arg(p)
                && (matches_any_prefix(p, &cfg.container_only_prefixes)
                    || has_path_boundary_prefix(p, "/proc")
                    || has_path_boundary_prefix(p, "/sys"))
            {
                has_container_only_ref = true;
            }
        }
    }

    if in_.tool.is_none() && in_.has_shell_meta {
        for seg in cmd_tokens.split(|w| matches!(w.as_str(), "&&" | "||" | ";" | "|" | "&")) {
            let Some(first) = seg.first() else {
                continue;
            };
            let seg_exe = shell::normalize_command_binary(first);
            if cfg
                .container_only_tools
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&seg_exe))
            {
                return stay();
            }
            if cfg
                .host_local_tools
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&seg_exe))
            {
                has_host_local_ref = true;
            }
        }
    }

    if has_agent_ref && !has_host_local_ref {
        return stay();
    }

    if has_host_local_ref {
        if has_tmp_ref {
            return VenueDecision {
                venue: VenueKind::Reject,
                reject_message: format!(
                    "fusebox: host tool \"{exe_base}\" cannot access container-only path \"{tmp_sample}\"; store temporary files under {}/.fusebox-tmp",
                    cfg.workspace_mount
                ),
                use_direct_argv: false,
                direct_argv: Vec::new(),
                preferred_shell: String::new(),
            };
        }
        return build_host_decision(in_, cmd_tokens);
    }

    if has_tmp_ref {
        if !has_ws_ref {
            return stay();
        }
        let all_utils = if in_.tool.is_some() || !in_.has_shell_meta {
            GENERIC_CONTAINER_FILE_UTILS.contains(&exe_base.as_str())
        } else {
            cmd_tokens
                .split(|w| matches!(w.as_str(), "&&" | "||" | ";" | "|" | "&"))
                .filter_map(|seg| seg.first())
                .map(|w| shell::normalize_command_binary(w))
                .all(|se| {
                    is_shell_builtin(&se) || GENERIC_CONTAINER_FILE_UTILS.contains(&se.as_str())
                })
        };
        if all_utils {
            return stay();
        }
        return VenueDecision {
            venue: VenueKind::Reject,
            reject_message: format!(
                "fusebox: \"{exe_base}\" mixes {} with container-only path \"{tmp_sample}\"; move temp file into {}/.fusebox-tmp or copy with cp/cat first",
                cfg.workspace_mount, cfg.workspace_mount
            ),
            use_direct_argv: false,
            direct_argv: Vec::new(),
            preferred_shell: String::new(),
        };
    }

    if has_container_only_ref && !has_ws_ref {
        return stay();
    }
    if !has_ws_ref && !in_.cwd.is_empty() && is_agent_path(in_.cwd, cfg) {
        return stay();
    }

    build_host_decision(in_, cmd_tokens)
}

fn build_host_decision(in_: &VenueInput<'_>, cmd_tokens: &[String]) -> VenueDecision {
    if prefers_powershell(cmd_tokens, in_.command_str) {
        if let Some(t) = in_.tool {
            let mut argv = vec![t.to_string()];
            argv.extend(in_.argv.iter().cloned());
            return VenueDecision {
                venue: VenueKind::Host,
                reject_message: String::new(),
                use_direct_argv: true,
                direct_argv: argv,
                preferred_shell: "none".into(),
            };
        }
        return VenueDecision {
            venue: VenueKind::Host,
            reject_message: String::new(),
            use_direct_argv: false,
            direct_argv: Vec::new(),
            preferred_shell: "pwsh".into(),
        };
    }
    if let Some(t) = in_.tool {
        let mut argv = vec![t.to_string()];
        argv.extend(in_.argv.iter().cloned());
        return VenueDecision {
            venue: VenueKind::Host,
            reject_message: String::new(),
            use_direct_argv: true,
            direct_argv: argv,
            preferred_shell: "none".into(),
        };
    }
    if in_.directives.is_empty()
        && !in_.has_shell_meta
        && !has_shell_expansion_or_control(in_.command_str)
    {
        if let Some(words) = split_words_respecting_quotes(in_.command_str) {
            if let Some(first) = words.first() {
                if !is_shell_builtin(first)
                    && !is_env_assignment_word(first)
                    && shell::normalize_command_binary(first) != "env"
                {
                    return VenueDecision {
                        venue: VenueKind::Host,
                        reject_message: String::new(),
                        use_direct_argv: true,
                        direct_argv: words,
                        preferred_shell: "none".into(),
                    };
                }
            }
        }
    }
    VenueDecision {
        venue: VenueKind::Host,
        reject_message: String::new(),
        use_direct_argv: false,
        direct_argv: Vec::new(),
        preferred_shell: "bash".into(),
    }
}

fn is_env_assignment_word(tok: &str) -> bool {
    let Some((name, _)) = tok.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn filter_and_classify_guest_env(env: &Env, cfg: &VenueConfig) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in env {
        let upper = k.trim().to_ascii_uppercase();
        if upper.is_empty() {
            continue;
        }
        if upper == "PATH"
            || upper == "NODE_OPTIONS"
            || upper == "PYTHONHOME"
            || upper.starts_with("LD_")
            || upper.starts_with("DYLD_")
            || upper.starts_with("FUSEBOX_")
            || upper.starts_with("CLAUDE_")
            || upper.starts_with("ANTHROPIC_")
            || upper.starts_with("OPENAI_")
            || upper.starts_with("CODEX_")
            || upper.starts_with("CURSOR_")
            || upper.starts_with("GEMINI_")
        {
            continue;
        }
        if matches!(
            upper.as_str(),
            "HOME"
                | "USER"
                | "LOGNAME"
                | "SHELL"
                | "USERPROFILE"
                | "HOMEDRIVE"
                | "HOMEPATH"
                | "APPDATA"
                | "LOCALAPPDATA"
                | "TMPDIR"
                | "TEMP"
                | "TMP"
                | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME"
                | "XDG_CACHE_HOME"
                | "XDG_STATE_HOME"
        ) {
            continue;
        }
        if v.split(':')
            .any(|seg| !seg.is_empty() && seg.starts_with('/') && is_agent_path(seg, cfg))
        {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}
