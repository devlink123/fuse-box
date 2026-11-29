//! Shell argument parsing and command classification (Go `internal/bashproxy/{proxy,pty_mode}.go`).

use std::collections::BTreeMap;

pub const ENV_FORCE_PTY: &str = "FUSEBOX_FORCE_PTY";
pub const FLAG_PTY: &str = "--pty";

const ALWAYS_PUSH_DOWN_TOOLS: &[&str] = &[
    "git",
    "rg",
    "dotnet",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "cargo",
    "rustc",
    "go",
    "python",
    "python3",
    "pip",
    "pip3",
    "pytest",
    "node",
    "npx",
    "prettier",
    "eslint",
    "clang-format",
    "openocd",
    "xsdb",
    "vivado",
    "dfu-util",
    "pyocd",
    "esptool",
    "esptool.py",
    "pwsh",
    "powershell",
];

const INTERACTIVE_TOOLS: &[&str] = &[
    "gdb",
    "gdb-multiarch",
    "cgdb",
    "lldb",
    "dlv",
    "pdb",
    "rr",
    "vim",
    "vi",
    "nvim",
    "nano",
    "emacs",
    "micro",
    "htop",
    "top",
    "btop",
    "less",
    "more",
    "man",
    "tmux",
    "screen",
    "ssh",
    "telnet",
    "minicom",
    "picocom",
    "irb",
    "ghci",
    "psql",
    "mysql",
    "sqlite3",
    "redis-cli",
];

/// Commands answered locally from the host snapshot (`sys_snapshot`) or the vPID table.
pub fn is_system_virt_tool(exe: &str) -> bool {
    matches!(
        exe,
        "top"
            | "htop"
            | "uname"
            | "hostname"
            | "nproc"
            | "whoami"
            | "id"
            | "free"
            | "df"
            | "date"
            | "ps"
            | "kill"
    )
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedShellArgs {
    pub has_cmd: bool,
    pub command: String,
    pub directives: Vec<String>,
    pub syntax_err: String,
}

/// Interprets bash flags (`-c`, `-lc`, `-euo pipefail`, `+O`, scripts, `--`) like Go `parseShellArgs`.
pub fn parse_shell_args(args: &[String]) -> ParsedShellArgs {
    let mut directives = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            if i + 1 < args.len() {
                return build_script_invocation(&args[..i], &args[i + 1..]);
            }
            break;
        }
        if a.starts_with("--") {
            if (a == "--rcfile" || a == "--init-file") && i + 1 < args.len() {
                i += 1;
            }
            i += 1;
            continue;
        }
        let b = a.as_bytes();
        if b.len() > 1 && (b[0] == b'-' || b[0] == b'+') {
            let prefix = b[0] as char;
            let mut saw_c = false;
            let mut j = 1;
            while j < b.len() {
                let ch = b[j] as char;
                if ch == 'o' || ch == 'O' {
                    let opt_val = if j + 1 < b.len() {
                        a[j + 1..].to_string()
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i].clone()
                    } else {
                        return ParsedShellArgs {
                            syntax_err: format!("bash: {prefix}{ch}: option requires an argument"),
                            ..Default::default()
                        };
                    };
                    if ch == 'o' {
                        directives.push(format!("set {prefix}o {}", shell_quote(&opt_val)));
                    } else {
                        let mode = if prefix == '+' { "-u" } else { "-s" };
                        directives.push(format!("shopt {mode} {}", shell_quote(&opt_val)));
                    }
                    break;
                }
                if ch == 'c' && prefix == '-' {
                    saw_c = true;
                    j += 1;
                    continue;
                }
                if "euxvfnCabmp".contains(ch) {
                    directives.push(format!("set {prefix}{ch}"));
                }
                j += 1;
            }
            if saw_c {
                if i + 1 >= args.len() {
                    return ParsedShellArgs {
                        syntax_err: "bash: -c: option requires an argument".into(),
                        ..Default::default()
                    };
                }
                let command = args[i + 1].clone();
                // In `bash -c 'cmd' arg0 arg1 ...`, arg0 sets $0 and the rest become $1..$N.
                if i + 3 < args.len() {
                    let pos: Vec<String> = args[i + 3..].iter().map(|p| shell_quote(p)).collect();
                    directives.push(format!("set -- {}", pos.join(" ")));
                }
                return ParsedShellArgs {
                    has_cmd: true,
                    command,
                    directives,
                    syntax_err: String::new(),
                };
            }
            i += 1;
            continue;
        }
        if a == "-" || a == "+" {
            if i + 1 < args.len() {
                return build_script_invocation(&args[..i], &args[i + 1..]);
            }
            break;
        }
        return build_script_invocation(&args[..i], &args[i..]);
    }
    ParsedShellArgs {
        directives,
        ..Default::default()
    }
}

fn build_script_invocation(flags: &[String], script_and_args: &[String]) -> ParsedShellArgs {
    let mut quoted = vec!["bash".to_string()];
    quoted.extend(flags.iter().map(|f| shell_quote(f)));
    quoted.extend(script_and_args.iter().map(|p| shell_quote(p)));
    ParsedShellArgs {
        has_cmd: true,
        command: quoted.join(" "),
        ..Default::default()
    }
}

pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".into();
    }
    let safe = s
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"_-./:=+".contains(&c));
    if safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

pub fn has_complex_shell_syntax(s: &str) -> bool {
    ["|", ";", "&&", "||", ">", "<", "$(", "`", "\n"]
        .iter()
        .any(|t| s.contains(t))
}

/// Whitespace split honouring (and stripping) single/double quotes, like Go `simpleFields`.
pub fn simple_fields(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let (mut in_s, mut in_d) = (false, false);
    for &c in s.as_bytes() {
        if c == b'\'' && !in_d {
            in_s = !in_s;
            continue;
        }
        if c == b'"' && !in_s {
            in_d = !in_d;
            continue;
        }
        if !in_s && !in_d && (c == b' ' || c == b'\t') {
            if !cur.is_empty() {
                out.push(String::from_utf8_lossy(&cur).into_owned());
                cur.clear();
            }
            continue;
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(String::from_utf8_lossy(&cur).into_owned());
    }
    out
}

/// Base binary name without directory or `.exe` suffix, lowercased (Go `NormalizeCommandBinary`).
pub fn normalize_command_binary(cmd0: &str) -> String {
    let p = cmd0.replace('\\', "/");
    let trimmed = p.trim_end_matches('/');
    let base = if p.is_empty() {
        "."
    } else if trimmed.is_empty() {
        "/"
    } else {
        trimmed.rsplit('/').next().unwrap_or(trimmed)
    };
    base.strip_suffix(".exe").unwrap_or(base).to_lowercase()
}

pub fn leading_toolchain_needs_push_down(cmd: &str) -> bool {
    for w in simple_fields(cmd) {
        if w.contains('=') && !w.starts_with('-') && !w.contains('/') {
            continue;
        }
        return ALWAYS_PUSH_DOWN_TOOLS.contains(&normalize_command_binary(&w).as_str());
    }
    false
}

pub fn has_non_errexit_directive(directives: &[String]) -> bool {
    directives.iter().any(|d| d != "set -e")
}

pub fn env_forces_pty<'a>(env: impl IntoIterator<Item = &'a (String, String)>) -> bool {
    env.into_iter().any(|(k, v)| {
        k == ENV_FORCE_PTY && matches!(v.to_lowercase().as_str(), "1" | "true" | "yes" | "on")
    })
}

/// Removes leading `--pty` flags from a proxy-bash/bash argument list.
pub fn strip_pty_flags(args: &[String]) -> (&[String], bool) {
    let n = args.iter().take_while(|a| *a == FLAG_PTY).count();
    (&args[n..], n > 0)
}

/// Whether bash flags before `-c` / the script include `-i`.
pub fn has_interactive_shell_flag(args: &[String]) -> bool {
    for a in args {
        if a.starts_with("--") {
            if a == "--" {
                return false;
            }
            continue;
        }
        if a.len() < 2 || !a.starts_with('-') {
            return false;
        }
        if a[1..].contains('i') {
            return true;
        }
        if a[1..].contains('c') {
            return false;
        }
    }
    false
}

/// Debuggers, editors, pagers, TUIs and REPLs started without a script need a terminal.
pub fn is_interactive_command(words: &[String]) -> bool {
    words
        .split(|w| matches!(w.as_str(), "&&" | "||" | ";" | "|" | "&"))
        .filter(|seg| !seg.is_empty())
        .any(is_interactive_segment)
}

fn is_interactive_segment(words: &[String]) -> bool {
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        if let Some(eq) = w.find('=') {
            if eq > 0 && !w.starts_with('-') && !w[..eq].contains('/') {
                i += 1;
                continue;
            }
        }
        if matches!(
            w,
            "exec" | "env" | "sudo" | "time" | "nice" | "command" | "stdbuf"
        ) {
            i += 1;
            continue;
        }
        break;
    }
    if i >= words.len() {
        return false;
    }
    let exe = normalize_command_binary(&words[i]);
    let rest = &words[i + 1..];
    if INTERACTIVE_TOOLS.contains(&exe.as_str()) {
        return true;
    }
    match exe.as_str() {
        "python" | "python3" | "python2" | "ipython" | "ipython3" | "pypy" | "pypy3" => {
            for (j, a) in rest.iter().enumerate() {
                match a.as_str() {
                    "-m" => return rest.get(j + 1).is_some_and(|m| m == "pdb" || m == "ipdb"),
                    "-c" => return false,
                    "-i" => return true,
                    _ if !a.starts_with('-') => return false,
                    _ => {}
                }
            }
            true
        }
        "node" | "nodejs" | "deno" | "bun" => {
            if rest
                .first()
                .is_some_and(|r| matches!(r.as_str(), "inspect" | "debug" | "repl"))
            {
                return true;
            }
            for a in rest {
                match a.as_str() {
                    "-i" | "--interactive" => return true,
                    "-e" | "-p" | "--eval" | "--print" | "run" | "test" => return false,
                    _ if !a.starts_with('-') => return false,
                    _ => {}
                }
            }
            true
        }
        "bash" | "sh" | "zsh" | "dash" | "fish" => {
            for a in rest {
                if a.starts_with("--") {
                    continue;
                }
                if !a.starts_with('-') {
                    return false;
                }
                if a[1..].contains('i') {
                    return true;
                }
                if a[1..].contains('c') {
                    return false;
                }
            }
            true
        }
        "pwsh" | "powershell" => !rest.iter().any(|a| {
            matches!(
                a.to_lowercase().as_str(),
                "-c" | "-command" | "-f" | "-file" | "-encodedcommand" | "-noninteractive"
            )
        }),
        _ => false,
    }
}

/// Environment forwarded to the host, minus the VM's own Fuse-Box/Claude credentials.
pub fn host_env(env: &[(String, String)]) -> BTreeMap<String, String> {
    env.iter()
        .filter(|(k, _)| {
            !k.is_empty()
                && !k.starts_with("FUSEBOX_")
                && !k.starts_with("ANTHROPIC_")
                && !k.starts_with("CLAUDE_")
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

pub fn lookup_env<'a>(env: &'a [(String, String)], key: &str) -> Option<&'a str> {
    env.iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// Go `path.Clean` (absolute and relative inputs).
pub fn clean_path(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let rooted = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parse_shell_args_matches_go() {
        let p = parse_shell_args(&s(&["-c", "echo hi"]));
        assert!(p.has_cmd);
        assert_eq!(p.command, "echo hi");
        assert!(p.directives.is_empty());

        let p = parse_shell_args(&s(&["-lc", "ls"]));
        assert_eq!(p.command, "ls");
        assert!(p.directives.is_empty());

        let p = parse_shell_args(&s(&["-euc", "make"]));
        assert_eq!(p.directives, s(&["set -e", "set -u"]));

        let p = parse_shell_args(&s(&["-o", "pipefail", "-c", "a | b"]));
        assert_eq!(p.directives, s(&["set -o pipefail"]));
        assert_eq!(p.command, "a | b");

        let p = parse_shell_args(&s(&["-ec", "echo $1", "zero", "one", "two words"]));
        assert_eq!(p.directives, s(&["set -e", "set -- one 'two words'"]));

        let p = parse_shell_args(&s(&["+O", "extglob", "-c", "x"]));
        assert_eq!(p.directives, s(&["shopt -u extglob"]));

        let p = parse_shell_args(&s(&["-x", "build.sh", "arg one"]));
        assert_eq!(p.command, "bash -x build.sh 'arg one'");

        let p = parse_shell_args(&s(&["--", "s.sh"]));
        assert_eq!(p.command, "bash s.sh");

        assert_eq!(
            parse_shell_args(&s(&["-c"])).syntax_err,
            "bash: -c: option requires an argument"
        );
        assert_eq!(
            parse_shell_args(&s(&["-o"])).syntax_err,
            "bash: -o: option requires an argument"
        );
        assert!(!parse_shell_args(&s(&["--login"])).has_cmd);
    }

    #[test]
    fn quoting_and_fields() {
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a-b_c/d.e:f=g+h"), "a-b_c/d.e:f=g+h");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(
            simple_fields(r#"git commit -m "two words" 'x y'"#),
            s(&["git", "commit", "-m", "two words", "x y"])
        );
        assert!(has_complex_shell_syntax("a && b"));
        assert!(!has_complex_shell_syntax("ls -la"));
    }

    #[test]
    fn binary_names_and_push_down() {
        assert_eq!(normalize_command_binary("/usr/bin/git"), "git");
        assert_eq!(normalize_command_binary(r"C:\Tools\RG.EXE"), "rg.exe");
        assert_eq!(normalize_command_binary(r"C:\Tools\rg.exe"), "rg");
        assert_eq!(normalize_command_binary("bash"), "bash");
        assert!(leading_toolchain_needs_push_down("CI=1 cargo test"));
        assert!(!leading_toolchain_needs_push_down("ls -la"));
    }

    #[test]
    fn interactive_detection() {
        let w = |c: &str| simple_fields(c);
        assert!(is_interactive_command(&w("gdb ./a.out")));
        assert!(is_interactive_command(&w("python3")));
        assert!(is_interactive_command(&w("python3 -m pdb x.py")));
        assert!(!is_interactive_command(&w("python3 script.py")));
        assert!(!is_interactive_command(&w("python3 -c 'print(1)'")));
        assert!(is_interactive_command(&w("node")));
        assert!(!is_interactive_command(&w("node index.js")));
        assert!(is_interactive_command(&w("make && less out.txt")));
        assert!(is_interactive_command(&w("FOO=1 sudo vim x")));
        assert!(!is_interactive_command(&w("bash -c ls")));
        assert!(is_interactive_command(&w("bash")));
        assert!(!is_interactive_command(&w("pwsh -Command Get-Date")));
        assert!(has_interactive_shell_flag(&s(&["-i"])));
        assert!(!has_interactive_shell_flag(&s(&["-c", "x -i"])));
    }

    #[test]
    fn pty_flags_and_env() {
        let args = s(&["--pty", "--pty", "-c", "x"]);
        let (rest, forced) = strip_pty_flags(&args);
        assert!(forced);
        assert_eq!(rest, &s(&["-c", "x"])[..]);
        let env = vec![(ENV_FORCE_PTY.to_string(), "Yes".to_string())];
        assert!(env_forces_pty(&env));
        let env = vec![
            ("FUSEBOX_TOKEN".to_string(), "x".to_string()),
            ("ANTHROPIC_API_KEY".to_string(), "k".to_string()),
            ("PATH".to_string(), "/bin".to_string()),
        ];
        let m = host_env(&env);
        assert_eq!(m.len(), 1);
        assert_eq!(m["PATH"], "/bin");
    }

    #[test]
    fn clean_path_matches_go() {
        assert_eq!(clean_path("/workspace/"), "/workspace");
        assert_eq!(clean_path("/workspace/./a/../b"), "/workspace/b");
        assert_eq!(clean_path("/.."), "/");
        assert_eq!(clean_path("a/../../b"), "../b");
        assert_eq!(clean_path(""), ".");
    }
}
