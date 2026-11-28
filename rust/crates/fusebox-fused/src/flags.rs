//! Command-line parsing compatible with the Go `fusebox-fused` (Go `flag` package semantics:
//! `-name value`, `-name=value`, `--name ...`, booleans only as `-name` / `-name=bool`, parsing
//! stops at the first non-flag argument or `--`).

use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    pub server: String,
    pub token: String,
    pub session: String,
    pub mount: String,
    pub control_sock: String,
    pub vproc_dir: String,
    pub allow_other: bool,
    pub debug_fuse: bool,
    pub simulated_rtt: Duration,
    pub forward: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum FlagError {
    Help,
    Invalid(String),
}

const USAGE: &str = "Usage of fusebox-fused:
  -server string
    \tHost Agent WebSocket tunnel URL (default \"ws://127.0.0.1:8765/v1/tunnel\"; alias -agent)
  -token string
    \tTunnel Bearer authentication token (default $FUSEBOX_TOKEN)
  -session string
    \tSession identifier
  -mount string
    \tLocal directory to mount FUSE workspace on (default \"/workspace\")
  -control-sock string
    \tUnix domain socket path for proxy-bash (default \"/tmp/fusebox-ctrl.sock\")
  -vproc-dir string
    \tDirectory for synthetic /proc and /sys files (default \"/tmp/fusebox-vproc\")
  -allow-other
    \tEnable FUSE allow_other mount option
  -debug-fuse
    \tEnable verbose FUSE kernel debug logging
  -simulated-rtt duration
    \tArtificial RTT latency for testing
  -forward value
    \tTCP port forward in [localPort:]remotePort format (repeatable; alias -forward-port)
";

pub fn usage() -> &'static str {
    USAGE
}

impl Options {
    pub fn defaults(env: impl Fn(&str) -> Option<String>) -> Options {
        Options {
            server: "ws://127.0.0.1:8765/v1/tunnel".into(),
            token: env("FUSEBOX_TOKEN").unwrap_or_default(),
            session: String::new(),
            mount: "/workspace".into(),
            control_sock: env("FUSEBOX_CONTROL_SOCK")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/tmp/fusebox-ctrl.sock".into()),
            vproc_dir: "/tmp/fusebox-vproc".into(),
            allow_other: false,
            debug_fuse: false,
            simulated_rtt: Duration::ZERO,
            forward: Vec::new(),
        }
    }

    pub fn parse<S: AsRef<str>>(
        args: &[S],
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Options, FlagError> {
        let mut o = Options::defaults(env);
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_ref();
            i += 1;
            if arg == "--" || !arg.starts_with('-') || arg == "-" {
                break;
            }
            let body = arg.strip_prefix("--").unwrap_or(&arg[1..]);
            if body.is_empty() || body.starts_with('-') || body.starts_with('=') {
                return Err(FlagError::Invalid(format!("bad flag syntax: {arg}")));
            }
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            if name == "h" || name == "help" {
                return Err(FlagError::Help);
            }
            if let Some(slot) = o.bool_flag(name) {
                *slot = match inline.as_deref() {
                    None => true,
                    Some(v) => parse_bool(v).ok_or_else(|| {
                        FlagError::Invalid(format!(
                            "invalid boolean value {v:?} for -{name}: parse error"
                        ))
                    })?,
                };
                continue;
            }
            let value = match inline {
                Some(v) => v,
                None => {
                    let Some(v) = args.get(i) else {
                        return Err(FlagError::Invalid(format!(
                            "flag needs an argument: -{name}"
                        )));
                    };
                    i += 1;
                    v.as_ref().to_string()
                }
            };
            match name {
                "server" | "agent" => o.server = value,
                "token" => o.token = value,
                "session" => o.session = value,
                "mount" => o.mount = value,
                "control-sock" => o.control_sock = value,
                "vproc-dir" => o.vproc_dir = value,
                "simulated-rtt" => {
                    o.simulated_rtt = parse_go_duration(&value).ok_or_else(|| {
                        FlagError::Invalid(format!(
                            "invalid value {value:?} for flag -simulated-rtt: parse error"
                        ))
                    })?
                }
                "forward" | "forward-port" => o.forward.push(value),
                _ => {
                    return Err(FlagError::Invalid(format!(
                        "flag provided but not defined: -{name}"
                    )))
                }
            }
        }
        Ok(o)
    }

    fn bool_flag(&mut self, name: &str) -> Option<&mut bool> {
        match name {
            "allow-other" => Some(&mut self.allow_other),
            "debug-fuse" => Some(&mut self.debug_fuse),
            _ => None,
        }
    }
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Parses Go `time.ParseDuration` syntax (`300ms`, `1.5s`, `2h45m`, `0`).
pub fn parse_go_duration(s: &str) -> Option<Duration> {
    let s = s.strip_prefix('+').unwrap_or(s);
    if s == "0" {
        return Some(Duration::ZERO);
    }
    if s.is_empty() || s.starts_with('-') {
        return None;
    }
    let mut total = 0f64;
    let mut rest = s;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if num_end == 0 {
            return None;
        }
        let n: f64 = rest[..num_end].parse().ok()?;
        rest = &rest[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let nanos_per_unit = match &rest[..unit_end] {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3600e9,
            _ => return None,
        };
        rest = &rest[unit_end..];
        total += n * nanos_per_unit;
    }
    Some(Duration::from_nanos(total.round() as u64))
}

/// Parses a `[localPort:]remotePort` forward spec (Go `parsePortSpec`).
pub fn parse_port_spec(s: &str) -> Result<(u16, u16), String> {
    let parts: Vec<&str> = s.split(':').collect();
    let port = |p: &str| {
        p.parse::<u16>()
            .map_err(|_| format!("strconv.Atoi: parsing {p:?}: invalid syntax"))
    };
    match parts.as_slice() {
        [p] => {
            let p = port(p)?;
            Ok((p, p))
        }
        [l, r] => Ok((port(l)?, port(r)?)),
        _ => Err("expected PORT or LOCAL_PORT:REMOTE_PORT".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn defaults_match_go() {
        let o = Options::parse::<&str>(&[], no_env).unwrap();
        assert_eq!(o.server, "ws://127.0.0.1:8765/v1/tunnel");
        assert_eq!(o.mount, "/workspace");
        assert_eq!(o.control_sock, "/tmp/fusebox-ctrl.sock");
        assert_eq!(o.vproc_dir, "/tmp/fusebox-vproc");
        assert!(!o.allow_other);
    }

    #[test]
    fn single_and_double_dash_forms() {
        let args = [
            "-server",
            "ws://h:1/v1/tunnel",
            "--token=abc",
            "--mount",
            "/mnt/ws",
            "-allow-other",
            "--debug-fuse=false",
            "-simulated-rtt=50ms",
            "--forward",
            "3000",
            "-forward-port=8080:80",
            "--agent",
            "ws://other/v1/tunnel",
        ];
        let o = Options::parse(&args, no_env).unwrap();
        assert_eq!(o.server, "ws://other/v1/tunnel");
        assert_eq!(o.token, "abc");
        assert_eq!(o.mount, "/mnt/ws");
        assert!(o.allow_other);
        assert!(!o.debug_fuse);
        assert_eq!(o.simulated_rtt, Duration::from_millis(50));
        assert_eq!(o.forward, vec!["3000", "8080:80"]);
    }

    #[test]
    fn env_fallbacks_and_errors() {
        let env = |k: &str| match k {
            "FUSEBOX_TOKEN" => Some("t0k".to_string()),
            "FUSEBOX_CONTROL_SOCK" => Some("/run/x.sock".to_string()),
            _ => None,
        };
        let o = Options::parse::<&str>(&[], env).unwrap();
        assert_eq!(o.token, "t0k");
        assert_eq!(o.control_sock, "/run/x.sock");
        assert_eq!(Options::parse(&["-h"], no_env), Err(FlagError::Help));
        assert!(matches!(
            Options::parse(&["-nope"], no_env),
            Err(FlagError::Invalid(_))
        ));
        assert!(matches!(
            Options::parse(&["-token"], no_env),
            Err(FlagError::Invalid(_))
        ));
        // Positional arguments stop flag parsing like Go.
        let o = Options::parse(&["extra", "-token", "x"], no_env).unwrap();
        assert_eq!(o.token, "");
    }

    #[test]
    fn go_durations_and_port_specs() {
        assert_eq!(parse_go_duration("0"), Some(Duration::ZERO));
        assert_eq!(parse_go_duration("1.5s"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_go_duration("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_go_duration("250us"), Some(Duration::from_micros(250)));
        assert_eq!(parse_go_duration("5"), None);
        assert_eq!(parse_port_spec("3000"), Ok((3000, 3000)));
        assert_eq!(parse_port_spec("8080:80"), Ok((8080, 80)));
        assert!(parse_port_spec("1:2:3").is_err());
    }
}
