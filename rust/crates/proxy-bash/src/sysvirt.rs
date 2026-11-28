//! Virtualized system inspection commands answered from the host snapshot and the session vPID
//! table (Go `internal/bashproxy/sysvirt.go`); output is byte-compatible with the Go renderer.

use std::io::Write;

use fusebox_protocol::control::SysSnapshotResult;

pub type KillFn<'a> = dyn FnMut(i64, &str) -> Result<(), String> + 'a;

/// Returns `Some(exit_code)` when `exe` was handled locally.
pub fn handle_system_command(
    exe: &str,
    args: &[String],
    snap: &SysSnapshotResult,
    kill: &mut KillFn<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Option<i32> {
    let m = &snap.host_metrics;
    let or = |s: &str, d: &str| {
        if s.is_empty() {
            d.to_string()
        } else {
            s.to_string()
        }
    };
    let rc = match exe {
        "top" | "htop" => {
            let _ = writeln!(
                err,
                "fusebox: interactive full-screen '{exe}' is not supported; use one-shot 'ps aux' and 'df -h' instead"
            );
            1
        }
        "uname" => render_uname(args, snap, out),
        "hostname" => {
            let _ = writeln!(out, "{}", or(&m.hostname, "fusebox-host"));
            0
        }
        "nproc" => {
            let cores = if m.cpu_cores <= 0 { 4 } else { m.cpu_cores };
            let _ = writeln!(out, "{cores}");
            0
        }
        "whoami" => {
            let _ = writeln!(out, "{}", or(&m.username, "developer"));
            0
        }
        "id" => {
            let u = or(&m.username, "developer");
            match args.first().map(String::as_str) {
                Some("-u") => {
                    let _ = writeln!(out, "{}", m.uid);
                }
                Some("-un") => {
                    let _ = writeln!(out, "{u}");
                }
                _ => {
                    let _ = writeln!(
                        out,
                        "uid={}({u}) gid={}({u}) groups={}({u})",
                        m.uid, m.gid, m.gid
                    );
                }
            }
            0
        }
        "free" => render_free(args, snap, out),
        "df" => render_df(args, snap, out),
        "date" => render_date(args, snap, out),
        "ps" => render_ps(snap, out),
        "kill" => handle_kill(args, kill, err),
        _ => return None,
    };
    Some(rc)
}

fn linux_arch(goarch: &str) -> &str {
    match goarch {
        "amd64" | "" => "x86_64",
        "arm64" => "aarch64",
        "386" => "i686",
        other => other,
    }
}

fn render_uname(args: &[String], snap: &SysSnapshotResult, out: &mut dyn Write) -> i32 {
    let m = &snap.host_metrics;
    let arch = linux_arch(&m.host_arch);
    let hn = if m.hostname.is_empty() {
        "fusebox-host"
    } else {
        &m.hostname
    };
    let rel = "6.12.0-fusebox";
    if args.is_empty() {
        let _ = writeln!(out, "Linux");
        return 0;
    }
    for a in args {
        let line = match a.as_str() {
            "-a" | "--all" => format!("Linux {hn} {rel} #1 SMP PREEMPT_DYNAMIC {arch} GNU/Linux"),
            "-m" | "--machine" => arch.to_string(),
            "-n" | "--nodename" => hn.to_string(),
            "-r" | "--kernel-release" => rel.to_string(),
            "-s" | "--kernel-name" => "Linux".to_string(),
            _ => continue,
        };
        let _ = writeln!(out, "{line}");
        return 0;
    }
    let _ = writeln!(out, "Linux {hn} {rel} {arch} GNU/Linux");
    0
}

fn render_free(args: &[String], snap: &SysSnapshotResult, out: &mut dyn Write) -> i32 {
    let m = &snap.host_metrics;
    let (total, free) = if m.total_mem_bytes == 0 {
        (16u64 << 30, 8u64 << 30)
    } else {
        (m.total_mem_bytes, m.free_mem_bytes)
    };
    let used = total.saturating_sub(free);
    let mut human = false;
    let mut div = 1024u64;
    for a in args {
        match a.as_str() {
            "-h" | "--human" => human = true,
            "-m" => div = 1 << 20,
            "-g" => div = 1 << 30,
            "-b" => div = 1,
            _ => {}
        }
    }
    let _ = writeln!(
        out,
        "               total        used        free      shared  buff/cache   available"
    );
    if human {
        let _ = writeln!(
            out,
            "Mem:      {:>10}  {:>10}  {:>10}        0.0B        0.0B  {:>10}",
            human_bytes(total),
            human_bytes(used),
            human_bytes(free),
            human_bytes(free)
        );
        let _ = writeln!(out, "Swap:           0.0B        0.0B        0.0B");
        return 0;
    }
    let _ = writeln!(
        out,
        "Mem:      {:>10}  {:>10}  {:>10}           0           0  {:>10}",
        total / div,
        used / div,
        free / div,
        free / div
    );
    let _ = writeln!(out, "Swap:              0           0           0");
    0
}

fn render_df(args: &[String], snap: &SysSnapshotResult, out: &mut dyn Write) -> i32 {
    let m = &snap.host_metrics;
    let (total, free) = if m.total_disk_bytes == 0 {
        (256u64 << 30, 128u64 << 30)
    } else {
        (m.total_disk_bytes, m.free_disk_bytes)
    };
    let used = total.saturating_sub(free);
    let pct = (used * 100).checked_div(total).unwrap_or(0);
    let ws = if snap.workspace_mount.is_empty() {
        "/workspace"
    } else {
        &snap.workspace_mount
    };
    let human = args.iter().any(|a| a.starts_with('-') && a.contains('h'));
    if human {
        let _ = writeln!(out, "Filesystem      Size  Used Avail Use% Mounted on");
        let _ = writeln!(
            out,
            "fusebox:host  {:>6} {:>5} {:>5} {:>3}% {ws}",
            human_bytes(total),
            human_bytes(used),
            human_bytes(free),
            pct
        );
        return 0;
    }
    let _ = writeln!(
        out,
        "Filesystem     1K-blocks      Used Available Use% Mounted on"
    );
    let _ = writeln!(
        out,
        "fusebox:host  {:>10} {:>9} {:>9} {:>3}% {ws}",
        total / 1024,
        used / 1024,
        free / 1024,
        pct
    );
    0
}

fn render_date(args: &[String], snap: &SysSnapshotResult, out: &mut dyn Write) -> i32 {
    let m = &snap.host_metrics;
    let ns = if m.host_time_unix_ns > 0 {
        m.host_time_unix_ns
    } else {
        now_unix_ns()
    };
    let zone = if m.timezone.is_empty() {
        "UTC"
    } else {
        &m.timezone
    };
    let mut t = Civil::from_unix(ns.div_euclid(1_000_000_000), m.utc_offset_sec, zone);
    for a in args {
        if a == "-u" || a == "--utc" {
            t = Civil::from_unix(t.unix, 0, "UTC");
        }
        if a == "-R" || a == "--rfc-email" {
            let _ = writeln!(out, "{}", t.rfc1123z());
            return 0;
        }
        if a.starts_with("-I") {
            let _ = writeln!(out, "{}", t.rfc3339());
            return 0;
        }
        if let Some(f) = a.strip_prefix('+') {
            let _ = writeln!(out, "{}", t.strftime_subset(f));
            return 0;
        }
    }
    let _ = writeln!(out, "{}", t.unix_date());
    0
}

fn render_ps(snap: &SysSnapshotResult, out: &mut dyn Write) -> i32 {
    let m = &snap.host_metrics;
    let user = if m.username.is_empty() {
        "developer"
    } else {
        &m.username
    };
    let _ = writeln!(
        out,
        "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"
    );
    let _ = writeln!(
        out,
        "{user:<10} {:>5}  0.0  0.1   8192  2048 ?        Ss   00:00   0:00 /bin/proxy-bash",
        1
    );
    for p in &snap.processes {
        let start = if p.started_at_ns > 0 {
            let t = Civil::from_unix(
                p.started_at_ns.div_euclid(1_000_000_000),
                m.utc_offset_sec,
                "",
            );
            format!("{:02}:{:02}", t.hour, t.min)
        } else {
            "00:00".into()
        };
        let _ = writeln!(
            out,
            "{user:<10} {:>5}  1.0  0.5  65536 16384 ?        Rl   {start}   0:00 {}",
            p.vpid, p.command
        );
    }
    0
}

fn handle_kill(args: &[String], kill: &mut KillFn<'_>, err: &mut dyn Write) -> i32 {
    let mut sig = "SIGTERM".to_string();
    let mut targets = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-s" && i + 1 < args.len() {
            sig = normalize_signal(&args[i + 1]);
            i += 2;
            continue;
        }
        if a.len() > 1 && a.starts_with('-') {
            sig = match a.parse::<i64>() {
                Ok(n) => normalize_signal(&(-n).to_string()),
                Err(_) => normalize_signal(&a[1..]),
            };
            i += 1;
            continue;
        }
        match a.parse::<i64>() {
            Ok(pid) => targets.push(pid),
            Err(_) => {
                let _ = writeln!(err, "kill: {a}: arguments must be process or job IDs");
                return 1;
            }
        }
        i += 1;
    }
    if targets.is_empty() {
        let _ = writeln!(err, "kill: usage: kill [-s sigspec | -sigspec] pid ...");
        return 1;
    }
    let mut rc = 0;
    for vpid in targets {
        if let Err(e) = kill(vpid, &sig) {
            let _ = writeln!(err, "{e}");
            rc = 1;
        }
    }
    rc
}

pub fn normalize_signal(s: &str) -> String {
    match s.trim().to_uppercase().as_str() {
        "9" | "KILL" | "SIGKILL" => "SIGKILL",
        "2" | "INT" | "SIGINT" => "SIGINT",
        _ => "SIGTERM",
    }
    .to_string()
}

pub fn human_bytes(b: u64) -> String {
    const UNIT: u64 = 1024;
    if b < UNIT {
        return format!("{b}B");
    }
    let (mut div, mut exp) = (UNIT, 0usize);
    let mut n = b / UNIT;
    while n >= UNIT && exp < 4 {
        div *= UNIT;
        exp += 1;
        n /= UNIT;
    }
    format!(
        "{:.1}{}i",
        b as f64 / div as f64,
        "KMGTPE".as_bytes()[exp] as char
    )
}

fn now_unix_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Broken-down time in a fixed-offset zone (Go `time.FixedZone`).
#[derive(Debug, Clone, PartialEq)]
pub struct Civil {
    pub unix: i64,
    pub offset: i64,
    pub zone: String,
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub min: u32,
    pub sec: u32,
    pub weekday: usize,
}

impl Civil {
    pub fn from_unix(unix: i64, offset: i64, zone: &str) -> Civil {
        let local = unix + offset;
        let days = local.div_euclid(86_400);
        let secs = local.rem_euclid(86_400);
        // Howard Hinnant's civil_from_days.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let year = yoe + era * 400 + i64::from(month <= 2);
        Civil {
            unix,
            offset,
            zone: zone.to_string(),
            year,
            month,
            day,
            hour: (secs / 3600) as u32,
            min: (secs % 3600 / 60) as u32,
            sec: (secs % 60) as u32,
            weekday: (days + 4).rem_euclid(7) as usize,
        }
    }

    fn zone_abbrev(&self) -> String {
        if !self.zone.is_empty() {
            return self.zone.clone();
        }
        // Go prints the numeric offset for unnamed fixed zones.
        let (sign, abs) = if self.offset < 0 {
            ('-', -self.offset)
        } else {
            ('+', self.offset)
        };
        let (h, m) = (abs / 3600, abs % 3600 / 60);
        if m == 0 {
            format!("{sign}{h:02}")
        } else {
            format!("{sign}{h:02}{m:02}")
        }
    }

    fn numeric_offset(&self, colon: bool) -> String {
        let (sign, abs) = if self.offset < 0 {
            ('-', -self.offset)
        } else {
            ('+', self.offset)
        };
        let (h, m) = (abs / 3600, abs % 3600 / 60);
        if colon {
            format!("{sign}{h:02}:{m:02}")
        } else {
            format!("{sign}{h:02}{m:02}")
        }
    }

    fn hms(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.min, self.sec)
    }

    /// `Mon, 02 Jan 2006 15:04:05 -0700`
    pub fn rfc1123z(&self) -> String {
        format!(
            "{}, {:02} {} {} {} {}",
            WEEKDAYS[self.weekday],
            self.day,
            MONTHS[self.month as usize - 1],
            self.year,
            self.hms(),
            self.numeric_offset(false)
        )
    }

    /// `2006-01-02T15:04:05Z07:00`
    pub fn rfc3339(&self) -> String {
        let off = if self.offset == 0 {
            "Z".to_string()
        } else {
            self.numeric_offset(true)
        };
        format!(
            "{:04}-{:02}-{:02}T{}{off}",
            self.year,
            self.month,
            self.day,
            self.hms()
        )
    }

    /// `Mon Jan _2 15:04:05 MST 2006`
    pub fn unix_date(&self) -> String {
        format!(
            "{} {} {:>2} {} {} {}",
            WEEKDAYS[self.weekday],
            MONTHS[self.month as usize - 1],
            self.day,
            self.hms(),
            self.zone_abbrev(),
            self.year
        )
    }

    /// `%Y %m %d %H %M %S %Z %z %s`; anything else is copied verbatim.
    pub fn strftime_subset(&self, f: &str) -> String {
        let mut out = String::with_capacity(f.len() + 16);
        let mut chars = f.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            let rep = match chars.peek() {
                Some('Y') => format!("{:04}", self.year),
                Some('m') => format!("{:02}", self.month),
                Some('d') => format!("{:02}", self.day),
                Some('H') => format!("{:02}", self.hour),
                Some('M') => format!("{:02}", self.min),
                Some('S') => format!("{:02}", self.sec),
                Some('Z') => self.zone_abbrev(),
                Some('z') => self.numeric_offset(false),
                Some('s') => self.unix.to_string(),
                _ => {
                    out.push('%');
                    continue;
                }
            };
            chars.next();
            out.push_str(&rep);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fusebox_protocol::control::PidEntry;
    use fusebox_protocol::HostMetrics;

    fn snap() -> SysSnapshotResult {
        SysSnapshotResult {
            session_id: "s".into(),
            workspace_mount: "/workspace".into(),
            host_metrics: HostMetrics {
                hostname: "devbox".into(),
                username: "dev".into(),
                uid: 1000,
                gid: 1000,
                host_arch: "arm64".into(),
                cpu_cores: 12,
                total_mem_bytes: 32 << 30,
                free_mem_bytes: 20 << 30,
                total_disk_bytes: 1 << 40,
                free_disk_bytes: 1 << 39,
                timezone: "CET".into(),
                utc_offset_sec: 3600,
                // 2026-11-28T10:20:30Z (a Saturday)
                host_time_unix_ns: 1_795_861_230_000_000_000,
                ..Default::default()
            },
            processes: vec![PidEntry {
                vpid: 1200,
                exec_id: "e".into(),
                command: "npm run dev".into(),
                started_at_ns: 1_795_861_230_000_000_000,
                running: true,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn run(exe: &str, args: &[&str]) -> (Option<i32>, String, String, Vec<(i64, String)>) {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let mut kills = Vec::new();
        let rc = handle_system_command(
            exe,
            &args,
            &snap(),
            &mut |v, s| {
                kills.push((v, s.to_string()));
                if v == 9999 {
                    Err(format!("kill: ({v}) - No such process"))
                } else {
                    Ok(())
                }
            },
            &mut o,
            &mut e,
        );
        (
            rc,
            String::from_utf8(o).unwrap(),
            String::from_utf8(e).unwrap(),
            kills,
        )
    }

    #[test]
    fn uname_nproc_id() {
        assert_eq!(run("uname", &[]).1, "Linux\n");
        assert_eq!(run("uname", &["-m"]).1, "aarch64\n");
        assert_eq!(
            run("uname", &["-a"]).1,
            "Linux devbox 6.12.0-fusebox #1 SMP PREEMPT_DYNAMIC aarch64 GNU/Linux\n"
        );
        assert_eq!(run("nproc", &[]).1, "12\n");
        assert_eq!(
            run("id", &[]).1,
            "uid=1000(dev) gid=1000(dev) groups=1000(dev)\n"
        );
        assert_eq!(run("top", &[]).0, Some(1));
        assert_eq!(run("ls", &[]).0, None);
    }

    #[test]
    fn free_df_ps() {
        let free = run("free", &["-h"]).1;
        assert!(
            free.contains("Mem:          32.0Gi      12.0Gi      20.0Gi"),
            "{free}"
        );
        let df = run("df", &["-h"]).1;
        assert!(
            df.contains("fusebox:host   1.0Ti 512.0Gi 512.0Gi  50% /workspace"),
            "{df}"
        );
        let ps = run("ps", &["aux"]).1;
        assert!(
            ps.contains(
                "dev         1200  1.0  0.5  65536 16384 ?        Rl   11:20   0:00 npm run dev"
            ),
            "{ps}"
        );
    }

    #[test]
    fn kill_parses_signals() {
        let (rc, _, _, k) = run("kill", &["-9", "1200"]);
        assert_eq!(rc, Some(0));
        assert_eq!(k, vec![(1200, "SIGKILL".to_string())]);
        let (_, _, _, k) = run("kill", &["-s", "INT", "1201"]);
        assert_eq!(k, vec![(1201, "SIGINT".to_string())]);
        let (rc, _, e, _) = run("kill", &["9999"]);
        assert_eq!(rc, Some(1));
        assert_eq!(e, "kill: (9999) - No such process\n");
        assert_eq!(run("kill", &[]).0, Some(1));
        assert_eq!(
            run("kill", &["abc"]).2,
            "kill: abc: arguments must be process or job IDs\n"
        );
    }

    #[test]
    fn date_formats_match_go_layouts() {
        assert_eq!(run("date", &[]).1, "Sat Nov 28 11:20:30 CET 2026\n");
        assert_eq!(run("date", &["-u"]).1, "Sat Nov 28 10:20:30 UTC 2026\n");
        assert_eq!(run("date", &["-R"]).1, "Sat, 28 Nov 2026 11:20:30 +0100\n");
        assert_eq!(run("date", &["-Iseconds"]).1, "2026-11-28T11:20:30+01:00\n");
        assert_eq!(run("date", &["-u", "-I"]).1, "2026-11-28T10:20:30Z\n");
        assert_eq!(
            run("date", &["+%Y-%m-%d %H:%M:%S %z %s %q"]).1,
            "2026-11-28 11:20:30 +0100 1795861230 %q\n"
        );
        let early = Civil::from_unix(0, 0, "UTC");
        assert_eq!(early.unix_date(), "Thu Jan  1 00:00:00 UTC 1970");
        let leap = Civil::from_unix(951_782_400, 0, "UTC");
        assert_eq!((leap.year, leap.month, leap.day), (2000, 2, 29));
    }

    #[test]
    fn human_bytes_matches_go() {
        assert_eq!(human_bytes(512), "512B");
        assert_eq!(human_bytes(1536), "1.5Ki");
        assert_eq!(human_bytes(32 << 30), "32.0Gi");
    }
}
