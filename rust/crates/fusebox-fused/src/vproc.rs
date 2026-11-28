//! Synthetic `/proc` + `/sys` overlay staged for sandbox bind-mounts (Go `internal/vproc`).

use std::fmt::Write as _;
use std::io;
use std::path::Path;

use fusebox_protocol::HostMetrics;

use crate::pidmap::{PidTable, FIRST_VPID};

pub fn render_cpuinfo(m: &HostMetrics) -> String {
    let cores = if m.cpu_cores <= 0 { 4 } else { m.cpu_cores };
    let model = if m.cpu_model.is_empty() {
        "FuseBox Virtualized Host CPU"
    } else {
        &m.cpu_model
    };
    let mut b = String::new();
    for i in 0..cores {
        let _ = write!(
            b,
            "processor\t: {i}\nvendor_id\t: GenuineIntel\nmodel name\t: {model}\ncpu MHz\t\t: 3200.000\n\
             cache size\t: 16384 KB\nphysical id\t: 0\nsiblings\t: {cores}\ncore id\t\t: {i}\ncpu cores\t: {cores}\n\n"
        );
    }
    b
}

pub fn render_meminfo(m: &HostMetrics) -> String {
    let mut total_kb = m.total_mem_bytes / 1024;
    if total_kb == 0 {
        total_kb = 16 * 1024 * 1024;
    }
    let mut free_kb = m.free_mem_bytes / 1024;
    if free_kb == 0 || free_kb > total_kb {
        free_kb = total_kb / 2;
    }
    format!(
        "MemTotal:       {total_kb:>8} kB\nMemFree:        {free_kb:>8} kB\nMemAvailable:   {free_kb:>8} kB\n\
         Buffers:        {:>8} kB\nCached:         {:>8} kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n",
        total_kb / 32,
        free_kb / 4
    )
}

pub fn render_uptime(m: &HostMetrics) -> String {
    let up = if m.uptime_seconds == 0 {
        3600
    } else {
        m.uptime_seconds
    };
    let cores = if m.cpu_cores <= 0 {
        1
    } else {
        m.cpu_cores as u64
    };
    format!("{up}.00 {}.00\n", up * cores * 8 / 10)
}

pub fn render_loadavg(pids: &PidTable) -> String {
    let running = 1 + pids.active_entries().len();
    let last = pids.last_vpid().max(FIRST_VPID);
    format!("0.20 0.18 0.15 {running}/{} {last}\n", running + 4)
}

pub fn materialize_overlay(dir: &Path, m: &HostMetrics, pids: &PidTable) -> io::Result<()> {
    let proc_dir = dir.join("proc");
    let sys_cpu = dir.join("sys/devices/system/cpu");
    std::fs::create_dir_all(&proc_dir)?;
    std::fs::create_dir_all(&sys_cpu)?;
    let cores = m.cpu_cores.max(1);
    let online = if cores > 1 {
        format!("0-{}\n", cores - 1)
    } else {
        "0\n".to_string()
    };
    let files = [
        (proc_dir.join("cpuinfo"), render_cpuinfo(m)),
        (proc_dir.join("meminfo"), render_meminfo(m)),
        (proc_dir.join("uptime"), render_uptime(m)),
        (proc_dir.join("loadavg"), render_loadavg(pids)),
        (
            proc_dir.join("version"),
            format!(
                "Linux version 6.12.0-fusebox ({}@{}) #1 SMP PREEMPT_DYNAMIC\n",
                m.username, m.hostname
            ),
        ),
        (sys_cpu.join("online"), online.clone()),
        (sys_cpu.join("present"), online),
    ];
    for (p, content) in files {
        std::fs::write(p, content)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_like_go() {
        let m = HostMetrics {
            cpu_cores: 2,
            total_mem_bytes: 8 * 1024 * 1024 * 1024,
            free_mem_bytes: 2 * 1024 * 1024 * 1024,
            uptime_seconds: 100,
            ..Default::default()
        };
        assert_eq!(render_cpuinfo(&m).matches("processor\t:").count(), 2);
        assert!(render_meminfo(&m).starts_with("MemTotal:        8388608 kB\n"));
        assert_eq!(render_uptime(&m), "100.00 160.00\n");
        let pids = PidTable::default();
        assert_eq!(render_loadavg(&pids), "0.20 0.18 0.15 1/5 1200\n");
    }

    #[test]
    fn materializes_files() {
        let dir = std::env::temp_dir().join(format!("fbx-vproc-test-{}", std::process::id()));
        materialize_overlay(&dir, &HostMetrics::default(), &PidTable::default()).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("sys/devices/system/cpu/online")).unwrap(),
            "0\n"
        );
        assert!(dir.join("proc/cpuinfo").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
