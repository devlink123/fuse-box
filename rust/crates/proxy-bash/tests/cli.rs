//! Binary-level checks that need no host: fail-closed when `FUSEBOX_CONTROL_SOCK` is absent
//! unless `FUSEBOX_ALLOW_LOCAL_FALLBACK=1` is set (and builds the binary for interop).

use std::process::Command;

fn proxy_bash() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_proxy-bash"));
    c.env_remove("FUSEBOX_CONTROL_SOCK");
    c.env_remove("FUSEBOX_ALLOW_LOCAL_FALLBACK");
    c
}

#[test]
fn missing_control_socket_fails_closed() {
    let out = proxy_bash().args(["-c", "echo never"]).output().unwrap();
    assert_eq!(out.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&out.stderr).contains("FUSEBOX_CONTROL_SOCK is not set"));
}

#[test]
fn local_fallback_preserves_streams_and_exit_code() {
    let out = proxy_bash()
        .env("FUSEBOX_ALLOW_LOCAL_FALLBACK", "1")
        .args(["-c", "echo out; echo err >&2; exit 7"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(7));
    assert_eq!(out.stdout, b"out\n");
    assert_eq!(out.stderr, b"err\n");
}

#[test]
fn pty_flag_is_stripped_before_local_bash() {
    let out = proxy_bash()
        .env("FUSEBOX_ALLOW_LOCAL_FALLBACK", "1")
        .args(["--pty", "-c", "echo $0-ok"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).ends_with("-ok\n"));
}

#[test]
fn unreachable_control_socket_reports_126() {
    let out = proxy_bash()
        .env("FUSEBOX_CONTROL_SOCK", "/nonexistent/fusebox-ctrl.sock")
        .env("FUSEBOX_WORKSPACE", "/")
        .current_dir("/")
        .args(["-c", "echo never"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(126));
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("fusebox: host proxy unavailable"));
}
