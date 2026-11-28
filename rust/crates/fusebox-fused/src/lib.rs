//! Guest-side daemon of Fuse-Box: mounts the host workspace through FUSE and serves `ctrl.sock`
//! for proxy-bash. Wire-compatible with the Go `fusebox-fused`.

pub mod cache;
mod control_server;
pub mod controller;
pub mod flags;
pub mod fs;
pub mod pidmap;
pub mod vpath;
pub mod vproc;

pub use controller::{Controller, ControllerConfig};

/// Prints a line to stderr prefixed like Go's default `log` package (`2006/01/02 15:04:05 `).
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("{} {}", $crate::log_timestamp(), format_args!($($arg)*))
    };
}

#[doc(hidden)]
pub fn log_timestamp() -> String {
    // SAFETY: `time` and `localtime_r` only write into the provided out-parameters.
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        format!(
            "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}
