//! Method names for Fuse-Box v1.

pub const CANCEL: &str = "rpc.cancel";

pub const SESSION_OPEN: &str = "session.open";
pub const SESSION_CLOSE: &str = "session.close";
pub const SESSION_PING: &str = "session.ping";
pub const SYS_INFO: &str = "sys.info";

pub const FS_STAT: &str = "fs.stat";
pub const FS_BATCH_STAT: &str = "fs.batch_stat";
pub const FS_LIST_DIR: &str = "fs.list_dir";
pub const FS_OPEN: &str = "fs.open";
pub const FS_OPEN_READ: &str = "fs.open_read";
pub const FS_READ_ALL: &str = "fs.read_all";
pub const FS_READ_AT: &str = "fs.read_at";
pub const FS_WRITE_ALL: &str = "fs.write_all";
pub const FS_CREATE: &str = "fs.create";
pub const FS_WRITE_AT: &str = "fs.write_at";
pub const FS_FLUSH: &str = "fs.flush";
pub const FS_CLOSE: &str = "fs.close";
pub const FS_TRUNCATE: &str = "fs.truncate";
pub const FS_SET_MTIME: &str = "fs.set_mtime";
pub const FS_UNLINK: &str = "fs.unlink";
pub const FS_MKDIR: &str = "fs.mkdir";
pub const FS_RMDIR: &str = "fs.rmdir";
pub const FS_RENAME: &str = "fs.rename";
pub const FS_READ_LINK: &str = "fs.read_link";
pub const FS_SYMLINK: &str = "fs.symlink";
pub const FS_LINK: &str = "fs.link";
pub const FS_SET_MODE: &str = "fs.set_mode";
pub const FS_WATCH_EVENT: &str = "fs.watch_event";

pub const EXEC_START: &str = "exec.start";
pub const EXEC_STATUS: &str = "exec.status";
pub const EXEC_STDIN: &str = "exec.stdin";
pub const EXEC_SIGNAL: &str = "exec.signal";
pub const EXEC_LIST: &str = "exec.list";
pub const EXEC_RESIZE: &str = "exec.resize";
pub const EXEC_OUTPUT: &str = "exec.output";
pub const EXEC_EXIT: &str = "exec.exit";

pub const NET_OPEN: &str = "net.open";
pub const NET_DATA: &str = "net.data";
pub const NET_CLOSE: &str = "net.close";

pub const AUDIT_REPORT: &str = "audit.report";

/// Methods that are safe to transparently retry across a reconnect without an idempotency key.
pub fn is_read_only(method: &str) -> bool {
    matches!(
        method,
        SESSION_PING
            | SYS_INFO
            | FS_STAT
            | FS_BATCH_STAT
            | FS_LIST_DIR
            | FS_READ_ALL
            | FS_READ_LINK
            | EXEC_STATUS
            | EXEC_LIST
    )
}
