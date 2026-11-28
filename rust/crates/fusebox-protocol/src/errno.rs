use std::fmt;
use std::io;

/// POSIX errno names carried in `RPCError.errno` (Go `internal/protocol` `Errno*` constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Errno {
    NoEnt,
    Exist,
    Acces,
    Perm,
    Busy,
    Again,
    Inval,
    NameTooLong,
    IsDir,
    NotDir,
    NotEmpty,
    FBig,
    Stale,
    NotConn,
    Io,
    NoSpc,
    Canceled,
    NotSup,
    XDev,
}

impl Errno {
    pub const ALL: [Errno; 19] = [
        Errno::NoEnt,
        Errno::Exist,
        Errno::Acces,
        Errno::Perm,
        Errno::Busy,
        Errno::Again,
        Errno::Inval,
        Errno::NameTooLong,
        Errno::IsDir,
        Errno::NotDir,
        Errno::NotEmpty,
        Errno::FBig,
        Errno::Stale,
        Errno::NotConn,
        Errno::Io,
        Errno::NoSpc,
        Errno::Canceled,
        Errno::NotSup,
        Errno::XDev,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Errno::NoEnt => "ENOENT",
            Errno::Exist => "EEXIST",
            Errno::Acces => "EACCES",
            Errno::Perm => "EPERM",
            Errno::Busy => "EBUSY",
            Errno::Again => "EAGAIN",
            Errno::Inval => "EINVAL",
            Errno::NameTooLong => "ENAMETOOLONG",
            Errno::IsDir => "EISDIR",
            Errno::NotDir => "ENOTDIR",
            Errno::NotEmpty => "ENOTEMPTY",
            Errno::FBig => "EFBIG",
            Errno::Stale => "ESTALE",
            Errno::NotConn => "ENOTCONN",
            Errno::Io => "EIO",
            Errno::NoSpc => "ENOSPC",
            Errno::Canceled => "ECANCELED",
            Errno::NotSup => "ENOTSUP",
            Errno::XDev => "EXDEV",
        }
    }

    /// Parses a wire errno name; unknown or empty names yield `None`.
    pub fn parse(s: &str) -> Option<Errno> {
        Errno::ALL.into_iter().find(|e| e.as_str() == s)
    }

    /// Go `NewErrnoError` marks only these as retryable.
    pub fn is_retryable(self) -> bool {
        matches!(self, Errno::NotConn | Errno::Again)
    }

    /// Native errno for FUSE replies (mirrors Go `ToSyscallErrno`; `ENOTSUP` maps to `EOPNOTSUPP`).
    #[cfg(unix)]
    pub fn to_libc(self) -> i32 {
        match self {
            Errno::NoEnt => libc::ENOENT,
            Errno::Exist => libc::EEXIST,
            Errno::Acces => libc::EACCES,
            Errno::Perm => libc::EPERM,
            Errno::Busy => libc::EBUSY,
            Errno::Again => libc::EAGAIN,
            Errno::Inval => libc::EINVAL,
            Errno::NameTooLong => libc::ENAMETOOLONG,
            Errno::IsDir => libc::EISDIR,
            Errno::NotDir => libc::ENOTDIR,
            Errno::NotEmpty => libc::ENOTEMPTY,
            Errno::FBig => libc::EFBIG,
            Errno::Stale => libc::ESTALE,
            Errno::NotConn => libc::ENOTCONN,
            Errno::Io => libc::EIO,
            Errno::NoSpc => libc::ENOSPC,
            Errno::Canceled => libc::ECANCELED,
            Errno::NotSup => libc::EOPNOTSUPP,
            Errno::XDev => libc::EXDEV,
        }
    }

    /// Classifies a native errno (mirrors Go `ClassifyOSError`); unmapped values become `EIO`.
    #[cfg(unix)]
    pub fn from_libc(code: i32) -> Errno {
        match code {
            libc::ENOENT => Errno::NoEnt,
            libc::EEXIST => Errno::Exist,
            libc::EACCES => Errno::Acces,
            libc::EPERM => Errno::Perm,
            libc::EBUSY | libc::ETXTBSY => Errno::Busy,
            libc::EAGAIN => Errno::Again,
            libc::EINVAL => Errno::Inval,
            libc::ENAMETOOLONG => Errno::NameTooLong,
            libc::EISDIR => Errno::IsDir,
            libc::ENOTDIR => Errno::NotDir,
            libc::ENOTEMPTY => Errno::NotEmpty,
            libc::EFBIG => Errno::FBig,
            libc::ESTALE => Errno::Stale,
            libc::ENOTCONN => Errno::NotConn,
            libc::ENOSPC => Errno::NoSpc,
            libc::ECANCELED => Errno::Canceled,
            libc::EXDEV => Errno::XDev,
            c if c == libc::ENOTSUP || c == libc::EOPNOTSUPP => Errno::NotSup,
            _ => Errno::Io,
        }
    }

    pub fn from_io_error(err: &io::Error) -> Errno {
        #[cfg(unix)]
        if let Some(code) = err.raw_os_error() {
            return Errno::from_libc(code);
        }
        match err.kind() {
            io::ErrorKind::NotFound => Errno::NoEnt,
            io::ErrorKind::AlreadyExists => Errno::Exist,
            io::ErrorKind::PermissionDenied => Errno::Acces,
            io::ErrorKind::InvalidInput => Errno::Inval,
            io::ErrorKind::NotConnected => Errno::NotConn,
            io::ErrorKind::WouldBlock => Errno::Again,
            io::ErrorKind::Unsupported => Errno::NotSup,
            _ => Errno::Io,
        }
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn every_errno_round_trips_through_name_and_libc() {
        for e in Errno::ALL {
            assert_eq!(Errno::parse(e.as_str()), Some(e));
            assert_eq!(Errno::from_libc(e.to_libc()), e, "{e}");
        }
    }

    #[test]
    fn libc_values_match_go_to_syscall_errno() {
        assert_eq!(Errno::NoEnt.to_libc(), libc::ENOENT);
        assert_eq!(Errno::NotEmpty.to_libc(), libc::ENOTEMPTY);
        assert_eq!(Errno::Stale.to_libc(), libc::ESTALE);
        assert_eq!(Errno::NotSup.to_libc(), libc::EOPNOTSUPP);
        assert_eq!(Errno::XDev.to_libc(), libc::EXDEV);
        assert_eq!(Errno::from_libc(libc::ETXTBSY), Errno::Busy);
        assert_eq!(Errno::from_libc(libc::ELOOP), Errno::Io);
    }

    #[test]
    fn unknown_names_are_rejected() {
        assert_eq!(Errno::parse(""), None);
        assert_eq!(Errno::parse("enoent"), None);
        assert_eq!(Errno::parse("EWHATEVER"), None);
    }

    #[test]
    fn io_errors_classify_like_go() {
        let e = io::Error::from_raw_os_error(libc::ENOSPC);
        assert_eq!(Errno::from_io_error(&e), Errno::NoSpc);
        let e = io::Error::new(io::ErrorKind::NotFound, "x");
        assert_eq!(Errno::from_io_error(&e), Errno::NoEnt);
        let e = io::Error::other("x");
        assert_eq!(Errno::from_io_error(&e), Errno::Io);
    }

    #[test]
    fn retryable_matches_go_new_errno_error() {
        let retryable: Vec<_> = Errno::ALL
            .into_iter()
            .filter(|e| e.is_retryable())
            .collect();
        assert_eq!(retryable, vec![Errno::Again, Errno::NotConn]);
    }
}
