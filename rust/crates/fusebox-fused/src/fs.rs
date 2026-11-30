//! `fuser::Filesystem` over the tunnel (Rust port of Go `internal/fusefs/fs_linux.go`).
//!
//! FUSE callbacks run on fuser's session thread; every op that needs the network is spawned onto
//! the tokio runtime and replies asynchronously, so slow RPCs never serialize unrelated ops.
//! Kernel attr/entry TTLs are zero and every file is `direct_io`, leaving the [`LayeredCache`]
//! (invalidated by `fs.watch_event`, write-through and exec exits) as the single source of truth.
//!
//! [`LayeredCache`]: crate::cache::LayeredCache

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fusebox_protocol::{
    method, CreateRequest, CreateResponse, FileAttr, HandleRequest, MkdirRequest, OpenReadRequest,
    OpenReadResponse, OpenRequest, OpenResponse, PathRequest, ReadAtRequest, ReadAtResponse,
    ReadLinkResponse, RenameRequest, RpcError, SetModeRequest, SetMtimeRequest, SymlinkRequest,
    TruncateRequest, WriteAllRequest, WriteAllResponse, WriteAtRequest, WriteAtResponse,
    DEFAULT_LARGE_FILE_GUARD_BYTES, DEFAULT_MAX_CHUNK_BYTES, DEFAULT_SMALL_FILE_MAX_BYTES,
};
use fuser::consts::{FOPEN_DIRECT_IO, FUSE_ATOMIC_O_TRUNC};
use fuser::{
    BackgroundSession, FileType, KernelConfig, MountOption, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow,
    FUSE_ROOT_ID,
};
use tokio::runtime::Handle;

use crate::controller::Controller;
use crate::vpath;

const TTL: Duration = Duration::ZERO;
/// Matches go-fuse's default `MaxWrite`; keeps each `fs.write_at` under the host's chunk limit.
const MAX_WRITE: u32 = 128 * 1024;

/// Maps host `ino_key`s to stable kernel inode numbers and inode numbers back to vpaths.
#[derive(Default)]
struct Inodes {
    next: u64,
    by_key: HashMap<String, u64>,
    paths: HashMap<u64, String>,
}

impl Inodes {
    fn new() -> Inodes {
        let mut t = Inodes {
            next: FUSE_ROOT_ID + 1,
            ..Default::default()
        };
        t.paths.insert(FUSE_ROOT_ID, "/".into());
        t
    }

    fn ino_for(&mut self, key: &str) -> u64 {
        if key.is_empty() || key == "/" {
            return FUSE_ROOT_ID;
        }
        if let Some(&ino) = self.by_key.get(key) {
            return ino;
        }
        let ino = self.next;
        self.next += 1;
        self.by_key.insert(key.to_string(), ino);
        ino
    }

    /// Returns the inode for `attr` and remembers `vp` as its current path.
    fn bind(&mut self, vp: &str, attr: &FileAttr) -> u64 {
        let key = if attr.ino_key.is_empty() {
            vp
        } else {
            &attr.ino_key
        };
        let ino = self.ino_for(key);
        if ino != FUSE_ROOT_ID {
            self.paths.insert(ino, vp.to_string());
        }
        ino
    }

    fn rename_prefix(&mut self, old: &str, new: &str) {
        for p in self.paths.values_mut() {
            if p == old {
                *p = new.to_string();
            } else if vpath::is_within(p, old) {
                *p = format!("{new}{}", &p[old.len()..]);
            }
        }
    }
}

#[derive(Default)]
struct SeqState {
    started_at_0: bool,
    next_off: i64,
    /// The kernel turns a refused chunk into a short read and the caller retries at the same
    /// offset; that retry must not pass as a fresh window read.
    refused_at: Option<i64>,
}

struct WriteBuf {
    ino: u64,
    vpath: String,
    mode: u32,
    expected_mtime_ns: i64,
    buf: Vec<u8>,
    dirty: bool,
}

enum OpenFile {
    Mem(Vec<u8>),
    RemoteRead {
        handle_id: String,
        file_size: i64,
        large_guard: i64,
        prefetched: Vec<u8>,
        seq: Mutex<SeqState>,
    },
    WriteBuf(Mutex<WriteBuf>),
    RemoteRw {
        vpath: String,
        handle_id: String,
    },
    Dir(Vec<(u64, FileType, String)>),
}

struct Shared {
    ctrl: Arc<Controller>,
    inodes: Mutex<Inodes>,
    handles: Mutex<HashMap<u64, Arc<OpenFile>>>,
    next_fh: AtomicU64,
    uid: u32,
    gid: u32,
}

impl Shared {
    fn path_of(&self, ino: u64) -> Option<String> {
        self.inodes.lock().unwrap().paths.get(&ino).cloned()
    }

    fn child_path(&self, parent: u64, name: &OsStr) -> Result<String, i32> {
        let dir = self.path_of(parent).ok_or(libc::ENOENT)?;
        let name = name.to_str().ok_or(libc::EINVAL)?;
        Ok(vpath::join(&dir, name))
    }

    fn handle(&self, fh: u64) -> Option<Arc<OpenFile>> {
        self.handles.lock().unwrap().get(&fh).cloned()
    }

    fn add_handle(&self, h: OpenFile) -> u64 {
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed) + 1;
        self.handles.lock().unwrap().insert(fh, Arc::new(h));
        fh
    }

    fn remove_handle(&self, fh: u64) -> Option<Arc<OpenFile>> {
        self.handles.lock().unwrap().remove(&fh)
    }

    fn fuse_attr(&self, vp: &str, a: &FileAttr) -> fuser::FileAttr {
        let ino = self.inodes.lock().unwrap().bind(vp, a);
        let t = if a.mtime_ns > 0 {
            UNIX_EPOCH + Duration::from_nanos(a.mtime_ns as u64)
        } else {
            UNIX_EPOCH
        };
        let size = a.size.max(0) as u64;
        fuser::FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: t,
            mtime: t,
            ctime: t,
            crtime: t,
            kind: file_type(a.is_dir, a.is_symlink),
            perm: (a.mode & 0o7777) as u16,
            nlink: if a.is_dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn buffered_attr(&self, ino: u64, wb: &WriteBuf) -> fuser::FileAttr {
        let now = SystemTime::now();
        let size = wb.buf.len() as u64;
        fuser::FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind: FileType::RegularFile,
            perm: (wb.mode & 0o777) as u16,
            nlink: 1,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    async fn call<P: serde::Serialize, R: serde::de::DeserializeOwned + Default>(
        &self,
        idem: &str,
        m: &str,
        params: &P,
    ) -> Result<R, i32> {
        self.ctrl
            .client()
            .call(idem, m, Some(params))
            .await
            .map_err(|e| e.to_libc())
    }

    async fn commit(&self, wb: &Mutex<WriteBuf>) -> Result<(), i32> {
        let (ino, fallback_vp, payload, mode, expected) = {
            let w = wb.lock().unwrap();
            if !w.dirty {
                return Ok(());
            }
            (
                w.ino,
                w.vpath.clone(),
                w.buf.clone(),
                w.mode,
                w.expected_mtime_ns,
            )
        };
        let vp = self.path_of(ino).unwrap_or(fallback_vp);
        let max_chunk = {
            let c = self.ctrl.capabilities().max_chunk_bytes;
            if c > 0 {
                c as usize
            } else {
                DEFAULT_MAX_CHUNK_BYTES as usize
            }
        };

        let committed_attr: FileAttr = if payload.len() <= max_chunk {
            let resp: WriteAllResponse = self
                .call(
                    &idem("writeall"),
                    method::FS_WRITE_ALL,
                    &WriteAllRequest {
                        path: vp.clone(),
                        data: payload.clone(),
                        mode,
                        expected_mtime_ns: expected,
                    },
                )
                .await?;
            resp.attr
        } else {
            // Large buffered write: stream chunks via fs.open + fs.write_at + fs.flush + fs.close.
            let open_resp: OpenResponse = self
                .call(
                    &idem("openw"),
                    method::FS_OPEN,
                    &OpenRequest {
                        path: vp.clone(),
                        flags: "wronly|trunc|create".into(),
                        mode,
                    },
                )
                .await?;
            let hid = open_resp.handle_id;
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + max_chunk).min(payload.len());
                let wres: Result<WriteAtResponse, i32> = self
                    .call(
                        "",
                        method::FS_WRITE_AT,
                        &WriteAtRequest {
                            handle_id: hid.clone(),
                            offset: offset as i64,
                            data: payload[offset..end].to_vec(),
                        },
                    )
                    .await;
                if let Err(e) = wres {
                    let _ = self
                        .call::<_, serde_json::Value>(
                            "",
                            method::FS_CLOSE,
                            &HandleRequest {
                                handle_id: hid.clone(),
                            },
                        )
                        .await;
                    return Err(e);
                }
                offset = end;
            }
            let flush_res: Result<serde_json::Value, i32> = self
                .call(
                    "",
                    method::FS_FLUSH,
                    &HandleRequest {
                        handle_id: hid.clone(),
                    },
                )
                .await;
            let close_res: Result<serde_json::Value, i32> = self
                .call(
                    "",
                    method::FS_CLOSE,
                    &HandleRequest {
                        handle_id: hid.clone(),
                    },
                )
                .await;
            flush_res?;
            close_res?;
            self.ctrl.cache().invalidate_path(&vp);
            self.ctrl.stat(&vp).await.map_err(errno)?
        };
        {
            let mut w = wb.lock().unwrap();
            w.vpath = vp.clone();
            w.dirty = false;
            w.expected_mtime_ns = committed_attr.mtime_ns;
        }
        let cache = self.ctrl.cache();
        cache.invalidate_path(&vp);
        cache.put_attr(&vp, committed_attr.clone());
        if payload.len() <= max_chunk {
            cache.put_content(&vp, &payload, committed_attr.mtime_ns);
        }
        Ok(())
    }
}

fn file_type(is_dir: bool, is_symlink: bool) -> FileType {
    if is_dir {
        FileType::Directory
    } else if is_symlink {
        FileType::Symlink
    } else {
        FileType::RegularFile
    }
}

fn idem(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4())
}

fn errno(e: RpcError) -> i32 {
    e.to_libc()
}

fn slice_at(data: &[u8], off: i64, size: u32) -> &[u8] {
    let off = off.max(0) as usize;
    if off >= data.len() {
        return &[];
    }
    let end = (off + size as usize).min(data.len());
    &data[off..end]
}

pub struct FuseboxFs {
    rt: Handle,
    s: Arc<Shared>,
}

impl FuseboxFs {
    pub fn new(ctrl: Arc<Controller>, rt: Handle) -> FuseboxFs {
        // SAFETY: getuid/getgid have no preconditions.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        FuseboxFs {
            rt,
            s: Arc::new(Shared {
                ctrl,
                inodes: Mutex::new(Inodes::new()),
                handles: Mutex::new(HashMap::new()),
                next_fh: AtomicU64::new(0),
                uid,
                gid,
            }),
        }
    }

    fn spawn<F>(&self, f: impl FnOnce(Arc<Shared>) -> F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.rt.spawn(f(Arc::clone(&self.s)));
    }
}

#[derive(Debug, Clone, Default)]
pub struct MountOptions {
    pub allow_other: bool,
    pub debug: bool,
}

/// Mounts the workspace and serves it on a background thread; dropping the session unmounts.
pub fn mount(
    mount_point: &Path,
    ctrl: Arc<Controller>,
    rt: Handle,
    opts: &MountOptions,
) -> std::io::Result<BackgroundSession> {
    std::fs::create_dir_all(mount_point)?;
    let mut options = vec![
        MountOption::FSName(format!("fusebox:{}", ctrl.session_id())),
        MountOption::Subtype("fusebox".into()),
        MountOption::RW,
    ];
    if opts.allow_other {
        options.push(MountOption::AllowOther);
    }
    if opts.debug {
        crate::log!("FUSE debug logging is not available in the Rust daemon");
    }
    fuser::spawn_mount2(FuseboxFs::new(ctrl, rt), mount_point, &options)
}

impl fuser::Filesystem for FuseboxFs {
    fn init(&mut self, _req: &Request<'_>, config: &mut KernelConfig) -> Result<(), libc::c_int> {
        let _ = config.add_capabilities(FUSE_ATOMIC_O_TRUNC);
        let _ = config.set_max_write(MAX_WRITE);
        Ok(())
    }

    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let cp = match self.s.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        self.spawn(|s| async move {
            match s.ctrl.stat(&cp).await {
                Ok(a) => reply.entry(&TTL, &s.fuse_attr(&cp, &a), 0),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, fh: Option<u64>, reply: ReplyAttr) {
        if let Some(h) = fh.and_then(|fh| self.s.handle(fh)) {
            if let OpenFile::WriteBuf(wb) = &*h {
                let attr = self.s.buffered_attr(ino, &wb.lock().unwrap());
                return reply.attr(&TTL, &attr);
            }
        }
        let Some(vp) = self.s.path_of(ino) else {
            return reply.error(libc::ENOENT);
        };
        self.spawn(|s| async move {
            match s.ctrl.stat(&vp).await {
                Ok(a) => reply.attr(&TTL, &s.fuse_attr(&vp, &a)),
                Err(e) => reply.error(errno(e)),
            }
        });
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let Some(vp) = self.s.path_of(ino) else {
            return reply.error(libc::ENOENT);
        };
        let wbuf = fh
            .and_then(|fh| self.s.handle(fh))
            .filter(|h| matches!(**h, OpenFile::WriteBuf(_)));
        self.spawn(|s| async move {
            let cache = s.ctrl.cache();
            let mut attr: Option<FileAttr> = None;
            if let Some(m) = mode {
                let perm = m & 0o7777;
                if let Some(OpenFile::WriteBuf(wb)) = wbuf.as_deref() {
                    let mut w = wb.lock().unwrap();
                    w.mode = perm;
                }
                let req = SetModeRequest {
                    path: vp.clone(),
                    mode: perm,
                };
                match s.call::<_, FileAttr>("", method::FS_SET_MODE, &req).await {
                    Ok(a) => {
                        cache.invalidate_path(&vp);
                        cache.put_attr(&vp, a.clone());
                        attr = Some(a);
                    }
                    Err(e) => return reply.error(e),
                }
            }
            if let Some(sz) = size {
                match wbuf.as_deref() {
                    Some(OpenFile::WriteBuf(wb)) => {
                        let mut w = wb.lock().unwrap();
                        w.buf.resize(sz as usize, 0);
                        w.dirty = true;
                    }
                    _ => {
                        let req = TruncateRequest {
                            path: vp.clone(),
                            size: sz as i64,
                            expected_mtime_ns: 0,
                        };
                        match s.call::<_, FileAttr>("", method::FS_TRUNCATE, &req).await {
                            Ok(a) => {
                                cache.invalidate_path(&vp);
                                cache.put_attr(&vp, a.clone());
                                attr = Some(a);
                            }
                            Err(e) => return reply.error(e),
                        }
                    }
                }
            }
            if let Some(t) = mtime {
                let t = match t {
                    TimeOrNow::SpecificTime(t) => t,
                    TimeOrNow::Now => SystemTime::now(),
                };
                let ns = t
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or(0);
                let req = SetMtimeRequest {
                    path: vp.clone(),
                    mtime_ns: ns,
                };
                match s.call::<_, FileAttr>("", method::FS_SET_MTIME, &req).await {
                    Ok(a) => {
                        cache.invalidate_path(&vp);
                        cache.put_attr(&vp, a.clone());
                        attr = Some(a);
                    }
                    Err(e) => return reply.error(e),
                }
            }
            // chmod/chown degrade silently: ownership always reports the in-VM user.
            if let Some(OpenFile::WriteBuf(wb)) = wbuf.as_deref() {
                let a = s.buffered_attr(ino, &wb.lock().unwrap());
                return reply.attr(&TTL, &a);
            }
            let attr = match attr {
                Some(a) => a,
                None => match s.ctrl.stat(&vp).await {
                    Ok(a) => a,
                    Err(e) => return reply.error(errno(e)),
                },
            };
            reply.attr(&TTL, &s.fuse_attr(&vp, &attr));
        });
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        let Some(vp) = self.s.path_of(ino) else {
            return reply.error(libc::ENOENT);
        };
        self.spawn(|s| async move {
            match s
                .call::<_, ReadLinkResponse>("", method::FS_READ_LINK, &PathRequest { path: vp })
                .await
            {
                Ok(r) => reply.data(r.target.as_bytes()),
                Err(e) => reply.error(e),
            }
        });
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let cp = match self.s.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        self.spawn(|s| async move {
            let req = MkdirRequest {
                path: cp.clone(),
                mode: mode & 0o7777,
            };
            match s
                .call::<_, FileAttr>(&idem("mkdir"), method::FS_MKDIR, &req)
                .await
            {
                Ok(a) => {
                    s.ctrl.cache().invalidate_path(&cp);
                    s.ctrl.cache().put_attr(&cp, a.clone());
                    reply.entry(&TTL, &s.fuse_attr(&cp, &a), 0);
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let cp = match self.s.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        self.spawn(|s| async move {
            let req = PathRequest { path: cp.clone() };
            match s
                .call::<_, serde_json::Value>(&idem("unlink"), method::FS_UNLINK, &req)
                .await
            {
                Ok(_) => {
                    s.ctrl.cache().invalidate_path(&cp);
                    s.ctrl.cache().clear_read_mtime(&cp);
                    reply.ok();
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let cp = match self.s.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        self.spawn(|s| async move {
            let req = PathRequest { path: cp.clone() };
            match s
                .call::<_, serde_json::Value>("", method::FS_RMDIR, &req)
                .await
            {
                Ok(_) => {
                    s.ctrl.cache().invalidate_subtree(&cp);
                    reply.ok();
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        let (old, new) = match (
            self.s.child_path(parent, name),
            self.s.child_path(newparent, newname),
        ) {
            (Ok(o), Ok(n)) => (o, n),
            (Err(e), _) | (_, Err(e)) => return reply.error(e),
        };
        if flags & !libc::RENAME_NOREPLACE != 0 {
            return reply.error(libc::EINVAL);
        }
        self.spawn(|s| async move {
            if flags & libc::RENAME_NOREPLACE != 0 && s.ctrl.stat(&new).await.is_ok() {
                return reply.error(libc::EEXIST);
            }
            let req = RenameRequest {
                old_path: old.clone(),
                new_path: new.clone(),
            };
            match s
                .call::<_, FileAttr>(&idem("rename"), method::FS_RENAME, &req)
                .await
            {
                Ok(a) => {
                    s.inodes.lock().unwrap().rename_prefix(&old, &new);
                    let cache = s.ctrl.cache();
                    cache.invalidate_subtree(&old);
                    cache.invalidate_path(&new);
                    cache.put_attr(&new, a);
                    cache.clear_read_mtime(&old);
                    reply.ok();
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn symlink(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        let cp = match self.s.child_path(parent, link_name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let Some(target_str) = target.to_str().map(|s| s.to_string()) else {
            return reply.error(libc::EINVAL);
        };
        self.spawn(|s| async move {
            let req = SymlinkRequest {
                path: cp.clone(),
                target: target_str,
            };
            match s
                .call::<_, FileAttr>(&idem("symlink"), method::FS_SYMLINK, &req)
                .await
            {
                Ok(a) => {
                    let cache = s.ctrl.cache();
                    cache.invalidate_path(&cp);
                    cache.put_attr(&cp, a.clone());
                    reply.entry(&TTL, &s.fuse_attr(&cp, &a), 0);
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn link(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        newparent: u64,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        let Some(old) = self.s.path_of(ino) else {
            return reply.error(libc::ENOENT);
        };
        let new = match self.s.child_path(newparent, newname) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        self.spawn(|s| async move {
            let req = fusebox_protocol::LinkRequest {
                old_path: old.clone(),
                new_path: new.clone(),
            };
            match s
                .call::<_, FileAttr>(&idem("link"), method::FS_LINK, &req)
                .await
            {
                Ok(a) => {
                    let cache = s.ctrl.cache();
                    cache.invalidate_path(&old);
                    cache.invalidate_path(&new);
                    cache.put_attr(&new, a.clone());
                    reply.entry(&TTL, &s.fuse_attr(&new, &a), 0);
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        if self.s.ctrl.is_expired() {
            return reply.error(libc::ENOTCONN);
        }
        let Some(vp) = self.s.path_of(ino) else {
            return reply.error(libc::ENOENT);
        };
        let acc = flags & libc::O_ACCMODE;
        if acc == libc::O_RDONLY {
            if let Some((data, mtime)) = self.s.ctrl.cache().get_content(&vp) {
                self.s.ctrl.cache().record_read_mtime(&vp, mtime);
                let fh = self.s.add_handle(OpenFile::Mem(data));
                return reply.opened(fh, FOPEN_DIRECT_IO);
            }
            return self.spawn(|s| async move {
                let caps = s.ctrl.capabilities();
                let small = if caps.small_file_max_bytes > 0 {
                    caps.small_file_max_bytes
                } else {
                    DEFAULT_SMALL_FILE_MAX_BYTES
                };
                let guard = if caps.large_file_guard_bytes > 0 {
                    caps.large_file_guard_bytes
                } else {
                    DEFAULT_LARGE_FILE_GUARD_BYTES
                };
                let req = OpenReadRequest {
                    path: vp.clone(),
                    max_bytes: small,
                    auto_close: true,
                };
                let resp: OpenReadResponse = match s.call("", method::FS_OPEN_READ, &req).await {
                    Ok(r) => r,
                    Err(e) => return reply.error(e),
                };
                let cache = s.ctrl.cache();
                cache.put_attr(&vp, resp.attr.clone());
                cache.record_read_mtime(&vp, resp.attr.mtime_ns);
                let h = if resp.eof {
                    cache.put_content(&vp, &resp.data, resp.attr.mtime_ns);
                    OpenFile::Mem(resp.data)
                } else {
                    OpenFile::RemoteRead {
                        handle_id: resp.handle_id,
                        file_size: resp.attr.size,
                        large_guard: guard,
                        prefetched: resp.data,
                        seq: Mutex::new(SeqState::default()),
                    }
                };
                reply.opened(s.add_handle(h), FOPEN_DIRECT_IO);
            });
        }
        if flags & libc::O_TRUNC != 0 {
            // Truncating overwrite: seed mtime/mode when uncached, buffer, and commit atomically on flush.
            return self.spawn(|s| async move {
                let mut expected_mtime = s.ctrl.cache().last_read_mtime(&vp);
                let mut mode = 0o644u32;
                if let Ok(st) = s.ctrl.stat(&vp).await {
                    if expected_mtime == 0 {
                        expected_mtime = st.mtime_ns;
                    }
                    if st.mode & 0o777 != 0 {
                        mode = st.mode & 0o777;
                    }
                }
                let wb = WriteBuf {
                    ino,
                    vpath: vp,
                    mode,
                    expected_mtime_ns: expected_mtime,
                    buf: Vec::new(),
                    dirty: true,
                };
                let fh = s.add_handle(OpenFile::WriteBuf(Mutex::new(wb)));
                reply.opened(fh, FOPEN_DIRECT_IO);
            });
        }
        self.spawn(|s| async move {
            let mut open_flags = if acc == libc::O_WRONLY {
                "wronly".to_string()
            } else {
                "rdwr".to_string()
            };
            if flags & libc::O_APPEND != 0 {
                open_flags.push_str("|append");
            }
            let req = OpenRequest {
                path: vp.clone(),
                flags: open_flags,
                mode: 0o644,
            };
            match s.call::<_, OpenResponse>("", method::FS_OPEN, &req).await {
                Ok(r) => {
                    let fh = s.add_handle(OpenFile::RemoteRw {
                        vpath: vp,
                        handle_id: r.handle_id,
                    });
                    reply.opened(fh, FOPEN_DIRECT_IO);
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        if self.s.ctrl.is_expired() {
            return reply.error(libc::ENOTCONN);
        }
        let cp = match self.s.child_path(parent, name) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        self.spawn(|s| async move {
            let mode = mode & 0o7777;
            // Use atomic host fs.create so O_EXCL has no check-then-create TOCTOU race.
            let req = CreateRequest {
                path: cp.clone(),
                mode,
                excl: flags & libc::O_EXCL != 0,
            };
            let resp: CreateResponse = match s.call(&idem("create"), method::FS_CREATE, &req).await
            {
                Ok(r) => r,
                Err(e) => return reply.error(e),
            };
            if !resp.handle_id.is_empty() {
                let _ = s
                    .call::<_, serde_json::Value>(
                        "",
                        method::FS_CLOSE,
                        &HandleRequest {
                            handle_id: resp.handle_id,
                        },
                    )
                    .await;
            }
            s.ctrl.cache().invalidate_path(&cp);
            s.ctrl.cache().put_attr(&cp, resp.attr.clone());
            let attr = s.fuse_attr(&cp, &resp.attr);
            let fh = s.add_handle(OpenFile::WriteBuf(Mutex::new(WriteBuf {
                ino: attr.ino,
                vpath: cp,
                mode,
                expected_mtime_ns: resp.attr.mtime_ns,
                buf: Vec::new(),
                dirty: false,
            })));
            reply.created(&TTL, &attr, 0, fh, FOPEN_DIRECT_IO);
        });
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let Some(h) = self.s.handle(fh) else {
            return reply.error(libc::EBADF);
        };
        match &*h {
            OpenFile::Mem(data) => return reply.data(slice_at(data, offset, size)),
            OpenFile::WriteBuf(wb) => {
                return reply.data(slice_at(&wb.lock().unwrap().buf, offset, size))
            }
            OpenFile::Dir(_) => return reply.error(libc::EISDIR),
            OpenFile::RemoteRead {
                file_size,
                large_guard,
                prefetched,
                seq,
                ..
            } => {
                // Large-file guard: refuse unwindowed sequential slurps from offset 0 past the
                // guard, while still allowing targeted window reads at other offsets.
                let len = size as i64;
                let over = {
                    let mut st = seq.lock().unwrap();
                    if st.refused_at.is_some_and(|at| offset != 0 && offset >= at) {
                        true
                    } else {
                        if offset == 0 {
                            st.started_at_0 = true;
                            st.next_off = len;
                        } else if st.started_at_0 && offset == st.next_off {
                            st.next_off = offset + len;
                        } else {
                            st.started_at_0 = false;
                        }
                        let over = *file_size > *large_guard
                            && st.started_at_0
                            && (offset + len > *large_guard || len > *large_guard);
                        if over {
                            st.refused_at = Some(offset);
                        }
                        over
                    }
                };
                if over || len > *large_guard {
                    return reply.error(libc::EFBIG);
                }
                if offset == 0 && !prefetched.is_empty() && size as usize <= prefetched.len() {
                    return reply.data(&prefetched[..size as usize]);
                }
            }
            OpenFile::RemoteRw { .. } => {}
        }
        self.spawn(|s| async move {
            let handle_id = match &*h {
                OpenFile::RemoteRead { handle_id, .. } | OpenFile::RemoteRw { handle_id, .. } => {
                    handle_id.clone()
                }
                _ => unreachable!(),
            };
            let req = ReadAtRequest {
                handle_id,
                offset,
                length: size as i64,
            };
            match s
                .call::<_, ReadAtResponse>("", method::FS_READ_AT, &req)
                .await
            {
                Ok(r) => reply.data(&r.data),
                Err(e) => reply.error(e),
            }
        });
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let Some(h) = self.s.handle(fh) else {
            return reply.error(libc::EBADF);
        };
        match &*h {
            OpenFile::WriteBuf(wb) => {
                let mut w = wb.lock().unwrap();
                let off = offset.max(0) as usize;
                let end = off + data.len();
                if end > w.buf.len() {
                    w.buf.resize(end, 0);
                }
                w.buf[off..end].copy_from_slice(data);
                w.dirty = true;
                reply.written(data.len() as u32);
            }
            OpenFile::RemoteRw { vpath, handle_id } => {
                let req = WriteAtRequest {
                    handle_id: handle_id.clone(),
                    offset,
                    data: data.to_vec(),
                };
                let vp = vpath.clone();
                self.spawn(|s| async move {
                    match s
                        .call::<_, WriteAtResponse>("", method::FS_WRITE_AT, &req)
                        .await
                    {
                        Ok(r) => {
                            s.ctrl.cache().invalidate_path(&vp);
                            reply.written(r.written as u32);
                        }
                        Err(e) => reply.error(e),
                    }
                });
            }
            _ => reply.error(libc::EBADF),
        }
    }

    fn flush(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _lock_owner: u64,
        reply: ReplyEmpty,
    ) {
        self.sync_handle(fh, reply);
    }

    fn fsync(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        self.sync_handle(fh, reply);
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let Some(h) = self.s.remove_handle(fh) else {
            return reply.ok();
        };
        self.spawn(|s| async move {
            match &*h {
                OpenFile::RemoteRead { handle_id, .. } if !handle_id.is_empty() => {
                    let req = HandleRequest {
                        handle_id: handle_id.clone(),
                    };
                    let _ = s
                        .call::<_, serde_json::Value>("", method::FS_CLOSE, &req)
                        .await;
                }
                OpenFile::RemoteRw { vpath, handle_id } => {
                    let req = HandleRequest {
                        handle_id: handle_id.clone(),
                    };
                    let r = s
                        .call::<_, serde_json::Value>("", method::FS_CLOSE, &req)
                        .await;
                    s.ctrl.cache().invalidate_path(vpath);
                    if let Err(e) = r {
                        return reply.error(e);
                    }
                }
                OpenFile::WriteBuf(wb) => {
                    if let Err(e) = s.commit(wb).await {
                        return reply.error(e);
                    }
                }
                _ => {}
            }
            reply.ok();
        });
    }

    fn opendir(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        let Some(vp) = self.s.path_of(ino) else {
            return reply.error(libc::ENOENT);
        };
        self.spawn(|s| async move {
            let entries = match s.ctrl.list_dir(&vp).await {
                Ok(e) => e,
                Err(e) => return reply.error(errno(e)),
            };
            let parent_ino = if vp == "/" {
                FUSE_ROOT_ID
            } else {
                let pp = vpath::parent(&vp);
                let inodes = s.inodes.lock().unwrap();
                inodes
                    .paths
                    .iter()
                    .find(|(_, p)| **p == pp)
                    .map(|(i, _)| *i)
                    .unwrap_or(FUSE_ROOT_ID)
            };
            let mut list = Vec::with_capacity(entries.len() + 2);
            list.push((ino, FileType::Directory, ".".to_string()));
            list.push((parent_ino, FileType::Directory, "..".to_string()));
            {
                let mut inodes = s.inodes.lock().unwrap();
                for de in entries {
                    let cp = vpath::join(&vp, &de.name);
                    let child = inodes.bind(&cp, &de.attr);
                    list.push((child, file_type(de.is_dir, de.is_symlink), de.name));
                }
            }
            reply.opened(s.add_handle(OpenFile::Dir(list)), 0);
        });
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let Some(h) = self.s.handle(fh) else {
            return reply.error(libc::EBADF);
        };
        let OpenFile::Dir(list) = &*h else {
            return reply.error(libc::ENOTDIR);
        };
        for (i, (ino, kind, name)) in list.iter().enumerate().skip(offset.max(0) as usize) {
            if reply.add(*ino, (i + 1) as i64, *kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        reply: ReplyEmpty,
    ) {
        self.s.remove_handle(fh);
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        const BSIZE: u64 = 4096;
        let m = self.s.ctrl.host_metrics();
        let (total, free) = if m.total_disk_bytes == 0 {
            (100 << 30, 50 << 30)
        } else {
            (m.total_disk_bytes, m.free_disk_bytes)
        };
        reply.statfs(
            total / BSIZE,
            free / BSIZE,
            free / BSIZE,
            0,
            0,
            BSIZE as u32,
            255,
            BSIZE as u32,
        );
    }
}

impl FuseboxFs {
    fn sync_handle(&self, fh: u64, reply: ReplyEmpty) {
        let Some(h) = self.s.handle(fh) else {
            return reply.ok();
        };
        match &*h {
            OpenFile::WriteBuf(_) | OpenFile::RemoteRw { .. } => {}
            _ => return reply.ok(),
        }
        self.spawn(|s| async move {
            let r = match &*h {
                OpenFile::WriteBuf(wb) => s.commit(wb).await,
                OpenFile::RemoteRw { vpath, handle_id } => {
                    let req = HandleRequest {
                        handle_id: handle_id.clone(),
                    };
                    let r = s
                        .call::<_, serde_json::Value>("", method::FS_FLUSH, &req)
                        .await
                        .map(|_| ());
                    s.ctrl.cache().invalidate_path(vpath);
                    r
                }
                _ => Ok(()),
            };
            match r {
                Ok(()) => reply.ok(),
                Err(e) => reply.error(e),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(key: &str) -> FileAttr {
        FileAttr {
            ino_key: key.into(),
            ..Default::default()
        }
    }

    #[test]
    fn inode_table_is_stable_and_follows_renames() {
        let mut t = Inodes::new();
        let a = t.bind("/src", &attr("/src"));
        let b = t.bind("/src/main.go", &attr("/src/main.go"));
        assert_eq!(t.bind("/src", &attr("/src")), a);
        assert_ne!(a, b);
        assert_eq!(t.bind("/", &attr("/")), FUSE_ROOT_ID);
        t.rename_prefix("/src", "/lib");
        assert_eq!(t.paths[&a], "/lib");
        assert_eq!(t.paths[&b], "/lib/main.go");
        // Case-insensitive hosts share an ino_key across spellings.
        let c = t.bind("/README.md", &attr("/readme.md"));
        assert_eq!(t.bind("/readme.md", &attr("/readme.md")), c);
    }

    #[test]
    fn slice_at_handles_bounds() {
        let d = b"hello world";
        assert_eq!(slice_at(d, 0, 5), b"hello");
        assert_eq!(slice_at(d, 6, 100), b"world");
        assert_eq!(slice_at(d, 50, 4), b"");
    }
}
