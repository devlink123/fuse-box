//go:build linux

package fusefs

import (
	"context"
	"log"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
	"github.com/google/uuid"
	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

type inodeTable struct {
	mu      sync.Mutex
	nextIno uint64
	byKey   map[string]uint64
}

func newInodeTable() *inodeTable {
	return &inodeTable{
		nextIno: 2,
		byKey:   map[string]uint64{"/": 1},
	}
}

func (t *inodeTable) inoFor(key string) uint64 {
	if key == "" || key == "/" {
		return 1
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if ino, ok := t.byKey[key]; ok {
		return ino
	}
	ino := t.nextIno
	t.nextIno++
	t.byKey[key] = ino
	return ino
}

type MountHandle struct {
	Server     *fuse.Server
	MountPoint string
}

func (m *MountHandle) Unmount() error {
	if m == nil || m.Server == nil {
		return nil
	}
	return m.Server.Unmount()
}

type MountOptions struct {
	AllowOther bool
	Debug      bool
	UID        uint32
	GID        uint32
	// Logger, if set, receives go-fuse server diagnostics including
	// unimplemented-opcode warnings (e.g. historical FUSE_STATX / OPCODE-52).
	Logger *log.Logger
}

// MountFUSE mounts the remote workspace onto mountPoint via /dev/fuse.
func MountFUSE(mountPoint string, ctrl *Controller, opts MountOptions) (*MountHandle, error) {
	if err := os.MkdirAll(mountPoint, 0755); err != nil {
		return nil, err
	}
	if opts.UID == 0 {
		opts.UID = uint32(os.Getuid())
	}
	if opts.GID == 0 {
		opts.GID = uint32(os.Getgid())
	}

	root := &remoteNode{
		ctrl:   ctrl,
		inodes: newInodeTable(),
		vpath:  "/",
		uid:    opts.UID,
		gid:    opts.GID,
	}

	// Keep kernel VFS dentry/attr timeouts near zero so our in-memory LayeredCache has exact, instantaneous invalidation control.
	zeroDur := time.Duration(0)
	fuseOpts := &fs.Options{
		AttrTimeout:     &zeroDur,
		EntryTimeout:    &zeroDur,
		NegativeTimeout: &zeroDur,
		UID:             opts.UID,
		GID:             opts.GID,
		Logger:          opts.Logger,
		MountOptions: fuse.MountOptions{
			Name:          "fusebox",
			FsName:        "fusebox:" + ctrl.SessionID(),
			AllowOther:    opts.AllowOther,
			Debug:         opts.Debug,
			DisableXAttrs: true,
			Logger:        opts.Logger,
		},
	}

	srv, err := fs.Mount(mountPoint, root, fuseOpts)
	if err != nil {
		return nil, err
	}
	return &MountHandle{
		Server:     srv,
		MountPoint: mountPoint,
	}, nil
}

type remoteNode struct {
	fs.Inode
	ctrl   *Controller
	inodes *inodeTable
	uid    uint32
	gid    uint32

	mu    sync.RWMutex
	vpath string
}

var (
	_ fs.NodeLookuper   = (*remoteNode)(nil)
	_ fs.NodeGetattrer  = (*remoteNode)(nil)
	_ fs.NodeSetattrer  = (*remoteNode)(nil)
	_ fs.NodeReaddirer  = (*remoteNode)(nil)
	_ fs.NodeOpener     = (*remoteNode)(nil)
	_ fs.NodeCreater    = (*remoteNode)(nil)
	_ fs.NodeUnlinker   = (*remoteNode)(nil)
	_ fs.NodeMkdirer    = (*remoteNode)(nil)
	_ fs.NodeRmdirer    = (*remoteNode)(nil)
	_ fs.NodeRenamer    = (*remoteNode)(nil)
	_ fs.NodeReadlinker = (*remoteNode)(nil)
	_ fs.NodeSymlinker  = (*remoteNode)(nil)
	_ fs.NodeLinker     = (*remoteNode)(nil)
	_ fs.NodeStatfser   = (*remoteNode)(nil)
)

func (n *remoteNode) getPath() string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.vpath
}

func (n *remoteNode) setPath(p string) {
	n.mu.Lock()
	n.vpath = p
	n.mu.Unlock()
}

func (n *remoteNode) childPath(name string) string {
	cur := n.getPath()
	if cur == "/" {
		return "/" + name
	}
	return path.Join(cur, name)
}

func (n *remoteNode) fillFuseAttr(attr protocol.FileAttr, out *fuse.Attr) {
	out.Ino = n.inodes.inoFor(attr.InoKey)
	out.Mode = attr.Mode
	out.Size = uint64(attr.Size)
	out.Uid = n.uid
	out.Gid = n.gid
	out.Nlink = 1
	if attr.IsDir {
		out.Nlink = 2
	}
	sec := uint64(attr.MtimeNs / 1e9)
	nsec := uint32(attr.MtimeNs % 1e9)
	out.Mtime = sec
	out.Mtimensec = nsec
	out.Atime = sec
	out.Atimensec = nsec
	out.Ctime = sec
	out.Ctimensec = nsec
	out.Blksize = 4096
	out.Blocks = (uint64(attr.Size) + 511) / 512
}

func (n *remoteNode) stableAttr(attr protocol.FileAttr) fs.StableAttr {
	mode := uint32(syscall.S_IFREG)
	if attr.IsDir {
		mode = syscall.S_IFDIR
	} else if attr.IsSymlink {
		mode = syscall.S_IFLNK
	}
	return fs.StableAttr{
		Mode: mode,
		Ino:  n.inodes.inoFor(attr.InoKey),
	}
}

func (n *remoteNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	cp := n.childPath(name)
	attr, err := n.ctrl.Stat(ctx, cp)
	if err != nil {
		return nil, protocol.ToSyscallErrno(err)
	}
	n.fillFuseAttr(attr, &out.Attr)
	child := &remoteNode{
		ctrl:   n.ctrl,
		inodes: n.inodes,
		uid:    n.uid,
		gid:    n.gid,
		vpath:  cp,
	}
	return n.NewInode(ctx, child, n.stableAttr(attr)), 0
}

func (n *remoteNode) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	if wfh, ok := fh.(*writeBufHandle); ok {
		wfh.mu.Lock()
		sz := len(wfh.buf)
		wfh.mu.Unlock()
		out.Attr.Ino = n.inodes.inoFor(n.getPath())
		out.Attr.Mode = syscall.S_IFREG | (wfh.mode & 0777)
		out.Attr.Size = uint64(sz)
		out.Attr.Uid = n.uid
		out.Attr.Gid = n.gid
		out.Attr.Nlink = 1
		return 0
	}
	attr, err := n.ctrl.Stat(ctx, n.getPath())
	if err != nil {
		return protocol.ToSyscallErrno(err)
	}
	n.fillFuseAttr(attr, &out.Attr)
	return 0
}

func (n *remoteNode) Setattr(ctx context.Context, fh fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	vp := n.getPath()
	var attr protocol.FileAttr
	wfh, isBuf := fh.(*writeBufHandle)

	if sz, ok := in.GetSize(); ok {
		if isBuf {
			wfh.truncate(int(sz))
		} else {
			err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSTruncate, protocol.TruncateRequest{
				Path: vp,
				Size: int64(sz),
			}, &attr)
			if err != nil {
				return protocol.ToSyscallErrno(err)
			}
			n.ctrl.Cache().InvalidatePath(vp)
			n.ctrl.Cache().PutAttr(vp, attr)
		}
	}

	if mtime, ok := in.GetMTime(); ok {
		if isBuf {
			wfh.mu.Lock()
			dirty := wfh.dirty
			if dirty {
				wfh.pendingMtimeNs = mtime.UnixNano()
			}
			wfh.mu.Unlock()
			if !dirty {
				err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSSetMtime, protocol.SetMtimeRequest{
					Path:    vp,
					MtimeNs: mtime.UnixNano(),
				}, &attr)
				if err != nil {
					return protocol.ToSyscallErrno(err)
				}
				n.ctrl.Cache().InvalidatePath(vp)
				n.ctrl.Cache().PutAttr(vp, attr)
			}
		} else {
			err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSSetMtime, protocol.SetMtimeRequest{
				Path:    vp,
				MtimeNs: mtime.UnixNano(),
			}, &attr)
			if err != nil {
				return protocol.ToSyscallErrno(err)
			}
			n.ctrl.Cache().InvalidatePath(vp)
			n.ctrl.Cache().PutAttr(vp, attr)
		}
	}

	if mode, ok := in.GetMode(); ok {
		if isBuf {
			wfh.mu.Lock()
			wfh.mode = mode
			wfh.mu.Unlock()
		}
		err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSSetMode, protocol.SetModeRequest{
			Path: vp,
			Mode: mode,
		}, &attr)
		if err != nil {
			return protocol.ToSyscallErrno(err)
		}
		n.ctrl.Cache().InvalidatePath(vp)
		n.ctrl.Cache().PutAttr(vp, attr)
	}

	// Ignore chown: guest uid/gid are always the sandbox user (design: "属主与组：一律返回 VM 内运行用户的身份").
	if isBuf && attr.Path == "" {
		wfh.mu.Lock()
		sz := len(wfh.buf)
		md := wfh.mode
		mt := wfh.pendingMtimeNs
		wfh.mu.Unlock()
		out.Attr.Ino = n.inodes.inoFor(vp)
		out.Attr.Mode = syscall.S_IFREG | (md & 0777)
		out.Attr.Size = uint64(sz)
		out.Attr.Uid = n.uid
		out.Attr.Gid = n.gid
		out.Attr.Nlink = 1
		if mt > 0 {
			out.Attr.Mtime = uint64(mt / 1e9)
			out.Attr.Mtimensec = uint32(mt % 1e9)
		}
		return 0
	}
	if attr.Path == "" {
		var err error
		attr, err = n.ctrl.Stat(ctx, vp)
		if err != nil {
			return protocol.ToSyscallErrno(err)
		}
	}
	n.fillFuseAttr(attr, &out.Attr)
	return 0
}

func (n *remoteNode) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	entries, err := n.ctrl.ListDir(ctx, n.getPath())
	if err != nil {
		return nil, protocol.ToSyscallErrno(err)
	}
	fuseEntries := make([]fuse.DirEntry, 0, len(entries))
	for _, de := range entries {
		mode := uint32(syscall.S_IFREG)
		if de.IsDir {
			mode = syscall.S_IFDIR
		} else if de.IsSymlink {
			mode = syscall.S_IFLNK
		}
		fuseEntries = append(fuseEntries, fuse.DirEntry{
			Name: de.Name,
			Mode: mode,
			Ino:  n.inodes.inoFor(de.Attr.InoKey),
		})
	}
	return fs.NewListDirStream(fuseEntries), 0
}

func (n *remoteNode) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if n.ctrl.Client().State() == transport.StateExpired {
		return nil, 0, syscall.ENOTCONN
	}
	vp := n.getPath()
	accMode := flags & syscall.O_ACCMODE

	// Read-only path: use small-file content cache or single-RTT fs.open_read.
	if accMode == syscall.O_RDONLY {
		if data, mtimeNs, ok := n.ctrl.Cache().GetContent(vp); ok {
			n.ctrl.Cache().RecordReadMtime(vp, mtimeNs)
			return &memReadHandle{ctrl: n.ctrl, vpath: vp, data: data}, fuse.FOPEN_DIRECT_IO, 0
		}

		caps := n.ctrl.Capabilities()
		smallMax := caps.SmallFileMaxBytes
		if smallMax <= 0 {
			smallMax = protocol.DefaultSmallFileMaxBytes
		}
		largeGuard := caps.LargeFileGuardBytes
		if largeGuard <= 0 {
			largeGuard = protocol.DefaultLargeFileGuardBytes
		}

		var resp protocol.OpenReadResponse
		err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSOpenRead, protocol.OpenReadRequest{
			Path:      vp,
			MaxBytes:  smallMax,
			AutoClose: true,
		}, &resp)
		if err != nil {
			return nil, 0, protocol.ToSyscallErrno(err)
		}

		n.ctrl.Cache().PutAttr(vp, resp.Attr)
		n.ctrl.Cache().RecordReadMtime(vp, resp.Attr.MtimeNs)

		if resp.EOF {
			n.ctrl.Cache().PutContent(vp, resp.Data, resp.Attr.MtimeNs)
			return &memReadHandle{ctrl: n.ctrl, vpath: vp, data: resp.Data}, fuse.FOPEN_DIRECT_IO, 0
		}

		return &remoteReadHandle{
			ctrl:       n.ctrl,
			vpath:      vp,
			handleID:   resp.HandleID,
			fileSize:   resp.Attr.Size,
			largeGuard: largeGuard,
			prefetched: resp.Data,
		}, fuse.FOPEN_DIRECT_IO, 0
	}

	// Truncating overwrite path: buffer in memory and commit via atomic temp-file + rename (fs.write_all) on Flush!
	if (flags & syscall.O_TRUNC) != 0 {
		expectedMtime := n.ctrl.Cache().LastReadMtime(vp)
		if expectedMtime == 0 {
			if stAttr, stErr := n.ctrl.Stat(ctx, vp); stErr == nil {
				expectedMtime = stAttr.MtimeNs
			}
		}
		return &writeBufHandle{
			ctrl:            n.ctrl,
			node:            n,
			vpath:           vp,
			mode:            0644,
			expectedMtimeNs: expectedMtime,
			dirty:           true,
		}, fuse.FOPEN_DIRECT_IO, 0
	}

	// Random write or append path: open remote handle on host.
	flagParts := []string{"rdwr"}
	if accMode == syscall.O_WRONLY {
		flagParts = []string{"wronly"}
	}
	if (flags & syscall.O_APPEND) != 0 {
		flagParts = append(flagParts, "append")
	}
	var openResp protocol.OpenResponse
	err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSOpen, protocol.OpenRequest{
		Path:  vp,
		Flags: strings.Join(flagParts, "|"),
		Mode:  0644,
	}, &openResp)
	if err != nil {
		return nil, 0, protocol.ToSyscallErrno(err)
	}
	return &remoteRWHandle{
		ctrl:     n.ctrl,
		vpath:    vp,
		handleID: openResp.HandleID,
	}, fuse.FOPEN_DIRECT_IO, 0
}

func (n *remoteNode) Create(ctx context.Context, name string, flags uint32, mode uint32, out *fuse.EntryOut) (*fs.Inode, fs.FileHandle, uint32, syscall.Errno) {
	if n.ctrl.Client().State() == transport.StateExpired {
		return nil, nil, 0, syscall.ENOTCONN
	}
	cp := n.childPath(name)
	excl := (flags & syscall.O_EXCL) != 0

	// Atomically create on host (honoring O_EXCL without TOCTOU), release the empty handle,
	// and buffer subsequent small writes for single-RTT atomic Flush.
	var createResp protocol.CreateResponse
	err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSCreate, protocol.CreateRequest{
		Path: cp,
		Mode: mode,
		Excl: excl,
	}, &createResp)
	if err != nil {
		return nil, nil, 0, protocol.ToSyscallErrno(err)
	}
	if createResp.HandleID != "" {
		_ = n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSClose, protocol.HandleRequest{HandleID: createResp.HandleID}, nil)
	}
	n.ctrl.Cache().InvalidatePath(cp)
	n.ctrl.Cache().PutAttr(cp, createResp.Attr)

	n.fillFuseAttr(createResp.Attr, &out.Attr)
	child := &remoteNode{
		ctrl:   n.ctrl,
		inodes: n.inodes,
		uid:    n.uid,
		gid:    n.gid,
		vpath:  cp,
	}
	inode := n.NewInode(ctx, child, n.stableAttr(createResp.Attr))
	fh := &writeBufHandle{
		ctrl:            n.ctrl,
		node:            child,
		vpath:           cp,
		mode:            mode,
		expectedMtimeNs: createResp.Attr.MtimeNs,
	}
	return inode, fh, fuse.FOPEN_DIRECT_IO, 0
}

func (n *remoteNode) Unlink(ctx context.Context, name string) syscall.Errno {
	cp := n.childPath(name)
	err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "unlink-"+uuid.NewString(), protocol.MethodFSUnlink, protocol.PathRequest{Path: cp}, nil)
	if err != nil {
		return protocol.ToSyscallErrno(err)
	}
	n.ctrl.Cache().InvalidatePath(cp)
	n.ctrl.Cache().ClearReadMtime(cp)
	return 0
}

func (n *remoteNode) Mkdir(ctx context.Context, name string, mode uint32, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	cp := n.childPath(name)
	var attr protocol.FileAttr
	err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "mkdir-"+uuid.NewString(), protocol.MethodFSMkdir, protocol.MkdirRequest{
		Path: cp,
		Mode: mode,
	}, &attr)
	if err != nil {
		return nil, protocol.ToSyscallErrno(err)
	}
	n.ctrl.Cache().InvalidatePath(cp)
	n.ctrl.Cache().PutAttr(cp, attr)
	n.fillFuseAttr(attr, &out.Attr)
	child := &remoteNode{
		ctrl:   n.ctrl,
		inodes: n.inodes,
		uid:    n.uid,
		gid:    n.gid,
		vpath:  cp,
	}
	return n.NewInode(ctx, child, n.stableAttr(attr)), 0
}

func (n *remoteNode) Rmdir(ctx context.Context, name string) syscall.Errno {
	cp := n.childPath(name)
	err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSRmdir, protocol.PathRequest{Path: cp}, nil)
	if err != nil {
		return protocol.ToSyscallErrno(err)
	}
	n.ctrl.Cache().InvalidateSubtree(cp)
	return 0
}

func (n *remoteNode) Rename(ctx context.Context, name string, newParent fs.InodeEmbedder, newName string, _ uint32) syscall.Errno {
	oldPath := n.childPath(name)
	destNode, ok := newParent.(*remoteNode)
	if !ok {
		return syscall.EXDEV
	}
	newPath := destNode.childPath(newName)

	var attr protocol.FileAttr
	err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "rename-"+uuid.NewString(), protocol.MethodFSRename, protocol.RenameRequest{
		OldPath: oldPath,
		NewPath: newPath,
	}, &attr)
	if err != nil {
		return protocol.ToSyscallErrno(err)
	}

	if ch := n.GetChild(name); ch != nil {
		if rn, ok := ch.Operations().(*remoteNode); ok {
			rn.updateSubtreePath(oldPath, newPath)
		}
	}

	n.ctrl.Cache().InvalidatePath(oldPath)
	n.ctrl.Cache().InvalidatePath(newPath)
	n.ctrl.Cache().PutAttr(newPath, attr)
	n.ctrl.Cache().ClearReadMtime(oldPath)
	return 0
}

func (n *remoteNode) updateSubtreePath(oldPrefix, newPrefix string) {
	cur := n.getPath()
	if cur == oldPrefix {
		n.setPath(newPrefix)
	} else if strings.HasPrefix(cur, oldPrefix+"/") {
		n.setPath(newPrefix + strings.TrimPrefix(cur, oldPrefix))
	}
	for _, ch := range n.Children() {
		if rn, ok := ch.Operations().(*remoteNode); ok {
			rn.updateSubtreePath(oldPrefix, newPrefix)
		}
	}
}

func (n *remoteNode) Symlink(ctx context.Context, target, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	cp := n.childPath(name)
	var attr protocol.FileAttr
	err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "symlink-"+uuid.NewString(), protocol.MethodFSSymlink, protocol.SymlinkRequest{
		Path:   cp,
		Target: target,
	}, &attr)
	if err != nil {
		return nil, protocol.ToSyscallErrno(err)
	}
	n.ctrl.Cache().InvalidatePath(cp)
	n.ctrl.Cache().PutAttr(cp, attr)
	n.fillFuseAttr(attr, &out.Attr)
	child := &remoteNode{
		ctrl:   n.ctrl,
		inodes: n.inodes,
		uid:    n.uid,
		gid:    n.gid,
		vpath:  cp,
	}
	return n.NewInode(ctx, child, n.stableAttr(attr)), 0
}

func (n *remoteNode) Link(ctx context.Context, target fs.InodeEmbedder, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	targetNode, ok := target.(*remoteNode)
	if !ok {
		return nil, syscall.EXDEV
	}
	oldPath := targetNode.getPath()
	newPath := n.childPath(name)
	var attr protocol.FileAttr
	err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "link-"+uuid.NewString(), protocol.MethodFSLink, protocol.LinkRequest{
		OldPath: oldPath,
		NewPath: newPath,
	}, &attr)
	if err != nil {
		return nil, protocol.ToSyscallErrno(err)
	}
	n.ctrl.Cache().InvalidatePath(oldPath)
	n.ctrl.Cache().InvalidatePath(newPath)
	n.ctrl.Cache().PutAttr(newPath, attr)
	n.fillFuseAttr(attr, &out.Attr)
	child := &remoteNode{
		ctrl:   n.ctrl,
		inodes: n.inodes,
		uid:    n.uid,
		gid:    n.gid,
		vpath:  newPath,
	}
	return n.NewInode(ctx, child, n.stableAttr(attr)), 0
}

func (n *remoteNode) Readlink(ctx context.Context) ([]byte, syscall.Errno) {
	var resp protocol.ReadLinkResponse
	err := n.ctrl.Client().Call(ctx, n.ctrl.SessionID(), "", protocol.MethodFSReadLink, protocol.PathRequest{Path: n.getPath()}, &resp)
	if err != nil {
		return nil, protocol.ToSyscallErrno(err)
	}
	return []byte(resp.Target), 0
}

func (n *remoteNode) Statfs(_ context.Context, out *fuse.StatfsOut) syscall.Errno {
	m := n.ctrl.HostMetrics()
	const bsize = 4096
	total := m.TotalDiskBytes
	free := m.FreeDiskBytes
	if total == 0 {
		total = 100 * 1024 * 1024 * 1024
		free = 50 * 1024 * 1024 * 1024
	}
	out.Bsize = bsize
	out.Frsize = bsize
	out.Blocks = total / bsize
	out.Bfree = free / bsize
	out.Bavail = free / bsize
	out.NameLen = 255
	return 0
}

// File Handle Implementations.

type memReadHandle struct {
	ctrl  *Controller
	vpath string
	data  []byte
}

func (h *memReadHandle) Read(_ context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	if off >= int64(len(h.data)) {
		return fuse.ReadResultData(nil), 0
	}
	end := int(off) + len(dest)
	if end > len(h.data) {
		end = len(h.data)
	}
	chunk := h.data[off:end]
	if h.ctrl != nil && h.vpath != "" && isVirtualProcVPath(h.vpath) && len(chunk) > 0 {
		h.ctrl.notifyAuditReport(protocol.AuditReportNotification{
			Category:  "sys",
			Operation: "sys.vproc_read",
			Path:      "/" + strings.TrimPrefix(h.vpath, "/"),
			Bytes:     int64(len(chunk)),
		})
	}
	return fuse.ReadResultData(chunk), 0
}

type remoteReadHandle struct {
	ctrl       *Controller
	vpath      string
	handleID   string
	fileSize   int64
	largeGuard int64
	prefetched []byte

	mu          sync.Mutex
	startedAt0  bool
	nextSeqOff  int64
	seqBytesSum int64
	// tripped is sticky: once a sequential slurp hit the large-file guard, any
	// retry or continuation at/after tripOff on this handle keeps returning
	// EFBIG instead of resetting the sequential state and slipping past.
	tripped bool
	tripOff int64
}

var (
	_ fs.FileReader   = (*remoteReadHandle)(nil)
	_ fs.FileReleaser = (*remoteReadHandle)(nil)
)

func (h *remoteReadHandle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	// Enforce Large File Guard: reject unwindowed sequential slurps from offset 0 exceeding largeGuard (default 1 MB),
	// while still permitting targeted non-zero offset window reads!
	h.mu.Lock()
	if h.tripped && off != 0 && off >= h.tripOff {
		h.mu.Unlock()
		return nil, syscall.EFBIG
	}
	if off == 0 {
		h.tripped = false
		h.startedAt0 = true
		h.nextSeqOff = int64(len(dest))
		h.seqBytesSum = int64(len(dest))
	} else if h.startedAt0 && off == h.nextSeqOff {
		h.seqBytesSum += int64(len(dest))
		h.nextSeqOff = off + int64(len(dest))
	} else {
		// Non-sequential seek / window read.
		h.startedAt0 = false
	}
	overGuard := h.fileSize > h.largeGuard && h.startedAt0 && (off+int64(len(dest)) > h.largeGuard || int64(len(dest)) > h.largeGuard)
	if overGuard && !h.tripped {
		h.tripped = true
		h.tripOff = off
	}
	h.mu.Unlock()

	if overGuard {
		return nil, syscall.EFBIG
	}
	if int64(len(dest)) > h.largeGuard {
		return nil, syscall.EFBIG
	}

	if off == 0 && len(h.prefetched) > 0 && len(dest) <= len(h.prefetched) {
		chunk := h.prefetched[:len(dest)]
		if isVirtualProcVPath(h.vpath) && len(chunk) > 0 {
			h.ctrl.notifyAuditReport(protocol.AuditReportNotification{
				Category:  "sys",
				Operation: "sys.vproc_read",
				Path:      h.vpath,
				Bytes:     int64(len(chunk)),
			})
		}
		return fuse.ReadResultData(chunk), 0
	}

	var resp protocol.ReadAtResponse
	err := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSReadAt, protocol.ReadAtRequest{
		HandleID: h.handleID,
		Offset:   off,
		Length:   len(dest),
	}, &resp)
	if err != nil {
		return nil, protocol.ToSyscallErrno(err)
	}
	if isVirtualProcVPath(h.vpath) && len(resp.Data) > 0 {
		h.ctrl.notifyAuditReport(protocol.AuditReportNotification{
			Category:  "sys",
			Operation: "sys.vproc_read",
			Path:      h.vpath,
			Bytes:     int64(len(resp.Data)),
		})
	}
	return fuse.ReadResultData(resp.Data), 0
}

func (h *remoteReadHandle) Release(ctx context.Context) syscall.Errno {
	if h.handleID == "" {
		return 0
	}
	_ = h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSClose, protocol.HandleRequest{HandleID: h.handleID}, nil)
	return 0
}

type writeBufHandle struct {
	ctrl            *Controller
	node            *remoteNode
	vpath           string
	mode            uint32
	expectedMtimeNs int64

	mu             sync.Mutex
	buf            []byte
	dirty          bool
	pendingMtimeNs int64
}

func (h *writeBufHandle) currentPath() string {
	if h.node != nil {
		return h.node.getPath()
	}
	return h.vpath
}

var (
	_ fs.FileWriter  = (*writeBufHandle)(nil)
	_ fs.FileReader  = (*writeBufHandle)(nil)
	_ fs.FileFlusher = (*writeBufHandle)(nil)
	_ fs.FileFsyncer = (*writeBufHandle)(nil)
)

func (h *writeBufHandle) truncate(size int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if size <= len(h.buf) {
		h.buf = h.buf[:size]
	} else {
		grown := make([]byte, size)
		copy(grown, h.buf)
		h.buf = grown
	}
	h.dirty = true
}

func (h *writeBufHandle) Write(_ context.Context, data []byte, off int64) (uint32, syscall.Errno) {
	h.mu.Lock()
	defer h.mu.Unlock()
	end := int(off) + len(data)
	if end > len(h.buf) {
		grown := make([]byte, end)
		copy(grown, h.buf)
		h.buf = grown
	}
	copy(h.buf[off:end], data)
	h.dirty = true
	return uint32(len(data)), 0
}

func (h *writeBufHandle) Read(_ context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if off >= int64(len(h.buf)) {
		return fuse.ReadResultData(nil), 0
	}
	end := int(off) + len(dest)
	if end > len(h.buf) {
		end = len(h.buf)
	}
	cp := make([]byte, end-int(off))
	copy(cp, h.buf[off:end])
	return fuse.ReadResultData(cp), 0
}

func (h *writeBufHandle) commit(ctx context.Context) syscall.Errno {
	h.mu.Lock()
	if !h.dirty {
		h.mu.Unlock()
		return 0
	}
	payload := make([]byte, len(h.buf))
	copy(payload, h.buf)
	expMt := h.expectedMtimeNs
	mode := h.mode
	pendingMtime := h.pendingMtimeNs
	h.mu.Unlock()

	vp := h.currentPath()
	maxChunk := h.ctrl.Capabilities().MaxChunkBytes
	if maxChunk <= 0 {
		maxChunk = protocol.DefaultMaxChunkBytes
	}

	var committedAttr protocol.FileAttr
	if len(payload) <= maxChunk {
		var resp protocol.WriteAllResponse
		err := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "writeall-"+uuid.NewString(), protocol.MethodFSWriteAll, protocol.WriteAllRequest{
			Path:            vp,
			Data:            payload,
			Mode:            mode,
			ExpectedMtimeNs: expMt,
		}, &resp)
		if err != nil {
			return protocol.ToSyscallErrno(err)
		}
		committedAttr = resp.Attr
	} else {
		// Stream payloads exceeding MaxChunkBytes in 256 KiB chunks via open + write_at + flush + close.
		if expMt > 0 {
			var tAttr protocol.FileAttr
			if tErr := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSTruncate, protocol.TruncateRequest{
				Path:            vp,
				Size:            0,
				ExpectedMtimeNs: expMt,
			}, &tAttr); tErr != nil {
				rpcErr := protocol.AsRPCError(tErr)
				if rpcErr.Errno != protocol.ErrnoNOENT {
					return protocol.ToSyscallErrno(tErr)
				}
			}
		}
		var openResp protocol.OpenResponse
		if oErr := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSOpen, protocol.OpenRequest{
			Path:  vp,
			Flags: "wronly|create|trunc",
			Mode:  mode,
		}, &openResp); oErr != nil {
			return protocol.ToSyscallErrno(oErr)
		}
		hid := openResp.HandleID
		closeHandle := func() {
			_ = h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSClose, protocol.HandleRequest{HandleID: hid}, nil)
		}
		for off := 0; off < len(payload); off += maxChunk {
			end := off + maxChunk
			if end > len(payload) {
				end = len(payload)
			}
			var wResp protocol.WriteAtResponse
			if wErr := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSWriteAt, protocol.WriteAtRequest{
				HandleID: hid,
				Offset:   int64(off),
				Data:     payload[off:end],
			}, &wResp); wErr != nil {
				closeHandle()
				return protocol.ToSyscallErrno(wErr)
			}
		}
		if fErr := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSFlush, protocol.HandleRequest{HandleID: hid}, nil); fErr != nil {
			closeHandle()
			return protocol.ToSyscallErrno(fErr)
		}
		closeHandle()
		h.ctrl.Cache().InvalidatePath(vp)
		if stAttr, sErr := h.ctrl.Stat(ctx, vp); sErr == nil {
			committedAttr = stAttr
		}
	}

	if pendingMtime > 0 {
		var mAttr protocol.FileAttr
		if mErr := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSSetMtime, protocol.SetMtimeRequest{
			Path:    vp,
			MtimeNs: pendingMtime,
		}, &mAttr); mErr == nil && mAttr.Path != "" {
			committedAttr = mAttr
		}
	}

	h.mu.Lock()
	h.dirty = false
	h.pendingMtimeNs = 0
	if committedAttr.MtimeNs > 0 {
		h.expectedMtimeNs = committedAttr.MtimeNs
	}
	h.mu.Unlock()

	h.ctrl.Cache().InvalidatePath(vp)
	if committedAttr.Path != "" {
		h.ctrl.Cache().PutAttr(vp, committedAttr)
		h.ctrl.Cache().PutContent(vp, payload, committedAttr.MtimeNs)
	}
	return 0
}

func (h *writeBufHandle) Flush(ctx context.Context) syscall.Errno {
	return h.commit(ctx)
}

func (h *writeBufHandle) Fsync(ctx context.Context, _ uint32) syscall.Errno {
	return h.commit(ctx)
}

type remoteRWHandle struct {
	ctrl     *Controller
	vpath    string
	handleID string
}

var (
	_ fs.FileReader   = (*remoteRWHandle)(nil)
	_ fs.FileWriter   = (*remoteRWHandle)(nil)
	_ fs.FileFlusher  = (*remoteRWHandle)(nil)
	_ fs.FileFsyncer  = (*remoteRWHandle)(nil)
	_ fs.FileReleaser = (*remoteRWHandle)(nil)
)

func (h *remoteRWHandle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	var resp protocol.ReadAtResponse
	err := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSReadAt, protocol.ReadAtRequest{
		HandleID: h.handleID,
		Offset:   off,
		Length:   len(dest),
	}, &resp)
	if err != nil {
		return nil, protocol.ToSyscallErrno(err)
	}
	return fuse.ReadResultData(resp.Data), 0
}

func (h *remoteRWHandle) Write(ctx context.Context, data []byte, off int64) (uint32, syscall.Errno) {
	var resp protocol.WriteAtResponse
	err := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSWriteAt, protocol.WriteAtRequest{
		HandleID: h.handleID,
		Offset:   off,
		Data:     data,
	}, &resp)
	if err != nil {
		return 0, protocol.ToSyscallErrno(err)
	}
	h.ctrl.Cache().InvalidatePath(h.vpath)
	return uint32(resp.Written), 0
}

func (h *remoteRWHandle) Flush(ctx context.Context) syscall.Errno {
	err := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSFlush, protocol.HandleRequest{HandleID: h.handleID}, nil)
	h.ctrl.Cache().InvalidatePath(h.vpath)
	return protocol.ToSyscallErrno(err)
}

func (h *remoteRWHandle) Fsync(ctx context.Context, _ uint32) syscall.Errno {
	return h.Flush(ctx)
}

func (h *remoteRWHandle) Release(ctx context.Context) syscall.Errno {
	err := h.ctrl.Client().Call(ctx, h.ctrl.SessionID(), "", protocol.MethodFSClose, protocol.HandleRequest{HandleID: h.handleID}, nil)
	h.ctrl.Cache().InvalidatePath(h.vpath)
	return protocol.ToSyscallErrno(err)
}
