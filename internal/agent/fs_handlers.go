package agent

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/google/uuid"
)

func isSkippedSystemFile(name string, filter bool) bool {
	if strings.HasPrefix(name, ".fusebox.tmp.") || strings.HasPrefix(name, ".fusebox.caserename.") {
		return true
	}
	if !filter {
		return false
	}
	lower := strings.ToLower(name)
	return lower == "desktop.ini" || lower == "thumbs.db"
}

func isUnsupportedSpecialMode(m os.FileMode) bool {
	return m&(os.ModeNamedPipe|os.ModeSocket|os.ModeDevice|os.ModeCharDevice) != 0
}

func (a *Agent) statVirtual(vpath string) (protocol.FileAttr, error) {
	norm, hostPath, err := a.cfg.Mapper.ToHostNoFollowFinal(vpath)
	if err != nil {
		return protocol.FileAttr{}, err
	}
	if norm != "/" {
		leaf := filepath.Base(hostPath)
		if isSkippedSystemFile(leaf, a.cfg.FilterSystemFiles) {
			return protocol.FileAttr{}, protocol.NewErrnoError(protocol.ErrnoNOENT, "filtered system file")
		}
		if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(hostPath), leaf, false); err != nil {
			return protocol.FileAttr{}, err
		}
	}

	info, err := os.Lstat(hostPath)
	if err != nil {
		return protocol.FileAttr{}, protocol.ClassifyOSError(err)
	}
	if isUnsupportedSpecialMode(info.Mode()) {
		return protocol.FileAttr{}, protocol.NewErrnoError(protocol.ErrnoNOTSUP, "special device/socket/pipe file unsupported")
	}
	return a.buildAttr(norm, info), nil
}

func (a *Agent) buildAttr(normPath string, info os.FileInfo) protocol.FileAttr {
	mode, ro := a.cfg.Mapper.SynthesizeMode(info.Name(), info)
	isSymlink := info.Mode()&os.ModeSymlink != 0
	return protocol.FileAttr{
		Path:      normPath,
		RealName:  info.Name(),
		IsDir:     info.IsDir(),
		IsSymlink: isSymlink,
		ReadOnly:  ro,
		Size:      info.Size(),
		Mode:      mode,
		MtimeNs:   info.ModTime().UnixNano(),
		InoKey:    a.cfg.Mapper.InoKey(normPath),
	}
}

func (a *Agent) handleFSStat(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.StatRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckRead(ctx, sess.id, req.Path); err != nil {
		a.auditFSRead(sess, "fs.stat", req.Path, "", 0, err, start)
		return nil, err
	}
	attr, err := a.statVirtual(req.Path)
	if err != nil {
		a.auditFSRead(sess, "fs.stat", req.Path, "", 0, err, start)
		return nil, err
	}
	a.auditFSRead(sess, "fs.stat", req.Path, "", attr.Size, nil, start)
	return attr, nil
}

func (a *Agent) handleFSBatchStat(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.BatchStatRequest](env.Params)
	if err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("paths=%d", len(req.Paths))
	out := make(map[string]*protocol.FileAttr, len(req.Paths))
	for _, p := range req.Paths {
		if err := a.cfg.Policy.CheckRead(ctx, sess.id, p); err != nil {
			out[p] = nil
			continue
		}
		attr, err := a.statVirtual(p)
		if err != nil {
			out[p] = nil
			continue
		}
		attrCopy := attr
		out[p] = &attrCopy
	}
	resp := protocol.BatchStatResponse{Entries: out}
	a.auditFSRead(sess, "fs.batch_stat", "", detail, 0, nil, start)
	return resp, nil
}

func (a *Agent) handleFSListDir(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.ListDirRequest](env.Params)
	if err != nil {
		return nil, err
	}
	norm, hostDir, err := a.cfg.Mapper.ToHost(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckRead(ctx, sess.id, norm); err != nil {
		a.auditFSRead(sess, "fs.list_dir", norm, "", 0, err, start)
		return nil, err
	}

	rawEntries, err := os.ReadDir(hostDir)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}

	limit := req.Limit
	if limit <= 0 || limit > 2048 {
		limit = 512
	}
	offset := req.Offset
	if offset < 0 {
		offset = 0
	}

	filtered := make([]os.DirEntry, 0, len(rawEntries))
	for _, de := range rawEntries {
		if isSkippedSystemFile(de.Name(), a.cfg.FilterSystemFiles) {
			continue
		}
		childVirt := path.Join(norm, de.Name())
		if _, _, mapErr := a.cfg.Mapper.ToHostNoFollowFinal(childVirt); mapErr != nil {
			continue
		}
		if isUnsupportedSpecialMode(de.Type()) {
			// Skip special sockets/pipes without failing the whole directory listing.
			continue
		}
		filtered = append(filtered, de)
	}

	if offset >= len(filtered) {
		resp := protocol.ListDirResponse{Entries: []protocol.DirEntry{}, NextOffset: len(filtered), HasMore: false}
		a.auditFSRead(sess, "fs.list_dir", norm, fmt.Sprintf("entries=%d", len(resp.Entries)), 0, nil, start)
		return resp, nil
	}

	end := offset + limit
	hasMore := false
	if end < len(filtered) {
		hasMore = true
	} else {
		end = len(filtered)
	}

	out := make([]protocol.DirEntry, 0, end-offset)
	for _, de := range filtered[offset:end] {
		info, iErr := de.Info()
		if iErr != nil {
			continue
		}
		if isUnsupportedSpecialMode(info.Mode()) {
			continue
		}
		childVirt := path.Join(norm, de.Name())
		attr := a.buildAttr(childVirt, info)
		out = append(out, protocol.DirEntry{
			Name:      de.Name(),
			IsDir:     attr.IsDir,
			IsSymlink: attr.IsSymlink,
			Mode:      attr.Mode,
			Size:      attr.Size,
			MtimeNs:   attr.MtimeNs,
			Attr:      attr,
		})
	}
	resp := protocol.ListDirResponse{
		Entries:    out,
		NextOffset: end,
		HasMore:    hasMore,
	}
	a.auditFSRead(sess, "fs.list_dir", norm, fmt.Sprintf("entries=%d", len(resp.Entries)), 0, nil, start)
	return resp, nil
}

func parseOpenFlags(flagStr string) (int, bool) {
	parts := strings.Split(flagStr, "|")
	osFlags := 0
	writable := false
	hasAcc := false
	for _, p := range parts {
		switch strings.TrimSpace(p) {
		case "wronly":
			osFlags |= os.O_WRONLY
			writable = true
			hasAcc = true
		case "rdwr":
			osFlags |= os.O_RDWR
			writable = true
			hasAcc = true
		case "rdonly":
			osFlags |= os.O_RDONLY
			hasAcc = true
		case "append":
			osFlags |= os.O_APPEND
			writable = true
		case "trunc":
			osFlags |= os.O_TRUNC
			writable = true
		case "create":
			osFlags |= os.O_CREATE
			writable = true
		case "excl":
			osFlags |= os.O_EXCL
		}
	}
	if !hasAcc {
		if writable {
			osFlags |= os.O_RDWR
		} else {
			osFlags |= os.O_RDONLY
		}
	}
	return osFlags, writable
}

func (a *Agent) handleFSOpen(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.OpenRequest](env.Params)
	if err != nil {
		return nil, err
	}
	detailFlags := req.Flags
	osFlags, writable := parseOpenFlags(req.Flags)
	// Go's (*os.File).WriteAt fails on O_APPEND files, so strip the flag and
	// emulate append semantics per-handle in handleFSWriteAt.
	appendMode := osFlags&os.O_APPEND != 0
	osFlags &^= os.O_APPEND
	if writable && a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is mounted read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHost(req.Path)
	if err != nil {
		return nil, err
	}
	if writable {
		if err := a.cfg.Policy.CheckWrite(ctx, sess.id, norm, 0); err != nil {
			a.auditFSWrite(sess, "fs.open", norm, detailFlags, 0, err, start)
			return nil, err
		}
		forCreate := (osFlags & os.O_CREATE) != 0
		if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(hostPath), filepath.Base(hostPath), forCreate); err != nil {
			return nil, err
		}
	} else {
		if err := a.cfg.Policy.CheckRead(ctx, sess.id, norm); err != nil {
			a.auditFSRead(sess, "fs.open", norm, detailFlags, 0, err, start)
			return nil, err
		}
		if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(hostPath), filepath.Base(hostPath), false); err != nil {
			return nil, err
		}
	}

	perm := os.FileMode(req.Mode & 0777)
	if perm == 0 {
		perm = 0644
	}
	f, err := os.OpenFile(hostPath, osFlags, perm)
	if err != nil {
		err = protocol.ClassifyOSError(err)
		if writable {
			a.auditFSWrite(sess, "fs.open", norm, detailFlags, 0, err, start)
		} else {
			a.auditFSRead(sess, "fs.open", norm, detailFlags, 0, err, start)
		}
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, protocol.ClassifyOSError(err)
	}
	if a.watcher != nil && writable {
		_ = a.watchDirIfNeeded(filepath.Dir(hostPath))
	}

	hid := a.nextHandle()
	sess.mu.Lock()
	sess.handles[hid] = &openHandle{
		id:       hid,
		vpath:    norm,
		hostPath: hostPath,
		file:     f,
		writable: writable,

		appendMode: appendMode,
	}
	sess.mu.Unlock()

	resp := protocol.OpenResponse{
		HandleID: hid,
		Attr:     a.buildAttr(norm, info),
	}
	if writable {
		a.auditFSWrite(sess, "fs.open", norm, detailFlags, 0, nil, start)
	} else {
		a.auditFSRead(sess, "fs.open", norm, detailFlags, 0, nil, start)
	}
	return resp, nil
}

func (a *Agent) handleFSOpenRead(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.OpenReadRequest](env.Params)
	if err != nil {
		return nil, err
	}
	norm, hostPath, err := a.cfg.Mapper.ToHost(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckRead(ctx, sess.id, norm); err != nil {
		a.auditFSRead(sess, "fs.open_read", norm, "", 0, err, start)
		return nil, err
	}
	if norm != "/" {
		if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(hostPath), filepath.Base(hostPath), false); err != nil {
			return nil, err
		}
	}

	f, err := os.Open(hostPath)
	if err != nil {
		err = protocol.ClassifyOSError(err)
		a.auditFSRead(sess, "fs.open_read", norm, "", 0, err, start)
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		err = protocol.ClassifyOSError(err)
		a.auditFSRead(sess, "fs.open_read", norm, "", 0, err, start)
		return nil, err
	}
	if info.IsDir() {
		_ = f.Close()
		err = protocol.NewErrnoError(protocol.ErrnoISDIR, "cannot read directory")
		a.auditFSRead(sess, "fs.open_read", norm, "", 0, err, start)
		return nil, err
	}

	maxBytes := req.MaxBytes
	if maxBytes <= 0 || maxBytes > a.cfg.MaxChunkBytes {
		maxBytes = a.cfg.SmallFileMaxBytes
	}
	buf := make([]byte, maxBytes)
	n, rErr := io.ReadFull(f, buf)
	eof := false
	if rErr == io.EOF || rErr == io.ErrUnexpectedEOF {
		eof = int64(n) >= info.Size()
	} else if rErr != nil {
		_ = f.Close()
		err = protocol.ClassifyOSError(rErr)
		a.auditFSRead(sess, "fs.open_read", norm, "", 0, err, start)
		return nil, err
	} else if int64(n) >= info.Size() {
		eof = true
	}

	var hid string
	if eof && req.AutoClose {
		_ = f.Close()
	} else {
		hid = a.nextHandle()
		sess.mu.Lock()
		sess.handles[hid] = &openHandle{
			id:       hid,
			vpath:    norm,
			hostPath: hostPath,
			file:     f,
			writable: false,
		}
		sess.mu.Unlock()
	}

	resp := protocol.OpenReadResponse{
		HandleID: hid,
		Attr:     a.buildAttr(norm, info),
		Data:     buf[:n],
		EOF:      eof,
	}
	a.auditFSRead(sess, "fs.open_read", norm, fmt.Sprintf("eof=%v", eof), int64(len(resp.Data)), nil, start)
	return resp, nil
}

func (a *Agent) handleFSReadAll(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.ReadAllRequest](env.Params)
	if err != nil {
		return nil, err
	}
	norm, hostPath, err := a.cfg.Mapper.ToHost(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckRead(ctx, sess.id, norm); err != nil {
		a.auditFSRead(sess, "fs.read_all", norm, "", 0, err, start)
		return nil, err
	}
	if norm != "/" {
		if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(hostPath), filepath.Base(hostPath), false); err != nil {
			return nil, err
		}
	}

	info, err := os.Stat(hostPath)
	if err != nil {
		err = protocol.ClassifyOSError(err)
		a.auditFSRead(sess, "fs.read_all", norm, "", 0, err, start)
		return nil, err
	}
	if info.IsDir() {
		err = protocol.NewErrnoError(protocol.ErrnoISDIR, "is a directory")
		a.auditFSRead(sess, "fs.read_all", norm, "", 0, err, start)
		return nil, err
	}
	effectiveGuard := protocol.LargeFileLimitForPath(a.cfg.LargeFileGuardBytes, a.cfg.LargeFileGuardExtBytes, norm)
	limit := int64(req.MaxBytes)
	if limit <= 0 || limit > effectiveGuard {
		limit = effectiveGuard
	}
	if info.Size() > limit {
		err = protocol.NewErrnoError(
			protocol.ErrnoFBIG,
			fmt.Sprintf("file %s (%d bytes) exceeds unwindowed read limit (%d bytes); use offset window or push-down script", norm, info.Size(), limit),
		)
		a.auditFSRead(sess, "fs.read_all", norm, "", 0, err, start)
		return nil, err
	}

	data, err := os.ReadFile(hostPath)
	if err != nil {
		err = protocol.ClassifyOSError(err)
		a.auditFSRead(sess, "fs.read_all", norm, "", 0, err, start)
		return nil, err
	}
	resp := protocol.ReadAllResponse{
		Attr: a.buildAttr(norm, info),
		Data: data,
	}
	a.auditFSRead(sess, "fs.read_all", norm, "", int64(len(resp.Data)), nil, start)
	return resp, nil
}

func (a *Agent) handleFSReadAt(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.ReadAtRequest](env.Params)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	h, ok := sess.handles[req.HandleID]
	sess.mu.Unlock()
	if !ok {
		err = protocol.NewErrnoError(protocol.ErrnoNOENT, "invalid file handle")
		a.auditFSRead(sess, "fs.read_at", "", fmt.Sprintf("off=%d", req.Offset), 0, err, start)
		return nil, err
	}

	length := req.Length
	if length <= 0 {
		length = a.cfg.SmallFileMaxBytes
	}
	if length > a.cfg.MaxChunkBytes {
		length = a.cfg.MaxChunkBytes
	}
	buf := make([]byte, length)
	n, rErr := h.file.ReadAt(buf, req.Offset)
	eof := false
	if rErr == io.EOF {
		eof = true
	} else if rErr != nil {
		err = protocol.ClassifyOSError(rErr)
		a.auditFSRead(sess, "fs.read_at", h.vpath, fmt.Sprintf("off=%d", req.Offset), 0, err, start)
		return nil, err
	}
	resp := protocol.ReadAtResponse{
		Data: buf[:n],
		EOF:  eof,
	}
	a.auditFSRead(sess, "fs.read_at", h.vpath, fmt.Sprintf("off=%d", req.Offset), int64(len(resp.Data)), nil, start)
	return resp, nil
}

// handleFSWriteAll performs optimistic mtime verification + staging temp file + fsync + atomic rename.
func (a *Agent) handleFSWriteAll(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	if cached, ok := a.lookupIdem(sess, env.IdempotencyKey); ok {
		return cached, nil
	}
	start := time.Now()
	req, err := decodeParams[protocol.WriteAllRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHost(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckWrite(ctx, sess.id, norm, int64(len(req.Data))); err != nil {
		a.auditFSWrite(sess, "fs.write_all", norm, "", int64(len(req.Data)), err, start)
		return nil, err
	}

	parentDir := filepath.Dir(hostPath)
	leaf := filepath.Base(hostPath)

	existingInfo, statErr := os.Stat(hostPath)
	if statErr != nil && !os.IsNotExist(statErr) {
		return nil, protocol.ClassifyOSError(statErr)
	}
	forCreate := os.IsNotExist(statErr)
	if _, err := a.cfg.Mapper.CheckCaseCollision(parentDir, leaf, forCreate); err != nil {
		return nil, err
	}

	// Pre-write optimistic concurrency check under single-writer assumption.
	if req.ExpectedMtimeNs > 0 && existingInfo != nil {
		if existingInfo.ModTime().UnixNano() != req.ExpectedMtimeNs {
			staleErr := protocol.NewErrnoError(
				protocol.ErrnoSTALE,
				fmt.Sprintf("file %s modified on host since last read (expected mtime %d, got %d); re-read before editing", norm, req.ExpectedMtimeNs, existingInfo.ModTime().UnixNano()),
			)
			a.auditFSWrite(sess, "fs.write_all", norm, "", int64(len(req.Data)), staleErr, start)
			return nil, staleErr
		}
	}

	perm := os.FileMode(req.Mode & 0777)
	if perm == 0 {
		if existingInfo != nil {
			perm = existingInfo.Mode().Perm()
		} else {
			perm = 0644
		}
	}

	tmpName := filepath.Join(parentDir, ".fusebox.tmp."+uuid.NewString())
	tmpFile, err := os.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		a.auditFSWrite(sess, "fs.write_all", norm, "", int64(len(req.Data)), err, start)
		return nil, protocol.ClassifyOSError(err)
	}

	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(req.Data); err != nil {
		_ = tmpFile.Close()
		a.auditFSWrite(sess, "fs.write_all", norm, "", int64(len(req.Data)), err, start)
		return nil, protocol.ClassifyOSError(err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		a.auditFSWrite(sess, "fs.write_all", norm, "", int64(len(req.Data)), err, start)
		return nil, protocol.ClassifyOSError(err)
	}
	if err := tmpFile.Close(); err != nil {
		a.auditFSWrite(sess, "fs.write_all", norm, "", int64(len(req.Data)), err, start)
		return nil, protocol.ClassifyOSError(err)
	}

	if err := os.Rename(tmpName, hostPath); err != nil {
		a.auditFSWrite(sess, "fs.write_all", norm, "", int64(len(req.Data)), err, start)
		return nil, protocol.ClassifyOSError(err)
	}
	cleanupTmp = false

	info, err := os.Stat(hostPath)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	resp := protocol.WriteAllResponse{Attr: a.buildAttr(norm, info)}
	a.storeIdem(sess, env.IdempotencyKey, resp)
	a.auditFSWrite(sess, "fs.write_all", norm, "", int64(len(req.Data)), nil, start)
	return resp, nil
}

func (a *Agent) handleFSCreate(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.CreateRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHost(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckWrite(ctx, sess.id, norm, 0); err != nil {
		a.auditFSWrite(sess, "fs.create", norm, fmt.Sprintf("excl=%v", req.Excl), 0, err, start)
		return nil, err
	}
	if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(hostPath), filepath.Base(hostPath), true); err != nil {
		return nil, err
	}

	flags := os.O_CREATE | os.O_RDWR | os.O_TRUNC
	if req.Excl {
		flags = os.O_CREATE | os.O_RDWR | os.O_EXCL
	}
	perm := os.FileMode(req.Mode & 0777)
	if perm == 0 {
		perm = 0644
	}
	f, err := os.OpenFile(hostPath, flags, perm)
	if err != nil {
		a.auditFSWrite(sess, "fs.create", norm, fmt.Sprintf("excl=%v", req.Excl), 0, err, start)
		return nil, protocol.ClassifyOSError(err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, protocol.ClassifyOSError(err)
	}

	hid := a.nextHandle()
	sess.mu.Lock()
	sess.handles[hid] = &openHandle{
		id:       hid,
		vpath:    norm,
		hostPath: hostPath,
		file:     f,
		writable: true,
	}
	sess.mu.Unlock()
	a.auditFSWrite(sess, "fs.create", norm, fmt.Sprintf("excl=%v", req.Excl), 0, nil, start)

	return protocol.CreateResponse{
		HandleID: hid,
		Attr:     a.buildAttr(norm, info),
	}, nil
}

func (a *Agent) handleFSWriteAt(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.WriteAtRequest](env.Params)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	h, ok := sess.handles[req.HandleID]
	sess.mu.Unlock()
	if !ok {
		return nil, protocol.NewErrnoError(protocol.ErrnoNOENT, "invalid file handle")
	}
	if !h.writable {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "handle is read-only")
	}
	var (
		n    int
		wErr error
	)
	if h.appendMode {
		// True append semantics regardless of the (possibly stale) offset the
		// FUSE client supplied.
		h.mu.Lock()
		if _, sErr := h.file.Seek(0, io.SeekEnd); sErr != nil {
			h.mu.Unlock()
			return nil, protocol.ClassifyOSError(sErr)
		}
		n, wErr = h.file.Write(req.Data)
		h.mu.Unlock()
	} else {
		n, wErr = h.file.WriteAt(req.Data, req.Offset)
	}
	if wErr != nil {
		err = protocol.ClassifyOSError(wErr)
		a.auditFSWrite(sess, "fs.write_at", h.vpath, fmt.Sprintf("off=%d,append=%v", req.Offset, h.appendMode), int64(n), err, start)
		return nil, err
	}
	resp := protocol.WriteAtResponse{Written: n}
	a.auditFSWrite(sess, "fs.write_at", h.vpath, fmt.Sprintf("off=%d,append=%v", req.Offset, h.appendMode), int64(n), nil, start)
	return resp, nil
}

func (a *Agent) handleFSFlush(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	req, err := decodeParams[protocol.HandleRequest](env.Params)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	h, ok := sess.handles[req.HandleID]
	sess.mu.Unlock()
	if !ok {
		return nil, protocol.NewErrnoError(protocol.ErrnoNOENT, "invalid file handle")
	}
	if h.writable {
		if err := h.file.Sync(); err != nil {
			return nil, protocol.ClassifyOSError(err)
		}
		a.auditFSWrite(sess, "fs.flush", h.vpath, "", 0, nil, time.Now())
	}
	return map[string]bool{"flushed": true}, nil
}

func (a *Agent) handleFSClose(_ context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.HandleRequest](env.Params)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	h, ok := sess.handles[req.HandleID]
	if ok {
		delete(sess.handles, req.HandleID)
	}
	sess.mu.Unlock()
	vpath := ""
	if ok {
		vpath = h.vpath
		if err := h.file.Close(); err != nil {
			err = protocol.ClassifyOSError(err)
			a.auditFSWrite(sess, "fs.close", vpath, "", 0, err, start)
			return nil, err
		}
	}
	a.auditFSWrite(sess, "fs.close", vpath, "", 0, nil, start)
	return map[string]bool{"closed": true}, nil
}

func (a *Agent) handleFSTruncate(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.TruncateRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHost(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckWrite(ctx, sess.id, norm, req.Size); err != nil {
		a.auditFSWrite(sess, "fs.truncate", norm, "", req.Size, err, start)
		return nil, err
	}
	if req.ExpectedMtimeNs > 0 {
		if st, sErr := os.Stat(hostPath); sErr == nil && st.ModTime().UnixNano() != req.ExpectedMtimeNs {
			return nil, protocol.NewErrnoError(protocol.ErrnoSTALE, "host file modified before truncate")
		}
	}
	if err := os.Truncate(hostPath, req.Size); err != nil {
		a.auditFSWrite(sess, "fs.truncate", norm, "", req.Size, err, start)
		return nil, protocol.ClassifyOSError(err)
	}
	info, err := os.Stat(hostPath)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	a.auditFSWrite(sess, "fs.truncate", norm, "", req.Size, nil, start)
	return a.buildAttr(norm, info), nil
}

func (a *Agent) handleFSSetMtime(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.SetMtimeRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHost(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckWrite(ctx, sess.id, norm, 0); err != nil {
		a.auditFSWrite(sess, "fs.set_mtime", norm, "", 0, err, start)
		return nil, err
	}
	ts := time.Unix(0, req.MtimeNs)
	if err := os.Chtimes(hostPath, ts, ts); err != nil {
		err = protocol.ClassifyOSError(err)
		a.auditFSWrite(sess, "fs.set_mtime", norm, "", 0, err, start)
		return nil, err
	}
	info, err := os.Stat(hostPath)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	a.auditFSWrite(sess, "fs.set_mtime", norm, "", 0, nil, start)
	return a.buildAttr(norm, info), nil
}

func (a *Agent) handleFSUnlink(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	if cached, ok := a.lookupIdem(sess, env.IdempotencyKey); ok {
		return cached, nil
	}
	start := time.Now()
	req, err := decodeParams[protocol.PathRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHostNoFollowFinal(req.Path)
	if err != nil {
		return nil, err
	}
	if norm == "/" {
		return nil, protocol.NewErrnoError(protocol.ErrnoPERM, "cannot unlink workspace root")
	}
	if err := a.cfg.Policy.CheckDelete(ctx, sess.id, norm); err != nil {
		a.auditFSWrite(sess, "fs.unlink", norm, "", 0, err, start)
		return nil, err
	}
	info, err := os.Lstat(hostPath)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	if info.IsDir() {
		return nil, protocol.NewErrnoError(protocol.ErrnoISDIR, "use rmdir for directories")
	}
	if err := os.Remove(hostPath); err != nil {
		a.auditFSWrite(sess, "fs.unlink", norm, "", 0, err, start)
		return nil, protocol.ClassifyOSError(err)
	}
	resp := map[string]bool{"unlinked": true}
	a.storeIdem(sess, env.IdempotencyKey, resp)
	a.auditFSWrite(sess, "fs.unlink", norm, "", 0, nil, start)
	return resp, nil
}

func (a *Agent) handleFSMkdir(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	if cached, ok := a.lookupIdem(sess, env.IdempotencyKey); ok {
		return cached, nil
	}
	start := time.Now()
	req, err := decodeParams[protocol.MkdirRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHost(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckWrite(ctx, sess.id, norm, 0); err != nil {
		a.auditFSWrite(sess, "fs.mkdir", norm, "", 0, err, start)
		return nil, err
	}
	if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(hostPath), filepath.Base(hostPath), true); err != nil {
		return nil, err
	}
	perm := os.FileMode(req.Mode & 0777)
	if perm == 0 {
		perm = 0755
	}
	if err := os.Mkdir(hostPath, perm); err != nil {
		a.auditFSWrite(sess, "fs.mkdir", norm, "", 0, err, start)
		return nil, protocol.ClassifyOSError(err)
	}
	if a.watcher != nil {
		_ = a.watchDirIfNeeded(hostPath)
	}
	info, err := os.Stat(hostPath)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	attr := a.buildAttr(norm, info)
	a.storeIdem(sess, env.IdempotencyKey, attr)
	a.auditFSWrite(sess, "fs.mkdir", norm, "", 0, nil, start)
	return attr, nil
}

func (a *Agent) handleFSRmdir(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.PathRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHostNoFollowFinal(req.Path)
	if err != nil {
		return nil, err
	}
	if norm == "/" {
		return nil, protocol.NewErrnoError(protocol.ErrnoPERM, "cannot rmdir workspace root")
	}
	if err := a.cfg.Policy.CheckDelete(ctx, sess.id, norm); err != nil {
		a.auditFSWrite(sess, "fs.rmdir", norm, "", 0, err, start)
		return nil, err
	}
	entries, rErr := os.ReadDir(hostPath)
	if rErr != nil {
		return nil, protocol.ClassifyOSError(rErr)
	}
	if len(entries) > 0 {
		return nil, protocol.NewErrnoError(protocol.ErrnoNOTEMPTY, "directory not empty")
	}
	if err := os.Remove(hostPath); err != nil {
		a.auditFSWrite(sess, "fs.rmdir", norm, "", 0, err, start)
		return nil, protocol.ClassifyOSError(err)
	}
	a.auditFSWrite(sess, "fs.rmdir", norm, "", 0, nil, start)
	return map[string]bool{"removed": true}, nil
}

func (a *Agent) handleFSRename(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	if cached, ok := a.lookupIdem(sess, env.IdempotencyKey); ok {
		return cached, nil
	}
	start := time.Now()
	req, err := decodeParams[protocol.RenameRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	oldNorm, oldHost, err := a.cfg.Mapper.ToHostNoFollowFinal(req.OldPath)
	if err != nil {
		return nil, err
	}
	newNorm, newHost, err := a.cfg.Mapper.ToHostNoFollowFinal(req.NewPath)
	if err != nil {
		return nil, err
	}
	if oldNorm == "/" || newNorm == "/" {
		return nil, protocol.NewErrnoError(protocol.ErrnoPERM, "cannot rename workspace root")
	}
	if err := a.cfg.Policy.CheckDelete(ctx, sess.id, oldNorm); err != nil {
		a.auditFSWrite(sess, "fs.rename", oldNorm+" -> "+newNorm, "", 0, err, start)
		return nil, err
	}
	if err := a.cfg.Policy.CheckWrite(ctx, sess.id, newNorm, 0); err != nil {
		a.auditFSWrite(sess, "fs.rename", oldNorm+" -> "+newNorm, "", 0, err, start)
		return nil, err
	}

	// Case-only rename (e.g., a.cs -> A.cs) requires a two-step hop on case-insensitive filesystems.
	isCaseOnlyRename := strings.EqualFold(oldNorm, newNorm) && oldNorm != newNorm
	if isCaseOnlyRename {
		hop := filepath.Join(filepath.Dir(oldHost), ".fusebox.caserename."+uuid.NewString())
		if err := os.Rename(oldHost, hop); err != nil {
			a.auditFSWrite(sess, "fs.rename", oldNorm+" -> "+newNorm, "", 0, err, start)
			return nil, protocol.ClassifyOSError(err)
		}
		if err := os.Rename(hop, newHost); err != nil {
			// Rollback best-effort.
			_ = os.Rename(hop, oldHost)
			a.auditFSWrite(sess, "fs.rename", oldNorm+" -> "+newNorm, "", 0, err, start)
			return nil, protocol.ClassifyOSError(err)
		}
	} else {
		if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(newHost), filepath.Base(newHost), false); err != nil {
			// Allow overwriting exact-case target, reject case-mismatched target.
			rpcErr := protocol.AsRPCError(err)
			if rpcErr.Errno == protocol.ErrnoEXIST {
				return nil, err
			}
		}
		if err := os.Rename(oldHost, newHost); err != nil {
			a.auditFSWrite(sess, "fs.rename", oldNorm+" -> "+newNorm, "", 0, err, start)
			return nil, protocol.ClassifyOSError(err)
		}
	}

	info, err := os.Lstat(newHost)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	attr := a.buildAttr(newNorm, info)
	a.storeIdem(sess, env.IdempotencyKey, attr)
	a.auditFSWrite(sess, "fs.rename", oldNorm+" -> "+newNorm, "", 0, nil, start)
	return attr, nil
}

func (a *Agent) handleFSReadLink(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.PathRequest](env.Params)
	if err != nil {
		return nil, err
	}
	norm, hostPath, err := a.cfg.Mapper.ToHostNoFollowFinal(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckRead(ctx, sess.id, norm); err != nil {
		a.auditFSRead(sess, "fs.read_link", norm, "", 0, err, start)
		return nil, err
	}
	rawTarget, err := os.Readlink(hostPath)
	if err != nil {
		err = protocol.ClassifyOSError(err)
		a.auditFSRead(sess, "fs.read_link", norm, "", 0, err, start)
		return nil, err
	}
	// If rawTarget is a host-absolute path within HostRoot, translate it to guest path; otherwise validate relative target.
	if v, ok := a.cfg.Mapper.FromHost(rawTarget); ok {
		target := a.cfg.Mapper.VirtualToGuest(v)
		a.auditFSRead(sess, "fs.read_link", norm, target, 0, nil, start)
		return protocol.ReadLinkResponse{Target: target}, nil
	}
	safeTarget, err := a.cfg.Mapper.ValidateSymlinkTarget(norm, rawTarget)
	if err != nil {
		a.auditFSRead(sess, "fs.read_link", norm, "", 0, err, start)
		return nil, err
	}
	a.auditFSRead(sess, "fs.read_link", norm, safeTarget, 0, nil, start)
	return protocol.ReadLinkResponse{Target: safeTarget}, nil
}

func (a *Agent) handleFSSymlink(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	if cached, ok := a.lookupIdem(sess, env.IdempotencyKey); ok {
		return cached, nil
	}
	start := time.Now()
	req, err := decodeParams[protocol.SymlinkRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHostNoFollowFinal(req.Path)
	if err != nil {
		return nil, err
	}
	if norm == "/" {
		return nil, protocol.NewErrnoError(protocol.ErrnoPERM, "cannot replace workspace root with a symlink")
	}
	if err := a.cfg.Policy.CheckWrite(ctx, sess.id, norm, 0); err != nil {
		a.auditFSWrite(sess, "fs.symlink", norm, req.Target, 0, err, start)
		return nil, err
	}
	if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(hostPath), filepath.Base(hostPath), true); err != nil {
		return nil, err
	}
	safeTarget, err := a.cfg.Mapper.ValidateSymlinkTarget(norm, req.Target)
	if err != nil {
		a.auditFSWrite(sess, "fs.symlink", norm, req.Target, 0, err, start)
		return nil, err
	}
	if err := os.Symlink(safeTarget, hostPath); err != nil {
		err = protocol.ClassifyOSError(err)
		a.auditFSWrite(sess, "fs.symlink", norm, safeTarget, 0, err, start)
		return nil, err
	}
	info, err := os.Lstat(hostPath)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	attr := a.buildAttr(norm, info)
	a.storeIdem(sess, env.IdempotencyKey, attr)
	a.auditFSWrite(sess, "fs.symlink", norm, safeTarget, 0, nil, start)
	return attr, nil
}

func (a *Agent) handleFSSetMode(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	start := time.Now()
	req, err := decodeParams[protocol.SetModeRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	norm, hostPath, err := a.cfg.Mapper.ToHostNoFollowFinal(req.Path)
	if err != nil {
		return nil, err
	}
	if err := a.cfg.Policy.CheckWrite(ctx, sess.id, norm, 0); err != nil {
		a.auditFSWrite(sess, "fs.set_mode", norm, fmt.Sprintf("mode=%o", req.Mode), 0, err, start)
		return nil, err
	}
	info, err := os.Lstat(hostPath)
	if err != nil {
		err = protocol.ClassifyOSError(err)
		a.auditFSWrite(sess, "fs.set_mode", norm, "", 0, err, start)
		return nil, err
	}
	// Symlink mode is not meaningful on Linux; SynthesizeMode already reports 0777.
	if info.Mode()&os.ModeSymlink == 0 {
		perm := os.FileMode(req.Mode & 0777)
		if err := os.Chmod(hostPath, perm); err != nil {
			err = protocol.ClassifyOSError(err)
			a.auditFSWrite(sess, "fs.set_mode", norm, fmt.Sprintf("mode=%o", req.Mode), 0, err, start)
			return nil, err
		}
		info, err = os.Lstat(hostPath)
		if err != nil {
			return nil, protocol.ClassifyOSError(err)
		}
	}
	a.auditFSWrite(sess, "fs.set_mode", norm, fmt.Sprintf("mode=%o", req.Mode&0777), 0, nil, start)
	return a.buildAttr(norm, info), nil
}

func (a *Agent) handleFSLink(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	if cached, ok := a.lookupIdem(sess, env.IdempotencyKey); ok {
		return cached, nil
	}
	start := time.Now()
	req, err := decodeParams[protocol.LinkRequest](env.Params)
	if err != nil {
		return nil, err
	}
	if a.cfg.Mapper.IsReadOnly() {
		return nil, protocol.NewErrnoError(protocol.ErrnoACCES, "workspace is read-only")
	}
	oldNorm, oldHost, err := a.cfg.Mapper.ToHostNoFollowFinal(req.OldPath)
	if err != nil {
		return nil, err
	}
	newNorm, newHost, err := a.cfg.Mapper.ToHostNoFollowFinal(req.NewPath)
	if err != nil {
		return nil, err
	}
	if oldNorm == "/" || newNorm == "/" {
		return nil, protocol.NewErrnoError(protocol.ErrnoPERM, "cannot hardlink workspace root")
	}
	if err := a.cfg.Policy.CheckRead(ctx, sess.id, oldNorm); err != nil {
		a.auditFSWrite(sess, "fs.link", oldNorm+" -> "+newNorm, "", 0, err, start)
		return nil, err
	}
	if err := a.cfg.Policy.CheckWrite(ctx, sess.id, newNorm, 0); err != nil {
		a.auditFSWrite(sess, "fs.link", oldNorm+" -> "+newNorm, "", 0, err, start)
		return nil, err
	}
	if _, err := a.cfg.Mapper.CheckCaseCollision(filepath.Dir(newHost), filepath.Base(newHost), true); err != nil {
		return nil, err
	}
	if err := os.Link(oldHost, newHost); err != nil {
		err = protocol.ClassifyOSError(err)
		a.auditFSWrite(sess, "fs.link", oldNorm+" -> "+newNorm, "", 0, err, start)
		return nil, err
	}
	info, err := os.Lstat(newHost)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}
	attr := a.buildAttr(newNorm, info)
	a.storeIdem(sess, env.IdempotencyKey, attr)
	a.auditFSWrite(sess, "fs.link", oldNorm+" -> "+newNorm, "", 0, nil, start)
	return attr, nil
}
