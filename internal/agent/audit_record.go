package agent

import (
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func (a *Agent) auditReadsEnabled() bool {
	if a.cfg.AuditReads == nil {
		return true
	}
	return *a.cfg.AuditReads
}

// shouldAuditRead gates read/metadata FS audits; policy denials are always recorded.
func (a *Agent) shouldAuditRead(err error) bool {
	if a.auditReadsEnabled() {
		return true
	}
	if err == nil {
		return false
	}
	rpcErr := protocol.AsRPCError(err)
	return rpcErr.Errno == protocol.ErrnoACCES || rpcErr.Errno == protocol.ErrnoPERM
}

func (a *Agent) shouldAuditFSWrite() bool {
	return true
}

func (a *Agent) recordAudit(sessionID, category, op, vpath, cmd string, err error, dur time.Duration) {
	a.recordAuditDetailed(sessionID, category, op, vpath, cmd, "", 0, err, dur)
}

func (a *Agent) recordAuditDetailed(sessionID, category, op, vpath, cmd, detail string, bytes int64, err error, dur time.Duration) {
	vpath = a.cfg.Mapper.SanitizeHostPaths(vpath)
	cmd = a.cfg.Mapper.SanitizeHostPaths(cmd)
	detail = a.cfg.Mapper.SanitizeHostPaths(detail)

	res := "ok"
	errMsg := ""
	errno := ""
	if err != nil {
		rpcErr := protocol.AsRPCError(err)
		errno = rpcErr.Errno
		if rpcErr.Errno == protocol.ErrnoACCES || rpcErr.Errno == protocol.ErrnoPERM {
			res = "denied"
		} else {
			res = "error"
		}
		errMsg = a.cfg.Auditor.ScrubString(a.cfg.Mapper.SanitizeHostPaths(err.Error()))
	}

	a.cfg.Auditor.Record(AuditEvent{
		Timestamp:  time.Now(),
		SessionID:  sessionID,
		DeviceID:   a.cfg.DeviceID,
		Category:   category,
		Operation:  op,
		Path:       a.cfg.Auditor.ScrubString(vpath),
		Command:    a.cfg.Auditor.ScrubString(cmd),
		Result:     res,
		DurationMs: dur.Milliseconds(),
		Error:      errMsg,
		Bytes:      bytes,
		Errno:      errno,
		Detail:     a.cfg.Auditor.ScrubString(detail),
	})
}
