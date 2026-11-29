package agent

import (
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func (a *Agent) handleAuditReport(sess *sessionState, env *protocol.Envelope) {
	req, err := decodeParams[protocol.AuditReportNotification](env.Params)
	if err != nil {
		return
	}
	cat := req.Category
	if cat == "" {
		cat = "sys"
	}
	if cat != "sys" && cat != "fs" {
		return
	}
	op := strings.TrimSpace(req.Operation)
	if op == "" {
		return
	}
	if !strings.Contains(op, ".") {
		op = cat + "." + op
	}
	if cat == "sys" && !strings.HasPrefix(op, "sys.") {
		return
	}
	if cat == "fs" && !strings.HasPrefix(op, "fs.") {
		return
	}

	var auditErr error
	if req.Errno != "" {
		auditErr = protocol.NewErrnoError(req.Errno, req.Detail)
	}

	dur := time.Duration(req.DurationMs) * time.Millisecond
	if dur < 0 {
		dur = 0
	}
	detail := req.Detail
	if detail == "" && req.Errno == "" && auditErr == nil {
		detail = "exit=0"
	}

	path := a.cfg.Mapper.SanitizeHostPaths(req.Path)
	cmd := a.cfg.Mapper.SanitizeHostPaths(req.Command)
	detail = a.cfg.Mapper.SanitizeHostPaths(detail)

	a.recordAuditDetailed(sess.id, cat, op, path, cmd, detail, req.Bytes, auditErr, dur)
}
