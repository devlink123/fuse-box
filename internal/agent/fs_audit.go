package agent

import "time"

func (a *Agent) auditFSRead(sess *sessionState, op, path, detail string, bytes int64, err error, start time.Time) {
	if !a.shouldAuditRead(err) {
		return
	}
	a.recordAuditDetailed(sess.id, "fs", op, path, "", detail, bytes, err, time.Since(start))
}

func (a *Agent) auditFSWrite(sess *sessionState, op, path, detail string, bytes int64, err error, start time.Time) {
	a.recordAuditDetailed(sess.id, "fs", op, path, "", detail, bytes, err, time.Since(start))
}
