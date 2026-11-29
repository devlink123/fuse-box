package fusefs

import (
	"context"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func (c *Controller) notifyAuditReport(rep protocol.AuditReportNotification) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.client.Notify(ctx, c.cfg.SessionID, protocol.MethodAuditReport, rep)
	}()
}

func isVirtualProcVPath(vpath string) bool {
	vpath = strings.TrimPrefix(strings.TrimSpace(vpath), "/")
	switch vpath {
	case "proc/cpuinfo", "proc/meminfo", "proc/uptime", "proc/loadavg", "proc/stat":
		return true
	}
	if strings.HasPrefix(vpath, "proc/") {
		rest := strings.TrimPrefix(vpath, "proc/")
		if strings.HasSuffix(rest, "/cmdline") || strings.HasSuffix(rest, "/status") {
			return true
		}
	}
	return false
}
