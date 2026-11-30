package agent

import (
	"context"
	"net"
	"time"
)

type AuditEvent struct {
	Timestamp  time.Time
	SessionID  string
	DeviceID   string
	Category   string // fs, exec, net, session, sys
	Operation  string
	Path       string
	Command    string
	Result     string // ok, denied, error
	DurationMs int64
	Error      string
	Bytes      int64
	Errno      string
	Detail     string
}

type PolicyChecker interface {
	CheckRead(ctx context.Context, sessionID, vpath string) error
	CheckWrite(ctx context.Context, sessionID, vpath string, size int64) error
	CheckDelete(ctx context.Context, sessionID, vpath string) error
	CheckExec(ctx context.Context, sessionID, command string, argv []string, cwd string) (rewrittenCmd string, err error)
	FilterEnv(callerEnv map[string]string) map[string]string
	IsPortAllowed(host string, port int) bool
	IsPortAllowedFrom(host string, port int, src net.IP) bool
	IsSourceAllowed(src net.IP) bool
}

type AuditRecorder interface {
	Record(ev AuditEvent)
	ScrubString(s string) string
	ScrubBytes(b []byte) []byte
}

type allowAllPolicy struct{}

func (allowAllPolicy) CheckRead(context.Context, string, string) error         { return nil }
func (allowAllPolicy) CheckWrite(context.Context, string, string, int64) error { return nil }
func (allowAllPolicy) CheckDelete(context.Context, string, string) error       { return nil }
func (allowAllPolicy) CheckExec(_ context.Context, _, cmd string, _ []string, _ string) (string, error) {
	return cmd, nil
}
func (allowAllPolicy) FilterEnv(callerEnv map[string]string) map[string]string {
	out := make(map[string]string, len(callerEnv))
	for k, v := range callerEnv {
		out[k] = v
	}
	return out
}
func (allowAllPolicy) IsPortAllowed(host string, _ int) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}
func (allowAllPolicy) IsPortAllowedFrom(host string, port int, _ net.IP) bool {
	return allowAllPolicy{}.IsPortAllowed(host, port)
}
func (allowAllPolicy) IsSourceAllowed(net.IP) bool { return true }

type noopAuditor struct{}

func (noopAuditor) Record(AuditEvent)           {}
func (noopAuditor) ScrubString(s string) string { return s }
func (noopAuditor) ScrubBytes(b []byte) []byte  { return b }
