//go:build linux

package sandbox

import "testing"

func TestParseProcSelfCgroupV2AndFormatLimits(t *testing.T) {
	rel, ok := parseProcSelfCgroupV2("0::/user.slice/user-1000.slice/session-1.scope\n")
	if !ok || rel != "user.slice/user-1000.slice/session-1.scope" {
		t.Fatalf("parseProcSelfCgroupV2: rel=%q ok=%v", rel, ok)
	}
	if _, ok := parseProcSelfCgroupV2("1:name=systemd:/init.scope\n"); ok {
		t.Fatalf("expected v1-only cgroup line to return ok=false")
	}

	mem, cpu, pids := formatCgroupV2Limits(ResourceLimits{MemoryMB: 512, CPUs: 1.5, MaxPIDs: 128})
	if mem != "536870912" || cpu != "150000 100000" || pids != "128" {
		t.Fatalf("unexpected formatted limits: mem=%q cpu=%q pids=%q", mem, cpu, pids)
	}
}
