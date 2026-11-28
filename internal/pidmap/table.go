package pidmap

import (
	"sort"
	"sync"

	"github.com/devlink123/fuse-box/internal/protocol"
)

type Entry struct {
	VPID        int    `json:"vpid"`
	ExecID      string `json:"exec_id"`
	HostPID     int    `json:"host_pid"`
	Command     string `json:"command"`
	Cwd         string `json:"cwd"`
	StartedAtNs int64  `json:"started_at_ns"`
	Running     bool   `json:"running"`
}

// Table maps session-owned host processes to isolated guest Virtual PIDs.
type Table struct {
	mu       sync.RWMutex
	nextVPID int
	byVPID   map[int]*Entry
	byExecID map[string]*Entry
}

func NewTable() *Table {
	return &Table{
		nextVPID: 1200,
		byVPID:   make(map[int]*Entry),
		byExecID: make(map[string]*Entry),
	}
}

func (t *Table) Register(info protocol.ProcessInfo) Entry {
	t.mu.Lock()
	defer t.mu.Unlock()
	if existing, ok := t.byExecID[info.ExecID]; ok {
		existing.HostPID = info.HostPID
		existing.Running = info.Running
		if info.Command != "" {
			existing.Command = info.Command
		}
		if info.Cwd != "" {
			existing.Cwd = info.Cwd
		}
		return *existing
	}
	vpid := t.nextVPID
	t.nextVPID++
	ent := &Entry{
		VPID:        vpid,
		ExecID:      info.ExecID,
		HostPID:     info.HostPID,
		Command:     info.Command,
		Cwd:         info.Cwd,
		StartedAtNs: info.StartedAtNs,
		Running:     info.Running,
	}
	t.byVPID[vpid] = ent
	t.byExecID[info.ExecID] = ent
	return *ent
}

func (t *Table) MarkExited(execID string) {
	t.mu.Lock()
	if ent, ok := t.byExecID[execID]; ok {
		ent.Running = false
	}
	t.mu.Unlock()
}

// SyncFromHost reconciles the virtual PID table with active session processes reported by Host Agent.
func (t *Table) SyncFromHost(list []protocol.ProcessInfo) []Entry {
	t.mu.Lock()
	defer t.mu.Unlock()

	seen := make(map[string]struct{}, len(list))
	for _, info := range list {
		seen[info.ExecID] = struct{}{}
		if existing, ok := t.byExecID[info.ExecID]; ok {
			existing.HostPID = info.HostPID
			existing.Running = info.Running
			existing.Command = info.Command
			existing.Cwd = info.Cwd
			continue
		}
		vpid := t.nextVPID
		t.nextVPID++
		ent := &Entry{
			VPID:        vpid,
			ExecID:      info.ExecID,
			HostPID:     info.HostPID,
			Command:     info.Command,
			Cwd:         info.Cwd,
			StartedAtNs: info.StartedAtNs,
			Running:     info.Running,
		}
		t.byVPID[vpid] = ent
		t.byExecID[info.ExecID] = ent
	}

	for execID, ent := range t.byExecID {
		if _, ok := seen[execID]; !ok {
			ent.Running = false
		}
	}

	var active []Entry
	for _, ent := range t.byVPID {
		if ent.Running {
			active = append(active, *ent)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].VPID < active[j].VPID })
	return active
}

func (t *Table) LookupVPID(vpid int) (Entry, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	ent, ok := t.byVPID[vpid]
	if !ok {
		return Entry{}, false
	}
	return *ent, true
}

func (t *Table) ActiveEntries() []Entry {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []Entry
	for _, ent := range t.byVPID {
		if ent.Running {
			out = append(out, *ent)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VPID < out[j].VPID })
	return out
}

func (t *Table) LastVPID() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.nextVPID - 1
}
