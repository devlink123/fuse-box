//! Virtual PID table mapping session-owned host processes to guest vPIDs (Go `internal/pidmap`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use fusebox_protocol::control::PidEntry;
use fusebox_protocol::ProcessInfo;

pub const FIRST_VPID: i64 = 1200;

struct Table {
    next_vpid: i64,
    by_vpid: BTreeMap<i64, PidEntry>,
    by_exec: HashMap<String, i64>,
}

pub struct PidTable {
    t: Mutex<Table>,
}

impl Default for PidTable {
    fn default() -> Self {
        PidTable {
            t: Mutex::new(Table {
                next_vpid: FIRST_VPID,
                by_vpid: BTreeMap::new(),
                by_exec: HashMap::new(),
            }),
        }
    }
}

impl Table {
    fn insert(&mut self, info: &ProcessInfo) -> PidEntry {
        let vpid = self.next_vpid;
        self.next_vpid += 1;
        let ent = PidEntry {
            vpid,
            exec_id: info.exec_id.clone(),
            host_pid: info.host_pid,
            command: info.command.clone(),
            cwd: info.cwd.clone(),
            started_at_ns: info.started_at_ns,
            running: info.running,
        };
        self.by_vpid.insert(vpid, ent.clone());
        self.by_exec.insert(info.exec_id.clone(), vpid);
        ent
    }

    fn active(&self) -> Vec<PidEntry> {
        self.by_vpid
            .values()
            .filter(|e| e.running)
            .cloned()
            .collect()
    }
}

impl PidTable {
    pub fn register(&self, info: &ProcessInfo) -> PidEntry {
        let mut t = self.t.lock().unwrap();
        if let Some(&vpid) = t.by_exec.get(&info.exec_id) {
            let e = t.by_vpid.get_mut(&vpid).expect("index consistent");
            e.host_pid = info.host_pid;
            e.running = info.running;
            if !info.command.is_empty() {
                e.command = info.command.clone();
            }
            if !info.cwd.is_empty() {
                e.cwd = info.cwd.clone();
            }
            return e.clone();
        }
        t.insert(info)
    }

    pub fn mark_exited(&self, exec_id: &str) {
        let mut t = self.t.lock().unwrap();
        if let Some(&vpid) = t.by_exec.get(exec_id) {
            if let Some(e) = t.by_vpid.get_mut(&vpid) {
                e.running = false;
            }
        }
    }

    /// Reconciles with `exec.list` from the host; returns running entries sorted by vPID.
    pub fn sync_from_host(&self, list: &[ProcessInfo]) -> Vec<PidEntry> {
        let mut t = self.t.lock().unwrap();
        for info in list {
            if let Some(&vpid) = t.by_exec.get(&info.exec_id) {
                let e = t.by_vpid.get_mut(&vpid).expect("index consistent");
                e.host_pid = info.host_pid;
                e.running = info.running;
                e.command = info.command.clone();
                e.cwd = info.cwd.clone();
            } else {
                t.insert(info);
            }
        }
        let seen: std::collections::HashSet<&str> =
            list.iter().map(|p| p.exec_id.as_str()).collect();
        for e in t.by_vpid.values_mut() {
            if !seen.contains(e.exec_id.as_str()) {
                e.running = false;
            }
        }
        t.active()
    }

    pub fn lookup_vpid(&self, vpid: i64) -> Option<PidEntry> {
        self.t.lock().unwrap().by_vpid.get(&vpid).cloned()
    }

    pub fn active_entries(&self) -> Vec<PidEntry> {
        self.t.lock().unwrap().active()
    }

    pub fn last_vpid(&self) -> i64 {
        self.t.lock().unwrap().next_vpid - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(id: &str, running: bool) -> ProcessInfo {
        ProcessInfo {
            exec_id: id.into(),
            host_pid: 10,
            command: format!("cmd {id}"),
            cwd: "/".into(),
            started_at_ns: 1,
            running,
        }
    }

    #[test]
    fn vpids_start_at_1200_and_are_stable() {
        let t = PidTable::default();
        let a = t.register(&info("exec-1", true));
        let b = t.register(&info("exec-2", true));
        assert_eq!((a.vpid, b.vpid), (1200, 1201));
        assert_eq!(t.register(&info("exec-1", true)).vpid, 1200);
        assert_eq!(t.last_vpid(), 1201);
    }

    #[test]
    fn sync_marks_missing_processes_exited() {
        let t = PidTable::default();
        t.register(&info("exec-1", true));
        t.register(&info("exec-2", true));
        let active = t.sync_from_host(&[info("exec-2", true), info("exec-3", true)]);
        let ids: Vec<_> = active.iter().map(|e| e.exec_id.as_str()).collect();
        assert_eq!(ids, vec!["exec-2", "exec-3"]);
        assert!(!t.lookup_vpid(1200).unwrap().running);
        t.mark_exited("exec-3");
        assert_eq!(t.active_entries().len(), 1);
    }
}
