//! Layered guest cache (Rust port of Go `internal/cache/layered.go`): attribute, negative,
//! directory listing and small-file content layers with monotonic TTLs, plus last-read mtime
//! tracking for optimistic `expected_mtime_ns` write checks.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use fusebox_protocol::{DirEntry, FileAttr, DEFAULT_SMALL_FILE_MAX_BYTES};

use crate::vpath;

#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub attr_ttl: Duration,
    pub negative_ttl: Duration,
    pub dir_ttl: Duration,
    pub content_ttl: Duration,
    pub max_content_entries: usize,
    pub small_file_max_bytes: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        CacheConfig {
            attr_ttl: Duration::from_secs(3),
            negative_ttl: Duration::from_secs(3),
            dir_ttl: Duration::from_secs(30),
            content_ttl: Duration::from_secs(5),
            max_content_entries: 256,
            small_file_max_bytes: DEFAULT_SMALL_FILE_MAX_BYTES as usize,
        }
    }
}

struct Timed<T> {
    value: T,
    stored_at: Instant,
}

impl<T> Timed<T> {
    fn new(value: T) -> Self {
        Timed {
            value,
            stored_at: Instant::now(),
        }
    }

    fn fresh(&self, ttl: Duration) -> bool {
        self.stored_at.elapsed() <= ttl
    }
}

#[derive(Default)]
struct Layers {
    attrs: HashMap<String, Timed<FileAttr>>,
    neg: HashMap<String, Timed<()>>,
    dirs: HashMap<String, Timed<Vec<DirEntry>>>,
    content: HashMap<String, Timed<(Vec<u8>, i64)>>,
    read_mtime: HashMap<String, i64>,
}

pub struct LayeredCache {
    cfg: RwLock<CacheConfig>,
    layers: RwLock<Layers>,
}

impl LayeredCache {
    pub fn new(cfg: CacheConfig) -> LayeredCache {
        let d = CacheConfig::default();
        let pick = |v: Duration, def: Duration| if v.is_zero() { def } else { v };
        let cfg = CacheConfig {
            attr_ttl: pick(cfg.attr_ttl, d.attr_ttl),
            negative_ttl: pick(cfg.negative_ttl, d.negative_ttl),
            dir_ttl: pick(cfg.dir_ttl, d.dir_ttl),
            content_ttl: pick(cfg.content_ttl, d.content_ttl),
            max_content_entries: if cfg.max_content_entries == 0 {
                d.max_content_entries
            } else {
                cfg.max_content_entries
            },
            small_file_max_bytes: if cfg.small_file_max_bytes == 0 {
                d.small_file_max_bytes
            } else {
                cfg.small_file_max_bytes
            },
        };
        LayeredCache {
            cfg: RwLock::new(cfg),
            layers: RwLock::new(Layers::default()),
        }
    }

    pub fn config(&self) -> CacheConfig {
        self.cfg.read().unwrap().clone()
    }

    /// Tunes TTLs from the measured `session.open` round trip (Go `AdaptToRTT`).
    pub fn adapt_to_rtt(&self, rtt: Duration) {
        let (attr, neg, content) = if rtt >= Duration::from_millis(80) {
            (10, 8, 10)
        } else if rtt >= Duration::from_millis(30) {
            (5, 5, 6)
        } else {
            (2, 2, 3)
        };
        let mut c = self.cfg.write().unwrap();
        c.attr_ttl = Duration::from_secs(attr);
        c.negative_ttl = Duration::from_secs(neg);
        c.content_ttl = Duration::from_secs(content);
    }

    pub fn get_attr(&self, p: &str) -> Option<FileAttr> {
        let k = vpath::clean(p);
        let ttl = self.cfg.read().unwrap().attr_ttl;
        let l = self.layers.read().unwrap();
        l.attrs
            .get(&k)
            .filter(|e| e.fresh(ttl))
            .map(|e| e.value.clone())
    }

    pub fn put_attr(&self, p: &str, attr: FileAttr) {
        let k = vpath::clean(p);
        let mut l = self.layers.write().unwrap();
        l.neg.remove(&k);
        l.attrs.insert(k, Timed::new(attr));
    }

    pub fn is_negative(&self, p: &str) -> bool {
        let k = vpath::clean(p);
        let ttl = self.cfg.read().unwrap().negative_ttl;
        let l = self.layers.read().unwrap();
        l.neg.get(&k).is_some_and(|e| e.fresh(ttl))
    }

    pub fn put_negative(&self, p: &str) {
        let k = vpath::clean(p);
        let mut l = self.layers.write().unwrap();
        l.attrs.remove(&k);
        l.content.remove(&k);
        l.neg.insert(k, Timed::new(()));
    }

    pub fn get_dir(&self, p: &str) -> Option<Vec<DirEntry>> {
        let k = vpath::clean(p);
        let ttl = self.cfg.read().unwrap().dir_ttl;
        let l = self.layers.read().unwrap();
        l.dirs
            .get(&k)
            .filter(|e| e.fresh(ttl))
            .map(|e| e.value.clone())
    }

    /// Stores a listing and pre-populates child attributes to avoid N follow-up stat RTTs.
    pub fn put_dir(&self, p: &str, entries: Vec<DirEntry>) {
        let k = vpath::clean(p);
        let mut l = self.layers.write().unwrap();
        for de in &entries {
            let child = vpath::join(&k, &de.name);
            l.neg.remove(&child);
            l.attrs.insert(child, Timed::new(de.attr.clone()));
        }
        l.dirs.insert(k, Timed::new(entries));
    }

    pub fn get_content(&self, p: &str) -> Option<(Vec<u8>, i64)> {
        let k = vpath::clean(p);
        let ttl = self.cfg.read().unwrap().content_ttl;
        let l = self.layers.read().unwrap();
        l.content
            .get(&k)
            .filter(|e| e.fresh(ttl))
            .map(|e| e.value.clone())
    }

    pub fn put_content(&self, p: &str, data: &[u8], mtime_ns: i64) {
        let (max_bytes, max_entries) = {
            let c = self.cfg.read().unwrap();
            (c.small_file_max_bytes, c.max_content_entries)
        };
        if data.len() > max_bytes {
            return;
        }
        let k = vpath::clean(p);
        let mut l = self.layers.write().unwrap();
        if l.content.len() >= max_entries && !l.content.contains_key(&k) {
            let oldest = l
                .content
                .iter()
                .min_by_key(|(_, v)| v.stored_at)
                .map(|(k, _)| k.clone());
            if let Some(o) = oldest {
                l.content.remove(&o);
            }
        }
        l.content
            .insert(k.clone(), Timed::new((data.to_vec(), mtime_ns)));
        l.read_mtime.insert(k, mtime_ns);
    }

    pub fn record_read_mtime(&self, p: &str, mtime_ns: i64) {
        if mtime_ns <= 0 {
            return;
        }
        self.layers
            .write()
            .unwrap()
            .read_mtime
            .insert(vpath::clean(p), mtime_ns);
    }

    pub fn last_read_mtime(&self, p: &str) -> i64 {
        self.layers
            .read()
            .unwrap()
            .read_mtime
            .get(&vpath::clean(p))
            .copied()
            .unwrap_or(0)
    }

    pub fn clear_read_mtime(&self, p: &str) {
        self.layers
            .write()
            .unwrap()
            .read_mtime
            .remove(&vpath::clean(p));
    }

    /// Drops a path's attr/negative/dir/content entries and its parent listing.
    /// `read_mtime` survives invalidation so pre-write optimistic checks still catch concurrent edits.
    pub fn invalidate_path(&self, p: &str) {
        let k = vpath::clean(p);
        let parent = vpath::parent(&k);
        let mut l = self.layers.write().unwrap();
        l.attrs.remove(&k);
        l.neg.remove(&k);
        l.dirs.remove(&k);
        l.content.remove(&k);
        l.dirs.remove(&parent);
    }

    /// Flushes everything at or beneath `dir` plus the parent listing (post-exec safety net).
    pub fn invalidate_subtree(&self, dir: &str) {
        let prefix = vpath::clean(dir);
        let mut l = self.layers.write().unwrap();
        l.attrs.retain(|k, _| !vpath::is_within(k, &prefix));
        l.neg.retain(|k, _| !vpath::is_within(k, &prefix));
        l.dirs.retain(|k, _| !vpath::is_within(k, &prefix));
        l.content.retain(|k, _| !vpath::is_within(k, &prefix));
        l.dirs.remove(&vpath::parent(&prefix));
    }

    /// Mandatory on tunnel reconnect / expiry. Last-read mtimes survive, as in Go.
    pub fn invalidate_all(&self) {
        let mut l = self.layers.write().unwrap();
        l.attrs.clear();
        l.neg.clear();
        l.dirs.clear();
        l.content.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(path: &str, size: i64) -> FileAttr {
        FileAttr {
            path: path.into(),
            size,
            mtime_ns: 7,
            ino_key: path.into(),
            ..Default::default()
        }
    }

    fn entry(name: &str) -> DirEntry {
        DirEntry {
            name: name.into(),
            attr: attr(&format!("/src/{name}"), 1),
            ..Default::default()
        }
    }

    #[test]
    fn attr_and_negative_layers_are_exclusive() {
        let c = LayeredCache::new(CacheConfig::default());
        c.put_negative("/a");
        assert!(c.is_negative("/a"));
        c.put_attr("a", attr("/a", 3));
        assert!(!c.is_negative("/a"), "put_attr must clear negative entry");
        assert_eq!(c.get_attr("/a/").unwrap().size, 3);
        c.put_negative("/a");
        assert!(c.get_attr("/a").is_none(), "put_negative must clear attr");
    }

    #[test]
    fn ttl_expiry_is_monotonic() {
        let c = LayeredCache::new(CacheConfig {
            attr_ttl: Duration::from_millis(30),
            ..Default::default()
        });
        c.put_attr("/x", attr("/x", 1));
        assert!(c.get_attr("/x").is_some());
        std::thread::sleep(Duration::from_millis(60));
        assert!(c.get_attr("/x").is_none());
    }

    #[test]
    fn put_dir_prefills_child_attrs() {
        let c = LayeredCache::new(CacheConfig::default());
        c.put_negative("/src/b.rs");
        c.put_dir("/src", vec![entry("a.rs"), entry("b.rs")]);
        assert_eq!(c.get_dir("/src").unwrap().len(), 2);
        assert!(c.get_attr("/src/a.rs").is_some());
        assert!(!c.is_negative("/src/b.rs"));
    }

    #[test]
    fn watch_event_style_invalidation_drops_path_and_parent_listing() {
        let c = LayeredCache::new(CacheConfig::default());
        c.put_dir("/src", vec![entry("a.rs")]);
        c.put_content("/src/a.rs", b"old", 7);
        c.invalidate_path("/src/a.rs");
        assert!(c.get_attr("/src/a.rs").is_none());
        assert!(c.get_content("/src/a.rs").is_none());
        assert!(
            c.get_dir("/src").is_none(),
            "parent listing must be invalidated"
        );
        assert_eq!(c.last_read_mtime("/src/a.rs"), 7, "read mtime survives");
    }

    #[test]
    fn local_write_through_invalidation_replaces_content() {
        let c = LayeredCache::new(CacheConfig::default());
        c.put_content("/f", b"v1", 1);
        c.invalidate_path("/f");
        c.put_attr("/f", attr("/f", 2));
        c.put_content("/f", b"v2", 2);
        assert_eq!(c.get_content("/f").unwrap(), (b"v2".to_vec(), 2));
        assert_eq!(c.last_read_mtime("/f"), 2);
    }

    #[test]
    fn subtree_invalidation_respects_component_boundaries() {
        let c = LayeredCache::new(CacheConfig::default());
        for p in ["/proj", "/proj/a", "/proj/sub/b", "/project", "/other"] {
            c.put_attr(p, attr(p, 1));
        }
        c.put_dir("/", vec![]);
        c.put_negative("/proj/missing");
        c.invalidate_subtree("/proj");
        assert!(c.get_attr("/proj").is_none());
        assert!(c.get_attr("/proj/a").is_none());
        assert!(c.get_attr("/proj/sub/b").is_none());
        assert!(!c.is_negative("/proj/missing"));
        assert!(c.get_attr("/project").is_some());
        assert!(c.get_attr("/other").is_some());
        assert!(
            c.get_dir("/").is_none(),
            "parent listing of subtree root dropped"
        );
        c.invalidate_subtree("/");
        assert!(c.get_attr("/other").is_none());
    }

    #[test]
    fn content_layer_bounds() {
        let c = LayeredCache::new(CacheConfig {
            max_content_entries: 2,
            small_file_max_bytes: 4,
            ..Default::default()
        });
        c.put_content("/big", b"12345", 1);
        assert!(c.get_content("/big").is_none(), "over small-file threshold");
        c.put_content("/1", b"a", 1);
        std::thread::sleep(Duration::from_millis(2));
        c.put_content("/2", b"b", 1);
        c.put_content("/3", b"c", 1);
        assert!(c.get_content("/1").is_none(), "oldest evicted");
        assert!(c.get_content("/2").is_some() && c.get_content("/3").is_some());
    }

    #[test]
    fn invalidate_all_and_rtt_adaptation() {
        let c = LayeredCache::new(CacheConfig::default());
        c.put_attr("/a", attr("/a", 1));
        c.put_negative("/b");
        c.invalidate_all();
        assert!(c.get_attr("/a").is_none() && !c.is_negative("/b"));
        c.adapt_to_rtt(Duration::from_millis(120));
        assert_eq!(c.config().attr_ttl, Duration::from_secs(10));
        c.adapt_to_rtt(Duration::from_millis(1));
        assert_eq!(c.config().content_ttl, Duration::from_secs(3));
    }
}
