package cache

import (
	"path"
	"strings"
	"sync"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

type Config struct {
	AttrTTL           time.Duration
	NegativeTTL       time.Duration
	DirTTL            time.Duration
	ContentTTL        time.Duration
	MaxContentEntries int
	SmallFileMaxBytes int
}

func DefaultConfig() Config {
	return Config{
		AttrTTL:           3 * time.Second,
		NegativeTTL:       3 * time.Second,
		DirTTL:            30 * time.Second,
		ContentTTL:        5 * time.Second,
		MaxContentEntries: 256,
		SmallFileMaxBytes: protocol.DefaultSmallFileMaxBytes,
	}
}

type attrEntry struct {
	attr     protocol.FileAttr
	storedAt time.Time // monotonic clock carried by Go time.Time
}

type negEntry struct {
	storedAt time.Time
}

type dirEntry struct {
	entries  []protocol.DirEntry
	storedAt time.Time
}

type contentEntry struct {
	data     []byte
	mtimeNs  int64
	storedAt time.Time
}

// LayeredCache implements monotonic-TTL attribute, directory, negative, small-file content, and last-read mtime tracking.
type LayeredCache struct {
	mu      sync.RWMutex
	cfg     Config
	attrs   map[string]attrEntry
	neg     map[string]negEntry
	dirs    map[string]dirEntry
	content map[string]contentEntry
	readMt  map[string]int64
}

func New(cfg Config) *LayeredCache {
	if cfg.AttrTTL <= 0 {
		cfg.AttrTTL = 3 * time.Second
	}
	if cfg.NegativeTTL <= 0 {
		cfg.NegativeTTL = 3 * time.Second
	}
	if cfg.DirTTL <= 0 {
		cfg.DirTTL = 30 * time.Second
	}
	if cfg.ContentTTL <= 0 {
		cfg.ContentTTL = 5 * time.Second
	}
	if cfg.MaxContentEntries <= 0 {
		cfg.MaxContentEntries = 256
	}
	if cfg.SmallFileMaxBytes <= 0 {
		cfg.SmallFileMaxBytes = protocol.DefaultSmallFileMaxBytes
	}
	return &LayeredCache{
		cfg:     cfg,
		attrs:   make(map[string]attrEntry),
		neg:     make(map[string]negEntry),
		dirs:    make(map[string]dirEntry),
		content: make(map[string]contentEntry),
		readMt:  make(map[string]int64),
	}
}

// AdaptToRTT dynamically tunes cache TTLs based on measured relay round-trip latency.
func (c *LayeredCache) AdaptToRTT(rtt time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case rtt >= 80*time.Millisecond:
		c.cfg.AttrTTL = 10 * time.Second
		c.cfg.NegativeTTL = 8 * time.Second
		c.cfg.DirTTL = 30 * time.Second
		c.cfg.ContentTTL = 10 * time.Second
	case rtt >= 30*time.Millisecond:
		c.cfg.AttrTTL = 5 * time.Second
		c.cfg.NegativeTTL = 5 * time.Second
		c.cfg.DirTTL = 15 * time.Second
		c.cfg.ContentTTL = 6 * time.Second
	default:
		c.cfg.AttrTTL = 2 * time.Second
		c.cfg.NegativeTTL = 2 * time.Second
		c.cfg.DirTTL = 5 * time.Second
		c.cfg.ContentTTL = 3 * time.Second
	}
}

func normKey(vpath string) string {
	if vpath == "" {
		return "/"
	}
	return path.Clean("/" + strings.TrimPrefix(vpath, "/"))
}

func (c *LayeredCache) GetAttr(vpath string) (protocol.FileAttr, bool) {
	k := normKey(vpath)
	c.mu.RLock()
	ent, ok := c.attrs[k]
	ttl := c.cfg.AttrTTL
	c.mu.RUnlock()
	if !ok || time.Since(ent.storedAt) > ttl {
		return protocol.FileAttr{}, false
	}
	return ent.attr, true
}

func (c *LayeredCache) PutAttr(vpath string, attr protocol.FileAttr) {
	k := normKey(vpath)
	now := time.Now()
	c.mu.Lock()
	delete(c.neg, k)
	c.attrs[k] = attrEntry{attr: attr, storedAt: now}
	c.mu.Unlock()
}

func (c *LayeredCache) IsNegative(vpath string) bool {
	k := normKey(vpath)
	c.mu.RLock()
	ent, ok := c.neg[k]
	ttl := c.cfg.NegativeTTL
	c.mu.RUnlock()
	return ok && time.Since(ent.storedAt) <= ttl
}

func (c *LayeredCache) PutNegative(vpath string) {
	k := normKey(vpath)
	now := time.Now()
	c.mu.Lock()
	delete(c.attrs, k)
	delete(c.content, k)
	c.neg[k] = negEntry{storedAt: now}
	c.mu.Unlock()
}

func (c *LayeredCache) GetDir(vpath string) ([]protocol.DirEntry, bool) {
	k := normKey(vpath)
	c.mu.RLock()
	ent, ok := c.dirs[k]
	ttl := c.cfg.DirTTL
	c.mu.RUnlock()
	if !ok || time.Since(ent.storedAt) > ttl {
		return nil, false
	}
	out := make([]protocol.DirEntry, len(ent.entries))
	copy(out, ent.entries)
	return out, true
}

func (c *LayeredCache) PutDir(vpath string, entries []protocol.DirEntry) {
	k := normKey(vpath)
	now := time.Now()
	copied := make([]protocol.DirEntry, len(entries))
	copy(copied, entries)

	c.mu.Lock()
	c.dirs[k] = dirEntry{entries: copied, storedAt: now}
	// Pre-populate child attribute cache to avoid N follow-up stat RTTs.
	for _, de := range copied {
		childPath := path.Join(k, de.Name)
		delete(c.neg, childPath)
		c.attrs[childPath] = attrEntry{attr: de.Attr, storedAt: now}
	}
	c.mu.Unlock()
}

func (c *LayeredCache) GetContent(vpath string) ([]byte, int64, bool) {
	k := normKey(vpath)
	c.mu.RLock()
	ent, ok := c.content[k]
	ttl := c.cfg.ContentTTL
	c.mu.RUnlock()
	if !ok || time.Since(ent.storedAt) > ttl {
		return nil, 0, false
	}
	cp := make([]byte, len(ent.data))
	copy(cp, ent.data)
	return cp, ent.mtimeNs, true
}

func (c *LayeredCache) PutContent(vpath string, data []byte, mtimeNs int64) {
	if len(data) > c.cfg.SmallFileMaxBytes {
		return
	}
	k := normKey(vpath)
	cp := make([]byte, len(data))
	copy(cp, data)

	c.mu.Lock()
	if len(c.content) >= c.cfg.MaxContentEntries {
		// Evict oldest entry.
		var oldestKey string
		var oldestTime time.Time
		for ek, ev := range c.content {
			if oldestKey == "" || ev.storedAt.Before(oldestTime) {
				oldestKey = ek
				oldestTime = ev.storedAt
			}
		}
		if oldestKey != "" {
			delete(c.content, oldestKey)
		}
	}
	c.content[k] = contentEntry{data: cp, mtimeNs: mtimeNs, storedAt: time.Now()}
	c.readMt[k] = mtimeNs
	c.mu.Unlock()
}

func (c *LayeredCache) RecordReadMtime(vpath string, mtimeNs int64) {
	if mtimeNs <= 0 {
		return
	}
	k := normKey(vpath)
	c.mu.Lock()
	c.readMt[k] = mtimeNs
	c.mu.Unlock()
}

func (c *LayeredCache) LastReadMtime(vpath string) int64 {
	k := normKey(vpath)
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.readMt[k]
}

func (c *LayeredCache) ClearReadMtime(vpath string) {
	k := normKey(vpath)
	c.mu.Lock()
	delete(c.readMt, k)
	c.mu.Unlock()
}

// InvalidatePath invalidates a specific path, its negative entry, content, and parent directory listing.
// LastReadMtime is intentionally preserved so optimistic mtime conflict checks still catch concurrent edits.
func (c *LayeredCache) InvalidatePath(vpath string) {
	k := normKey(vpath)
	parent := path.Dir(k)
	c.mu.Lock()
	delete(c.attrs, k)
	delete(c.neg, k)
	delete(c.dirs, k)
	delete(c.content, k)
	delete(c.dirs, parent)
	c.mu.Unlock()
}

// InvalidateSubtree flushes all cached entries under dirPath (triggered after push-down command completion).
func (c *LayeredCache) InvalidateSubtree(dirPath string) {
	prefix := normKey(dirPath)
	c.mu.Lock()
	defer c.mu.Unlock()

	match := func(k string) bool {
		if prefix == "/" {
			return true
		}
		return k == prefix || strings.HasPrefix(k, prefix+"/")
	}
	for k := range c.attrs {
		if match(k) {
			delete(c.attrs, k)
		}
	}
	for k := range c.neg {
		if match(k) {
			delete(c.neg, k)
		}
	}
	for k := range c.dirs {
		if match(k) {
			delete(c.dirs, k)
		}
	}
	for k := range c.content {
		if match(k) {
			delete(c.content, k)
		}
	}
	delete(c.dirs, path.Dir(prefix))
}

// InvalidateAll flushes every cached entry (mandatory on tunnel reconnect).
func (c *LayeredCache) InvalidateAll() {
	c.mu.Lock()
	c.attrs = make(map[string]attrEntry)
	c.neg = make(map[string]negEntry)
	c.dirs = make(map[string]dirEntry)
	c.content = make(map[string]contentEntry)
	c.mu.Unlock()
}
