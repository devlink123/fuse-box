package cache

import (
	"testing"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
)

func TestLayeredCacheNegativeAndSubtreeInvalidation(t *testing.T) {
	c := New(Config{
		AttrTTL:           500 * time.Millisecond,
		NegativeTTL:       500 * time.Millisecond,
		DirTTL:            5 * time.Second,
		ContentTTL:        500 * time.Millisecond,
		SmallFileMaxBytes: 1024,
	})

	// Negative cache must immediately clear when path is invalidated (e.g. file created on host).
	c.PutNegative("/src/generated.go")
	if !c.IsNegative("/src/generated.go") {
		t.Fatalf("expected negative cache hit")
	}
	c.InvalidatePath("/src/generated.go")
	if c.IsNegative("/src/generated.go") {
		t.Fatalf("expected negative cache invalidated after file creation")
	}

	// PutDir pre-populates child attrs; InvalidateSubtree clears everything under /src.
	c.PutDir("/src", []protocol.DirEntry{
		{
			Name: "main.go",
			Attr: protocol.FileAttr{Path: "/src/main.go", Size: 120, MtimeNs: 777},
		},
	})
	if _, ok := c.GetAttr("/src/main.go"); !ok {
		t.Fatalf("expected child attr pre-warmed by PutDir")
	}
	c.PutContent("/src/main.go", []byte("package main"), 777)
	if c.LastReadMtime("/src/main.go") != 777 {
		t.Fatalf("expected LastReadMtime=777")
	}

	c.InvalidateSubtree("/src")
	if _, ok := c.GetAttr("/src/main.go"); ok {
		t.Fatalf("expected attr cleared by InvalidateSubtree")
	}
	if _, _, ok := c.GetContent("/src/main.go"); ok {
		t.Fatalf("expected content cleared by InvalidateSubtree")
	}
	// LastReadMtime survives subtree cache flush so pre-write optimistic mtime check still catches concurrent edits!
	if c.LastReadMtime("/src/main.go") != 777 {
		t.Fatalf("expected LastReadMtime preserved across cache flush")
	}
}
