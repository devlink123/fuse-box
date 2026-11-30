package pathmap

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/devlink123/fuse-box/internal/protocol"
)

// countFoldEntries counts directory entries in dir whose names equal name ignoring case.
func countFoldEntries(t *testing.T, dir, name string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if strings.EqualFold(e.Name(), name) {
			n++
		}
	}
	return n
}

func TestMapperWindowsSemanticsAndConfinement(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	m, err := NewMapper(Config{
		WorkspacePrefix:  "/workspace",
		HostRoot:         root,
		WindowsSemantics: true,
		CaseSensitive:    false,
		MaxPathChars:     300,
	})
	if err != nil {
		t.Fatalf("NewMapper: %v", err)
	}

	// Reserved Windows device names (with and without extensions).
	for _, bad := range []string{"/CON", "/sub/nul.txt", "/COM1.log", "/lpt9", "/bad:stream", "/star*.txt", "/traildot.", "/trailspace "} {
		if _, _, err := m.ToHost(bad); err == nil {
			t.Fatalf("expected error for invalid Windows path %q", bad)
		} else if rpcErr := protocol.AsRPCError(err); rpcErr.Errno != protocol.ErrnoINVAL {
			t.Fatalf("expected EINVAL for %q, got %v", bad, rpcErr)
		}
	}

	// Traversal escape must return EACCES.
	for _, esc := range []string{"/../etc/passwd", "/a/../../secret", "/workspace/../etc"} {
		if _, _, err := m.ToHost(esc); err == nil {
			t.Fatalf("expected error for escape %q", esc)
		} else if rpcErr := protocol.AsRPCError(err); rpcErr.Errno != protocol.ErrnoACCES {
			t.Fatalf("expected EACCES for %q, got %v", esc, rpcErr)
		}
	}

	// Out-of-root symlink escape must return EACCES.
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("nope"), 0600); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(root, "escape_dir")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.ToHost("/escape_dir/secret.txt"); err == nil {
		t.Fatalf("expected out-of-root symlink to be rejected")
	} else if rpcErr := protocol.AsRPCError(err); rpcErr.Errno != protocol.ErrnoACCES {
		t.Fatalf("expected EACCES for symlink escape, got %v", rpcErr)
	}

	// Case-collision detection when A.cs exists: wrong-case lookup is not silently merged (ENOENT),
	// creating case-colliding a.cs fails with EEXIST, and pre-existing A.cs + a.cs collision fails lookup with EEXIST.
	csFile := filepath.Join(root, "A.cs")
	if err := os.WriteFile(csFile, []byte("class A {}"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CheckCaseCollision(root, "a.cs", false); err == nil {
		t.Fatalf("expected case mismatch lookup error for a.cs when A.cs exists")
	} else if rpcErr := protocol.AsRPCError(err); rpcErr.Errno != protocol.ErrnoNOENT {
		t.Fatalf("expected ENOENT on wrong-case lookup, got %v", rpcErr)
	}
	if _, err := m.CheckCaseCollision(root, "a.cs", true); err == nil {
		t.Fatalf("expected case collision create error for a.cs when A.cs exists")
	} else if rpcErr := protocol.AsRPCError(err); rpcErr.Errno != protocol.ErrnoEXIST {
		t.Fatalf("expected EEXIST on case-colliding create, got %v", rpcErr)
	}
	if realName, err := m.CheckCaseCollision(root, "A.cs", false); err != nil || realName != "A.cs" {
		t.Fatalf("expected exact case lookup to succeed, got %q, %v", realName, err)
	}
	// Simulate pre-existing dual-case collision on case-sensitive disk.
	// On a case-insensitive host filesystem (NTFS/APFS default) writing a.cs just overwrites A.cs, so the
	// dual-file state only exists when two distinct entries are really on disk.
	if err := os.WriteFile(filepath.Join(root, "a.cs"), []byte("class a {}"), 0644); err == nil && countFoldEntries(t, root, "a.cs") == 2 {
		if _, err := m.CheckCaseCollision(root, "A.cs", false); err == nil {
			t.Fatalf("expected EEXIST when both A.cs and a.cs exist in same dir")
		} else if rpcErr := protocol.AsRPCError(err); rpcErr.Errno != protocol.ErrnoEXIST {
			t.Fatalf("expected EEXIST on dual-file collision, got %v", rpcErr)
		}
		_ = os.Remove(filepath.Join(root, "a.cs"))
	}

	// Permission synthesis: .sh / .ps1 synthesized as executable.
	shFile := filepath.Join(root, "build.sh")
	if err := os.WriteFile(shFile, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(shFile)
	if err != nil {
		t.Fatal(err)
	}
	mode, ro := m.SynthesizeMode("build.sh", info)
	if ro || (mode&0111) == 0 {
		t.Fatalf("expected build.sh to have synthesized executable bit, mode=%o", mode)
	}
}

func TestSynthesizeModeHonorsLinuxExecBitsWithWindowsSemantics(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("linux host execute bits")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "pip")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := NewMapper(Config{
		WorkspacePrefix:  "/workspace",
		HostRoot:         dir,
		WindowsSemantics: true,
		CaseSensitive:    false,
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	mode, _ := m.SynthesizeMode("pip", info)
	if mode&0111 != 0 {
		t.Fatalf("0644 pip should not look executable, mode=%o", mode)
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	info, err = os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	mode, _ = m.SynthesizeMode("pip", info)
	if mode&0111 == 0 {
		t.Fatalf("0755 pip must report +x under WindowsSemantics on Linux, mode=%o", mode)
	}
}

func TestSynthesizeModePOSIXPreservesNonExecPythonFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX native permission preservation test")
	}
	dir := t.TempDir()
	pyPath := filepath.Join(dir, "calc.py")
	if err := os.WriteFile(pyPath, []byte("def add(a, b): return a + b\n"), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := NewMapper(Config{
		WorkspacePrefix:  "/workspace",
		HostRoot:         dir,
		WindowsSemantics: false,
		CaseSensitive:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(pyPath)
	if err != nil {
		t.Fatal(err)
	}
	mode, ro := m.SynthesizeMode("calc.py", info)
	if ro {
		t.Fatalf("expected writable calc.py")
	}
	if mode&0777 != 0644 {
		t.Fatalf("POSIX calc.py (0644) must preserve 0644 without synthesizing +x, got %o", mode&0777)
	}
}
