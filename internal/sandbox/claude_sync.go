package sandbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// AllowedClaudeGlobalPaths defines the strict portable whitelist inside ~/.claude that may be synced.
// Credentials, tokens, session locks, and machine-specific project caches are strictly excluded.
var AllowedClaudeGlobalPaths = []string{
	"CLAUDE.md",
	"settings.json",
	"commands",
	"agents",
}

var forbiddenClaudePatterns = []string{
	"credential", "token", "secret", "auth", ".lock", ".key", ".pem", "sessions", "projects", "statsig",
}

func isForbiddenClaudeEntry(rel string) bool {
	lower := strings.ToLower(filepath.ToSlash(rel))
	for _, pat := range forbiddenClaudePatterns {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// SyncClaudeGlobalDir copies only whitelisted portable configuration files from srcClaudeDir to dstClaudeDir,
// failing explicitly if both sides modified the same file differently (no silent conflict overwrite).
func SyncClaudeGlobalDir(srcClaudeDir, dstClaudeDir string, baselineHashes map[string][32]byte) (map[string][32]byte, error) {
	updatedHashes := make(map[string][32]byte)
	for k, v := range baselineHashes {
		updatedHashes[k] = v
	}
	if srcClaudeDir == "" {
		return updatedHashes, nil
	}
	if _, err := os.Stat(srcClaudeDir); os.IsNotExist(err) {
		return updatedHashes, nil
	}
	if err := os.MkdirAll(dstClaudeDir, 0700); err != nil {
		return nil, err
	}

	for _, allowed := range AllowedClaudeGlobalPaths {
		srcItem := filepath.Join(srcClaudeDir, allowed)
		info, err := os.Lstat(srcItem)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}

		if !info.IsDir() {
			if err := syncOnePortableFile(srcClaudeDir, dstClaudeDir, allowed, baselineHashes, updatedHashes); err != nil {
				return nil, err
			}
			continue
		}

		err = filepath.WalkDir(srcItem, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			rel, rErr := filepath.Rel(srcClaudeDir, p)
			if rErr != nil {
				return rErr
			}
			if isForbiddenClaudeEntry(rel) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() {
				return os.MkdirAll(filepath.Join(dstClaudeDir, rel), 0700)
			}
			return syncOnePortableFile(srcClaudeDir, dstClaudeDir, rel, baselineHashes, updatedHashes)
		})
		if err != nil {
			return nil, err
		}
	}
	return updatedHashes, nil
}

func syncOnePortableFile(srcRoot, dstRoot, rel string, baseline, updated map[string][32]byte) error {
	if isForbiddenClaudeEntry(rel) {
		return nil
	}
	srcData, err := os.ReadFile(filepath.Join(srcRoot, rel))
	if err != nil {
		return err
	}
	if filepath.ToSlash(rel) == "settings.json" {
		srcData = sanitizeClaudeSettingsForLinuxSandbox(srcData)
	}
	srcSum := sha256.Sum256(srcData)

	dstPath := filepath.Join(dstRoot, rel)
	if dstData, dErr := os.ReadFile(dstPath); dErr == nil {
		dstSum := sha256.Sum256(dstData)
		if dstSum != srcSum {
			if baseSum, hasBase := baseline[rel]; hasBase && dstSum != baseSum && srcSum != baseSum {
				return fmt.Errorf("claude config sync conflict on %q: modified in both source and sandbox", rel)
			}
			if len(baseline) == 0 && !bytes.Equal(dstData, srcData) {
				return fmt.Errorf("claude config sync conflict on %q: destination already exists with different content", rel)
			}
		}
	}

	if err := os.MkdirAll(filepath.Dir(dstPath), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(dstPath, srcData, 0600); err != nil {
		return err
	}
	updated[rel] = srcSum
	return nil
}

// sanitizeClaudeSettingsForLinuxSandbox removes Windows-only settings keys (such as
// CLAUDE_CODE_USE_POWERSHELL_TOOL) when staging ~/.claude/settings.json into a Linux sandbox.
func sanitizeClaudeSettingsForLinuxSandbox(raw []byte) []byte {
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return raw
	}
	envMap, ok := parsed["env"].(map[string]any)
	if !ok {
		return raw
	}
	if _, exists := envMap["CLAUDE_CODE_USE_POWERSHELL_TOOL"]; !exists {
		return raw
	}
	delete(envMap, "CLAUDE_CODE_USE_POWERSHELL_TOOL")
	parsed["env"] = envMap
	cleaned, err := json.MarshalIndent(parsed, "", "  ")
	if err != nil {
		return raw
	}
	return append(cleaned, '\n')
}
