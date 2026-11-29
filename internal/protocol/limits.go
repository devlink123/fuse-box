package protocol

import (
	"path"
	"strings"
)

const (
	// DefaultExecLogRingBytes is the per-stream bounded output ring buffer size kept on fusebox-agent
	// for background process observability via `exec.logs` / `fusebox-logs`.
	DefaultExecLogRingBytes = 64 * 1024

	// DefaultMediaLargeFileGuardBytes is the default unwindowed read cap for common image/PDF attachments.
	DefaultMediaLargeFileGuardBytes = 10 * 1024 * 1024
)

// DefaultLargeFileGuardExtBytes returns default per-extension read caps (e.g. 10 MiB for image/PDF
// attachments while keeping 1 MiB for giant logs/binaries).
func DefaultLargeFileGuardExtBytes() map[string]int64 {
	return map[string]int64{
		".png":  DefaultMediaLargeFileGuardBytes,
		".jpg":  DefaultMediaLargeFileGuardBytes,
		".jpeg": DefaultMediaLargeFileGuardBytes,
		".webp": DefaultMediaLargeFileGuardBytes,
		".gif":  DefaultMediaLargeFileGuardBytes,
		".pdf":  DefaultMediaLargeFileGuardBytes,
	}
}

// NormalizeExtGuardMap lowercases keys, ensures a leading '.', and drops non-positive entries.
func NormalizeExtGuardMap(in map[string]int64) map[string]int64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int64, len(in))
	for k, v := range in {
		if v <= 0 {
			continue
		}
		ext := strings.ToLower(strings.TrimSpace(k))
		if ext == "" {
			continue
		}
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		out[ext] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// LargeFileLimitForPath returns the effective unwindowed read guard limit for vpath, checking
// extLimits (case-insensitive file extension) before falling back to baseLimit.
func LargeFileLimitForPath(baseLimit int64, extLimits map[string]int64, vpath string) int64 {
	if baseLimit <= 0 {
		baseLimit = DefaultLargeFileGuardBytes
	}
	if len(extLimits) == 0 {
		return baseLimit
	}
	ext := strings.ToLower(path.Ext(vpath))
	if ext == "" {
		return baseLimit
	}
	if v, ok := extLimits[ext]; ok && v > 0 {
		return v
	}
	return baseLimit
}
