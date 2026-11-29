package agent

import "sync"

// ringBuffer stores the most recent cap bytes written to an exec stream.
// It is safe for concurrent writes (from pumpExecStream) and reads (from exec.logs).
type ringBuffer struct {
	mu        sync.Mutex
	buf       []byte
	cap       int
	start     int
	size      int
	truncated bool
}

func newRingBuffer(capacity int) *ringBuffer {
	if capacity <= 0 {
		capacity = 64 * 1024
	}
	return &ringBuffer{
		cap: capacity,
	}
}

func (r *ringBuffer) Write(p []byte) {
	if r == nil || len(p) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.buf == nil {
		r.buf = make([]byte, r.cap)
	}

	if len(p) >= r.cap {
		if len(p) > r.cap || r.size > 0 {
			r.truncated = true
		}
		copy(r.buf, p[len(p)-r.cap:])
		r.start = 0
		r.size = r.cap
		return
	}

	overflow := (r.size + len(p)) - r.cap
	if overflow > 0 {
		r.start = (r.start + overflow) % r.cap
		r.size -= overflow
		r.truncated = true
	}

	end := (r.start + r.size) % r.cap
	first := r.cap - end
	if first >= len(p) {
		copy(r.buf[end:], p)
	} else {
		copy(r.buf[end:], p[:first])
		copy(r.buf[0:], p[first:])
	}
	r.size += len(p)
}

// Tail returns up to maxBytes of the most recent bytes (all buffered bytes when maxBytes <= 0),
// and reports whether earlier output was dropped or trimmed.
func (r *ringBuffer) Tail(maxBytes int) ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.size == 0 {
		return nil, r.truncated
	}
	take := r.size
	trimmed := r.truncated
	if maxBytes > 0 && maxBytes < take {
		take = maxBytes
		trimmed = true
	}

	out := make([]byte, take)
	offset := (r.start + (r.size - take)) % r.cap
	first := r.cap - offset
	if first >= take {
		copy(out, r.buf[offset:offset+take])
	} else {
		copy(out, r.buf[offset:])
		copy(out[first:], r.buf[:take-first])
	}
	return out, trimmed
}
