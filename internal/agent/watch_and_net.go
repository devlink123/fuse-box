package agent

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
	"github.com/fsnotify/fsnotify"
)

func (a *Agent) initWatcher() error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	a.watcher = w

	root := a.cfg.Mapper.HostRoot()
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil || !d.IsDir() {
			return nil
		}
		name := d.Name()
		if name == ".git" || name == "node_modules" || name == "bin" || name == "obj" {
			return filepath.SkipDir
		}
		_ = w.Add(p)
		return nil
	})

	go a.watchLoop()
	return nil
}

func (a *Agent) watchDirIfNeeded(dir string) error {
	if a.watcher == nil {
		return nil
	}
	return a.watcher.Add(dir)
}

func (a *Agent) watchLoop() {
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	pending := make(map[string]string)
	for {
		select {
		case <-a.stopCh:
			return
		case ev, ok := <-a.watcher.Events:
			if !ok {
				return
			}
			base := filepath.Base(ev.Name)
			if strings.HasPrefix(base, ".fusebox.tmp.") || strings.HasPrefix(base, ".fusebox.caserename.") {
				continue
			}
			vpath, inside := a.cfg.Mapper.FromHost(ev.Name)
			if !inside {
				continue
			}
			op := "write"
			switch {
			case ev.Has(fsnotify.Create):
				op = "create"
				if st, err := os.Stat(ev.Name); err == nil && st.IsDir() {
					_ = a.watcher.Add(ev.Name)
				}
			case ev.Has(fsnotify.Remove):
				op = "remove"
			case ev.Has(fsnotify.Rename):
				op = "rename"
			}
			pending[vpath] = op

		case <-a.watcher.Errors:
			continue

		case <-ticker.C:
			if len(pending) == 0 {
				continue
			}
			batch := protocol.WatchEventBatch{
				Events: make([]protocol.WatchEvent, 0, len(pending)),
			}
			for p, op := range pending {
				batch.Events = append(batch.Events, protocol.WatchEvent{Path: p, Op: op})
			}
			pending = make(map[string]string)
			a.broadcastWatchBatch(batch)
		}
	}
}

func (a *Agent) broadcastWatchBatch(batch protocol.WatchEventBatch) {
	a.mu.RLock()
	sessions := make([]*sessionState, 0, len(a.sessions))
	for _, s := range a.sessions {
		sessions = append(sessions, s)
	}
	a.mu.RUnlock()

	for _, s := range sessions {
		s.mu.Lock()
		peer := s.peer
		sid := s.id
		s.mu.Unlock()
		if peer != nil {
			_ = peer.Notify(context.Background(), sid, protocol.MethodFSWatchEvent, batch)
			a.recordAuditDetailed(sid, "fs", "fs.watch_event", "", "",
				fmt.Sprintf("events=%d", len(batch.Events)), 0, nil, 0)
		}
	}
}

// Multiplexed TCP port forwarding (web dev servers, LSP over TCP, HTTP MCP, JTAG GDB servers).

func (a *Agent) handleNetOpen(ctx context.Context, sess *sessionState, env *protocol.Envelope) (any, error) {
	req, err := decodeParams[protocol.NetOpenRequest](env.Params)
	if err != nil {
		return nil, err
	}
	host := req.Host
	if host == "" {
		host = "127.0.0.1"
	}
	var src net.IP
	if sess.peer != nil {
		src = sess.peer.RemoteIP()
	}
	if !a.cfg.Policy.IsPortAllowedFrom(host, req.Port, src) {
		err := protocol.NewErrnoError(protocol.ErrnoACCES, fmt.Sprintf("TCP target %s:%d denied by policy", host, req.Port))
		a.recordAudit(sess.id, "net", "net.open", fmt.Sprintf("%s:%d", host, req.Port), "", err, 0)
		return nil, err
	}

	target := net.JoinHostPort(host, fmt.Sprintf("%d", req.Port))
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, protocol.ClassifyOSError(err)
	}

	sess.mu.Lock()
	sess.tcpStreams[req.StreamID] = conn
	peer := sess.peer
	sess.mu.Unlock()

	a.recordAudit(sess.id, "net", "net.open", target, "", nil, 0)

	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rErr := conn.Read(buf)
			if n > 0 && peer != nil {
				chunk := append([]byte(nil), buf[:n]...)
				_ = peer.Notify(context.Background(), sess.id, protocol.MethodNetData, protocol.NetDataNotification{
					StreamID: req.StreamID,
					Data:     chunk,
				})
			}
			if rErr != nil {
				sess.mu.Lock()
				delete(sess.tcpStreams, req.StreamID)
				sess.mu.Unlock()
				_ = conn.Close()
				if peer != nil {
					errStr := ""
					if rErr != io.EOF {
						errStr = rErr.Error()
					}
					_ = peer.Notify(context.Background(), sess.id, protocol.MethodNetClose, protocol.NetCloseNotification{
						StreamID: req.StreamID,
						Error:    errStr,
					})
				}
				return
			}
		}
	}()

	return protocol.NetOpenResponse{RemoteAddr: conn.RemoteAddr().String()}, nil
}

func (a *Agent) handleNotification(_ *transport.Peer, env *protocol.Envelope) {
	a.mu.RLock()
	sess, ok := a.sessions[env.SessionID]
	a.mu.RUnlock()
	if !ok {
		return
	}

	switch env.Method {
	case protocol.MethodNetData:
		req, err := decodeParams[protocol.NetDataNotification](env.Params)
		if err != nil {
			return
		}
		sess.mu.Lock()
		conn := sess.tcpStreams[req.StreamID]
		sess.mu.Unlock()
		if conn != nil && len(req.Data) > 0 {
			_, _ = conn.Write(req.Data)
		}

	case protocol.MethodNetClose:
		req, err := decodeParams[protocol.NetCloseNotification](env.Params)
		if err != nil {
			return
		}
		sess.mu.Lock()
		conn, exists := sess.tcpStreams[req.StreamID]
		if exists {
			delete(sess.tcpStreams, req.StreamID)
		}
		sess.mu.Unlock()
		if exists {
			_ = conn.Close()
		}
		a.recordAudit(sess.id, "net", "net.close", req.StreamID, "", nil, 0)

	case protocol.MethodAuditReport:
		a.handleAuditReport(sess, env)

	case protocol.MethodExecResize:
		req, err := decodeParams[protocol.ExecResizeRequest](env.Params)
		if err != nil {
			return
		}
		_ = a.resizeExec(sess, req)
	}
}
