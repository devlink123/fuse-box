package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/devlink123/fuse-box/internal/protocol"
)

// PortForwarder binds local TCP ports inside the Cloud Sandbox and multiplexes connections over the tunnel.
type PortForwarder struct {
	client    *Client
	sessionID string
	nextID    uint64

	mu        sync.Mutex
	listeners []net.Listener
	streams   map[string]net.Conn
}

func NewPortForwarder(client *Client, sessionID string) *PortForwarder {
	return &PortForwarder{
		client:    client,
		sessionID: sessionID,
		streams:   make(map[string]net.Conn),
	}
}

func (pf *PortForwarder) Bind(listenAddr, remoteHost string, remotePort int) (string, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}
	return pf.ServeListener(ln, remoteHost, remotePort), nil
}

// ServeListener attaches an already-bound TCP listener (for example one created inside a
// sandbox's isolated CLONE_NEWNET network namespace) to the multiplexed tunnel forwarder.
func (pf *PortForwarder) ServeListener(ln net.Listener, remoteHost string, remotePort int) string {
	pf.mu.Lock()
	pf.listeners = append(pf.listeners, ln)
	pf.mu.Unlock()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go pf.serveConn(conn, remoteHost, remotePort)
		}
	}()
	return ln.Addr().String()
}

func (pf *PortForwarder) serveConn(conn net.Conn, remoteHost string, remotePort int) {
	streamID := fmt.Sprintf("tcp-%d", atomic.AddUint64(&pf.nextID, 1))
	pf.mu.Lock()
	pf.streams[streamID] = conn
	pf.mu.Unlock()

	var resp protocol.NetOpenResponse
	err := pf.client.Call(context.Background(), pf.sessionID, "", protocol.MethodNetOpen, protocol.NetOpenRequest{
		StreamID: streamID,
		Host:     remoteHost,
		Port:     remotePort,
	}, &resp)
	if err != nil {
		pf.mu.Lock()
		delete(pf.streams, streamID)
		pf.mu.Unlock()
		_ = conn.Close()
		return
	}

	buf := make([]byte, 32*1024)
	for {
		n, rErr := conn.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			_ = pf.client.Notify(context.Background(), pf.sessionID, protocol.MethodNetData, protocol.NetDataNotification{
				StreamID: streamID,
				Data:     chunk,
			})
		}
		if rErr != nil {
			pf.mu.Lock()
			delete(pf.streams, streamID)
			pf.mu.Unlock()
			_ = conn.Close()
			errMsg := ""
			if rErr != io.EOF {
				errMsg = rErr.Error()
			}
			_ = pf.client.Notify(context.Background(), pf.sessionID, protocol.MethodNetClose, protocol.NetCloseNotification{
				StreamID: streamID,
				Error:    errMsg,
			})
			return
		}
	}
}

func (pf *PortForwarder) HandleNotification(env *protocol.Envelope) bool {
	switch env.Method {
	case protocol.MethodNetData:
		var msg protocol.NetDataNotification
		if err := json.Unmarshal(env.Params, &msg); err == nil {
			pf.mu.Lock()
			conn := pf.streams[msg.StreamID]
			pf.mu.Unlock()
			if conn != nil && len(msg.Data) > 0 {
				_, _ = conn.Write(msg.Data)
			}
		}
		return true

	case protocol.MethodNetClose:
		var msg protocol.NetCloseNotification
		if err := json.Unmarshal(env.Params, &msg); err == nil {
			pf.mu.Lock()
			conn, ok := pf.streams[msg.StreamID]
			if ok {
				delete(pf.streams, msg.StreamID)
			}
			pf.mu.Unlock()
			if ok {
				_ = conn.Close()
			}
		}
		return true
	}
	return false
}

func (pf *PortForwarder) Close() error {
	pf.mu.Lock()
	lns := pf.listeners
	pf.listeners = nil
	conns := make([]net.Conn, 0, len(pf.streams))
	for _, c := range pf.streams {
		conns = append(conns, c)
	}
	pf.streams = make(map[string]net.Conn)
	pf.mu.Unlock()

	for _, ln := range lns {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return nil
}
