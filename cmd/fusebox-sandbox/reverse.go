package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"strings"

	"github.com/devlink123/fuse-box/internal/protocol"
	"github.com/devlink123/fuse-box/internal/transport"
)

// reverseSetup holds the started --listen endpoint.
type reverseSetup struct {
	Listener *transport.ReverseListener
	Banner   string
}

// startReverseListener prepares TLS (persistent self-signed cert by default), generates a token
// when none was supplied, binds --listen, and returns a copy-pasteable `fusebox-agent connect` hint.
func startReverseListener(opts *sandboxCLIOptions) (*reverseSetup, error) {
	tokenGenerated := false
	if strings.TrimSpace(opts.AuthToken) == "" {
		buf := make([]byte, 24)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate token: %w", err)
		}
		opts.AuthToken = hex.EncodeToString(buf)
		tokenGenerated = true
	}

	var (
		tlsCfg      *tls.Config
		fingerprint string
	)
	if opts.ListenTLS {
		var (
			cert tls.Certificate
			err  error
		)
		if opts.TLSCertFile != "" {
			cert, fingerprint, err = transport.LoadListenCert(opts.TLSCertFile, opts.TLSKeyFile)
		} else {
			var dir string
			dir, err = transport.DefaultListenCertDir()
			if err == nil {
				cert, fingerprint, err = transport.LoadOrCreateListenCert(dir)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("load --listen TLS certificate: %w", err)
		}
		tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	ln, err := transport.NewReverseListener(transport.ReverseListenerConfig{
		ListenAddr: opts.Listen,
		AuthToken:  opts.AuthToken,
		TLSConfig:  tlsCfg,
		Logf: func(format string, args ...any) {
			log.Printf("fusebox-sandbox: "+format, args...)
		},
	})
	if err != nil {
		return nil, err
	}
	bound, err := ln.Start()
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", opts.Listen, err)
	}
	return &reverseSetup{
		Listener: ln,
		Banner:   reverseBanner(opts.Listen, bound, opts.ListenTLS, fingerprint, opts.AuthToken, tokenGenerated),
	}, nil
}

func reverseBanner(listenAddr, boundAddr string, useTLS bool, fingerprint, token string, tokenGenerated bool) string {
	host, port, err := net.SplitHostPort(boundAddr)
	if err != nil {
		host, port = "", "8765"
	}
	if lh, _, err := net.SplitHostPort(listenAddr); err == nil {
		host = lh
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "<this-host>"
	}
	scheme := "ws"
	if useTLS {
		scheme = "wss"
	}
	url := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, port), protocol.ReversePath)

	var b strings.Builder
	fmt.Fprintf(&b, "waiting for fusebox-agent on %s\n", url)
	if fingerprint != "" {
		fmt.Fprintf(&b, "  TLS certificate fingerprint: %s\n", fingerprint)
	} else {
		b.WriteString("  WARNING: --listen-tls=false: plaintext ws:// (agents accept it only for loopback/LAN targets)\n")
	}
	tokenArg := "--token \"$FUSEBOX_TOKEN\""
	if tokenGenerated {
		tokenArg = "--token " + token
		b.WriteString("  generated a one-time session token (pass --token / FUSEBOX_TOKEN to choose your own)\n")
	}
	b.WriteString("  run on your PC (no inbound port needed):\n    fusebox-agent connect --server " + url)
	if fingerprint != "" {
		b.WriteString(" --server-fingerprint " + fingerprint)
	}
	b.WriteString(" " + tokenArg + " --root <project-dir>\n")
	return b.String()
}
