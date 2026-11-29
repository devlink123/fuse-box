package main

import (
	"strings"
	"testing"
)

func TestConnectFlagsValidate(t *testing.T) {
	validFP := "sha256:" + strings.Repeat("a1", 32)

	if err := (&connectFlags{Server: "wss://vps:8765/v1/reverse", Fingerprint: validFP}).validate("tok"); err != nil {
		t.Fatalf("valid flags rejected: %v", err)
	}
	if err := (&connectFlags{Server: "ws://192.168.1.10:8765/v1/reverse"}).validate("tok"); err != nil {
		t.Fatalf("valid LAN flags rejected: %v", err)
	}
	if err := (&connectFlags{}).validate("tok"); err == nil || !strings.Contains(err.Error(), "--server") {
		t.Fatalf("expected missing --server error, got %v", err)
	}
	if err := (&connectFlags{Server: "wss://vps:8765/v1/reverse"}).validate(""); err == nil || !strings.Contains(err.Error(), "--token") {
		t.Fatalf("expected missing --token error, got %v", err)
	}
	if err := (&connectFlags{Server: "ws://10.0.0.1:8765/v1/reverse", RequireTLS: true, AllowInsecureWS: true}).validate("tok"); err == nil {
		t.Fatalf("expected mutually exclusive flags error")
	}
	if err := (&connectFlags{Server: "wss://vps:8765/v1/reverse", Fingerprint: "bad"}).validate("tok"); err == nil {
		t.Fatalf("expected bad fingerprint error")
	}
}
