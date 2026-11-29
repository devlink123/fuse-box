//go:build linux

package sandbox

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKiriUserNamespaceAndBindSources(t *testing.T) {
	dir := t.TempDir()
	docker := filepath.Join(dir, "docker")
	recorder := `#!/bin/sh
if [ "$1" = version ]; then
    printf '{"Platform":{"Name":"%s"}}\n' "$TEST_ENGINE"
else
    printf '%s\n' "$@" > "$OCI_ARGS"
    printf '%s\n%s\n' "$DOCKER_CONTEXT" "$DOCKER_HOST" > "$OCI_ENV"
fi
`
	if err := os.WriteFile(docker, []byte(recorder), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("TEST_ENGINE", "Kiri")
	t.Setenv("DOCKER_CONTEXT", "some-other-engine")
	t.Setenv("OCI_ARGS", filepath.Join(dir, "args"))
	t.Setenv("OCI_ENV", filepath.Join(dir, "env"))
	sock := filepath.Join(dir, "k.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(cwd, dir)
	if err != nil {
		t.Fatal(err)
	}
	spec := SessionSpec{
		SessionID:       "kiri-test",
		SessionStateDir: rel,
		FUSEMountDir:    filepath.Join(rel, "mount"),
		OCISocket:       sock,
	}
	driver := NewOCIDriver("kiri")
	spec.OCIUserns = "private"
	if _, err := driver.Start(context.Background(), spec); err == nil || !strings.Contains(err.Error(), "--oci-userns host") {
		t.Fatalf("expected actionable user namespace error, got %v", err)
	}
	if _, err := os.Stat(os.Getenv("OCI_ARGS")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runtime started despite an unsupported user namespace request: %v", err)
	}
	spec.OCIUserns = ""
	t.Setenv("TEST_ENGINE", "Docker Engine")
	if _, err := driver.Start(context.Background(), spec); err == nil || !strings.Contains(err.Error(), "requested Kiri") {
		t.Fatalf("expected error for wrong engine, got %v", err)
	}
	t.Setenv("TEST_ENGINE", "Kiri")
	if _, err := driver.Start(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(os.Getenv("OCI_ARGS"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"--userns\nhost",
		filepath.Join(dir, "mount") + ":/workspace:rw",
		"seccomp=" + filepath.Join(dir, "oci-seccomp.json"),
		"--read-only",
		"--network\nnone",
		"--cap-drop\nALL",
		"no-new-privileges",
	} {
		if !strings.Contains("\n"+string(args), "\n"+want+"\n") {
			t.Errorf("missing %q in run args: %s", want, args)
		}
	}
	env, err := os.ReadFile(os.Getenv("OCI_ENV"))
	if err != nil || string(env) != "\nunix://"+sock+"\n" {
		t.Fatalf("unexpected Docker context and socket: %q, %v", env, err)
	}
}
