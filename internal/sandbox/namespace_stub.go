//go:build !linux

package sandbox

import (
	"context"
	"fmt"
)

func RunSandboxInitIfRequested() {}

type NamespaceDriver struct{}

func NewNamespaceDriver() *NamespaceDriver { return &NamespaceDriver{} }

func (d *NamespaceDriver) Name() string { return "namespace" }

func (d *NamespaceDriver) Start(_ context.Context, _ SessionSpec) (Instance, error) {
	return nil, fmt.Errorf("linux namespace sandbox requires a Linux host")
}
