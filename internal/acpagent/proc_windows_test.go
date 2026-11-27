//go:build windows

package acpagent

import (
	"os/exec"
	"syscall"
	"testing"
)

func assertIsolatedSysProcAttr(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.CreationFlags&syscall.CREATE_NEW_PROCESS_GROUP == 0 {
		t.Fatalf("expected CREATE_NEW_PROCESS_GROUP flag, got %+v", cmd.SysProcAttr)
	}
}
