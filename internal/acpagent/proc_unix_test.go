//go:build unix

package acpagent

import (
	"os/exec"
	"testing"
)

func assertIsolatedSysProcAttr(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid {
		t.Fatalf("expected SysProcAttr.Setpgid=true, got %+v", cmd.SysProcAttr)
	}
}
