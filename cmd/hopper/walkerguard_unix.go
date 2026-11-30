//go:build linux || freebsd

package main

import (
	"os/exec"
	"syscall"
)

// dieWithParent asks the kernel to kill a classify run when hopper dies,
// however hopper dies.
//
// exec.CommandContext already stops one on an orderly shutdown, but that path
// needs a parent alive to run it. Without this an abrupt death leaves the run
// reading sample files for a batch nobody will collect. Runs are bounded (a
// batch, a timeout), so the cost was always finite; when the walk itself was a
// subprocess it was not: 2026-08-24 found thirty-six orphaned walkers from
// nineteen previous incarnations, the oldest eleven hours old.
//
// The known hazard is that the signal is armed against the death of the thread
// that forked, not the process, and Go may retire that thread. The cost if it
// fires early is one failed batch, whose files the next walk retries.
func dieWithParent(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
}
