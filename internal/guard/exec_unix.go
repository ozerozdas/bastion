//go:build !windows

package guard

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// Exec finds the package manager on PATH and replaces the process with it
// (exec.LookPath + syscall.Exec). There is no shell, so no argument is
// reinterpreted, and no environment variable is added or removed. The verdict
// written before this call is the last thing the shim itself emits; a failed
// exec returns instead.
func (SystemExecer) Exec(name string, args []string) error {
	path, err := exec.LookPath(name)
	if err != nil {
		return fmt.Errorf("guard: find %s: %w", name, err)
	}
	argv := make([]string, 0, len(args)+1)
	argv = append(argv, path)
	argv = append(argv, args...)
	// #nosec G204 -- name is the fixed package manager of the subcommand and the
	// arguments are the user's own, forwarded unchanged without a shell.
	if err := syscall.Exec(path, argv, os.Environ()); err != nil {
		return fmt.Errorf("guard: exec %s: %w", name, err)
	}
	return nil
}
