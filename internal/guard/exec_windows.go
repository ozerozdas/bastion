//go:build windows

package guard

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// Exec runs the package manager as a child process: Windows cannot replace the
// current process. Stdio and the environment pass through unchanged, there is
// no shell, and a non-zero exit becomes an *ExitError with the same code.
func (SystemExecer) Exec(name string, args []string) error {
	path, err := exec.LookPath(name)
	if err != nil {
		return fmt.Errorf("guard: find %s: %w", name, err)
	}
	// #nosec G204 -- name is the fixed package manager of the subcommand and the
	// arguments are the user's own, forwarded unchanged without a shell.
	cmd := exec.Command(path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &ExitError{Code: exitErr.ExitCode()}
		}
		return fmt.Errorf("guard: run %s: %w", name, err)
	}
	return nil
}
