package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"

	"github.com/ozerozdas/bastion/internal/malwaredb"
)

// ErrBlocked marks a verdict that blocked the install. The CLI maps it to exit
// code 3, separate from the --fail-on threshold's code 2.
var ErrBlocked = errors.New("guard: install blocked")

// Report formats.
const (
	FormatTable = "table"
	FormatJSON  = "json"
)

// Execer replaces the current process with the real package manager. Tests
// inject a fake so no package manager runs.
type Execer interface {
	Exec(name string, args []string) error
}

// SystemExecer finds the package manager on PATH and replaces the process with
// it, passing the original arguments and environment unchanged.
type SystemExecer struct{}

// Exec implements Execer with exec.LookPath + syscall.Exec. There is no shell,
// so no argument is reinterpreted, and no environment variable is added or
// removed.
func (SystemExecer) Exec(name string, args []string) error {
	path, err := exec.LookPath(name)
	if err != nil {
		return fmt.Errorf("guard: find %s: %w", name, err)
	}
	argv := make([]string, 0, len(args)+1)
	argv = append(argv, path)
	argv = append(argv, args...)
	// The process is replaced, so the verdict written before this call is the
	// last thing the shim itself emits. A failed exec returns instead.
	if err := syscall.Exec(path, argv, os.Environ()); err != nil {
		return fmt.Errorf("guard: exec %s: %w", name, err)
	}
	return nil
}

// Deps is everything the shim reads and runs. Matcher and Index are the local
// malware index; Execer is the exec seam.
type Deps struct {
	Matcher Matcher
	Index   malwaredb.Status
	Execer  Execer
}

// Run checks the invocation, writes the verdict to out, and then either
// returns ErrBlocked or execs the real package manager with the original
// arguments. With Options.Check it stops after the verdict (a dry run).
func Run(ctx context.Context, deps Deps, req Request, out io.Writer, format string) (Result, error) {
	result, err := Check(ctx, deps, req)
	if err != nil {
		return result, err
	}
	if err := WriteReport(out, result, format); err != nil {
		return result, err
	}
	if result.Verdict.Blocked {
		return result, ErrBlocked
	}
	if req.Options.Check {
		return result, nil
	}
	execer := deps.Execer
	if execer == nil {
		execer = SystemExecer{}
	}
	if err := execer.Exec(req.PM, req.Args); err != nil {
		return result, err
	}
	return result, nil
}

// WriteReport renders the verdict as a table or JSON. The table is for a
// person; JSON is for a script.
func WriteReport(w io.Writer, result Result, format string) error {
	if format == FormatJSON {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(result); err != nil {
			return fmt.Errorf("guard: write verdict: %w", err)
		}
		return nil
	}
	return writeReportTable(w, result)
}

// writeReportTable renders the verdict, each match, each advisory signal and
// the index state, one per line.
func writeReportTable(w io.Writer, result Result) error {
	line := "guard: proceed: " + result.Verdict.Reason
	if result.Verdict.Blocked {
		line = "guard: blocked: " + result.Verdict.Reason
	}
	if _, err := fmt.Fprintln(w, line); err != nil {
		return fmt.Errorf("guard: write verdict: %w", err)
	}

	for _, match := range result.Matches {
		summary := ""
		if match.Advisory.Summary != "" {
			summary = "  " + match.Advisory.Summary
		}
		if _, err := fmt.Fprintf(w, "  %s  %s %s (%s)%s\n",
			match.Advisory.ID, match.Ecosystem, packageLabel(match.Name, match.Version), match.Source, summary); err != nil {
			return fmt.Errorf("guard: write verdict: %w", err)
		}
	}
	for _, reason := range result.Unresolved {
		if _, err := fmt.Fprintln(w, "  not matched: "+reason); err != nil {
			return fmt.Errorf("guard: write verdict: %w", err)
		}
	}
	for _, signal := range result.Verdict.Signals {
		if _, err := fmt.Fprintln(w, "  "+signal.Level+": "+signal.Message); err != nil {
			return fmt.Errorf("guard: write verdict: %w", err)
		}
	}

	index := "  malware index: off"
	switch {
	case result.Index.Enabled && result.Index.BuiltAt != "":
		index = "  malware index: on, built " + result.Index.BuiltAt + " (" + result.Index.Age + " old"
		if result.Index.Stale {
			index += ", stale"
		}
		index += ")"
	case result.Index.Enabled:
		index = "  malware index: on, no cached index"
	}
	if _, err := fmt.Fprintln(w, index); err != nil {
		return fmt.Errorf("guard: write verdict: %w", err)
	}
	return nil
}

// packageLabel renders name@version for a report line.
func packageLabel(name, version string) string {
	if version == "" {
		return name
	}
	return name + "@" + version
}
