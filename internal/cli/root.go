package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"

	"github.com/spf13/cobra"

	"github.com/falc0n-researcher/depfuse-oss/internal/reach"
	"github.com/falc0n-researcher/depfuse-oss/internal/sanitize"
	"github.com/falc0n-researcher/depfuse-oss/internal/version"
)

// Execute runs the Depfuse CLI.
func Execute() error {
	return NewRoot().Execute()
}

// NewRoot constructs the root command tree.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:   "depfuse",
		Short: "Find which dependency blows the fuse before you ship",
		Long: `Depfuse tracks when exposed npm dependencies become weaponized.

Your lockfile is a fuse box — Depfuse shows which dependency trips it, with cited
exploit evidence (KEV, Nuclei, Metasploit, PoC) and FIX NOW / REVIEW / SUPPRESSED verdicts.

All local data lives in ~/.depfuse/:
  intel.db       Intelligence: the daily bundle, or your own ` + "`depfuse collect`" + ` database
  report.html    Latest project scan report (written on every scan)
  report.md      Markdown version of the same report

Scans match against a local index, so nothing about your project leaves the
machine. The index is the daily bundle (npm advisories with malware records,
CISA KEV, EPSS), fetched on first use and refreshed when older than a day; a
database built by ` + "`depfuse collect`" + ` (adds Metasploit, Nuclei, Exploit-DB,
VulnCheck) is used instead when present and never overwritten. --online
matches against the live OSV API. DEPFUSE_OFFLINE=1 turns off all network use.

Core workflow:
  depfuse scan .          Scan lockfiles → verdicts + shadow dep tree + CVE badges
  depfuse scan . --tree   Expand full nested dependency tree in output
  depfuse watch .         What needs review vs stays silent (decision memory)
  depfuse decisions …     Record and list accept-risk decisions

First run:
  depfuse doctor          Check ~/.depfuse setup and token

Output formats (--format): cli (default), json, html, sarif (scan commands)

Run depfuse <command> --help for details.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.Version = version.String()
	root.SetVersionTemplate("depfuse " + version.String() + "\n")
	root.InitDefaultVersionFlag()

	root.AddGroup(&cobra.Group{ID: "core", Title: "Core commands"})
	root.AddGroup(&cobra.Group{ID: "memory", Title: "Decision memory"})
	root.AddGroup(&cobra.Group{ID: "intel", Title: "Intelligence"})

	flags := bindGlobalFlags(root)

	root.AddCommand(
		newScanCmd(flags),
		newWatchCmd(flags),
		newDecisionsCmd(flags),
		newCVECmd(flags),
		newPackageCmd(flags),
		newCollectCmd(flags),
		newDoctorCmd(flags),
	)

	// Hidden compatibility aliases — avoid breaking scripts.
	root.AddCommand(newDecideAlias(flags), newEvidenceAlias(flags))

	return root
}

// parseChildArg makes this binary parse one source file and exit, see
// reach.ParseCommand.
const parseChildArg = "__parse-source"

// Run is the entrypoint used by main.
func Run() {
	if len(os.Args) == 2 && os.Args[1] == parseChildArg {
		if err := reach.ParseChild(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	if self, err := os.Executable(); err == nil {
		reach.ParseCommand = func(ctx context.Context) *exec.Cmd {
			return exec.CommandContext(ctx, self, parseChildArg)
		}
	}
	loadDotEnv()
	if err := Execute(); err != nil {
		if exitErr, ok := err.(ExitError); ok {
			if exitErr.Message != "" {
				fmt.Fprintln(os.Stderr, sanitize.Text(exitErr.Message))
			}
			os.Exit(exitErr.Code)
		}
		fmt.Fprintln(os.Stderr, sanitize.Text(err.Error()))
		os.Exit(1)
	}
}

// ExitError carries a non-zero exit code without calling os.Exit in library code.
type ExitError struct {
	Code    int
	Message string
}

func (e ExitError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("exit status %d", e.Code)
}
