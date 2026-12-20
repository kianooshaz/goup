package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/kianooshaz/goup/internal/module"
	"github.com/kianooshaz/goup/internal/runner"
)

// Result describes the outcome of upgrading a single dependency.
type Result struct {
	Path       string
	OldVersion string
	NewVersion string
	Success    bool
	Error      string
}

// ProgressUpdate is sent through a channel during an upgrade batch.
type ProgressUpdate struct {
	Result    Result
	Completed int
	Total     int
	Done      bool // true when all upgrades are finished (including go mod tidy)
	Err       error
}

// Updater handles upgrading selected Go module dependencies.
type Updater struct {
	runner  runner.CommandRunner
	workDir string
}

// NewUpdater creates an Updater that operates in the given directory.
func NewUpdater(runner runner.CommandRunner, workDir string) *Updater {
	return &Updater{
		runner:  runner,
		workDir: workDir,
	}
}

// Upgrade upgrades the selected dependencies and sends progress updates to the
// channel. It closes the channel when done.
//
// Upgrading happens in two phases for correctness and speed:
//
//  1. Download phase: a single `go mod download -json target1 target2 ...`
//     downloads every selected module version concurrently (the go command
//     downloads the listed modules in parallel and writes go.mod/go.sum once,
//     safely). Per-module download failures are parsed from the JSON stream
//     and recorded on that module's result.
//  2. Apply phase: for each module whose download succeeded, `go get
//     module@version` runs sequentially so go.mod updates never race and
//     failures stay isolated per module. Since the modules are already in
//     the module cache, this phase does not download them again.
//
// After all upgrades, when at least one succeeded, `go mod tidy` runs once.
// Context cancellation stops the process and leaves already-upgraded modules
// in their new state.
func (u *Updater) Upgrade(ctx context.Context, deps []module.Dependency, progress chan<- ProgressUpdate) {
	defer close(progress)

	// send delivers a progress update unless the context ends first, so a
	// cancelled upgrade can never block on an abandoned channel. Prefer an
	// immediate buffered send so a terminal cancellation update is not
	// dropped merely because the context is already done.
	send := func(p ProgressUpdate) bool {
		select {
		case progress <- p:
			return true
		default:
		}
		select {
		case progress <- p:
			return true
		case <-ctx.Done():
			return false
		}
	}

	total := len(deps)
	if total == 0 {
		send(ProgressUpdate{Done: true})
		return
	}

	// Check for cancellation before starting any command.
	if err := ctx.Err(); err != nil {
		send(ProgressUpdate{
			Result: Result{
				Path:    deps[0].Path,
				Success: false,
				Error:   "cancelled",
			},
			Completed: 0,
			Total:     total,
			Done:      true,
			Err:       err,
		})
		return
	}

	// Phase 1: download all target versions concurrently through one go
	// command. Errors are kept aligned by dependency index.
	downloadErrs := u.downloadAll(ctx, deps)

	upgraded := 0
	for i, dep := range deps {
		// Check for cancellation.
		if err := ctx.Err(); err != nil {
			send(ProgressUpdate{
				Result: Result{
					Path:    dep.Path,
					Success: false,
					Error:   "cancelled",
				},
				Completed: i,
				Total:     total,
				Done:      true,
				Err:       err,
			})
			return
		}

		var result Result
		if err := downloadErrs[i]; err != nil {
			result = Result{
				Path:       dep.Path,
				OldVersion: dep.CurrentVersion,
				NewVersion: dep.LatestVersion,
				Success:    false,
				Error:      fmt.Sprintf("failed to download %s@%s: %v", dep.TargetPath(), dep.LatestVersion, err),
			}
		} else {
			result = u.upgradeOne(ctx, dep)
		}

		if !send(ProgressUpdate{
			Result:    result,
			Completed: i + 1,
			Total:     total,
		}) {
			return
		}

		if result.Success {
			upgraded++
		}
		// Failures are reported individually and the loop continues so the
		// user sees every result.
	}

	// Run go mod tidy only when at least one module was upgraded: with no
	// successful change there is nothing to tidy, and running it would
	// rewrite go.mod/go.sum without any user-visible upgrade.
	if upgraded > 0 {
		if err := u.runTidy(ctx); err != nil {
			send(ProgressUpdate{
				Completed: total,
				Total:     total,
				Done:      true,
				Err:       fmt.Errorf("go mod tidy failed: %w", err),
			})
			return
		}
	}

	send(ProgressUpdate{
		Completed: total,
		Total:     total,
		Done:      true,
	})
}

// downloadResultJSON mirrors the fields of `go mod download -json` we use.
type downloadResultJSON struct {
	Path    string `json:"Path"`
	Version string `json:"Version"`
	Error   string `json:"Error"`
}

type moduleVersionKey struct {
	path    string
	version string
}

// parseDownloadOutput decodes the newline-delimited JSON objects emitted by
// `go mod download -json`. It maps each requested module@version to its
// error message (empty string on success). A malformed stream keeps the
// records decoded before the damage.
func parseDownloadOutput(raw []byte) map[moduleVersionKey]string {
	results := make(map[moduleVersionKey]string)
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var m downloadResultJSON
		if err := dec.Decode(&m); err != nil {
			break
		}
		results[moduleVersionKey{path: m.Path, version: m.Version}] = m.Error
	}
	return results
}

// downloadAll prefetches every target module@version concurrently via one
// `go mod download -json` invocation. It returns an error slice aligned
// with deps; nil means the module is in the module cache and ready for the
// apply phase.
func (u *Updater) downloadAll(ctx context.Context, deps []module.Dependency) []error {
	errs := make([]error, len(deps))
	if len(deps) == 0 {
		return errs
	}

	args := make([]string, 0, len(deps)+5)
	args = append(args, "-C", u.workDir, "mod", "download", "-json")
	targets := make([]string, len(deps))
	for i, dep := range deps {
		targets[i] = dep.TargetPath() + "@" + dep.LatestVersion
		args = append(args, targets[i])
	}

	raw, cmdErr := u.runner.Run(ctx, "go", args...)
	results := parseDownloadOutput(raw)

	for i, dep := range deps {
		key := moduleVersionKey{path: dep.TargetPath(), version: dep.LatestVersion}
		if msg, ok := results[key]; ok {
			if msg != "" {
				errs[i] = fmt.Errorf("%s", msg)
			}
			// Parsed success stays nil even if the command exited non-zero
			// because a different module failed.
			continue
		}
		if cmdErr != nil {
			// Without a parsed per-module record, a non-zero exit applies
			// to this target (either go failed globally or the target's
			// result was not recoverable from the stream).
			errs[i] = cmdErr
		}
	}
	return errs
}

func (u *Updater) upgradeOne(ctx context.Context, dep module.Dependency) Result {
	target := dep.TargetPath() + "@" + dep.LatestVersion
	_, err := u.runner.Run(ctx, "go", "-C", u.workDir, "get", target)
	if err != nil {
		return Result{
			Path:       dep.Path,
			OldVersion: dep.CurrentVersion,
			NewVersion: dep.LatestVersion,
			Success:    false,
			Error:      err.Error(),
		}
	}
	return Result{
		Path:       dep.Path,
		OldVersion: dep.CurrentVersion,
		NewVersion: dep.LatestVersion,
		Success:    true,
	}
}

func (u *Updater) runTidy(ctx context.Context) error {
	_, err := u.runner.Run(ctx, "go", "-C", u.workDir, "mod", "tidy")
	return err
}
