// Package pipeline orchestrates dependency discovery and the security
// check as a background phase, emitting progress and a final structured
// result as a single stream of events. The Bubble Tea UI drives it through
// commands and messages and never blocks on discovery itself.
package pipeline

import (
	"context"
	"time"

	"github.com/kianooshaz/goup/internal/module"
	"github.com/kianooshaz/goup/internal/security"
)

// Stage identifies what the pipeline is currently doing.
type Stage int

const (
	StageReading  Stage = iota // reading go.mod / running go list
	StageSecurity              // checking vulnerabilities
	StageDone
)

// String renders the stage for the loading view.
func (s Stage) String() string {
	switch s {
	case StageReading:
		return "Discovering dependencies..."
	case StageSecurity:
		return "Checking for known vulnerabilities..."
	default:
		return "Done"
	}
}

// Progress is a snapshot of what the pipeline is doing right now.
type Progress struct {
	Stage  Stage
	Module string // module currently being processed, if any
	Done   int    // completed items in the current stage
	Total  int    // total items in the current stage (0 = unknown)
}

// Result is the structured outcome of the whole pipeline.
type Result struct {
	// Items are the dependencies with available updates, each paired with
	// its security status and fix assessment. Statuses are aligned with
	// their dependency by construction. When SecurityDisabled is true the
	// Status field is the zero value.
	Items []security.DependencyStatus
	// Skipped records modules that could not be processed, isolated per
	// module.
	Skipped []module.SkippedDependency
	// SecurityDisabled reports whether the security check was skipped
	// (disabled by flag or no checker configured).
	SecurityDisabled bool
}

// Options configures a pipeline run.
type Options struct {
	// IncludeIndirect includes indirect dependencies in the result.
	IncludeIndirect bool
	// SecurityOn enables the vulnerability check when a checker is set.
	SecurityOn bool
}

// EventKind identifies what an Event carries.
type EventKind int

const (
	// EventProgress carries a Progress snapshot.
	EventProgress EventKind = iota
	// EventResult carries the terminal Result. It is the last event.
	EventResult
	// EventError carries a terminal error. It is the last event.
	EventError
)

// Event is one message on the pipeline stream. Exactly one terminal event
// (EventResult or EventError) is produced per run; all other events are
// EventProgress.
type Event struct {
	Kind     EventKind
	Progress Progress
	Result   Result
	Err      error
}

// Pipeline ties discovery and the security check together.
type Pipeline struct {
	discoverer *module.Discoverer
	checker    *security.Checker
}

// New creates a Pipeline. checker may be nil to skip the security phase.
func New(discoverer *module.Discoverer, checker *security.Checker) *Pipeline {
	return &Pipeline{discoverer: discoverer, checker: checker}
}

// Run executes the pipeline in a background goroutine and returns a channel
// of events. Progress events precede exactly one terminal event, and the
// channel is closed when the run finishes. Failures are isolated per
// module: a module that cannot be discovered or checked is skipped while
// everything else continues. Only a fatal failure (go itself unusable,
// context cancelled) produces an EventError. Cancelling ctx stops work and
// unblocks the goroutine even if the consumer stops reading.
func (p *Pipeline) Run(ctx context.Context, opts Options) <-chan Event {
	events := make(chan Event, 16)
	go func() {
		defer close(events)
		p.run(ctx, opts, events)
	}()
	return events
}

func (p *Pipeline) run(ctx context.Context, opts Options, out chan<- Event) {
	// emit prefers an immediate buffered send so progress and the terminal
	// event are not dropped merely because the context ended at the same
	// moment; if the buffer is full it waits for either space or cancellation.
	emit := func(ev Event) bool {
		select {
		case out <- ev:
			return true
		default:
		}
		select {
		case out <- ev:
			return true
		case <-ctx.Done():
			select {
			case out <- ev:
				return true
			default:
				return false
			}
		}
	}

	sendProgress := func(pr Progress) {
		emit(Event{Kind: EventProgress, Progress: pr})
	}

	sendProgress(Progress{Stage: StageReading})

	disc, err := p.discoverer.Discover(ctx, opts.IncludeIndirect)
	if err != nil {
		emit(Event{Kind: EventError, Err: err})
		return
	}
	skipped := disc.Skipped
	sendProgress(Progress{Stage: StageReading, Done: 1, Total: 1})

	if p.checker == nil || !opts.SecurityOn {
		items := make([]security.DependencyStatus, len(disc.Dependencies))
		for i, d := range disc.Dependencies {
			items[i] = security.DependencyStatus{Dependency: d}
		}
		emit(Event{Kind: EventResult, Result: Result{
			Items:            items,
			Skipped:          skipped,
			SecurityDisabled: true,
		}})
		return
	}

	sendProgress(Progress{Stage: StageSecurity, Total: len(disc.Dependencies)})

	requests := make([]security.Request, len(disc.Dependencies))
	for i, d := range disc.Dependencies {
		requests[i] = security.Request{Module: d.Path, Version: d.CurrentVersion}
	}

	statuses := p.checker.CheckAllWithProgress(ctx, requests, func(done, total int, mod string) {
		sendProgress(Progress{Stage: StageSecurity, Module: mod, Done: done, Total: total})
	})

	items := security.EnrichWithStatuses(disc.Dependencies, statuses)

	sendProgress(Progress{Stage: StageDone})
	emit(Event{Kind: EventResult, Result: Result{
		Items:   items,
		Skipped: skipped,
	}})
}

// Deadline is the overall discovery bound. Individual dependency checks
// have their own shorter timeouts; this guards the whole phase so the UI
// is never stuck in loading forever. It is generous because `go list -u`
// resolves the latest version of every module against the proxy, which is
// slow on a large graph or a cold module cache.
const Deadline = 10 * time.Minute
