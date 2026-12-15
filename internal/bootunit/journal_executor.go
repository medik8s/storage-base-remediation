/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package bootunit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Errors returned by journal admission. A refused or expired caller keeps its
// own decision state: none of these say anything about the journal content.
var (
	// ErrJournalBusy means another journal operation is unfinished. The call
	// was refused immediately and no queued operation was created.
	ErrJournalBusy = errors.New("journal admission busy: another operation is unfinished")

	// ErrJournalSealed means the host owner sealed admission for routine
	// shutdown. The call was refused and no operation was started.
	ErrJournalSealed = errors.New("journal admission sealed for shutdown")

	// ErrJournalWaitExpired means the caller's deadline ended before the
	// admitted operation returned. The operation still runs and still owns
	// admission; its result cannot reach the caller.
	ErrJournalWaitExpired = errors.New("journal operation did not finish within the caller deadline")
)

// journalExecutor admits at most one unfinished journal operation per host
// owner. The nodestate store serializes its own calls, but a context deadline
// cannot interrupt its mutex wait or filesystem work, so a blocked store call
// would otherwise block every journal caller without bound. Admission adds the
// missing bounds: busy admission refuses immediately, a caller's deadline
// releases only the caller, and an expired operation keeps admission until its
// underlying work actually returns.
type journalExecutor struct {
	mu     sync.Mutex
	sealed bool
	busy   bool
	// done is closed when the admitted operation's underlying work returns.
	// It is nil while the executor is idle.
	done chan struct{}
}

// runAdmitted executes op under admission. It returns op's result when op
// finishes before ctx ends. A busy or sealed executor refuses immediately. An
// operation whose caller expires runs to completion on a fresh context: the
// caller can never cancel or queue it, its result is discarded, and admission
// stays occupied until the underlying work returns.
func runAdmitted[T any](e *journalExecutor, ctx context.Context, op func(context.Context) (T, error)) (T, error) {
	var zero T
	if ctx == nil {
		ctx = context.Background()
	}
	type opResult struct {
		value T
		err   error
	}
	e.mu.Lock()
	if e.sealed {
		e.mu.Unlock()
		return zero, ErrJournalSealed
	}
	if e.busy {
		e.mu.Unlock()
		return zero, ErrJournalBusy
	}
	e.busy = true
	results := make(chan opResult, 1)
	idle := make(chan struct{})
	e.done = idle
	go func() {
		value, err := op(context.Background())
		// Admission is released before the result is handed over, so a
		// caller that returns and immediately submits the next journal
		// operation is never refused by its own completed operation. The
		// busy flag clears only after the underlying work returned.
		e.mu.Lock()
		e.busy = false
		e.done = nil
		e.mu.Unlock()
		close(idle)
		results <- opResult{value: value, err: err}
	}()
	e.mu.Unlock()
	select {
	case r := <-results:
		return r.value, r.err
	case <-ctx.Done():
		return zero, fmt.Errorf("%w: %v", ErrJournalWaitExpired, ctx.Err())
	}
}

// seal refuses every later admission. Admitted work continues; the host owner
// still has to wait for it before releasing exclusive host ownership.
func (e *journalExecutor) seal() {
	e.mu.Lock()
	e.sealed = true
	e.mu.Unlock()
}

// waitIdle blocks until no admitted operation remains unfinished. It is the
// shutdown half of the admission contract: a replacement owner must not be
// able to start a journal operation while this process still can.
func (e *journalExecutor) waitIdle() {
	for {
		e.mu.Lock()
		if !e.busy {
			e.mu.Unlock()
			return
		}
		ch := e.done
		e.mu.Unlock()
		if ch == nil {
			return
		}
		<-ch
	}
}

// waitIdleBounded blocks until no admitted operation remains unfinished, or
// until the limit expires - whichever comes first. It serves the one-shot
// startup reads, whose own caller deadlines can expire while the state-root
// initialization (or any other admitted operation) still occupies the slot:
// a bounded wait lets the startup proceed on an idle journal immediately,
// and preserves today's unknown-history fallback when the slot stays busy
// past the limit instead of blocking agent startup forever.
func (e *journalExecutor) waitIdleBounded(limit time.Duration) {
	if limit <= 0 {
		return
	}
	deadline := time.Now().Add(limit)
	for {
		e.mu.Lock()
		busy := e.busy
		e.mu.Unlock()
		if !busy {
			return
		}
		if !time.Now().Before(deadline) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
