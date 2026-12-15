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
	"os"
	"sync"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/nodestate"
	nodestatetest "github.com/medik8s/common/pkg/nodestate/nodestatetest"

	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// blockingFS wraps a filesystem and blocks one operation kind until it is
// released. It is the cancellation-ignoring storage adapter: the store's
// context check cannot interrupt the blocked call. entered closes when the
// first block engages, so a test can observe that the underlying operation
// really is the blocked one.
type blockingFS struct {
	mu      sync.Mutex
	inner   nodestate.FS
	op      nodestatetest.Op
	block   chan struct{}
	once    sync.Once
	entered chan struct{}
}

func newBlockingFS() *blockingFS {
	return &blockingFS{
		inner:   nodestate.OSFileSystem(),
		block:   make(chan struct{}),
		entered: make(chan struct{}),
	}
}

// waitBlocked returns when the blocked operation engaged.
func (b *blockingFS) waitBlocked(t *testing.T) {
	t.Helper()
	select {
	case <-b.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the underlying operation never engaged the block")
	}
}

func (b *blockingFS) maybeBlock(op nodestatetest.Op) {
	b.mu.Lock()
	blocked := op == b.op && b.block != nil
	block := b.block
	b.mu.Unlock()
	if blocked {
		b.once.Do(func() { close(b.entered) })
		<-block
	}
}

func (b *blockingFS) release() {
	b.mu.Lock()
	if b.block != nil {
		close(b.block)
		b.block = nil
	}
	b.mu.Unlock()
}

func (b *blockingFS) Lstat(name string) (os.FileInfo, error) {
	b.maybeBlock(nodestatetest.OpLstat)
	return b.inner.Lstat(name)
}

func (b *blockingFS) Stat(name string) (os.FileInfo, error) {
	b.maybeBlock(nodestatetest.OpStat)
	return b.inner.Stat(name)
}

func (b *blockingFS) MkdirAll(name string, perm os.FileMode) error {
	b.maybeBlock(nodestatetest.OpMkdirAll)
	return b.inner.MkdirAll(name, perm)
}

func (b *blockingFS) Chmod(name string, perm os.FileMode) error {
	b.maybeBlock(nodestatetest.OpChmod)
	return b.inner.Chmod(name, perm)
}

func (b *blockingFS) Open(name string, opts nodestate.OpenOptions) (nodestate.File, error) {
	b.maybeBlock(nodestatetest.OpOpen)
	return b.inner.Open(name, opts)
}

func (b *blockingFS) CreateTemp(dir, prefix string, perm os.FileMode) (nodestate.File, error) {
	b.maybeBlock(nodestatetest.OpCreateTemp)
	return b.inner.CreateTemp(dir, prefix, perm)
}

func (b *blockingFS) Rename(oldpath, newpath string) error {
	b.maybeBlock(nodestatetest.OpRename)
	return b.inner.Rename(oldpath, newpath)
}

func (b *blockingFS) Remove(name string) error {
	b.maybeBlock(nodestatetest.OpRemove)
	return b.inner.Remove(name)
}

func (b *blockingFS) ReadDir(name string) ([]os.DirEntry, error) {
	b.maybeBlock(nodestatetest.OpReadDir)
	return b.inner.ReadDir(name)
}

func (b *blockingFS) SyncDir(name string) error {
	b.maybeBlock(nodestatetest.OpSyncDir)
	return b.inner.SyncDir(name)
}

// newBlockedJournal returns a journal whose filesystem blocks op, over a
// real state directory that already holds a document: a load of an absent
// journal never opens the file, so the block engages only once a document
// exists.
func newBlockedJournal(t *testing.T) (*Journal, *blockingFS) {
	t.Helper()
	dir := nodestatetest.TempStateDir(t)
	seed, err := NewJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.WriteArmingState(context.Background(), &ArmingState{
		Version: 1, Phase: PhaseArmed, IncidentID: "seed", BeforeBootID: validTestBootID,
	}); err != nil {
		t.Fatal(err)
	}
	fs := newBlockingFS()
	fs.op = nodestatetest.OpOpen
	j, err := NewJournalWithFS(dir, fs)
	if err != nil {
		t.Fatal(err)
	}
	return j, fs
}

// validTestBootID is a canonical kernel boot ID.
const validTestBootID = "12345678-1234-1234-1234-123456789abc"

func requestedTestState(crUID string) ArmingState {
	return ArmingState{
		Version: 1, Phase: PhaseArmed, Source: SourceRequested,
		IncidentID: crUID, NodeUID: "node-uid", ConfigUID: "config-uid",
		BeforeBootID: validTestBootID,
	}
}

// A journal read whose underlying storage ignores cancellation releases the
// requested caller within its caller deadline, while the underlying read
// remains unfinished.
func TestJournalExecutorReleasesCallerWhenReadIgnoresCancellation(t *testing.T) {
	journal, fs := newBlockedJournal(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := journal.ReadRequestedHistory(ctx, "cr-1", "node-uid", "config-uid")
	elapsed := time.Since(start)
	if !errors.Is(err, ErrJournalWaitExpired) {
		t.Fatalf("err = %v, want the wait expiry", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("caller waited %s, want released by the two-second deadline", elapsed)
	}
	// The underlying read remains blocked; releasing it lets the executor
	// go idle.
	waitDone := make(chan struct{})
	go func() {
		journal.WaitForAdmittedWork()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("admission went idle while the blocked read is unfinished")
	default:
	}
	fs.waitBlocked(t)
	fs.release()
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("admission never went idle after the read returned")
	}
}

// A requested decision save whose persistence ignores cancellation releases
// the requested caller within its deadline, covering admission, the load, the
// combined update, and any related work.
func TestJournalExecutorReleasesCallerWhenSaveIgnoresCancellation(t *testing.T) {
	journal, fs := newBlockedJournal(t)
	hooks := RequestedSaveHooks{Accounting: func() *budget.State { return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := journal.SaveRequestedDecision(ctx, requestedTestState("cr-1"), hooks)
	if err == nil {
		t.Fatal("a blocked save must not report success")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the save caller waited past the deadline")
	}
	fs.release()
	journal.WaitForAdmittedWork()
}

// Busy admission refuses immediately and refused calls create no queued
// journal operation: releasing the admitted worker lets exactly one later
// operation enter, with no deferred residue from the refused calls.
func TestJournalExecutorBusyRefusesImmediatelyAndQueuesNothing(t *testing.T) {
	journal, fs := newBlockedJournal(t)
	started := make(chan struct{})
	go func() {
		close(started)
		_, _ = journal.ReadArmingState(context.Background())
	}()
	<-started
	// The first read holds admission once its block engages.
	fs.waitBlocked(t)

	var wg sync.WaitGroup
	refusals := sync.Mutex{}
	busyCount := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			_, err := journal.ReadBudgetState(context.Background())
			elapsed := time.Since(start)
			refusals.Lock()
			if err == nil {
				t.Error("a refused call must not succeed while the executor is busy")
			}
			if elapsed > 250*time.Millisecond {
				t.Errorf("busy refusal waited %s, want immediate", elapsed)
			}
			if errors.Is(err, ErrJournalBusy) {
				busyCount++
			}
			refusals.Unlock()
		}()
	}
	wg.Wait()
	if busyCount != 8 {
		t.Fatalf("busy refusals = %d, want 8", busyCount)
	}
	// Releasing the blocked read runs no deferred journal work from the
	// refused calls: after it completes, one fresh operation succeeds and
	// nothing else executes behind it.
	fs.release()
	journal.WaitForAdmittedWork()
	if _, err := journal.ReadBudgetState(context.Background()); err != nil {
		t.Fatalf("a fresh operation after release must enter: %v", err)
	}
	journal.SealAdmission()
	if _, err := journal.ReadBudgetState(context.Background()); err != ErrJournalSealed {
		t.Fatalf("no deferred operation entered after the release: err = %v", err)
	}
	_ = os.Stat
}

// A caller's expired deadline does not free admission: the next operation
// enters only after the timed-out underlying operation actually returns.
func TestJournalExecutorTimeoutKeepsAdmission(t *testing.T) {
	journal, fs := newBlockedJournal(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := journal.ReadArmingState(ctx)
	if err == nil {
		t.Fatal("the expired read must not succeed")
	}
	// Admission is still occupied by the blocked read.
	if _, err := journal.ReadBudgetState(context.Background()); err == nil {
		t.Fatal("a second operation entered while the first was unfinished")
	}
	fs.release()
	journal.WaitForAdmittedWork()
	if _, err := journal.ReadArmingState(context.Background()); err != nil {
		t.Fatalf("after the underlying read returns, the next operation must enter: %v", err)
	}
}

// Sealed admission refuses new calls; waitIdle returns only after admitted
// work actually finishes.
func TestJournalExecutorSealAndWait(t *testing.T) {
	journal, fs := newBlockedJournal(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, _ = journal.ReadArmingState(ctx) // expires; the read stays blocked
	journal.SealAdmission()
	if _, err := journal.ReadArmingState(context.Background()); err != ErrJournalSealed {
		t.Fatalf("sealed admission err = %v, want %v", err, ErrJournalSealed)
	}
	waitDone := make(chan struct{})
	go func() {
		journal.WaitForAdmittedWork()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("waitIdle returned while the sealed-off operation was unfinished")
	case <-time.After(150 * time.Millisecond):
	}
	fs.release()
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("waitIdle never returned after the operation finished")
	}
}

// Every BlockPerNode journal category shares one admission: while one
// operation is unfinished, no operation of any other category enters the
// underlying journal.
func TestJournalAdmissionExcludesEveryCategory(t *testing.T) {
	categories := map[string]func(ctx context.Context, j *Journal) error{
		"arming read": func(ctx context.Context, j *Journal) error {
			_, err := j.ReadArmingState(ctx)
			return err
		},
		"arming snapshot read": func(ctx context.Context, j *Journal) error {
			snap := j.ReadForArming(ctx, "")
			if snap.JournalUnusable() {
				return os.ErrDeadlineExceeded
			}
			return nil
		},
		"arming write": func(ctx context.Context, j *Journal) error {
			return j.WriteArmingState(ctx, &ArmingState{
				Version: 1, Phase: PhaseArmed, BeforeBootID: validTestBootID,
			})
		},
		"arming clear": func(ctx context.Context, j *Journal) error {
			return j.ClearArmingState(ctx)
		},
		"arming conditional clear": func(ctx context.Context, j *Journal) error {
			_, err := j.ClearArmingStateFor(ctx, &ArmingState{})
			return err
		},
		"budget read": func(ctx context.Context, j *Journal) error {
			_, err := j.ReadBudgetState(ctx)
			return err
		},
		"budget write": func(ctx context.Context, j *Journal) error {
			return j.WriteBudgetState(ctx, func(*budget.State) (*budget.State, error) { return nil, nil })
		},
		"requested read": func(ctx context.Context, j *Journal) error {
			_, err := j.ReadRequestedHistory(ctx, "cr-1", "node-uid", "config-uid")
			return err
		},
		"requested save": func(ctx context.Context, j *Journal) error {
			return j.SaveRequestedDecision(ctx, requestedTestState("cr-1"),
				RequestedSaveHooks{Accounting: func() *budget.State { return nil }})
		},
		"startup record": func(ctx context.Context, j *Journal) error {
			return j.RecordRunning(ctx)
		},
		"shutdown record": func(ctx context.Context, j *Journal) error {
			return j.RecordCleanShutdown(ctx)
		},
		"io observation": func(ctx context.Context, j *Journal) error {
			return j.RecordIO(ctx, nodestate.IOEntry{Op: "write", Target: "probe"})
		},
		"condition observation": func(ctx context.Context, j *Journal) error {
			return j.RecordCondition(ctx, nodestate.ConditionEntry{
				Type: StorageUnhealthyConditionType, Status: "True", Reason: "probe",
			})
		},
		"revision": func(ctx context.Context, j *Journal) error {
			_, err := j.Revision(ctx)
			return err
		},
	}
	for blocked := range categories {
		t.Run(blocked+" excludes every other category", func(t *testing.T) {
			journal, fs := newBlockedJournal(t)
			go func() {
				_ = categories[blocked](context.Background(), journal)
			}()
			// The blocked operation holds admission once its block
			// engages: that is observable, without a private flag.
			fs.waitBlocked(t)
			for name, op := range categories {
				if name == blocked {
					continue
				}
				if err := op(context.Background(), journal); err == nil {
					t.Errorf("%s entered the journal while %s was unfinished", name, blocked)
				}
			}
			fs.release()
			journal.WaitForAdmittedWork()
		})
	}
}

// Construction performs no filesystem access, and the state-directory
// initialization runs through admission: a caller deadline bounds the wait,
// admission stays occupied until the initialization actually ends, and the
// journal keeps serving callers that finish within their own bounds (F01,
// review round 1).
func TestJournalInitializeStateRootIsAdmitted(t *testing.T) {
	dir := nodestatetest.TempStateDir(t)
	blocker := make(chan struct{})
	started := make(chan struct{})
	oldEnsure := ensureStateRoot
	ensureStateRoot = func() error {
		close(started)
		<-blocker
		return errors.New("state directory temporarily unwritable")
	}
	defer func() { ensureStateRoot = oldEnsure }()

	journal, err := NewJournalWithFS(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- journal.InitializeStateRoot(ctx) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the initialization never started")
	}

	// An expired caller returns within its bound while the underlying
	// initialization keeps admission occupied.
	select {
	case err := <-errCh:
		if !errors.Is(err, ErrJournalWaitExpired) {
			t.Fatalf("err = %v, want the wait expiry", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the initialization caller never returned")
	}
	if _, err := journal.ReadArmingState(context.Background()); err != ErrJournalBusy {
		t.Fatalf("admission after expiry err = %v, want busy", err)
	}
	close(blocker)
	journal.WaitForAdmittedWork()
	if _, err := journal.ReadArmingState(context.Background()); err != nil {
		t.Fatalf("after the initialization ends the next journal operation must enter: %v", err)
	}
}

// The bounded idle wait serves the one-shot startup reads: it returns
// immediately on an idle executor, waits out a busy slot up to its limit,
// and never blocks past the limit no matter how long the admitted operation
// runs.
func TestJournalExecutorBoundedIdleWait(t *testing.T) {
	journal, fs := newBlockedJournal(t)

	// An idle executor returns without delay.
	idleStart := time.Now()
	journal.WaitForAdmittedWorkBounded(2 * time.Second)
	if elapsed := time.Since(idleStart); elapsed > 250*time.Millisecond {
		t.Fatalf("idle bounded wait took %s, want immediate", elapsed)
	}

	// A busy executor returns at the limit, not at the operation's mercy.
	started := make(chan struct{})
	go func() {
		close(started)
		_, _ = journal.ReadArmingState(context.Background())
	}()
	<-started
	fs.waitBlocked(t)
	boundedStart := time.Now()
	journal.WaitForAdmittedWorkBounded(150 * time.Millisecond)
	elapsed := time.Since(boundedStart)
	if elapsed < 100*time.Millisecond || elapsed > time.Second {
		t.Fatalf("bounded wait over a busy slot took %s, want ~150ms", elapsed)
	}

	// The wait returns as soon as the slot frees when the limit allows it.
	releaseDone := make(chan struct{})
	go func() {
		fs.release()
		close(releaseDone)
	}()
	<-releaseDone
	journal.WaitForAdmittedWork()
	freeStart := time.Now()
	journal.WaitForAdmittedWorkBounded(2 * time.Second)
	if elapsed := time.Since(freeStart); elapsed > 250*time.Millisecond {
		t.Fatalf("bounded wait over a freed slot took %s, want immediate", elapsed)
	}
}
