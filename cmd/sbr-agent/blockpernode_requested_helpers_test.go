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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/nodestate"
	"github.com/medik8s/common/pkg/nodestate/nodestatetest"

	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// bpnControlledFS wraps the real filesystem with one settable blocked
// operation. It is the agent families' cancellation-ignoring storage adapter:
// the blocked call waits for release and ignores every context.
type bpnControlledFS struct {
	mu      sync.Mutex
	op      nodestatetest.Op
	block   chan struct{}
	once    sync.Once
	entered chan struct{}
}

func newBpnControlledFS() *bpnControlledFS {
	return &bpnControlledFS{entered: make(chan struct{})}
}

// blockOn makes every later occurrence of op block until release.
func (b *bpnControlledFS) blockOn(op nodestatetest.Op) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.block == nil {
		b.block = make(chan struct{})
	}
	b.op = op
}

// release unblocks the operation and disarms further blocking.
func (b *bpnControlledFS) release() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.block != nil {
		close(b.block)
		b.block = nil
	}
}

func (b *bpnControlledFS) maybeBlock(op nodestatetest.Op) {
	b.mu.Lock()
	blocked := op == b.op && b.block != nil
	block := b.block
	b.mu.Unlock()
	if blocked {
		b.once.Do(func() { close(b.entered) })
		<-block
	}
}

// waitBlocked returns when the blocked operation engaged.
func (b *bpnControlledFS) waitBlocked(t *testing.T) {
	t.Helper()
	select {
	case <-b.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the blocked journal operation never engaged")
	}
}

func (b *bpnControlledFS) Lstat(name string) (os.FileInfo, error) {
	b.maybeBlock(nodestatetest.OpLstat)
	return nodestate.OSFileSystem().Lstat(name)
}

func (b *bpnControlledFS) Stat(name string) (os.FileInfo, error) {
	b.maybeBlock(nodestatetest.OpStat)
	return nodestate.OSFileSystem().Stat(name)
}

func (b *bpnControlledFS) MkdirAll(name string, perm os.FileMode) error {
	b.maybeBlock(nodestatetest.OpMkdirAll)
	return nodestate.OSFileSystem().MkdirAll(name, perm)
}

func (b *bpnControlledFS) Chmod(name string, perm os.FileMode) error {
	b.maybeBlock(nodestatetest.OpChmod)
	return nodestate.OSFileSystem().Chmod(name, perm)
}

func (b *bpnControlledFS) Open(name string, opts nodestate.OpenOptions) (nodestate.File, error) {
	b.maybeBlock(nodestatetest.OpOpen)
	return nodestate.OSFileSystem().Open(name, opts)
}

func (b *bpnControlledFS) CreateTemp(dir, prefix string, perm os.FileMode) (nodestate.File, error) {
	b.maybeBlock(nodestatetest.OpCreateTemp)
	return nodestate.OSFileSystem().CreateTemp(dir, prefix, perm)
}

func (b *bpnControlledFS) Rename(oldpath, newpath string) error {
	b.maybeBlock(nodestatetest.OpRename)
	return nodestate.OSFileSystem().Rename(oldpath, newpath)
}

func (b *bpnControlledFS) Remove(name string) error {
	b.maybeBlock(nodestatetest.OpRemove)
	return nodestate.OSFileSystem().Remove(name)
}

func (b *bpnControlledFS) ReadDir(name string) ([]os.DirEntry, error) {
	b.maybeBlock(nodestatetest.OpReadDir)
	return nodestate.OSFileSystem().ReadDir(name)
}

func (b *bpnControlledFS) SyncDir(name string) error {
	b.maybeBlock(nodestatetest.OpSyncDir)
	return nodestate.OSFileSystem().SyncDir(name)
}

// bpnJournalBlocker holds one blocked journal operation until release.
type bpnJournalBlocker struct {
	env *bpnRequestedEnv
}

// release unblocks the held operation and waits for admission to go idle.
func (b *bpnJournalBlocker) release() {
	b.env.fs.release()
	b.env.journal.WaitForAdmittedWork()
}

// blockBpnJournalAdmission occupies the journal's admission with one blocked
// journal operation. The operation must actually perform the blocked
// filesystem step: a journal write reaches the atomic replacement's
// temporary file, and a journal load over a seeded document opens it.
func blockBpnJournalAdmission(env *bpnRequestedEnv, op nodestatetest.Op) *bpnJournalBlocker {
	env.fs.blockOn(op)
	switch op {
	case nodestatetest.OpCreateTemp:
		go func() { _ = env.journal.RecordIO(context.Background(), bpnIOEntry()) }()
	case nodestatetest.OpOpen:
		go func() { _, _ = env.journal.ReadArmingState(context.Background()) }()
	default:
		env.t.Fatalf("no blocking operation is wired for %s", op)
	}
	env.fs.waitBlocked(env.t)
	return &bpnJournalBlocker{env: env}
}

// blockBpnJournalSave blocks the atomic replacement of a save.
func blockBpnJournalSave(env *bpnRequestedEnv) *bpnJournalBlocker {
	return blockBpnJournalAdmission(env, nodestatetest.OpCreateTemp)
}

// blockBpnJournalRead blocks a document load. The journal must already hold
// a document: an absent journal's load never opens the file.
func blockBpnJournalRead(env *bpnRequestedEnv) *bpnJournalBlocker {
	return blockBpnJournalAdmission(env, nodestatetest.OpOpen)
}

// journalDir returns the journal's state directory.
func journalDir(env *bpnRequestedEnv) string {
	return env.journal.Path()[:len(env.journal.Path())-len("/sbr.json")]
}

// openBpnJournalRecord reads the strict retained record from a reopened
// journal: a process-owned fresh view of the same history.
func openBpnJournalRecord(env *bpnRequestedEnv, crUID string) (*bootunit.ArmingState, error) {
	fresh, err := bootunit.NewJournal(journalDir(env))
	if err != nil {
		return nil, err
	}
	return fresh.ReadRequestedHistory(context.Background(), crUID, bpnRequestedNodeUID, bpnRequestedConfigUID)
}

// corruptBpnRequestedEntry replaces one retained requested payload in the
// journal file with hostile bytes, bypassing the save contract so the reader
// and the executor meet a present-but-unreadable record. The journal file is
// plain JSON; the value of an Agent.Extra entry is the JSON-encoded string of
// the payload, so the substitution is exact.
func corruptBpnRequestedEntry(t *testing.T, env *bpnRequestedEnv, chosen bootunit.ArmingState, hostile string) {
	t.Helper()
	raw, err := os.ReadFile(env.journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(chosen.String())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, encoded) {
		t.Fatalf("the journal does not hold the expected payload entry")
	}
	replacement, err := json.Marshal(hostile)
	if err != nil {
		t.Fatal(err)
	}
	// The same payload occupies the retained entry and the active marker;
	// every occurrence becomes hostile bytes so the requested reader meets
	// an unreadable record.
	patched := bytes.ReplaceAll(raw, encoded, replacement)
	if err := os.WriteFile(env.journal.Path(), patched, 0600); err != nil {
		t.Fatal(err)
	}
}

// bpnFSRegistryT remembers which controllable filesystem backs a journal, so
// a replacement-process environment can keep blocking storage on demand.
type bpnFSRegistryT struct {
	mu sync.Mutex
	m  map[*bootunit.Journal]*bpnControlledFS
}

func (r *bpnFSRegistryT) lookup(journal *bootunit.Journal) *bpnControlledFS {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[journal]
}

func (r *bpnFSRegistryT) register(journal *bootunit.Journal, fs *bpnControlledFS) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m[journal] = fs
}

// bpnFSRegistry is the process-wide journal-to-filesystem record.
var bpnFSRegistry = &bpnFSRegistryT{m: make(map[*bootunit.Journal]*bpnControlledFS)}

// bpnRequestedEnv is one agent-side composed environment: the host-owned
// requested executor over the agent's journal, shared ledger, accounting
// owner, and save hooks, plus simulated host callbacks.
type bpnRequestedEnv struct {
	t          *testing.T
	executor   *blockpernode.RequestedExecutor
	journal    *bootunit.Journal
	fs         *bpnControlledFS
	ledger     *budget.Ledger
	accounting *blockPerNodeAccounting
	host       *bpnRequestedHost
	hooks      *bootunit.RequestedSaveHooks
	bootMu     sync.Mutex
	boot       string
	// resetDisabled selects the --reboot-method=none wiring for the
	// environment's executor: false in every default environment, true in
	// the dedicated reset-disabled specs.
	resetDisabled bool
}

// bpnRequestedHost records the host owner's observable actions.
type bpnRequestedHost struct {
	mu        sync.Mutex
	stopFeed  int
	reboots   []string
	resumed   []*bootunit.ArmingState
	committed atomic.Bool
}

func (h *bpnRequestedHost) feedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stopFeed
}

func (h *bpnRequestedHost) rebootCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.reboots)
}

// newBpnRequestedEnvAt wires the environment over one state directory, with
// the controllable filesystem and an optional document size limit.
func newBpnRequestedEnvAt(t *testing.T, dir string, maxDocumentBytes int) *bpnRequestedEnv {
	t.Helper()
	env := &bpnRequestedEnv{t: t, host: &bpnRequestedHost{}, boot: bpnRequestedBoot}
	t.Cleanup(env.ownerTeardown)
	fs := newBpnControlledFS()
	env.fs = fs
	var journal *bootunit.Journal
	var err error
	if maxDocumentBytes > 0 {
		journal, err = bootunit.NewJournalWithFS(dir, fs, nodestate.WithMaxDocumentBytes(maxDocumentBytes))
	} else {
		journal, err = bootunit.NewJournalWithFS(dir, fs)
	}
	if err != nil {
		t.Fatal(err)
	}
	env.wireWithJournal(journal)
	return env
}

// newBpnRequestedEnv builds the environment over a fresh private state
// directory. Without a journal the requested path runs with unknown history.
func newBpnRequestedEnv(t *testing.T, withJournal bool) *bpnRequestedEnv {
	t.Helper()
	if !withJournal {
		env := &bpnRequestedEnv{t: t, host: &bpnRequestedHost{}, boot: bpnRequestedBoot}
		t.Cleanup(env.accountingQuiesce)
		env.wireMemoryOnly()
		return env
	}
	return newBpnRequestedEnvAt(t, nodestatetest.TempStateDir(t), 0)
}

// newBpnRequestedEnvFrom simulates a replacement process over one retained
// journal: a fresh executor, a fresh shared ledger recovered from the
// journal, the same hooks, and the same controllable storage. boot is the
// machine's current simulated kernel boot ID: a process replacement keeps it
// and only the explicit host-reboot simulation changes it.
func newBpnRequestedEnvFrom(t *testing.T, journal *bootunit.Journal, boot string) *bpnRequestedEnv {
	t.Helper()
	env := &bpnRequestedEnv{t: t, host: &bpnRequestedHost{}, boot: boot}
	// The replacement process's own accounting owner gets the same
	// cleanup drain as a first-process environment: a requested
	// execution charges and kicks the persist worker, and an
	// undrained write can still hold the temporary state directory
	// when the harness removes it.
	t.Cleanup(env.accountingQuiesce)
	if journal == nil {
		env.wireMemoryOnly()
		return env
	}
	recovered := readBpnBudgetWithBusyRetry(t, journal)
	env.fs = bpnFSRegistry.lookup(journal)
	env.wireWithJournalAndRecovered(journal, recovered)
	return env
}

// replacement models one process boundary deterministically: the previous
// process must DIE before a replacement exists, and process death joins
// that process's async accounting worker. Draining the source environment's
// persist worker here is that join: without it, the source worker can still
// hold journal admission when the replacement reads requested history, the
// strict read then reports unknown history, and an empty CR record proceeds
// to a legitimate NEW choice where the caller expects a proven same-boot
// continuation. Production never runs this race - the host lock admits one
// owner at a time and blockPerNodeOwnerExit waits out admitted work - so
// the wait belongs here, at the simulated boundary, not in a retry.
func (e *bpnRequestedEnv) replacement(t *testing.T) *bpnRequestedEnv {
	t.Helper()
	e.accountingQuiesce()
	return newBpnRequestedEnvFrom(t, e.journal, e.currentBoot())
}

// readBpnBudgetWithBusyRetry reads the shared accounting for a replacement
// process. The previous process's accounting mirror may still hold journal
// admission briefly; a busy refusal is retried within a bounded wait instead
// of degrading the new process to unknown history.
func readBpnBudgetWithBusyRetry(t *testing.T, journal *bootunit.Journal) *budget.State {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		state, err := journal.ReadBudgetState(context.Background())
		if err == nil {
			return state
		}
		if !errors.Is(err, bootunit.ErrJournalBusy) || time.Now().After(deadline) {
			t.Logf("the replacement process starts with unknown history: %v", err)
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// wireWithJournal wires a journal-backed environment with unknown history.
func (e *bpnRequestedEnv) wireWithJournal(journal *bootunit.Journal) {
	e.wireWithJournalAndRecovered(journal, nil)
}

// accountingQuiesce drains the accounting owner's in-flight write so the
// test's temporary state directory reaches no cleanup race. It is a bounded
// wait on observable accounting state, not on private journal flags.
func (e *bpnRequestedEnv) accountingQuiesce() {
	if e.accounting == nil {
		return
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		e.accounting.mu.Lock()
		idle := !e.accounting.inflight && e.accounting.gen == e.accounting.persisted
		e.accounting.mu.Unlock()
		if idle {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ownerTeardown is the JOURNAL-OWNING environment's final teardown: the
// accounting drains first, then the journal seals and drains. Sealing
// refuses new admitted work and the drain waits for the admitted
// operation's detached goroutine to actually return - an in-flight write
// racing the temp directory's RemoveAll is exactly the "directory not
// empty" CI failure class this exists to close. ONLY the owner runs
// this: replacement environments share the owner's journal, and
// replacement() also calls accountingQuiesce MID-TEST as the
// process-death join - sealing on either path would hand a sealed
// journal to the next user (the CI failure this function's split from
// accountingQuiesce fixes). The owner's cleanup runs at the test
// function's end, after every subtest and replacement is done.
func (e *bpnRequestedEnv) ownerTeardown() {
	e.accountingQuiesce()
	if e.journal != nil {
		e.journal.SealAdmission()
		e.journal.WaitForAdmittedWork()
	}
}

// wireWithJournalAndRecovered wires a journal-backed environment over a
// recovered accounting snapshot.
func (e *bpnRequestedEnv) wireWithJournalAndRecovered(journal *bootunit.Journal, recovered *budget.State) {
	e.journal = journal
	bpnFSRegistry.register(journal, e.fs)
	ledger, accounting := newBlockPerNodeLedger(journal, recovered, bpnRequestedNodeUID, logr.Discard())
	e.ledger = ledger
	e.accounting = accounting
	executor := newBlockPerNodeRequestedExecutor(journal, ledger, accounting,
		nil, &e.host.committed, nil, nil, e.resetDisabled, logr.Discard())
	e.executor = executor
	e.installRecordingCallbacks()
	if history, ok := executor.History.(*blockPerNodeRequestedHistory); ok {
		hooks := history.hooks
		e.hooks = &hooks
	}
}

// wireMemoryOnly wires a journal-less environment: unknown history, no
// saves, but a fully available requested path.
func (e *bpnRequestedEnv) wireMemoryOnly() {
	ledger, accounting := newBlockPerNodeLedger(nil, nil, bpnRequestedNodeUID, logr.Discard())
	e.ledger = ledger
	e.accounting = accounting
	executor := newBlockPerNodeRequestedExecutor(nil, ledger, accounting,
		nil, &e.host.committed, nil, nil, e.resetDisabled, logr.Discard())
	e.executor = executor
	e.installRecordingCallbacks()
}

// installRecordingCallbacks replaces the factory's reboot-command and feed
// wiring with the recording host callbacks. The journal integration, the
// ledger, and the shutdown flag wiring stay exactly as the factory built
// them.
func (e *bpnRequestedEnv) installRecordingCallbacks() {
	e.executor.BootID = e.currentBoot
	e.executor.Reboot = func(reason string) {
		e.host.mu.Lock()
		e.host.reboots = append(e.host.reboots, reason)
		e.host.mu.Unlock()
	}
	e.executor.StopFeeding = func() {
		e.host.mu.Lock()
		e.host.stopFeed++
		e.host.mu.Unlock()
	}
	e.executor.Log = logr.Discard()
	if e.executor.OnResumed != nil {
		inner := e.executor.OnResumed
		e.executor.OnResumed = func(arming *bootunit.ArmingState) {
			e.host.mu.Lock()
			e.host.resumed = append(e.host.resumed, arming)
			e.host.mu.Unlock()
			inner(arming)
		}
	} else {
		e.executor.OnResumed = func(arming *bootunit.ArmingState) {
			e.host.mu.Lock()
			e.host.resumed = append(e.host.resumed, arming)
			e.host.mu.Unlock()
		}
	}
}

// currentBoot returns the simulated kernel boot ID. Only the explicit
// reboot simulation ever changes it.
func (e *bpnRequestedEnv) currentBoot() string {
	e.bootMu.Lock()
	defer e.bootMu.Unlock()
	return e.boot
}

// simulateHostReboot changes the simulated kernel boot ID explicitly.
func (e *bpnRequestedEnv) simulateHostReboot() {
	e.bootMu.Lock()
	defer e.bootMu.Unlock()
	e.boot = bpnRequestedBootTwo
}

// execute drives one composed execution with the fixtures.
func (e *bpnRequestedEnv) execute(fixtures *bpnRequestedFixtures) (blockpernode.RequestedOutcome, error) {
	return e.executor.Execute(context.Background(), fixtures.callbacks())
}

// bpnIOEntry is one diagnostic I/O observation for retained-lifetime tests.
func bpnIOEntry() nodestate.IOEntry {
	return nodestate.IOEntry{Op: "write", Target: "probe"}
}

// bpnConditionEntry is one diagnostic condition observation.
func bpnConditionEntry() nodestate.ConditionEntry {
	return nodestate.ConditionEntry{
		Type: bootunit.StorageUnhealthyConditionType, Status: "False", Reason: "StorageRecovered",
	}
}

// The factory carries the reset-disabled deployment selection
// (--reboot-method=none) into the executor, mirroring the autonomous
// manager's DetectOnly wiring: the requested path must honor the same
// operator setting.
func TestRequestedExecutorFactoryCarriesResetDisabled(t *testing.T) {
	ledger, accounting := newBlockPerNodeLedger(nil, nil, bpnRequestedNodeUID, logr.Discard())
	committed := &atomic.Bool{}
	disabled := newBlockPerNodeRequestedExecutor(nil, ledger, accounting,
		nil, committed, nil, nil, true, logr.Discard())
	if !disabled.ResetDisabled {
		t.Fatal("a reset-disabled deployment built an enabled requested executor")
	}
	enabled := newBlockPerNodeRequestedExecutor(nil, ledger, accounting,
		nil, committed, nil, nil, false, logr.Discard())
	if enabled.ResetDisabled {
		t.Fatal("an enabled deployment built a reset-disabled requested executor")
	}
}
