package blockpernode

import (
	"sync"
	"time"
)

// InvocationCoordinator coordinates the host owner's routine exit with the
// chosen software invocations (plan Section 4, lines 306-310): a NEW choice
// marks its invocation pending before its journal save, the production
// invocation clears the mark when its adapter goroutine has STARTED, and
// the owner's exit blocks until no pending invocation remains. A stalled
// adapter is never awaited beyond its start.
//
// A resumed choice marks nothing: same-boot resume deliberately invokes
// zero software callbacks (plan Section 3), so the exit after a resume
// returns as soon as admitted journal work ends - it never waits for an
// invocation that the recovery rules forbid (F22). An invocation that will
// not run (no adapter wired) releases its mark: an unstarted mark must
// never strand the exit.
type InvocationCoordinator struct {
	mu      sync.Mutex
	pending int
	sealed  bool
	// preserved is the transition-proof shutdown indication (F35, review
	// round 4): it is set atomically with the claim of any choice whose
	// existence preserves the boot's shutdown - a pending software
	// invocation or an already-claimed zero-software resume - and it is
	// NEVER cleared. Unlike the committed flag plus the pending count,
	// this latch cannot disappear across the pending-to-committed
	// transition, so the watchdog-close decision reads one indication
	// that stays true from the moment the choice exists.
	preserved bool
	// recoveryInFlight counts recoveries that hold STRICT same-boot
	// proof and have not yet resolved their retention (F41, review
	// round 6): a proof-holding recovery pins the watchdog-close
	// decision from the proof until its retention outcome. The count
	// releases when retention completes - the monotonic latch then
	// governs - or when another decision governs the request. A
	// recovery whose retention a sealed shutdown refused keeps its pin:
	// the proven choice's watchdog stays armed by decision, and the
	// device completes the chosen reboot after process death.
	recoveryInFlight int
	// callers counts recovery-execution callers that entered and have
	// not yet resolved (F42, review round 7): registration precedes the
	// strict history read, so a recovery's proof can never arrive
	// unrepresented. The close side resolves these bounded callers before
	// an ordinary close - the callers' own windows are bounded at the
	// caller level (two-second reads and writes), never by their
	// detached underlying journal operations.
	callers int
	// autonomousStandby holds the watchdog-close decision for a request
	// whose retention an autonomous ownership refusal rejected while the
	// autonomous decision's committed flag was not yet visible (F43,
	// review round 7). The pin converts to the standby because the
	// ownership bit alone is not shutdown protection. The autonomous
	// path settles the standby when its committed flag publishes or its
	// attempt definitively fails.
	autonomousStandby bool
	ready             *sync.Cond
}

// NewInvocationCoordinator creates the coordinator. The host owner
// constructs it with its exit wiring, independently of journal
// availability (F22).
func NewInvocationCoordinator() *InvocationCoordinator {
	c := &InvocationCoordinator{}
	c.ready = sync.NewCond(&c.mu)
	return c
}

// RegisterPending records one new choice whose invocation has not started
// yet. The executor registers the mark ATOMICALLY with choice retention,
// under the executor's own state lock, so no shutdown window exists between
// a visible retained choice and its mark (F31). Sealed registration - the
// owner's shutdown already began - refuses the mark: the caller receives
// the refusal and retains no choice and invokes no software.
func (c *InvocationCoordinator) RegisterPending() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sealed {
		return false
	}
	c.pending++
	c.preserved = true
	return true
}

// MarkPreservedIfOpen retains the shutdown-preservation latch for a
// claimed choice that registers no software mark - the same-boot resume -
// and reports whether it could (F40, review round 5). The method ACQUIRES
// the coordinator mutex: callers may hold the shared transitions mutex
// under the declared order, but never this mutex itself. A SEALED
// registration refuses before touching any state: a resume that was not
// retained when the owner's shutdown sealed can never publish
// preservation afterwards, because a late latch could not restore a
// watchdog the shutdown decision already closed. On success the latch is
// true from the moment the resumed choice exists - before its commit
// callback runs - and never clears.
func (c *InvocationCoordinator) MarkPreservedIfOpen() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sealed {
		return false
	}
	c.preserved = true
	return true
}

// MarkRecoveryCaller registers one running recovery caller BEFORE its
// strict history read (F42, review round 7): the caller's proof, whenever
// it arrives or whatever pause precedes it, is always represented from
// the first instruction of the recovery to its resolution.
//
// Admission closes ATOMICALLY with the shutdown seal (F44, review round
// 8): both run under the coordinator mutex, so a reconciliation dispatched
// before shutdown either registers before the seal - and remains
// represented through its bounded resolution - or observes the refused
// admission and acquires no proof, publishes no pin, and holds nothing.
// The return reports whether admission succeeded.
func (c *InvocationCoordinator) MarkRecoveryCaller() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sealed {
		return false
	}
	c.callers++
	return true
}

// ClearRecoveryCaller resolves one registered caller. Every terminal
// outcome of the recovery path clears, so a resolved caller never pins
// the close path.
func (c *InvocationCoordinator) ClearRecoveryCaller() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.callers > 0 {
		c.callers--
	}
	c.mu.Unlock()
}

// ResolveRecoveryCallers waits, bounded, for the registered callers to
// resolve before an ordinary close (F42, review round 7). The wait never
// blocks on the coordinator mutex - it polls - so claim transactions and
// registration keep progressing. The bound reflects the callers' own
// worst-case caller-level windows (two-second reads and bounded original-
// ID recording), never their detached underlying journal operations. The
// return reports whether the drain completed.
func (c *InvocationCoordinator) ResolveRecoveryCallers(limit time.Duration) bool {
	if c == nil {
		return true
	}
	deadline := time.Now().Add(limit)
	for {
		c.mu.Lock()
		remaining := c.callers
		c.mu.Unlock()
		if remaining == 0 {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// RecoveryCallersRunning reports whether a recovery caller registered and
// has not resolved. The watchdog-close decision reads it as a protective
// term: a still-running caller may hold proof the decision cannot see.
func (c *InvocationCoordinator) RecoveryCallersRunning() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.callers > 0
}

// ShutdownProtection reports, in ONE coordinator snapshot, whether any
// recovery-side indication keeps the device armed (F45, review round 8):
// the preserved latch, the autonomous standby, a recovery-in-flight pin,
// or a still-registered caller. Reading the related indications together
// closes the transfer gap of separate samples: a caller that converts to
// its pin between two reads was visible to both reads' caller term and
// its pin term, and the OR under one mutex can never observe the related
// states as simultaneously absent while protection was continuously
// present. The host committed flag stays a separate monotonic read: it
// never clears, so a later read can only see more protection, never less.
func (c *InvocationCoordinator) ShutdownProtection() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.preserved || c.autonomousStandby ||
		c.recoveryInFlight > 0 || c.callers > 0
}

// ShutdownProtectionDecided reports the DECIDED protection alone: the
// preserved latch, the autonomous standby, and the recovery-in-flight pins,
// WITHOUT the still-registered callers term. The exit path reads it after
// the seal and the bounded caller drain close the device: after the seal no
// caller can retain a choice or publish a latch, so an unresolved caller at
// drain expiry carries no decision and must not keep an armed, unfed device
// (design 5.4: a planned stop with no reboot decision disarms). Everything
// that proves a decision - a claimed choice's latch, a standby, a strict
// proof pin - still counts.
func (c *InvocationCoordinator) ShutdownProtectionDecided() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.preserved || c.autonomousStandby || c.recoveryInFlight > 0
}

// ConvertPinToStandby performs the F43 transfer in ONE coordinator
// critical section: the recovery-in-flight pin releases and the
// autonomous standby installs without an intermediate instant in which a
// snapshot could read both as absent (F45).
func (c *InvocationCoordinator) ConvertPinToStandby() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.recoveryInFlight > 0 {
		c.recoveryInFlight--
	}
	c.autonomousStandby = true
	c.mu.Unlock()
}

// MarkAutonomousStandby retains the watchdog-close decision for one
// request whose retention an autonomous ownership refusal rejected before
// the autonomous decision's committed flag was visible (F43, review
// round 7). The recovery pin converts to the standby; the autonomous
// path settles it when protection publishes or the attempt fails.
func (c *InvocationCoordinator) MarkAutonomousStandby() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.autonomousStandby = true
	c.mu.Unlock()
}

// ClearAutonomousStandby settles the standby: the governing autonomous
// decision's committed flag is now visible to the shutdown reader, or its
// attempt definitively failed without publishing protection. Either way
// the close path is not left pinned by a request that no longer needs it.
func (c *InvocationCoordinator) ClearAutonomousStandby() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.autonomousStandby = false
	c.mu.Unlock()
}

// AutonomousStandby reports whether an autonomous-refused request keeps
// the watchdog-close decision armed.
func (c *InvocationCoordinator) AutonomousStandby() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.autonomousStandby
}

// MarkRecoveryInFlight pins the watchdog-close decision for one recovery
// that holds STRICT same-boot proof (F41, review round 6). The recovery
// calls it BEFORE any pre-retention work, so the ordinary close of a
// choiceless process cannot fire while a proven continuation is between
// its proof and its retention - even when a cancellation-ignoring journal
// operation parks that pre-retention work and delays the process exit
// indefinitely under the retained host lock.
func (c *InvocationCoordinator) MarkRecoveryInFlight() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.recoveryInFlight++
	c.mu.Unlock()
}

// ClearRecoveryInFlight releases one recovery's pin. The recovery calls it
// when its retention completed - the monotonic latch takes over - or when
// another decision governs the request, so a genuinely resolved recovery
// never pins the ordinary close path. A recovery whose retention a sealed
// shutdown refused does NOT clear its pin.
func (c *InvocationCoordinator) ClearRecoveryInFlight() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.recoveryInFlight > 0 {
		c.recoveryInFlight--
	}
	c.mu.Unlock()
}

// RecoveryInFlight reports whether some recovery holds strict same-boot
// proof without a resolved retention. The watchdog-close decision reads it
// next to the preserved latch.
func (c *InvocationCoordinator) RecoveryInFlight() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.recoveryInFlight > 0
}

// ShutdownPreserved reports whether a retained choice - a registered
// software invocation or a claimed resume - promised this boot's shutdown
// preservation. The indication is monotonic: once a choice exists it stays
// true through the pending-to-committed transition and through the
// invocation's start (F35).
func (c *InvocationCoordinator) ShutdownPreserved() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.preserved
}

// Seal closes choice registration for shutdown. After the seal no new
// invocation mark can register, so a decision or wait that reads the
// coordinator afterwards cannot miss a claim that is still in flight: every
// registered mark is already counted. The seal is idempotent and runs
// BEFORE the watchdog-close decision and the owner-exit wait (F31).
func (c *InvocationCoordinator) Seal() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.sealed = true
	c.mu.Unlock()
}

// Sealed reports whether choice registration is closed for shutdown. The
// commit's retention consults it to distinguish a refused latch caused by
// the seal from every other refusal: only the sealed refusal aborts the
// commit without a retained-choice conflict.
func (c *InvocationCoordinator) Sealed() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sealed
}

// HasPending reports whether a registered invocation has not started yet.
// The watchdog-close decision reads it after sealing: a choice registered
// but not yet committed keeps the watchdog armed.
func (c *InvocationCoordinator) HasPending() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pending > 0
}

// Started clears one pending mark: the invocation entered its goroutine and
// now runs independently of the exit. The goroutine signals this before it
// calls the adapter, so the exit can pass a stalled command while being
// sure the chosen invocation actually began.
func (c *InvocationCoordinator) Started() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.pending > 0 {
		c.pending--
	}
	c.ready.Broadcast()
	c.mu.Unlock()
}

// Abandoned clears one pending mark when its invocation will never start.
// The exit must not wait for a mark whose execution path ended without an
// adapter call.
func (c *InvocationCoordinator) Abandoned() {
	c.Started()
}

// Wait blocks until no pending invocation remains. Resumed choices never
// mark, so an exit after a same-boot resume returns immediately.
func (c *InvocationCoordinator) Wait() {
	if c == nil {
		return
	}
	c.mu.Lock()
	for c.pending > 0 {
		c.ready.Wait()
	}
	c.mu.Unlock()
}
