package blockpernode

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// armingReadAttempts bounds the Load-time retries of the arming-state read.
const armingReadAttempts = 3

// armingWriteTimeout bounds a Commit's arming-state write. Design §5.7 line
// 609: the agent waits at most two seconds for the journal operation and
// continues to reboot if the write fails.
const armingWriteTimeout = 2 * time.Second

// RebootJournal is the node-local state the reboot manager needs. The
// production implementation is *bootunit.Journal.
type RebootJournal interface {
	ReadBudgetState(context.Context) (*budget.State, error)
	WriteBudgetState(context.Context, func(*budget.State) (*budget.State, error)) error
	ReadArmingState(context.Context) (*bootunit.ArmingState, error)
	WriteArmingState(context.Context, *bootunit.ArmingState) error
}

// RebootDecision is the result of evaluating the local safety gates.
type RebootDecision string

const (
	DecisionFeed   RebootDecision = "Feed"
	DecisionReport RebootDecision = "Report"
	DecisionReset  RebootDecision = "Reset"
	DecisionNoop   RebootDecision = "Noop"
)

// RebootManager commits, charges and recovers the one autonomous reset
// allowed in a storage outage. It never disarms a watchdog: on commitment it
// stops feeding so an armed watchdog completes the reboot, and a software
// reboot is attempted as the fallback.
type RebootManager struct {
	Journal     RebootJournal
	NodeUID     string
	ConfigUID   string
	BootID      func() string
	Now         func() time.Time
	DetectOnly  bool
	Log         logr.Logger
	NewIncident func() (string, error)
	NewEpoch    func() (string, error)
	CreateFlag  func() error
	StopFeeding func()
	Reboot      func(reason string)
	OnCommitted func()
	// OnResumed runs when Load finds an armed decision recorded in the boot
	// that is still running: the reboot never happened, the decision is kept
	// and feeding stays withheld. It receives the recorded arming state so
	// the caller can report the incident ID and source.
	OnResumed func(*bootunit.ArmingState)
	// Preservation is the host owner's shutdown coordinator. The
	// autonomous commit settles the requested standby through it the
	// moment its committed flag publishes (F43, review round 7), so an
	// autonomous-refused request never pins the close path beyond the
	// governing decision's own protection.
	Preservation *InvocationCoordinator

	// Ledger, when non-nil, is the host owner's shared memory-only ledger.
	// Load adopts it instead of constructing a private one, so the
	// autonomous and requested paths account against one history. The host
	// owner owns its persistence.
	Ledger *budget.Ledger
	// LedgerChange, when set, wraps one ledger mutation. The host owner
	// uses it to detect the existing accounting transitions - charge,
	// recovery-clear, and foreign-epoch drop - and to submit the
	// accounting mirror, including retries after failed writes. It never
	// runs journal I/O synchronously inside the mutation.
	LedgerChange func(op func())

	// transitions, when shared with the requested executor, serializes
	// choice transitions between both decision paths under one short
	// lock. See ShareChoiceState.
	transitions *ChoiceState

	ledger    *budget.Ledger
	committed atomic.Bool
}

// ChoiceState is the host's shared choice-transition state: it serializes
// choice transitions between the autonomous manager and the requested
// executor under one short lock. API calls, journal operations, reports,
// and software execution never run under it.
//
// The state distinguishes PREPARATION from a RETAINED DECISION (F19): an
// autonomous Commit prepares under a preparation slot, releases it on every
// pre-choice error, and retains the decision under the lock only after its
// external preparation work. Requested choices claim by their EXACT attempt
// identity (F20): a later distinct request never inherits a limit, while an
// autonomous decision still holds the boot's single shutdown action.
type ChoiceState struct {
	mu         sync.Mutex
	requested  map[string]string // retained requested choices: incident ID -> boot ID
	autonomous bool
	preparing  bool
}

// NewChoiceState creates the shared choice-transition state. The host owner
// constructs it BEFORE either recovery path runs, so recovered choices
// install into the same state that both decision paths later share (F21):
// nothing resets an established claim afterwards.
func NewChoiceState() *ChoiceState {
	return &ChoiceState{requested: make(map[string]string)}
}

// UseChoiceState attaches the shared transition state to the autonomous
// manager.
func (m *RebootManager) UseChoiceState(state *ChoiceState) {
	m.transitions = state
}

// UseChoiceState attaches the shared transition state to the requested
// executor.
func (e *RequestedExecutor) UseChoiceState(state *ChoiceState) {
	e.transitions = state
}

// ShareChoiceState connects both paths to one NEW shared state. Recovery
// paths that retain choices BEFORE this call must use NewChoiceState plus
// each path's UseChoiceState instead, or their claims are lost.
func ShareChoiceState(manager *RebootManager, executor *RequestedExecutor) {
	shared := NewChoiceState()
	if manager != nil {
		manager.UseChoiceState(shared)
	}
	if executor != nil {
		executor.UseChoiceState(shared)
	}
}

// claimRequestedTx performs the shared-state part of one failure-atomic
// claim (F36, review round 4). Under the transitions mutex it checks every
// refusal - an established attempt of this identity, the autonomous
// decision - and secures invocation registration admission BEFORE any
// ownership is published. The nesting follows the declared order,
// transitions.mu then coordinator.mu, and no path acquires them in
// reverse. A refused claim leaves NEITHER the shared map nor the
// coordinator changed: registration refuses without counting, and the
// shared insertion runs only after registration succeeded, with no
// fallible step between the two. On success the shutdown-preservation
// latch (F35) and the pending mark are retained in the same nested
// critical section that publishes the shared claim, so a refused,
// half-published, or stray-shared ownership cannot exist.
func (c *ChoiceState) claimRequestedTx(
	incident, bootID string, startsSoftware bool, inv *InvocationCoordinator,
) string {
	if c == nil {
		// No shared state: the coordinator rules registration alone.
		// Both claim kinds consult the seal through the coordinator's
		// own locked methods (F40, review round 5).
		if startsSoftware {
			if inv != nil && !inv.RegisterPending() {
				return refusalSealed
			}
			return refusalNone
		}
		if inv != nil && !inv.MarkPreservedIfOpen() {
			return refusalSealed
		}
		return refusalNone
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.autonomous {
		return refusalAutonomous
	}
	if c.requested != nil {
		if _, ok := c.requested[incident]; ok {
			return refusalSameAttempt
		}
	}
	// Registration admission runs through the coordinator's OWN locked
	// methods WHILE the transitions mutex is held (F39, review round 5):
	// the acquisition nests transitions.mu then coordinator.mu in the
	// declared order, so registration and the owner exit's sealing are
	// serialized on one mutex. The reading of sealed, the pending count,
	// and the preservation latch publish under coordinator.mu, exactly
	// like the exit's Seal and decision readers. A resume claim consults
	// the seal as well (F40): a not-yet-retained resume can never
	// publish preservation after the shutdown decision closed the
	// device, and its zero-software nature makes a late latch
	// useless - so the claim refuses and nothing is published.
	if startsSoftware {
		if inv != nil && !inv.RegisterPending() {
			return refusalSealed
		}
	} else if inv != nil {
		if !inv.MarkPreservedIfOpen() {
			return refusalSealed
		}
	}
	if c.requested == nil {
		c.requested = make(map[string]string)
	}
	c.requested[incident] = bootID
	return refusalNone
}

// beginAutonomousPreparation acquires the preparation slot for an
// autonomous Commit. It reports false when any retained decision exists or
// the slot is already held; preparation alone never blocks a requested
// choice - the F13 race aborts the commit instead, and the requested claim
// must be possible throughout the preparation window.
func (c *ChoiceState) beginAutonomousPreparation() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.autonomous || c.preparing || len(c.requested) > 0 {
		return false
	}
	c.preparing = true
	return true
}

// releaseAutonomousPreparation releases the preparation slot without
// retaining any decision. Every pre-choice error path calls it (F19): a
// failed preparation leaves the process eligible for another evaluation on
// either path.
func (c *ChoiceState) releaseAutonomousPreparation() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.preparing = false
	c.mu.Unlock()
}

// retainAutonomous converts preparation into the retained autonomous
// decision. Under the lock it rechecks the requested claims that may have
// appeared during the external preparation work (F13): a requested choice
// retains the boot's decision, and this commit aborts. The slot is cleared
// on both outcomes.
func (c *ChoiceState) retainAutonomous() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.preparing = false
	if len(c.requested) > 0 || c.autonomous {
		return false
	}
	c.autonomous = true
	return true
}

// retainAutonomousPreserved is retainAutonomous with the shutdown
// preservation latched in the SAME nested critical section (transitions.mu
// then coordinator.mu, the declared order): there is no instant where the
// decision is retained but the coordinator's seal has not yet raced, and no
// instant where the latch is refused while the retention stands. When the
// coordinator refuses the latch - the owner's shutdown sealed registration
// between the commit's preparation and this critical section - the
// retention is ROLLED BACK, the preparation slot is released, and the
// caller must abort without charging or invoking a reboot: the shutdown is
// already past its choice registration, and a reset whose fallback the
// sealed close path cannot see must not begin.
func (c *ChoiceState) retainAutonomousPreserved(inv *InvocationCoordinator) bool {
	if c == nil {
		// No shared state: the coordinator's own locked method decides, and
		// its refusal is not a rollback signal for the standalone decision.
		return inv == nil || inv.MarkPreservedIfOpen()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.preparing = false
	if len(c.requested) > 0 || c.autonomous {
		return false
	}
	if inv != nil && !inv.MarkPreservedIfOpen() {
		// The seal won: the retention rolls back entirely, leaving the
		// process eligible for either path after the exit completes.
		return false
	}
	c.autonomous = true
	return true
}

// requestedHeld reports whether any requested choice retains the boot's
// decision.
func (c *ChoiceState) requestedHeld() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.requested) > 0
}

// autonomousHeld reports whether the autonomous path retains the boot's
// decision.
func (c *ChoiceState) autonomousHeld() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.autonomous
}

// runLedgerChange runs one ledger mutation through the host owner's
// transition wrapper when one is wired, and directly otherwise.
func (m *RebootManager) runLedgerChange(op func()) {
	if m.LedgerChange != nil {
		m.LedgerChange(op)
		return
	}
	op()
}

// Load reads the budget and any decision recorded in this boot. A decision
// recorded in the current boot is resumed: feeding stays stopped and the
// manager remains latched for the rest of the process lifetime.
func (m *RebootManager) Load(ctx context.Context) error {
	if m.Journal == nil {
		return fmt.Errorf("reboot manager has no journal")
	}
	// A manager that already resumed (or committed) is settled: the
	// deferred startup recovery re-runs Load after the admission slot
	// clears, and without this guard that re-run would stop feeds a second
	// time and re-report the resume. The startup Load and the deferred Load
	// both go through here; only the first decides.
	if m.committed.Load() {
		return nil
	}
	if m.Now == nil {
		m.Now = time.Now
	}
	if m.NewIncident == nil {
		m.NewIncident = bootunit.NewIncidentID
	}
	if m.NewEpoch == nil {
		m.NewEpoch = budget.NewLocalEpochID
	}
	if m.Ledger != nil {
		// The host owner supplies the shared memory-only ledger for both
		// decision paths; its persistence is the owner's, not the
		// manager's.
		m.ledger = m.Ledger
	} else {
		persist := func(state budget.State) error {
			// The persist is best-effort by design, so it is also BOUNDED: a
			// stalled storage write must never hold the decision loop up while
			// the watchdog keeps being fed. The in-memory charge stands either
			// way; the journal retries on its own schedule.
			persistCtx, cancel := context.WithTimeout(context.Background(), armingWriteTimeout)
			defer cancel()
			return m.Journal.WriteBudgetState(persistCtx, func(*budget.State) (*budget.State, error) {
				next := state
				return &next, nil
			})
		}
		recovered, err := m.Journal.ReadBudgetState(ctx)
		if err != nil {
			m.Log.Error(err, "Cannot read the reset-budget ledger; running with unknown history")
			recovered = nil
		}
		m.ledger = budget.NewLedger(recovered, persist)
	}
	if m.ledger == nil {
		return fmt.Errorf("reboot manager has no ledger")
	}
	dropped := false
	m.runLedgerChange(func() {
		dropped = m.ledger.DropForeignEpoch(m.NodeUID)
	})
	if dropped {
		m.Log.Info("Discarded a reset-budget epoch charged by a different Node object", "nodeUID", m.NodeUID)
	}

	arming, err := m.Journal.ReadArmingState(ctx)
	for attempt := 1; err != nil && attempt < armingReadAttempts; attempt++ {
		// A transient read failure must not turn an armed current-boot
		// decision into "no decision": the resume below stops feeding, so
		// the read is retried before Load gives up and reports.
		m.Log.Info("Cannot read the reboot decision from the journal; retrying", "attempt", attempt, "error", err.Error())
		arming, err = m.Journal.ReadArmingState(ctx)
	}
	if err != nil {
		// Design §5.7 line 637: a replacement process that cannot read the
		// journal continues checking the conditions for an autonomous reboot
		// with fresh observations; it never invents a resume from unreadable
		// bytes, and a lost history permits a reboot again after the fresh
		// checks (design §5.6 line 585). The uncommitted manager plus the
		// unknown-history ledger IS that continuation.
		m.Log.Error(err,
			"Cannot read the reboot decision from the journal; the startup state is unresolved",
			"continuation", "fresh observations")
		return nil
	}
	if arming == nil || arming.Phase != bootunit.PhaseArmed {
		return nil
	}
	if arming.Source == bootunit.SourceRequested {
		// A requested record must not be resumed through this loose
		// Node-only match (spec RR-10): its continuation needs the
		// strict retained-record identity - the CR UID, the Node UID,
		// and the configuration UID. The host owner's requested
		// executor performs that recovery.
		m.Log.Info("Recorded reboot decision is requested-source; the strict retained-record path owns its recovery",
			"incidentID", arming.IncidentID)
		return nil
	}
	if m.NodeUID != "" && arming.NodeUID != "" && arming.NodeUID != m.NodeUID {
		m.Log.Info("Recorded reboot decision belongs to a different Node object; not resuming it",
			"decisionNodeUID", arming.NodeUID, "currentNodeUID", m.NodeUID)
		return nil
	}
	current := m.bootID()
	if current == "" || arming.BeforeBootID != current {
		// Recorded in an earlier boot: the boot unit handles the evidence.
		return nil
	}
	// The gate was created when the decision was made and a pod restart does
	// not clear it, but the decision must not depend on that: re-create it
	// best-effort so a vanished flag cannot turn the resumed reset into an
	// unprotected boot. Design §5.6 line 627 and §5.4 line 547 keep the
	// decision itself: an agent completes any reboot it already chose for
	// this boot, so a re-create failure is reported, never a resume refusal
	// that would strand a charged attempt on a node that keeps feeding.
	// The resume latches the shutdown coordinator BEFORE the blocking
	// flag work: the deferred startup recovery re-runs this Load while an
	// exit may already be sealing, the flag re-creation is a filesystem
	// call that can block past the exit's bounded caller drain, and the
	// monotonic preserved latch must stand between the proven marker and
	// that call - not after it. A REFUSED latch means the exit's seal
	// won the race before this decision could claim protection: the close
	// decision has already passed this resume, and latching behind it
	// would stop feeds and set the committed flag for a decision whose
	// watchdog protection no longer exists. The journal keeps the
	// decision; the next boot's startup recovery owns it from here (the
	// same F40 late-retention stance as every sealed recovery claim).
	if m.Preservation != nil && !m.Preservation.MarkPreservedIfOpen() {
		m.Log.Error(nil, "The shutdown sealed before the resumed reboot decision could claim protection; leaving it to the next boot's recovery",
			"incidentID", arming.IncidentID)
		return nil
	}
	if m.CreateFlag != nil {
		if err := m.CreateFlag(); err != nil {
			m.Log.Error(err,
				"Cannot re-create the boot unit gate for the resumed reboot decision",
				"continuation", "the decision made for this boot", "incidentID", arming.IncidentID)
		}
	}
	m.commitLatch("resumed a reboot decision recorded in this boot", false)
	// A resumed autonomous decision is this boot's taken decision: retain
	// it in the shared transition state so the requested path sees a
	// decision already held. The map-based requested claim makes this
	// refusal exact-identity, and retention after recovery never resets
	// an established requested claim.
	if m.transitions != nil && !m.transitions.autonomousHeld() &&
		!m.transitions.requestedHeld() {
		m.transitions.retainAutonomous()
	}
	if m.OnResumed != nil {
		m.OnResumed(arming)
	}
	return nil
}

// Decide applies the reset decision table. API loss alone and storage loss
// alone never reset; the combined grace must have expired and the budget must
// permit one autonomous attempt.
func (m *RebootManager) Decide(storageUnhealthy, apiUnavailable, combinedOutage bool) RebootDecision {
	if m.committed.Load() {
		return DecisionNoop
	}
	if !storageUnhealthy || !apiUnavailable || !combinedOutage {
		return DecisionFeed
	}
	if m.DetectOnly {
		return DecisionReport
	}
	if m.ledger != nil && !m.ledger.PermitsAutonomous() {
		return DecisionReport
	}
	return DecisionReset
}

// ReportReason names why Decide refused a reset: the budget denied the
// attempt, or the configuration disabled it. The empty string means Decide
// did not report a refusal.
func (m *RebootManager) ReportReason() string {
	if !m.committed.Load() && m.DetectOnly {
		return budget.ReasonReportDetectOnly
	}
	if m.ledger != nil && !m.ledger.PermitsAutonomous() {
		return m.ledger.Exhausted()
	}
	return ""
}

func (m *RebootManager) HistoryUnknown() bool {
	return m.ledger == nil || m.ledger.HistoryUnknown()
}

// Commit opens the boot unit's gate, charges the autonomous attempt, records
// the decision and then stops feeding and asks for the reset.
//
// The order is load-bearing. The gate comes first: without it the pre-kubelet
// unit skips the next boot and the reset would return the Node unprotected,
// so a gate failure refuses the reset BEFORE the budget is charged - the
// refusal stays retryable through the decision loop and the outage keeps its
// one unused attempt. The arming write comes last and is best-effort by
// design (§5.6 decision table: "Try to write the autonomous reboot decision
// to the host journal. Reboot even if the write fails"; §5.7 line 609 bounds
// the journal operation at two seconds) - a failed write never blocks a
// permitted reboot, it only degrades the next boot's evidence, which the
// design tolerates (§5.1 row 16: a lost record can allow one more reboot).
// commitTimeout bounds the whole decision-loop wait: the budget persist and
// the arming write are each bounded at armingWriteTimeout, and the total
// sum must stay small enough that one stalled journal still leaves the
// process (and the host lock) responsive.
const commitTimeout = 5 * time.Second

func (m *RebootManager) Commit(ctx context.Context, reason string) error {
	if m.committed.Load() {
		return nil
	}
	if m.transitions != nil {
		// A retained decision on either path holds this boot's single
		// shutdown action.
		if m.transitions.requestedHeld() || m.transitions.autonomousHeld() {
			return nil
		}
		if !m.transitions.beginAutonomousPreparation() {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, commitTimeout)
	defer cancel()
	// Preparation, not a decision (F19): every error below releases the
	// preparation slot, leaving the process eligible for another
	// evaluation on either path. The decision is retained only after the
	// external work, under the shared lock.
	// One read, one decision: the same verified ID must reach the budget
	// attempt and the arming record, never a mix of a successful and a
	// later-failing read.
	bootID := m.bootID()
	if bootID == "" {
		// Design 5.7: a missing or invalid boot ID postpones any new
		// requested or autonomous reboot. Committing with an invented ID
		// would poison the resume comparison at the next start.
		if m.transitions != nil {
			m.transitions.releaseAutonomousPreparation()
		}
		return fmt.Errorf("refusing the reset: the host boot ID is not readable")
	}
	incidentID, err := m.NewIncident()
	if err != nil {
		if m.transitions != nil {
			m.transitions.releaseAutonomousPreparation()
		}
		return fmt.Errorf("create incident ID: %w", err)
	}
	epochID, err := m.NewEpoch()
	if err != nil || epochID == "" {
		epochID = "local-" + incidentID
	}
	if m.CreateFlag != nil {
		if err := m.CreateFlag(); err != nil {
			if m.transitions != nil {
				m.transitions.releaseAutonomousPreparation()
			}
			return fmt.Errorf("open the boot unit gate for the protected reset (incident %s): %w", incidentID, err)
		}
	}
	// The external preparation work is done: retain the decision under the
	// shared lock, rechecking the requested claims that may have appeared
	// in the window (F13), and latch the shutdown preservation in the SAME
	// nested critical section. A requested choice holds the boot's
	// decision; this commit aborts without writing its marker or invoking
	// a command, and the preparation slot is cleared by the same step.
	// When the coordinator refuses the latch - the owner's shutdown sealed
	// registration while the commit was preparing - the retention rolls
	// back and this commit aborts the same way: the reset must not begin
	// when the exit path past the seal can no longer see its fallback
	// watchdog, and nothing was charged, armed, or invoked.
	var preservation *InvocationCoordinator
	if m.Preservation != nil {
		preservation = m.Preservation
	}
	if !m.transitions.retainAutonomousPreserved(preservation) {
		if m.Preservation != nil && m.Preservation.Sealed() &&
			(m.transitions == nil || (!m.transitions.requestedHeld() && !m.transitions.autonomousHeld())) {
			// The shared-state roll-back already released the slot; the
			// standalone shape (no transitions) retained nothing either.
			return fmt.Errorf("refusing the autonomous reset: the shutdown sealed registration while the commit was preparing (incident %s)", incidentID)
		}
		return fmt.Errorf("refusing the autonomous reset: a requested choice was retained while the commit was preparing (incident %s)", incidentID)
	}
	// The arming marker goes to the journal BEFORE the budget charge:
	// charging through the ledger-change wrapper asynchronously kicks the
	// budget mirror, whose admitted write can otherwise occupy the
	// journal's single admission slot microseconds before this write and
	// refuse the marker busy - losing the record a same-boot replacement
	// process needs to resume the committed decision (withhold feeds,
	// armed-watchdog fallback) even though the file and the disk are
	// perfectly healthy. The marker is the recovery-critical record; the
	// charge stays authoritative in memory for this process, and an
	// unpersisted charge is the failure the design already tolerates.
	// Only genuinely unrelated in-flight operations can still refuse the
	// marker, like any other best-effort journal write.
	arming := &bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, NodeUID: m.NodeUID, ConfigUID: m.ConfigUID,
		IncidentID: incidentID, BeforeBootID: bootID, Source: bootunit.SourceAutonomous,
	}
	writeCtx, cancel := context.WithTimeout(ctx, armingWriteTimeout)
	defer cancel()
	if err := m.Journal.WriteArmingState(writeCtx, arming); err != nil {
		m.Log.Error(err, "Cannot record the reboot decision in the journal; continuing the committed reset per design 5.6",
			"incidentID", incidentID)
	}
	if m.ledger != nil {
		attempt := budget.Attempt{
			ID: incidentID, EpochID: epochID, Kind: budget.KindAutonomous,
			NodeUID: m.NodeUID, ConfigUID: m.ConfigUID, BootID: bootID,
			TS: m.Now(),
		}
		chargeErr := error(nil)
		m.runLedgerChange(func() {
			if err := m.ledger.Charge(attempt, m.Now()); err != nil {
				chargeErr = err
			}
		})
		if chargeErr != nil {
			// The ledger is the authority for the in-memory charge; the
			// journal write retries on its own schedule.
			m.Log.Error(chargeErr, "Cannot persist the reset-budget charge; the in-memory budget is charged",
				"incidentID", incidentID, "epochID", epochID)
		}
	}
	m.commitLatch(reason, true)
	return nil
}

func (m *RebootManager) commitLatch(reason string, triggerReboot bool) {
	m.committed.Store(true)
	if m.StopFeeding != nil {
		m.StopFeeding()
	}
	if m.OnCommitted != nil {
		m.OnCommitted()
	}
	// The committed flag is published: every protection transfer behind
	// the autonomous decision is complete, and any standby an autonomous
	// refusal installed settles here (F43, review round 7). The settle
	// is total: after retention the commit's tail cannot fail - the
	// charge and the arming write log their failures by design 5.6 and
	// the latch always follows - so publication always reaches this
	// point, and no post-ownership failure path exists to strand the
	// standby.
	if m.Preservation != nil {
		m.Preservation.ClearAutonomousStandby()
	}
	if triggerReboot && m.Reboot != nil {
		m.Reboot(reason)
	}
}

// Committed reports the retained decision atomically: the decision loop
// and the reconciliation goroutine both access it (F27), so a plain read
// would race the loop's latch.
func (m *RebootManager) Committed() bool { return m.committed.Load() }

// ObserveHealthySince lets the recovery clock clear the outage epoch after
// storage stays healthy for the configured recovery period. The transition
// runs through the host owner's ledger-change wrapper, so a recovery clear
// submits the accounting mirror like every other accounting transition.
func (m *RebootManager) ObserveHealthySince(since, now time.Time, recovery time.Duration) {
	if m.ledger != nil {
		m.runLedgerChange(func() {
			m.ledger.ObserveHealthySince(since, now, recovery)
		})
	}
}

func (m *RebootManager) bootID() string {
	if m.BootID == nil {
		return ""
	}
	return m.BootID()
}
