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
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"github.com/medik8s/common/pkg/nodestate"

	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// SBRStateVersion is the version of the SBR-specific key set stored in the
// journal's Agent.Extra map. Bump when a key changes semantics.
const SBRStateVersion = "1"

// Journal keys inside Agent.Extra. The arming state value is a JSON string.
const (
	KeyStateVersion = "sbrStateVersion"
	KeyArmingState  = "armingState"
	// KeyBudgetState is the reset-budget ledger's key (design §5.6/§5.7).
	// The value is the JSON serialization of budget.State; the library's
	// retention never prunes Agent.Extra, which is what makes this the
	// authoritative home for the budget.
	KeyBudgetState = budget.StateKey
)

// ArmingState is the structured value stored in journal key "armingState".
// The agent writes it when it commits a reboot decision — together with the
// reboot record, in one durable Store.Write — and the boot unit reads it at
// the next boot to decide whether to cordon.
type ArmingState struct {
	// Version is the arming state schema version. Currently 1.
	Version int `json:"version"`

	// Phase is the lifecycle phase. PhaseArmed means the next boot must be
	// protected. The agent clears the key after the protected boot completes
	// or a pending request is confirmed cancelled.
	Phase ArmingPhase `json:"phase"`

	// NodeUID binds the arming state to one Node object. A replaced Node
	// must never be acted on with a stale arming state.
	NodeUID string `json:"nodeUID,omitempty"`

	// ConfigUID records the configuration generation the decision was made
	// under. It is currently diagnostic only: no read path enforces it (the
	// boot unit cannot know the current configuration before kubelet, and
	// the agent does not yet clear decisions on config replacement), so it
	// must not be relied on as a bound. The release story is the place to
	// give it teeth.
	ConfigUID string `json:"configUID,omitempty"`

	// IncidentID is an unpredictable identifier for this remediation
	// incident. It is carried through to the SBRRejoinPending condition
	// and matched by the release protocol.
	IncidentID string `json:"incidentID,omitempty"`

	// BeforeBootID is the boot ID the decision was made in. The boot unit
	// must observe a different boot ID before acting on it.
	BeforeBootID string `json:"beforeBootID,omitempty"`

	// Source is "Autonomous" or "Requested". Autonomous attempts also bind
	// an outage epoch.
	Source string `json:"source,omitempty"`
}

// ArmingPhase is the lifecycle phase of an ArmingState.
type ArmingPhase string

const (
	// PhaseArmed means the next boot must be protected.
	PhaseArmed ArmingPhase = "Armed"

	// PhaseCleared means the arming state was explicitly cleared.
	PhaseCleared ArmingPhase = "Cleared"
)

// Sources recorded in ArmingState.Source. They say who decided the reboot, not
// why: the agent's own failure handling, or a remediation an operator or NHC
// requested.
const (
	// SourceAutonomous is a reboot the agent decided on its own evidence.
	SourceAutonomous = "Autonomous"

	// SourceRequested is a reboot requested through a remediation resource.
	SourceRequested = "Requested"
)

// String returns the JSON encoding of the arming state, suitable for
// storage in journal key "armingState".
func (a *ArmingState) String() string {
	b, err := json.Marshal(a)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// ParseArmingState decodes the JSON string from journal key "armingState".
// It returns nil, nil when the input is empty (no arming state recorded).
// It returns an error when the input is present but invalid: undecodable
// JSON, an unknown schema version, or a phase outside the known lifecycle.
// Callers who act on the result must treat that error as fail-closed: a
// present-but-unreadable arming state is corruption, not absence — a
// recorded decision with a missing phase must not read as "not armed".
func ParseArmingState(raw string) (*ArmingState, error) {
	if raw == "" {
		return nil, nil
	}
	var a ArmingState
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return nil, fmt.Errorf("cannot decode armingState: %w", err)
	}
	if a.Version != 1 {
		return nil, fmt.Errorf("unknown armingState version %d", a.Version)
	}
	switch a.Phase {
	case PhaseArmed, PhaseCleared:
	default:
		return nil, fmt.Errorf("unknown armingState phase %q", a.Phase)
	}
	return &a, nil
}

// Journal is the SBR view of the node-local state file managed by the shared
// pkg/nodestate library. The boot unit reads it before kubelet starts; the
// agent writes it while running. Creating a Journal never touches the
// filesystem — the store only resolves paths — so the boot unit can open one
// on a host where no journal exists yet.
type Journal struct {
	store *nodestate.Store
	dir   string
	// exec admits at most one unfinished journal operation for the process
	// that owns this Journal, and bounds every caller's wait. See
	// journalExecutor.
	exec journalExecutor
	// lastTrusted retains the last trusted document this process read from
	// or wrote to the file. Access happens only inside admitted
	// operations, so admission alone serializes it. Deliberate
	// initialization of absent history reconstructs the document from
	// this memory state, so known commitments do not vanish with the file.
	lastTrusted *nodestate.Document
}

// ensureStateRoot performs the host state-directory initialization behind
// InitializeStateRoot. A package variable so tests can block and observe it
// through journal admission.
var ensureStateRoot = EnsureStateRoot

// InitializeStateRoot secures the host state directory through this
// journal's admission, with the caller's deadline. Admission must precede
// the first journal filesystem access, including state-root initialization:
// an expired wait leaves the initialization running with admission
// occupied; the journal stays usable, later callers see busy refusals or
// unknown history, and the host keeps the lock until the initialization
// actually returns.
func (j *Journal) InitializeStateRoot(ctx context.Context) error {
	_, err := runAdmitted(&j.exec, ctx, func(context.Context) (struct{}, error) {
		return struct{}{}, ensureStateRoot()
	})
	return err
}

// rememberTrusted retains doc as the last trusted document data available
// in memory. It runs inside admitted operations only.
func (j *Journal) rememberTrusted(doc *nodestate.Document) {
	if doc != nil {
		j.lastTrusted = doc
	}
}

// cloneTrustedDocument returns a private deep copy of one trusted document,
// so a retained snapshot never aliases a document the store or a caller
// later mutates.
func cloneTrustedDocument(doc *nodestate.Document) *nodestate.Document {
	if doc == nil {
		return nil
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	var out nodestate.Document
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return &out
}

// reconstructDocument builds the deliberate-initialization document from all
// trusted memory state available to the journal: a private copy of the last
// trusted document data, or a fresh document when none was ever read. The
// retained consumer entries supplied by the host owner are merged in; the
// caller applies its own writes on top.
func (j *Journal) reconstructDocument(retained map[string]string) *nodestate.Document {
	doc := cloneTrustedDocument(j.lastTrusted)
	if doc == nil {
		doc = nodestate.NewDocument(nodestate.ComponentSBR)
	}
	if len(retained) > 0 {
		if doc.Agent.Extra == nil {
			doc.Agent.Extra = make(map[string]string)
		}
		for key, value := range retained {
			if _, exists := doc.Agent.Extra[key]; !exists {
				doc.Agent.Extra[key] = value
			}
		}
	}
	return doc
}

// forgetCachedArming removes the active arming marker from the last-trusted
// reconstruction cache. A nil expect drops the cached marker unconditionally
// (the unconditional clear); a non-nil expect drops it only when the cached
// marker is exactly that decision (the strict conditional clear). The
// retained per-request records stay untouched. Without this invalidation a
// marker read before the journal file vanished would live on in the cache
// and be resurrected by the next deliberative initialization of an absent
// file - restoring a decision rejoin or the owner had already cleared.
func (j *Journal) forgetCachedArming(expect *ArmingState) {
	if j.lastTrusted == nil {
		return
	}
	raw, present := j.lastTrusted.Agent.Extra[KeyArmingState]
	if !present {
		return
	}
	if expect != nil {
		cached, err := ParseArmingState(raw)
		if err != nil || cached == nil ||
			cached.IncidentID != expect.IncidentID ||
			cached.BeforeBootID != expect.BeforeBootID ||
			cached.Phase != expect.Phase {
			// The cache holds some other decision: strict conditional
			// semantics keep it.
			return
		}
	}
	doc := cloneTrustedDocument(j.lastTrusted)
	if doc == nil {
		return
	}
	delete(doc.Agent.Extra, KeyArmingState)
	j.lastTrusted = doc
}

// NewJournal creates a journal rooted at the given state directory. An empty
// dir selects HostStateRoot. The component is always nodestate.ComponentSBR.
func NewJournal(dir string) (*Journal, error) {
	return NewJournalWithFS(dir, nil)
}

// NewJournalWithFS is NewJournal over an injectable filesystem with extra
// nodestate options. A nil filesystem selects the operating system's.
// Fault-injection tests use the hook to build journals whose storage ignores
// cancellation; production keeps NewJournal.
func NewJournalWithFS(dir string, filesystem nodestate.FS, opts ...nodestate.Option) (*Journal, error) {
	if dir == "" {
		dir = HostStateRoot
	}
	options := []nodestate.Option{nodestate.WithDir(dir)}
	if filesystem != nil {
		options = append(options, nodestate.WithFileSystem(filesystem))
	}
	options = append(options, opts...)
	store, err := nodestate.New(nodestate.ComponentSBR, options...)
	if err != nil {
		return nil, fmt.Errorf("create journal store: %w", err)
	}
	return &Journal{store: store, dir: dir}, nil
}

// SealAdmission refuses every later journal operation in this process. The
// host owner seals during routine shutdown and keeps the host lock until
// WaitingForAdmittedWork returns, so a replacement owner can never start a
// journal operation while this process still can.
func (j *Journal) SealAdmission() {
	j.exec.seal()
}

// WaitForAdmittedWork blocks until the last admitted operation's underlying
// work returns. The host owner calls it before releasing the host lock. The
// wait is deliberately unbounded: releasing the lock earlier would let a
// replacement process update the file underneath unfinished work.
func (j *Journal) WaitForAdmittedWork() {
	j.exec.waitIdle()
}

// WaitForAdmittedWorkBounded blocks until no admitted operation remains
// unfinished, or until the limit expires. It serves the one-shot startup
// reads whose caller deadlines can expire while this process's own
// InitializeStateRoot (or any other admitted operation) still occupies the
// slot: waiting briefly lets those reads find an idle journal instead of
// being refused busy exactly once, while the bound preserves the
// unknown-history fallback instead of blocking startup forever.
func (j *Journal) WaitForAdmittedWorkBounded(limit time.Duration) {
	j.exec.waitIdleBounded(limit)
}

// ReadForArming takes the point-in-time view of the journal that
// EvaluateArming consumes. It never returns nil. The zero ArmingSnapshot is
// unusable, so a failed journal open can be represented by a zero snapshot
// and still fails closed.
//
// expectedNodeUID is the Node object the caller acts on (the identity
// recorded at enrollment); it may be empty when the caller cannot supply
// one. An armed decision whose recorded NodeUID binds it to a DIFFERENT
// Node object is ignored: a replaced Node means the cluster forgot this
// host's workloads (deleting the Node object is itself the evacuation), so
// a stale decision must neither cordon the current Node nor publish its
// incident. The host-level tiers (unclean shutdown, storage health) remain
// valid — they describe the host, not the Node object. An arming state that
// records no NodeUID, or an empty expectedNodeUID, cannot be validated and
// is accepted as recorded.
func (j *Journal) ReadForArming(ctx context.Context, expectedNodeUID string) *ArmingSnapshot {
	snap, _ := runAdmitted(&j.exec, ctx, func(workCtx context.Context) (*ArmingSnapshot, error) {
		return j.readForArmingOp(workCtx, expectedNodeUID), nil
	})
	if snap == nil {
		snap = &ArmingSnapshot{}
	}
	return snap
}

func (j *Journal) readForArmingOp(ctx context.Context, expectedNodeUID string) *ArmingSnapshot {
	snap := &ArmingSnapshot{}

	res, err := j.store.Load(ctx)
	switch {
	case err != nil:
		// Access, I/O or host-path faults: not evidence of anything except
		// that the journal cannot be trusted right now.
		snap.problem = err.Error()
	case res.Status == nodestate.StatusAbsent:
		snap.problem = "no journal exists"
	case !res.Status.Trusted():
		snap.problem = fmt.Sprintf("journal %s: %v", res.Status, res.Cause)
	default:
		snap.read = true
		doc := res.Document
		j.rememberTrusted(doc)
		if raw := doc.Agent.Extra[KeyArmingState]; raw != "" {
			arming, perr := ParseArmingState(raw)
			switch {
			case perr != nil:
				snap.problem = perr.Error()
			case arming.Phase == PhaseArmed:
				if expectedNodeUID != "" && arming.NodeUID != "" && arming.NodeUID != expectedNodeUID {
					// The decision belongs to a different Node object —
					// see the method comment. Not armed on its strength,
					// and its incident ID must not travel.
					snap.foreignDecision = true
				} else {
					snap.hasArmingState = true
					snap.arming = arming
				}
			}
			// Any other phase is a recorded "not armed"; leave the flag unset.
		}
		snap.shutdown = doc.Agent.Shutdown
		if n := len(doc.IO); n > 0 && !doc.IO[n-1].OK {
			snap.lastIOFailed = true
		}
		// The recorded storage verdict is the arming tier's primary
		// evidence: the state that drove the SBRStorageUnhealthy Node
		// condition, not the outcome of the last single write. An Unknown
		// verdict is not a verdict — fall back to the I/O entry.
		if verdict, ok := doc.Condition(StorageUnhealthyConditionType); ok {
			switch verdict.Status {
			case "True":
				snap.hasStorageVerdict = true
				snap.storageUnhealthy = true
			case "False":
				snap.hasStorageVerdict = true
				snap.storageUnhealthy = false
			}
		}
	}
	return snap
}

// ReadArmingState returns the recorded arming state, or nil when none is
// recorded (no journal, or no armingState key). A present-but-invalid
// arming state is an error.
func (j *Journal) ReadArmingState(ctx context.Context) (*ArmingState, error) {
	return runAdmitted(&j.exec, ctx, j.readArmingStateOp)
}

func (j *Journal) readArmingStateOp(ctx context.Context) (*ArmingState, error) {
	res, err := j.store.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("read journal: %w", err)
	}
	if res.Status == nodestate.StatusAbsent {
		return nil, nil
	}
	if !res.Status.Trusted() {
		return nil, fmt.Errorf("journal %s: %w", res.Status, res.Cause)
	}
	j.rememberTrusted(res.Document)
	return ParseArmingState(res.Document.Agent.Extra[KeyArmingState])
}

// WriteArmingState records the reboot decision durably. It stamps the SBR
// keys onto the current journal document and performs one Store write, so
// the decision becomes visible atomically with the rest of the document.
//
// Writing onto a corrupt journal is refused: the arming decision must not
// build on history that cannot be trusted. An absent journal is seeded with
// a fresh document.
func (j *Journal) WriteArmingState(ctx context.Context, arming *ArmingState) error {
	if arming == nil {
		return fmt.Errorf("arming state must not be nil")
	}
	if arming.Phase != PhaseArmed {
		return fmt.Errorf("arming state phase must be %q, got %q", PhaseArmed, arming.Phase)
	}
	_, err := runAdmitted(&j.exec, ctx, func(workCtx context.Context) (struct{}, error) {
		return struct{}{}, j.writeArmingStateOp(workCtx, arming)
	})
	return err
}

func (j *Journal) writeArmingStateOp(ctx context.Context, arming *ArmingState) error {
	if arming.Version == 0 {
		arming.Version = 1
	}

	res, err := j.store.Load(ctx)
	if err != nil {
		return fmt.Errorf("read journal before arming: %w", err)
	}
	switch {
	case res.Status == nodestate.StatusAbsent:
		doc := j.reconstructDocument(nil)
		stampArming(doc, arming)
		if err := j.store.Write(ctx, doc); err != nil {
			return err
		}
		j.rememberTrusted(doc)
		return nil
	case !res.Status.Trusted():
		return fmt.Errorf("cannot arm on %s journal: %w", res.Status, res.Cause)
	}

	updated, err := j.store.Update(ctx, func(doc *nodestate.Document) error {
		stampArming(doc, arming)
		return nil
	})
	if err != nil {
		return err
	}
	j.rememberTrusted(updated)
	return nil
}

// ClearArmingState removes the arming state key, leaving the rest of the
// journal intact. Called after the protected boot completes, or when a
// pending request is confirmed cancelled. Clearing an absent journal, or one
// with no arming state, succeeds without writing.
//
// A caller that cannot show WHICH decision it released must prefer
// ClearArmingStateFor: this unconditional clear removes whichever decision
// the journal holds at write time, including a newer one.
func (j *Journal) ClearArmingState(ctx context.Context) error {
	_, err := runAdmitted(&j.exec, ctx, func(workCtx context.Context) (struct{}, error) {
		return struct{}{}, j.clearArmingStateOp(workCtx)
	})
	return err
}

func (j *Journal) clearArmingStateOp(ctx context.Context) error {
	res, err := j.store.Load(ctx)
	if err != nil {
		return fmt.Errorf("read journal before clear: %w", err)
	}
	if res.Status == nodestate.StatusAbsent {
		// The file is absent, so nothing on disk keeps the marker - but
		// the reconstruction cache may: the last trusted document this
		// process read can still hold the marker an earlier read saw, and
		// the next deliberative initialization of absent history would
		// otherwise resurrect the cleared marker from that cache. The
		// unconditional clear invalidates the cached marker exactly as a
		// successful disk clear would.
		j.forgetCachedArming(nil)
		return nil
	}
	if !res.Status.Trusted() {
		return fmt.Errorf("cannot clear on %s journal: %w", res.Status, res.Cause)
	}
	j.rememberTrusted(res.Document)
	if _, ok := res.Document.Agent.Extra[KeyArmingState]; !ok {
		// Trusted disk already carries no marker; drop any cached copy so
		// an absent-file initialization cannot restore a marker the disk
		// genuinely lacks.
		j.forgetCachedArming(nil)
		return nil
	}

	updated, err := j.store.Update(ctx, func(doc *nodestate.Document) error {
		delete(doc.Agent.Extra, KeyArmingState)
		return nil
	})
	if err != nil {
		return err
	}
	j.rememberTrusted(updated)
	return nil
}

// ClearArmingStateFor removes the recorded arming state only while it still
// matches expect: same incident, same deciding boot, same phase. The match
// and the delete run inside one journal transaction, so a decision recorded
// between the caller's read and this clear is never removed - a newer
// incident from a later evaluation keeps its protection. It returns false
// when the recorded state no longer matches: the caller's own decision is
// already gone (cleared or replaced) and there is nothing left to finish.
func (j *Journal) ClearArmingStateFor(ctx context.Context, expect *ArmingState) (bool, error) {
	if expect == nil {
		return false, fmt.Errorf("expected arming state must not be nil")
	}
	return runAdmitted(&j.exec, ctx, func(workCtx context.Context) (bool, error) {
		return j.clearArmingStateForOp(workCtx, expect)
	})
}

func (j *Journal) clearArmingStateForOp(ctx context.Context, expect *ArmingState) (bool, error) {
	res, err := j.store.Load(ctx)
	if err != nil {
		return false, fmt.Errorf("read journal before clear: %w", err)
	}
	if res.Status == nodestate.StatusAbsent {
		// The conditional clear cannot prove anything about an absent
		// file, but the reconstruction cache may still hold the marker
		// this process read before the file vanished: when that cached
		// marker is exactly the decision the caller expected to clear,
		// invalidate it, so a later deliberative initialization cannot
		// resurrect the decision rejoin just finished removing. A cached
		// marker for some OTHER decision stays untouched - the strict
		// conditional semantics survive the cache.
		j.forgetCachedArming(expect)
		return false, nil
	}
	if !res.Status.Trusted() {
		return false, fmt.Errorf("cannot clear on %s journal: %w", res.Status, res.Cause)
	}
	j.rememberTrusted(res.Document)
	if _, ok := res.Document.Agent.Extra[KeyArmingState]; !ok {
		// Trusted disk carries no marker: a cached copy matching the
		// expected decision cannot claim the disk holds it either.
		j.forgetCachedArming(expect)
		return false, nil
	}

	cleared := false
	updated, err := j.store.Update(ctx, func(doc *nodestate.Document) error {
		recorded, perr := ParseArmingState(doc.Agent.Extra[KeyArmingState])
		if perr != nil {
			// A present-but-invalid record is corruption, not absence: fail
			// closed and let the caller retry rather than deleting bytes this
			// agent cannot interpret.
			return fmt.Errorf("decode recorded arming state before clear: %w", perr)
		}
		if recorded == nil || recorded.IncidentID != expect.IncidentID ||
			recorded.BeforeBootID != expect.BeforeBootID || recorded.Phase != expect.Phase {
			return nil
		}
		delete(doc.Agent.Extra, KeyArmingState)
		cleared = true
		return nil
	})
	if err != nil {
		return false, err
	}
	j.rememberTrusted(updated)
	return cleared, nil
}

// ReadBudgetState loads the reset-budget ledger from Agent.Extra. An absent
// journal or an absent entry returns (nil, nil): the caller starts with
// unknown history. An untrusted journal and a decode failure return errors
// the agent maps to unknown history too — none of them ever grant a budget,
// and none of them are overwritten by a later write, because WriteBudgetState
// refuses to act on an untrusted journal.
func (j *Journal) ReadBudgetState(ctx context.Context) (*budget.State, error) {
	return runAdmitted(&j.exec, ctx, j.readBudgetStateOp)
}

func (j *Journal) readBudgetStateOp(ctx context.Context) (*budget.State, error) {
	res, err := j.store.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("read journal before budget load: %w", err)
	}
	if res.Status == nodestate.StatusAbsent {
		return nil, nil
	}
	if !res.Status.Trusted() {
		return nil, fmt.Errorf("cannot load budget on %s journal: %w", res.Status, res.Cause)
	}
	j.rememberTrusted(res.Document)
	raw := res.Document.Agent.Extra[KeyBudgetState]
	if raw == "" {
		return nil, nil
	}
	return budget.Decode(raw)
}

// WriteBudgetState persists the reset-budget ledger through mutate, on the
// same trusted-journal contract as WriteArmingState. The mutate function
// receives the recovered state (nil for unknown history) and returns the
// state to persist; returning nil deletes nothing and writes nothing.
func (j *Journal) WriteBudgetState(
	ctx context.Context,
	mutate func(recovered *budget.State) (*budget.State, error),
) error {
	_, err := runAdmitted(&j.exec, ctx, func(workCtx context.Context) (struct{}, error) {
		return struct{}{}, j.writeBudgetStateOp(workCtx, mutate)
	})
	return err
}

func (j *Journal) writeBudgetStateOp(
	ctx context.Context,
	mutate func(recovered *budget.State) (*budget.State, error),
) error {
	res, err := j.store.Load(ctx)
	if err != nil {
		return fmt.Errorf("read journal before budget write: %w", err)
	}
	var recovered *budget.State
	switch {
	case res.Status == nodestate.StatusAbsent:
		// A first charge on an absent journal creates the document, but
		// the CACHED protected accounting still governs the mutation
		// (F33, review round 3): lastTrusted can hold a budget entry
		// this process read before the file vanished - for example a
		// timed-out load that finished later. The mutation receives
		// that decoded cached state as its recovered input, so its own
		// preservation check applies, and an unsupported cached payload
		// refuses the write instead of becoming a fresh ledger.
		if cached := j.reconstructDocument(nil); cached != nil {
			if cachedRaw, present := cached.Agent.Extra[KeyBudgetState]; present {
				recovered, err = budget.Decode(cachedRaw)
				if err != nil {
					return fmt.Errorf("recover the cached accounting before the absent-history write: %w", err)
				}
			}
		}
	case !res.Status.Trusted():
		return fmt.Errorf("cannot write budget on %s journal: %w", res.Status, res.Cause)
	default:
		// Key presence, not nonemptiness, decides (F28): a present but
		// empty budget payload is unreadable consumer state, so the
		// write refuses instead of replacing it.
		if raw, present := res.Document.Agent.Extra[KeyBudgetState]; present {
			recovered, err = budget.Decode(raw)
			if err != nil {
				return fmt.Errorf("recover budget before write: %w", err)
			}
		}
	}

	next, err := mutate(recovered)
	if err != nil {
		return err
	}
	if next == nil {
		return nil
	}
	encoded, err := budget.Encode(*next)
	if err != nil {
		return fmt.Errorf("encode budget before write: %w", err)
	}

	if res.Status == nodestate.StatusAbsent {
		// The library requires explicit initialization before Update on an
		// absent document. The deliberate initialization preserves the
		// last trusted document data and every retained consumer entry
		// this process knows, so an absent file never erases known
		// commitments.
		doc := j.reconstructDocument(nil)
		if doc.Agent.Extra == nil {
			doc.Agent.Extra = make(map[string]string)
		}
		doc.Agent.Extra[KeyBudgetState] = encoded
		if err := j.store.Write(ctx, doc); err != nil {
			return err
		}
		j.rememberTrusted(doc)
		return nil
	}

	updated, err := j.store.Update(ctx, func(doc *nodestate.Document) error {
		if doc.Agent.Extra == nil {
			doc.Agent.Extra = map[string]string{}
		}
		doc.Agent.Extra[KeyBudgetState] = encoded
		return nil
	})
	if err != nil {
		return err
	}
	j.rememberTrusted(updated)
	return nil
}

// Path returns the journal file path.
func (j *Journal) Path() string {
	return filepath.Join(j.dir, nodestate.ComponentSBR.FileName())
}

// Revision returns the journal document's current revision, or 0 for an
// absent journal. It lets a caller detect whether a write happened between
// two points in time — repeated no-op records must not move it.
func (j *Journal) Revision(ctx context.Context) (uint64, error) {
	return runAdmitted(&j.exec, ctx, j.revisionOp)
}

func (j *Journal) revisionOp(ctx context.Context) (uint64, error) {
	res, err := j.store.Load(ctx)
	if err != nil {
		return 0, fmt.Errorf("read journal revision: %w", err)
	}
	if res.Status == nodestate.StatusAbsent {
		return 0, nil
	}
	if !res.Status.Trusted() {
		return 0, fmt.Errorf("journal %s: %w", res.Status, res.Cause)
	}
	j.rememberTrusted(res.Document)
	return res.Document.Revision, nil
}

// stampArming writes the SBR key set onto doc.
func stampArming(doc *nodestate.Document, arming *ArmingState) {
	if doc.Agent.Extra == nil {
		doc.Agent.Extra = make(map[string]string)
	}
	doc.Agent.Extra[KeyStateVersion] = SBRStateVersion
	doc.Agent.Extra[KeyArmingState] = arming.String()
}

// ArmingSnapshot is the boot unit's point-in-time view of the journal. It
// implements ArmingJournal. Its zero value is unusable, which makes
// "journal could not be opened" indistinguishable from "journal could not
// be read" — deliberately, because both fail closed.
type ArmingSnapshot struct {
	hasArmingState    bool
	foreignDecision   bool
	arming            *ArmingState
	shutdown          nodestate.ShutdownState
	lastIOFailed      bool
	hasStorageVerdict bool
	storageUnhealthy  bool
	read              bool
	problem           string
}

// HasArmingState reports whether the journal contains a valid armed state.
func (s *ArmingSnapshot) HasArmingState() bool { return s.hasArmingState }

// IsUncleanShutdown reports whether the journal's shutdown state means the
// agent went down without recording an orderly stop. The boot unit only
// runs after a boot ID change, so ShutdownUnknown and ShutdownRunning both
// mean the previous boot ended without the agent's say-so.
func (s *ArmingSnapshot) IsUncleanShutdown() bool {
	return s.shutdown != nodestate.ShutdownClean
}

// StorageWasUnhealthy reports whether storage was unhealthy when the agent
// last recorded a verdict. The recorded verdict — the state that drove the
// SBRStorageUnhealthy Node condition — is authoritative; the newest I/O ring
// entry is the fallback for journals written before verdicts were recorded,
// and stays useful as a diagnostic.
func (s *ArmingSnapshot) StorageWasUnhealthy() bool {
	if s.hasStorageVerdict {
		return s.storageUnhealthy
	}
	return s.lastIOFailed
}

// JournalUnusable reports whether the journal could not be read or trusted:
// never read (including the zero snapshot), absent, unreadable, corrupt, or
// carrying an undecodable arming state.
func (s *ArmingSnapshot) JournalUnusable() bool { return !s.read || s.problem != "" }

// Problem returns why the journal is unusable, or "" when it is usable.
func (s *ArmingSnapshot) Problem() string { return s.problem }

// Arming returns the parsed ArmingState when HasArmingState is true.
func (s *ArmingSnapshot) Arming() *ArmingState { return s.arming }

// ForeignDecision reports whether the journal carries an armed decision
// bound to a different Node object than the expected one. Such a decision
// was ignored: it did not arm the boot and its incident ID was not carried.
// Callers should log it loudly — it means the Node object was replaced while
// the host and its journal survived.
func (s *ArmingSnapshot) ForeignDecision() bool { return s.foreignDecision }
