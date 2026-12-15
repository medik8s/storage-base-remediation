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

	"github.com/medik8s/common/pkg/nodestate"

	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// RequestedKeyPrefix heads the retained per-request journal entry. The key is a
// map key in Agent.Extra, not a filesystem path: the runtime library never
// prunes consumer entries, which is what makes the retained entry outlive the
// clearable active arming marker.
const RequestedKeyPrefix = "requestedDecision/"

// ErrRequestedConflict means a different record already occupies the retained
// key for this request. The record stays unchanged; the caller reports the
// conflict instead of replacing it.
var ErrRequestedConflict = errors.New("a conflicting requested record already exists")

// ErrArmingFlagRestoreFailed means the requested decision and accounting were
// saved, but the enabled boot unit's gate flag could not be restored. The
// durable save stands; the choice must not be cancelled on this error.
var ErrArmingFlagRestoreFailed = errors.New("the boot unit gate flag could not be restored after the save")

// RequestedKey returns the retained journal entry key for one remediation CR.
func RequestedKey(crUID string) string {
	return RequestedKeyPrefix + crUID
}

// ValidBootID reports whether id has the canonical boot-ID shape accepted by
// the kernel-ID reader: 36 characters, lowercase-hexadecimal digits in either
// case, separated as 8-4-4-4-12. The requested path uses it to validate every
// boot ID it records or restores, so an invalid value can never reach a CR
// status field or establish history.
func ValidBootID(id string) bool {
	const canonical = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
	if len(id) != len(canonical) {
		return false
	}
	for i := 0; i < len(canonical); i++ {
		c := id[i]
		if canonical[i] == '-' {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// RequestedSaveHooks supplies the host owner's memory state to the combined
// requested save. Every field is captured inside the admitted transaction, so
// the persisted accounting is the newest the host can show, never a snapshot
// taken before an earlier pending operation.
type RequestedSaveHooks struct {
	// Accounting returns the shared ledger's current durable state, or nil
	// when the host has no trusted accounting state.
	Accounting func() *budget.State
	// Retained returns requested entries the host owner retains in memory
	// for other requests. Deliberate initialization of an absent document
	// preserves them.
	Retained func() map[string]string
	// RestoreFlag re-creates the enabled boot unit's gate flag. It runs in
	// the same admitted operation, after the journal transaction. A nil
	// function means the boot unit is disabled and no flag attempt belongs
	// to the save.
	RestoreFlag func() error
}

// ReadRequestedHistory returns the retained chosen record for exactly this
// request: the same CR UID (the key and the payload's incident ID), the same
// Node UID, and the same configuration UID, with requested source, the chosen
// phase, and a valid original boot ID.
//
// nil, nil means trusted history holds no matching retained entry. Empty
// identities are not wildcards: no entry can match them, so they cannot
// establish continuation. Any error means unknown history: an unreadable
// document, a foreign or unsupported payload, or a record that fails the
// strict requested filter. Unknown history never confirms absence.
func (j *Journal) ReadRequestedHistory(
	ctx context.Context, crUID, nodeUID, configUID string,
) (*ArmingState, error) {
	return runAdmitted(&j.exec, ctx, func(workCtx context.Context) (*ArmingState, error) {
		return j.readRequestedHistoryOp(workCtx, crUID, nodeUID, configUID)
	})
}

func (j *Journal) readRequestedHistoryOp(
	ctx context.Context, crUID, nodeUID, configUID string,
) (*ArmingState, error) {
	if crUID == "" || nodeUID == "" || configUID == "" {
		return nil, fmt.Errorf("requested history requires the CR, Node, and configuration identities; empty identities are not wildcards")
	}
	res, err := j.store.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("read journal before requested history: %w", err)
	}
	switch {
	case res.Status == nodestate.StatusAbsent:
		// An absent document is unknown history, never confirmed
		// absence: the plan's trusted-absence contract covers only a
		// trusted document without a matching entry.
		return nil, fmt.Errorf("no journal document exists; the requested history for %s is unknown", crUID)
	case !res.Status.Trusted():
		return nil, fmt.Errorf("cannot read requested history from %s journal: %w", res.Status, res.Cause)
	}
	j.rememberTrusted(res.Document)
	raw, present := res.Document.Agent.Extra[RequestedKey(crUID)]
	if !present {
		// Trusted history without a matching retained entry.
		return nil, nil
	}
	if raw == "" {
		return nil, fmt.Errorf("the retained entry for %s is present but empty; the requested history is unknown", crUID)
	}
	arming, err := ParseArmingState(raw)
	if err != nil {
		return nil, fmt.Errorf("requested history for %s is unreadable: %w", crUID, err)
	}
	if arming == nil {
		return nil, fmt.Errorf("requested history for %s is empty", crUID)
	}
	switch {
	case arming.Source != SourceRequested:
		return nil, fmt.Errorf("retained record for %s has source %q, not %q", crUID, arming.Source, SourceRequested)
	case arming.Phase != PhaseArmed:
		return nil, fmt.Errorf("retained record for %s has phase %q, not the chosen phase %q",
			crUID, arming.Phase, PhaseArmed)
	case arming.IncidentID != crUID:
		return nil, fmt.Errorf("retained record holds incident %q, not request %s", arming.IncidentID, crUID)
	case arming.NodeUID == "" || arming.ConfigUID == "":
		return nil, fmt.Errorf("retained record for %s carries empty Node or configuration identities; it cannot match", crUID)
	case arming.NodeUID != nodeUID:
		return nil, fmt.Errorf("retained record for %s binds Node %q, not %q", crUID, arming.NodeUID, nodeUID)
	case arming.ConfigUID != configUID:
		return nil, fmt.Errorf("retained record for %s binds configuration %q, not %q",
			crUID, arming.ConfigUID, configUID)
	case !ValidBootID(arming.BeforeBootID):
		return nil, fmt.Errorf("retained record for %s has an invalid original boot ID", crUID)
	}
	return arming, nil
}

// SaveRequestedDecision persists an already chosen, immutable requested
// decision in one journal transaction: the retained per-request entry, the
// active arming marker (through stampArming, in the same mutation, never a
// second WriteArmingState), and the latest shared accounting snapshot. It
// preserves every unrelated Agent.Extra entry.
//
// Replaying the identical choice returns nodestate.ErrNoChange without
// rewriting the document. A conflicting record stays unchanged and reports
// ErrRequestedConflict. Unsupported or unreadable histories and accounting
// payloads are never overwritten. When the boot unit is enabled, the gate flag
// is re-created best-effort inside the same admitted operation.
func (j *Journal) SaveRequestedDecision(
	ctx context.Context, chosen ArmingState, hooks RequestedSaveHooks,
) error {
	if err := validateRequestedDecision(&chosen); err != nil {
		return err
	}
	_, err := runAdmitted(&j.exec, ctx, func(workCtx context.Context) (struct{}, error) {
		return struct{}{}, j.saveRequestedDecisionOp(workCtx, chosen, hooks)
	})
	return err
}

func (j *Journal) saveRequestedDecisionOp(
	ctx context.Context, chosen ArmingState, hooks RequestedSaveHooks,
) error {
	if hooks.Accounting == nil {
		return fmt.Errorf("cannot save the requested decision: no accounting state is available")
	}
	res, err := j.store.Load(ctx)
	if err != nil {
		return fmt.Errorf("read journal before the requested save: %w", err)
	}
	if res.Status == nodestate.StatusAbsent {
		// Deliberate initialization of absent history. The document is
		// reconstructed from all trusted memory state available: the
		// last trusted document data this process read (its whole
		// Agent.Extra map survives), every retained request entry the
		// host owner supplies, and the known accounting. File absence
		// never proves the request did not execute, so the known
		// commitments must not vanish with the file. Without an
		// accounting snapshot the owner cannot show what it must
		// preserve, and the initialization fails instead of inventing
		// empty history.
		encoded, encodeErr := encodeAccounting(hooks.Accounting())
		if encodeErr != nil {
			return encodeErr
		}
		if encoded == "" {
			return fmt.Errorf("cannot initialize absent history: the trusted accounting state is unavailable")
		}
		var retained map[string]string
		if hooks.Retained != nil {
			retained = hooks.Retained()
		}
		doc := j.reconstructDocument(retained)
		// The initialization snapshot is COMPLETE before the write
		// (F25): the active chosen marker and the current accounting
		// snapshot are part of the trusted memory state, so the
		// persisted document never holds a marker-less or budget-less
		// partial choice. The IDENTICAL replay in an existing trusted
		// document stays pinned to no-change and never repairs anything
		// (F30); complete reconstruction is this ABSENT-document branch
		// alone.
		//
		// The reconstructed CACHED protected accounting is decoded and
		// checked BEFORE any replacement (F33, review round 3): the last
		// trusted document can carry a budget entry this process's
		// memory cannot preserve - for example after a timed-out load
		// that finished later - and an absent file must not silently
		// replace it with a fresh supported ledger that forgot a known
		// charge.
		if cachedRaw, present := doc.Agent.Extra[KeyBudgetState]; present {
			cached, derr := budget.Decode(cachedRaw)
			if derr != nil {
				return fmt.Errorf("the journal's cached accounting payload is not supported; refusing the initialization instead of replacing it: %w", derr)
			}
			if !AccountingPreservesCharge(cached, hooks.Accounting(), chosen.NodeUID) {
				return fmt.Errorf("the shared accounting cannot preserve the cached known autonomous charge")
			}
		}
		// The reconstructed CACHED active arming marker receives the same
		// protection (F37, review round 4): the last trusted document can
		// carry an active marker whose payload an envelope-only reader -
		// for example the budget reader - preserved without decoding.
		// Replacing it with the chosen marker would silently discard
		// unsupported consumer data, exactly as the existing-document
		// mutation refuses to do. An empty, unreadable, or unsupported
		// cached marker refuses the initialization. The IDENTICAL replay
		// path is untouched: it returns no-change before this branch.
		if cachedMarker, present := doc.Agent.Extra[KeyArmingState]; present {
			if cachedMarker == "" {
				return fmt.Errorf("the journal's cached active arming marker is present but empty; refusing the initialization")
			}
			if _, perr := ParseArmingState(cachedMarker); perr != nil {
				return fmt.Errorf("the journal's cached active arming marker is unreadable or unsupported; refusing the initialization: %w", perr)
			}
		}
		if doc.Agent.Extra == nil {
			doc.Agent.Extra = make(map[string]string)
		}
		// The cached retained record for this request is conflict-checked
		// BEFORE the first durable write: the reconstruction cache lets an
		// earlier trusted record for the same CR survive the file's
		// absence, and publishing the new marker and accounting next to a
		// stale, conflicting retained record would leave durable state an
		// existing-file write refuses to produce. Check exactly as
		// stampRequested does, and without writing anything on conflict.
		if existing, ok := doc.Agent.Extra[RequestedKey(chosen.IncidentID)]; ok && existing != chosen.String() {
			return fmt.Errorf("%w: the retained entry holds %s", ErrRequestedConflict, existing)
		}
		// The chosen request's retained key is part of the FIRST durable
		// write itself, not an optional hook the caller may omit: the
		// complete reconstruction (marker, retained entry, accounting)
		// must land together, so a failed follow-up can never leave the
		// disk holding a marker whose request the strict reader cannot
		// prove.
		doc.Agent.Extra[RequestedKey(chosen.IncidentID)] = chosen.String()
		doc.Agent.Extra[KeyStateVersion] = SBRStateVersion
		doc.Agent.Extra[KeyArmingState] = chosen.String()
		doc.Agent.Extra[KeyBudgetState] = encoded
		if err := j.store.Write(ctx, doc); err != nil {
			return err
		}
		j.rememberTrusted(doc)
		// The deliberate initialization IS the completed save: the first
		// durable write carries the complete choice (cached protected
		// entries, retained entries, the chosen retained key, the active
		// marker, and the accounting snapshot), so no reload-and-second
		// transaction follows. A reload could only find an identical
		// replay and finish what is already finished, and its own
		// failure would misreport a durable save.
		return restoreRequestedFlag(hooks)
	}
	if !res.Status.Trusted() {
		return fmt.Errorf("cannot save the requested decision on %s journal: %w", res.Status, res.Cause)
	}

	noChange := false
	updated, err := j.store.Update(ctx, func(doc *nodestate.Document) error {
		if err := stampRequested(doc, chosen, hooks); err != nil {
			if errors.Is(err, nodestate.ErrNoChange) {
				noChange = true
			}
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !noChange {
		j.rememberTrusted(updated)
	}
	if noChange {
		// The identical choice is already durable. The transaction is
		// not rewritten to retry unrelated accounting; only the enabled
		// flag idempotence can repair a transient flag failure.
		if err := restoreRequestedFlag(hooks); err != nil {
			return err
		}
		return nodestate.ErrNoChange
	}
	return restoreRequestedFlag(hooks)
}

// stampRequested applies the combined requested mutation to one trusted
// document: it refuses unsupported accounting, an unprotected active arming
// marker, and a conflicting record; it returns nodestate.ErrNoChange for an
// identical replay; and otherwise it saves the retained entry, the active
// marker, the latest accounting snapshot, and every retained memory entry
// the host owner knows that the document lacks.
func stampRequested(doc *nodestate.Document, chosen ArmingState, hooks RequestedSaveHooks) error {
	key := RequestedKey(chosen.IncidentID)
	// An identical retained choice in trusted history is a COMPLETED
	// transaction: the replay returns no-change unconditionally (RR-03
	// line 241, RR-08 line 488, pinned in review round 3 after the round 2
	// overcorrection). It repairs no marker - even one cleared or
	// replaced by a later requested marker - and rewrites no accounting:
	// a changed accounting snapshot rides the SEPARATE admitted
	// accounting write, never this replay. No write occurs on this path,
	// so every protected payload stands untouched.
	if existing, ok := doc.Agent.Extra[key]; ok && existing == chosen.String() {
		return nodestate.ErrNoChange
	}
	if raw, ok := doc.Agent.Extra[KeyArmingState]; ok {
		if raw == "" {
			return fmt.Errorf("the journal's active arming marker is present but empty; the requested history for its consumer is unknown")
		}
		// The active marker is a protected consumer payload: an
		// unreadable or unsupported marker must never be overwritten by
		// the combined save, whatever the document envelope says.
		if _, err := ParseArmingState(raw); err != nil {
			return fmt.Errorf("the journal's active arming marker is unreadable or unsupported; preserving it: %w", err)
		}
	}
	if raw, present := doc.Agent.Extra[KeyBudgetState]; present {
		// Key presence, not nonemptiness, decides (F28): a present but
		// empty budget payload is an unreadable consumer state, and the
		// decoder rejects it. It is preserved, never replaced.
		disk, derr := budget.Decode(raw)
		if derr != nil {
			// An unsupported budget payload is preserved, never replaced
			// with a fresh ledger.
			return fmt.Errorf("the journal's accounting payload is not supported; preserving it: %w", derr)
		}
		if !AccountingPreservesCharge(disk, hooks.Accounting(), chosen.NodeUID) {
			return fmt.Errorf("the shared accounting cannot preserve the journal's known autonomous charge")
		}
	}
	encodedSnap, err := encodeAccounting(hooks.Accounting())
	if err != nil {
		return err
	}
	if existing, ok := doc.Agent.Extra[key]; ok && existing != chosen.String() {
		return fmt.Errorf("%w: the retained entry holds %s", ErrRequestedConflict, existing)
	}
	if doc.Agent.Extra == nil {
		doc.Agent.Extra = make(map[string]string)
	}
	// Retained memory entries the document lacks are restored here as
	// well: a document initialized by another writer must not strand the
	// host owner's known commitments.
	if hooks.Retained != nil {
		for retainedKey, value := range hooks.Retained() {
			if retainedKey != key {
				if _, exists := doc.Agent.Extra[retainedKey]; !exists {
					doc.Agent.Extra[retainedKey] = value
				}
			}
		}
	}
	doc.Agent.Extra[key] = chosen.String()
	stampArming(doc, &chosen)
	// The budget entry is only replaced when the host can encode one; a
	// nil snapshot with no known disk charge leaves the entry absent.
	if encodedSnap != "" {
		doc.Agent.Extra[KeyBudgetState] = encodedSnap
	}
	return nil
}

// encodeAccounting encodes the shared ledger snapshot, if there is one.
func encodeAccounting(state *budget.State) (string, error) {
	if state == nil {
		return "", nil
	}
	encoded, err := budget.Encode(*state)
	if err != nil {
		return "", fmt.Errorf("encode the accounting snapshot before the requested save: %w", err)
	}
	return encoded, nil
}

// AccountingPreservesCharge reports whether the shared memory accounting can
// preserve a known autonomous charge on the disk state. A charge bound to
// this Node (or unbound) must survive in memory; a charge explicitly bound
// to another Node object carries no weight here because the recovery rule
// drops foreign epochs. The foreign exception requires a NONEMPTY current
// Node identity that is verified as different (F24): an unknown or empty
// current UID establishes nothing about the disk charge's Node, so the
// charge must survive in memory or the write refuses. Every writer that
// replaces the durable accounting with memory state applies this check
// inside its admitted mutation.
func AccountingPreservesCharge(disk, mem *budget.State, nodeUID string) bool {
	if disk == nil || disk.CurrentEpoch == nil || !disk.CurrentEpoch.AutonomousCharged {
		return true
	}
	charged := false
	for _, a := range disk.Attempts {
		if a.EpochID != disk.CurrentEpoch.ID || !a.Counted {
			continue
		}
		charged = true
		if nodeUID != "" && a.NodeUID != "" && a.NodeUID != nodeUID {
			// Verified different Node objects: the merged recovery
			// rule drops foreign epochs, so their absence in memory
			// is the intended state, not a lost charge.
			continue
		}
		if !memoryShowsCharge(mem, a) {
			return false
		}
	}
	if charged {
		return true
	}
	// The disk epoch claims a charge that no attempt row shows. Memory can
	// still preserve it only by carrying a counted charge of that epoch.
	if mem == nil || !mem.HistoryKnown {
		return false
	}
	for _, m := range mem.Attempts {
		if m.EpochID == disk.CurrentEpoch.ID && m.Counted {
			return true
		}
	}
	return false
}

// memoryShowsCharge reports whether the memory accounting still carries the
// disk's counted attempt.
func memoryShowsCharge(mem *budget.State, disk budget.Attempt) bool {
	if mem == nil || !mem.HistoryKnown {
		return false
	}
	for _, m := range mem.Attempts {
		if m.ID == disk.ID && m.EpochID == disk.EpochID && m.Counted {
			return true
		}
	}
	return false
}

// restoreRequestedFlag re-creates the enabled boot unit's gate after a
// successful persistence. The flag attempt shares the save's admission and
// caller deadline, and its failure cannot cancel the choice: the durable save
// stands and the error is reported separately.
func restoreRequestedFlag(hooks RequestedSaveHooks) error {
	if hooks.RestoreFlag == nil {
		return nil
	}
	if err := hooks.RestoreFlag(); err != nil {
		return fmt.Errorf("%w: %w", ErrArmingFlagRestoreFailed, err)
	}
	return nil
}

// validateRequestedDecision checks the chosen payload before any journal work.
// The save receives an already chosen decision; an invalid one is a caller
// defect, not history to preserve.
func validateRequestedDecision(chosen *ArmingState) error {
	if chosen.Phase != PhaseArmed {
		return fmt.Errorf("requested decision phase must be %q, got %q", PhaseArmed, chosen.Phase)
	}
	if chosen.Source != SourceRequested {
		return fmt.Errorf("requested decision source must be %q, got %q", SourceRequested, chosen.Source)
	}
	if chosen.IncidentID == "" || chosen.NodeUID == "" || chosen.ConfigUID == "" {
		return fmt.Errorf("requested decision requires the CR, Node, and configuration identities")
	}
	if !ValidBootID(chosen.BeforeBootID) {
		return fmt.Errorf("requested decision requires a valid original boot ID, got %q", chosen.BeforeBootID)
	}
	if chosen.Version == 0 {
		chosen.Version = 1
	}
	if chosen.Version != 1 {
		return fmt.Errorf("requested decision version must be 1, got %d", chosen.Version)
	}
	return nil
}
