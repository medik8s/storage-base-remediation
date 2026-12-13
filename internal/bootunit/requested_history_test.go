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
	"strings"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/nodestate"
	"github.com/medik8s/common/pkg/nodestate/nodestatetest"

	"github.com/medik8s/storage-based-remediation/v5/internal/budget"
)

// requestedTestJournal opens a real journal over a private state directory.
func requestedTestJournal(t *testing.T) *Journal {
	t.Helper()
	j, err := NewJournal(nodestatetest.TempStateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// emptyAccounting is a present-but-unknown-history accounting snapshot: the
// memory state exists, but no charge is known.
func emptyAccounting() *budget.State {
	return &budget.State{SchemaVersion: budget.SchemaVersion}
}

// requestedAccountingHooks returns save hooks over one mutable accounting
// snapshot, plus a setter the tests use to move the snapshot forward.
func requestedAccountingHooks(state *budget.State) (RequestedSaveHooks, func(*budget.State)) {
	return RequestedSaveHooks{
		Accounting: func() *budget.State { return state },
	}, func(next *budget.State) { state = next }
}

// TestRequestedHistoryContract covers the requested retained-record storage
// contract: the exact key and payload, the strict reader outcomes, the single
// combined mutation, idempotent replay, conflict preservation, preserved
// unsupported bytes, and the accounting integration.
func TestRequestedHistoryContract(t *testing.T) {
	t.Run("exact-key-v1", func(t *testing.T) {
		journal := requestedTestJournal(t)
		chosen := requestedTestState("cr-uid-1")
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), chosen, hooks); err != nil {
			t.Fatal(err)
		}
		// A fresh reader recovers the exact version-1 payload from the
		// exact CR-keyed location, with every RR-03 field.
		fresh, err := NewJournal(journal.dir)
		if err != nil {
			t.Fatal(err)
		}
		arming, err := fresh.ReadRequestedHistory(context.Background(), "cr-uid-1", "node-uid", "config-uid")
		if err != nil || arming == nil {
			t.Fatalf("read = (%v, %v), want the retained record", arming, err)
		}
		if arming.Version != 1 || arming.Phase != PhaseArmed ||
			arming.Source != SourceRequested || arming.IncidentID != "cr-uid-1" ||
			arming.NodeUID != "node-uid" || arming.ConfigUID != "config-uid" ||
			arming.BeforeBootID != validTestBootID {
			t.Fatalf("payload = %+v, want the exact chosen record", *arming)
		}
		// The same chosen payload occupies the active marker.
		marker, err := fresh.ReadArmingState(context.Background())
		if err != nil || marker == nil {
			t.Fatalf("marker = (%v, %v)", marker, err)
		}
		if marker.IncidentID != "cr-uid-1" || marker.Source != SourceRequested ||
			marker.Phase != PhaseArmed || marker.BeforeBootID != validTestBootID {
			t.Fatalf("marker = %+v, want the same chosen payload", *marker)
		}
	})

	t.Run("strict-uids", func(t *testing.T) {
		journal := requestedTestJournal(t)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-uid-1"), hooks); err != nil {
			t.Fatal(err)
		}
		// Each saved UID varies independently, including empty values; no
		// nonmatching or empty identity supplies the record.
		for name, query := range map[string][3]string{
			"foreign CR":        {"cr-uid-2", "node-uid", "config-uid"},
			"empty CR":          {"", "node-uid", "config-uid"},
			"foreign Node":      {"cr-uid-1", "node-uid-2", "config-uid"},
			"empty Node":        {"cr-uid-1", "", "config-uid"},
			"foreign config":    {"cr-uid-1", "node-uid", "config-uid-2"},
			"empty config":      {"cr-uid-1", "node-uid", ""},
			"all empty":         {"", "", ""},
			"autonomous shapes": {"autonomous-1", "node-uid", "config-uid"},
		} {
			arming, err := journal.ReadRequestedHistory(context.Background(), query[0], query[1], query[2])
			if err == nil && arming != nil {
				t.Errorf("%s: read = %+v, want no record", name, *arming)
			}
		}
		// An autonomous incident occupying the requested key cannot
		// satisfy requested identity matching either.
		autonomous := requestedTestState("autonomous-1")
		autonomous.Source = SourceAutonomous
		if err := journal.SaveRequestedDecision(context.Background(), autonomous,
			requestedAccountingHooksPair(emptyAccounting())); err == nil {
			t.Fatal("the key is occupied by the retained record; the save must not overwrite it")
		}
	})

	t.Run("one-mutation", func(t *testing.T) {
		dir := nodestatetest.TempStateDir(t)
		rec := nodestatetest.NewRecordingFS(nodestatetest.OSFileSystem())
		j, err := NewJournalWithFS(dir, rec)
		if err != nil {
			t.Fatal(err)
		}
		state := &budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
		hooks, _ := requestedAccountingHooks(state)
		// Seed a trusted document first: the absent-document path is the
		// deliberate initialization-plus-combined-update flow covered by
		// the absent-init tests. On a trusted document the single
		// combined mutation rule holds.
		if err := j.SaveRequestedDecision(context.Background(), requestedTestState("cr-seed"), hooks); err != nil {
			t.Fatal(err)
		}
		renamesBefore := rec.Count(nodestatetest.OpRename)
		if err := j.SaveRequestedDecision(context.Background(), requestedTestState("cr-uid-1"), hooks); err != nil {
			t.Fatal(err)
		}
		// One document replacement carries the retained entry, the active
		// marker, and the accounting snapshot; no second arming save runs.
		if got := rec.Count(nodestatetest.OpRename) - renamesBefore; got != 1 {
			t.Fatalf("document replacements = %d, want exactly one", got)
		}
		fresh, err := NewJournal(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fresh.ReadRequestedHistory(context.Background(), "cr-uid-1", "node-uid", "config-uid"); err != nil {
			t.Fatalf("retained entry missing: %v", err)
		}
		recovered, err := fresh.ReadBudgetState(context.Background())
		if err != nil || recovered == nil {
			t.Fatalf("accounting = (%v, %v), want the snapshot", recovered, err)
		}
		if !recovered.HistoryKnown {
			t.Fatal("the persisted accounting lost the known-history marker")
		}
		// Unrelated Agent.Extra entries survive the combined mutation.
		if _, err := j.store.Update(context.Background(), func(doc *nodestate.Document) error {
			doc.Agent.Extra["unrelated Consumer"] = unrelatedConsumerValue
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		hooks2, _ := requestedAccountingHooks(state)
		if err := j.SaveRequestedDecision(context.Background(), requestedTestState("cr-uid-9"), hooks2); err != nil {
			t.Fatal(err)
		}
		fresh2, err := NewJournal(dir)
		if err != nil {
			t.Fatal(err)
		}
		res, err := fresh2.store.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if res.Document.Agent.Extra["unrelated Consumer"] != unrelatedConsumerValue {
			t.Fatal("an unrelated Agent.Extra entry did not survive the combined save")
		}
	})

	t.Run("idempotent-or-conflicting", func(t *testing.T) {
		journal := requestedTestJournal(t)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		chosen := requestedTestState("cr-uid-1")
		if err := journal.SaveRequestedDecision(context.Background(), chosen, hooks); err != nil {
			t.Fatal(err)
		}
		before, err := journal.store.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		revisionBefore := before.Document.Revision

		// Replaying the identical choice changes nothing.
		if err := journal.SaveRequestedDecision(context.Background(), chosen, hooks); !errors.Is(err, nodestate.ErrNoChange) {
			t.Fatalf("identical replay err = %v, want ErrNoChange", err)
		}
		if revision, _ := journal.Revision(context.Background()); revision != revisionBefore {
			t.Fatalf("identical replay moved the revision: %d -> %d", revisionBefore, revision)
		}

		// A conflicting record stays unchanged and reports the conflict.
		conflicting := chosen
		conflicting.BeforeBootID = "aaaaaaaa-1111-2222-3333-444444444444"
		if err := journal.SaveRequestedDecision(context.Background(), conflicting, hooks); !errors.Is(err, ErrRequestedConflict) {
			t.Fatalf("conflicting save err = %v, want ErrRequestedConflict", err)
		}
		record, err := journal.ReadRequestedHistory(context.Background(), "cr-uid-1", "node-uid", "config-uid")
		if err != nil || record == nil || record.BeforeBootID != chosen.BeforeBootID {
			t.Fatalf("record = (%v, %v), want the original preserved", record, err)
		}
	})

	t.Run("reader-outcomes", func(t *testing.T) {
		journal := requestedTestJournal(t)
		// An absent document is unknown history, never confirmed
		// absence (F06, review round 1).
		if _, err := journal.ReadRequestedHistory(context.Background(), "cr-1", "n", "c"); err == nil {
			t.Fatal("an absent document must read as unknown history")
		}
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err != nil {
			t.Fatal(err)
		}
		// Trusted history without a matching entry.
		arming, err := journal.ReadRequestedHistory(context.Background(), "cr-2", "node-uid", "config-uid")
		if arming != nil || err != nil {
			t.Fatalf("no matching entry read = (%v, %v), want nil, nil", arming, err)
		}
		// A present but empty retained entry is unknown history, not
		// absence (F06, review round 1).
		if _, err := journal.store.Update(context.Background(), func(d *nodestate.Document) error {
			d.Agent.Extra[RequestedKey("cr-9")] = ""
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := journal.ReadRequestedHistory(context.Background(), "cr-9", "node-uid", "config-uid"); err == nil {
			t.Fatal("a present but empty retained entry must read as unknown history")
		}
		// Empty query identities are rejected before anything: they are
		// not wildcards and cannot establish absence (F06).
		for _, query := range [][3]string{
			{"", "node-uid", "config-uid"},
			{"cr-2", "", "config-uid"},
			{"cr-2", "node-uid", ""},
		} {
			if _, err := journal.ReadRequestedHistory(context.Background(), query[0], query[1], query[2]); err == nil {
				t.Fatalf("empty identities %v must read as unknown history", query)
			}
		}
		// A refused read (busy admission) returns an error.
		blocked, fs := newBlockedJournal(t)
		go func() { _, _ = blocked.Revision(context.Background()) }()
		fs.waitBlocked(t)
		if _, err := blocked.ReadRequestedHistory(context.Background(), "cr-1", "n", "c"); err == nil {
			t.Fatal("a refused read must return an error")
		}
		fs.release()
		blocked.WaitForAdmittedWork()
		// An expired read returns an error: unknown history, never
		// confirmed absence. The block engages for the read itself.
		expired, fs2 := newBlockedJournal(t)
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		if _, err := expired.ReadRequestedHistory(ctx, "cr-1", "n", "c"); err == nil {
			t.Fatal("an expired read must return an error")
		}
		cancel()
		fs2.release()
		expired.WaitForAdmittedWork()
		// Wrong source or phase cannot establish a chosen record: they
		// read as unknown history through the same strict entry.
		wrong := requestedTestState("cr-3")
		wrong.Source = SourceAutonomous
		if err := writeRawRequested(t, journal, "cr-3", wrong.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := journal.ReadRequestedHistory(context.Background(), "cr-3", "node-uid", "config-uid"); err == nil {
			t.Fatal("a wrong-source record must read as unknown history")
		}
		cleared := requestedTestState("cr-4")
		cleared.Phase = PhaseCleared
		if err := writeRawRequested(t, journal, "cr-4", cleared.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := journal.ReadRequestedHistory(context.Background(), "cr-4", "node-uid", "config-uid"); err == nil {
			t.Fatal("a wrong-phase record must read as unknown history")
		}
		invalid := requestedTestState("cr-5")
		invalid.BeforeBootID = "not-a-boot-id"
		if err := writeRawRequested(t, journal, "cr-5", invalid.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := journal.ReadRequestedHistory(context.Background(), "cr-5", "node-uid", "config-uid"); err == nil {
			t.Fatal("an invalid original boot ID must read as unknown history")
		}
	})

	t.Run("preserve-unsupported-bytes", func(t *testing.T) {
		journal := requestedTestJournal(t)
		dir := journal.dir
		// A corrupt journal: its bytes stay exactly as they are after
		// refused writes.
		path := journal.Path()
		corrupt := []byte("{not a document at all")
		if err := os.WriteFile(path, corrupt, 0600); err != nil {
			t.Fatal(err)
		}
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err == nil {
			t.Fatal("a save on a corrupt journal must refuse")
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != string(corrupt) {
			t.Fatalf("corrupt bytes changed: %q, %v", got, err)
		}
		// An unsupported budget payload is preserved, never replaced by a
		// fresh ledger.
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := journal.WriteArmingState(context.Background(), &ArmingState{
			Version: 1, Phase: PhaseArmed, BeforeBootID: validTestBootID,
		}); err != nil {
			t.Fatal(err)
		}
		if err := writeRawExtra(t, journal, KeyBudgetState,
			`{"schemaVersion":999,"historyKnown":true}`); err != nil {
			t.Fatal(err)
		}
		state := &budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
		hooks, _ = requestedAccountingHooks(state)
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err == nil {
			t.Fatal("a save over an unsupported budget payload must refuse")
		}
		if raw := readRawExtra(t, journal, KeyBudgetState); raw != `{"schemaVersion":999,"historyKnown":true}` {
			t.Fatalf("unsupported budget payload changed: %q", raw)
		}
		_ = dir
	})

	t.Run("latest-snapshot", func(t *testing.T) {
		journal := requestedTestJournal(t)
		first := &budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
		hooks, setAccounting := requestedAccountingHooks(first)
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err != nil {
			t.Fatal(err)
		}
		// Accounting moves ahead of the journal between saves; the NEXT
		// combined mutation carries the newest snapshot.
		newest := &budget.State{
			SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
			Attempts: []budget.Attempt{{
				ID: "cr-2", EpochID: "e", Kind: budget.KindRequested, TS: firstAtTime(),
			}},
		}
		setAccounting(newest)
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-2"), hooks); err != nil {
			t.Fatal(err)
		}
		recovered, err := journal.ReadBudgetState(context.Background())
		if err != nil || recovered == nil {
			t.Fatalf("accounting = (%v, %v)", recovered, err)
		}
		if len(recovered.Attempts) != 1 || recovered.Attempts[0].ID != "cr-2" {
			t.Fatalf("attempts = %+v, want the newest snapshot's attempt", recovered.Attempts)
		}
		// Both requested locations hold for both requests.
		for _, crUID := range []string{"cr-1", "cr-2"} {
			if _, err := journal.ReadRequestedHistory(context.Background(), crUID, "node-uid", "config-uid"); err != nil {
				t.Fatalf("retained entry for %s lost: %v", crUID, err)
			}
		}
	})

	t.Run("charge-preservation", func(t *testing.T) {
		journal := requestedTestJournal(t)
		charged := firstAtTime()
		spent := budget.State{
			SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
			CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
			Attempts: []budget.Attempt{{
				ID: "incident-1", EpochID: "e1", Kind: budget.KindAutonomous,
				NodeUID: "node-uid", Counted: true, TS: charged,
			}},
		}
		if err := journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			next := spent
			return &next, nil
		}); err != nil {
			t.Fatal(err)
		}
		// Memory lost the known charge: the save must fail without
		// replacing the disk accounting.
		empty := &budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
		hooks, _ := requestedAccountingHooks(empty)
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err == nil {
			t.Fatal("a save that would drop a known disk charge must fail")
		}
		recovered, err := journal.ReadBudgetState(context.Background())
		if err != nil || recovered == nil || recovered.CurrentEpoch == nil || !recovered.CurrentEpoch.AutonomousCharged {
			t.Fatalf("disk accounting = (%v, %v), want the charge intact", recovered, err)
		}
		// Memory that still carries the charge permits the save.
		keeping := &budget.State{
			SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
			CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
			Attempts:     spent.Attempts,
		}
		hooks, _ = requestedAccountingHooks(keeping)
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err != nil {
			t.Fatalf("a save preserving the known charge must succeed: %v", err)
		}
	})

	t.Run("absent-initialization", func(t *testing.T) {
		journal := requestedTestJournal(t)
		// No document exists. Deliberate initialization preserves every
		// known memory commitment: accounting and retained entries.
		state := &budget.State{
			SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
			Attempts: []budget.Attempt{{
				ID: "old-cr", EpochID: "e", Kind: budget.KindRequested, TS: firstAtTime(),
			}},
		}
		retainedEntry := requestedTestState("old-cr")
		retained := map[string]string{RequestedKey("old-cr"): (&retainedEntry).String()}
		hooks := RequestedSaveHooks{
			Accounting: func() *budget.State { return state },
			Retained:   func() map[string]string { return retained },
		}
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err != nil {
			t.Fatal(err)
		}
		// Fresh readers find the retained entry, the chosen record, and
		// the accounting.
		for _, crUID := range []string{"old-cr", "cr-1"} {
			if _, err := journal.ReadRequestedHistory(context.Background(), crUID, "node-uid", "config-uid"); err != nil {
				t.Fatalf("initialization lost the retained entry for %s: %v", crUID, err)
			}
		}
		if recovered, err := journal.ReadBudgetState(context.Background()); err != nil || recovered == nil {
			t.Fatalf("initialization lost the accounting: %v", err)
		}
		// Without any accounting state the owner cannot show what it
		// must preserve, so initialization fails instead of inventing
		// empty history.
		absent := requestedTestJournal(t)
		if err := absent.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"),
			RequestedSaveHooks{Accounting: func() *budget.State { return nil }}); err == nil {
			t.Fatal("initialization without accounting state must report a failed save")
		}
	})

	t.Run("marker-clear-preserves-history", func(t *testing.T) {
		journal := requestedTestJournal(t)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err != nil {
			t.Fatal(err)
		}
		// Clearing the active marker leaves the retained entry and the
		// budget entries usable for a fresh reader.
		if err := journal.ClearArmingState(context.Background()); err != nil {
			t.Fatal(err)
		}
		fresh, err := NewJournal(journal.dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fresh.ReadRequestedHistory(context.Background(), "cr-1", "node-uid", "config-uid"); err != nil {
			t.Fatalf("marker clearing lost retained history: %v", err)
		}
		if _, err := fresh.ReadArmingState(context.Background()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("size-limit", func(t *testing.T) {
		dir := nodestatetest.TempStateDir(t)
		store, err := nodestate.New(nodestate.ComponentSBR,
			nodestate.WithDir(dir), nodestate.WithMaxDocumentBytes(4000))
		if err != nil {
			t.Fatal(err)
		}
		journal := &Journal{store: store, dir: dir}
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err != nil {
			t.Fatal(err)
		}
		// A second retained entry pushes the document past the limit: the
		// save fails and the earlier entry remains.
		big := requestedTestState("cr-2")
		big.ConfigUID = strings.Repeat("x", 5000)
		if err := journal.SaveRequestedDecision(context.Background(), big, hooks); err == nil {
			t.Fatal("an oversized save must fail")
		}
		if _, err := journal.ReadRequestedHistory(context.Background(), "cr-1", "node-uid", "config-uid"); err != nil {
			t.Fatalf("the earlier entry did not survive the failed save: %v", err)
		}
		oversized, err := journal.ReadRequestedHistory(context.Background(), "cr-2", "node-uid", strings.Repeat("x", 5000))
		if err != nil || oversized != nil {
			t.Fatalf("oversized read = (%v, %v), want trusted absence", oversized, err)
		}
	})

	t.Run("unsupported-marker-preserved", func(t *testing.T) {
		journal := requestedTestJournal(t)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		// Seed an unsupported active-arming payload: a supported
		// document envelope, but a marker the current payload schema
		// cannot read. The combined save must refuse instead of
		// overwriting it (F07, review round 1).
		unsupported := `{"version":2,"phase":"Armed","incidentID":"old"}`
		if err := journal.WriteArmingState(context.Background(), &ArmingState{
			Version: 1, Phase: PhaseArmed, IncidentID: "seed", BeforeBootID: validTestBootID,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := journal.store.Update(context.Background(), func(d *nodestate.Document) error {
			d.Agent.Extra[KeyArmingState] = unsupported
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err == nil {
			t.Fatal("a save over an unsupported active marker must refuse")
		}
		if raw := readRawExtra(t, journal, KeyArmingState); raw != unsupported {
			t.Fatalf("the unsupported marker changed: %q", raw)
		}
		record, err := journal.ReadRequestedHistory(context.Background(), "cr-1", "node-uid", "config-uid")
		if err != nil || record != nil {
			t.Fatalf("the refused save left the retained entry behind: (%v, %v)", record, err)
		}
		// A present but empty marker is unknown consumer history, not
		// absence: the save refuses as well.
		if _, err := journal.store.Update(context.Background(), func(d *nodestate.Document) error {
			d.Agent.Extra[KeyArmingState] = ""
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-2"), hooks); err == nil {
			t.Fatal("a save over a present-but-empty active marker must refuse")
		}
	})

	t.Run("absent-init-restores-known-history", func(t *testing.T) {
		journal := requestedTestJournal(t)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		// An earlier-boot retained record and an unrelated consumer
		// entry exist. This process reads them (so they become trusted
		// memory state), and then the document disappears: two minutes
		// into an outage the file is gone. A new save must restore the
		// known content, and an identical restored choice must keep its
		// no-change behavior (F08, review round 1).
		earlier := requestedTestState("cr-earlier")
		if err := journal.SaveRequestedDecision(context.Background(), earlier, hooks); err != nil {
			t.Fatal(err)
		}
		if err := writeRawExtra(t, journal, "unrelated Consumer", unrelatedConsumerValue); err != nil {
			t.Fatal(err)
		}
		if _, err := journal.ReadRequestedHistory(context.Background(),
			"cr-earlier", "node-uid", "config-uid"); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(journal.Path()); err != nil {
			t.Fatal(err)
		}
		// The identical choice restores through the completed single
		// write: the initialization IS the save (the first durable
		// write carries the complete choice), so the restored-identical
		// call completes as a save rather than reporting a no-change it
		// did not find. The identical replay on the now-existing
		// document keeps its no-change behavior.
		if err := journal.SaveRequestedDecision(context.Background(), earlier, hooks); err != nil {
			t.Fatalf("an identical restored choice err = %v, want the completed save", err)
		}
		if err := journal.SaveRequestedDecision(context.Background(), earlier, hooks); !errors.Is(err, nodestate.ErrNoChange) {
			t.Fatalf("the restored choice's replay = %v, want ErrNoChange on the existing document", err)
		}
		fresh, err := NewJournal(journal.dir)
		if err != nil {
			t.Fatal(err)
		}
		record, err := fresh.ReadRequestedHistory(context.Background(),
			"cr-earlier", "node-uid", "config-uid")
		if err != nil || record == nil {
			t.Fatalf("the known retained record did not survive the initialization: (%v, %v)", record, err)
		}
		if raw := readRawExtra(t, fresh, "unrelated Consumer"); raw != unrelatedConsumerValue {
			t.Fatalf("the unrelated consumer entry did not survive: %q", raw)
		}

		// A fresh process with only retained memory entries restores
		// them the same way on its first save.
		second := requestedTestJournal(t)
		retainedEntry := requestedTestState("cr-retained")
		hooks2 := RequestedSaveHooks{
			Accounting: emptyAccounting,
			Retained: func() map[string]string {
				return map[string]string{RequestedKey("cr-retained"): (&retainedEntry).String()}
			},
		}
		if err := second.SaveRequestedDecision(context.Background(), requestedTestState("cr-new"), hooks2); err != nil {
			t.Fatal(err)
		}
		for _, crUID := range []string{"cr-retained", "cr-new"} {
			if _, err := second.ReadRequestedHistory(context.Background(), crUID, "node-uid", "config-uid"); err != nil {
				t.Fatalf("retained entry for %s lost: %v", crUID, err)
			}
		}
		if record, err := second.ReadRequestedHistory(context.Background(),
			"cr-retained", "node-uid", "config-uid"); err != nil || record.BeforeBootID != retainedEntry.BeforeBootID {
			t.Fatalf("the restored retained record drifted: (%v, %v)", record, err)
		}
	})

	t.Run("absent-init-with-current-choice-is-complete", func(t *testing.T) {
		// F25, review round 2: the production retained hook contains
		// the JUST-CHOSEN entry. Round 1's initialization persisted
		// only that key and the combined update returned no-change
		// with a marker-less, budget-less partial choice. The corrected
		// initialization writes the COMPLETE combined state - retained
		// entries, active chosen marker, state version, and accounting -
		// so the no-change result certifies the complete document.
		journal := requestedTestJournal(t)
		chosen := requestedTestState("cr-current")
		hooks := RequestedSaveHooks{
			Accounting: emptyAccounting,
			Retained: func() map[string]string {
				return map[string]string{RequestedKey(chosen.IncidentID): (&chosen).String()}
			},
		}
		// The initialization restored the COMPLETE combined state -
		// retained entry, active marker, state version, and accounting -
		// so F25's rule returns no-change exactly here: the save
		// certifies a complete document, never a marker-less partial.
		if err := journal.SaveRequestedDecision(context.Background(), chosen, hooks); err != nil && !errors.Is(err, nodestate.ErrNoChange) {
			t.Fatal(err)
		}
		fresh, err := NewJournal(journal.dir)
		if err != nil {
			t.Fatal(err)
		}
		res, err := fresh.store.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Document.Agent.Extra[KeyArmingState]; got != chosen.String() {
			t.Fatalf("the initialized marker = %q, want the chosen payload", got)
		}
		if got := res.Document.Agent.Extra[KeyBudgetState]; got == "" {
			t.Fatal("the initialized document carries no accounting snapshot")
		}
		if got := res.Document.Agent.Extra[KeyStateVersion]; got != SBRStateVersion {
			t.Fatalf("the initialized state version = %q", got)
		}
		record, err := fresh.ReadRequestedHistory(context.Background(), "cr-current", "node-uid", "config-uid")
		if err != nil || record == nil {
			t.Fatalf("the initialized retained entry = (%v, %v)", record, err)
		}
		// The identical replay must return no-change against the
		// COMPLETE state - never a partial one.
		if err := fresh.SaveRequestedDecision(context.Background(), chosen, hooks); !errors.Is(err, nodestate.ErrNoChange) {
			t.Fatalf("identical replay err = %v, want ErrNoChange", err)
		}
		// F30, review round 3: an identical retained choice is a COMPLETED
		// transaction in a trusted document. The replay returns no-change
		// unconditionally and repairs NOTHING - the round 2 test asserted
		// the opposite here, restoring a deleted marker through the
		// replay, which the pinned contract forbids. A cleared marker
		// stays cleared by the replay; only the separate accounting write
		// owns dirty state.
		if _, err := fresh.store.Update(context.Background(), func(d *nodestate.Document) error {
			delete(d.Agent.Extra, KeyArmingState)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := fresh.SaveRequestedDecision(context.Background(), chosen, hooks); !errors.Is(err, nodestate.ErrNoChange) {
			t.Fatalf("identical replay with a cleared marker err = %v, want ErrNoChange without repair (F30)", err)
		}
		if got, rerr := fresh.ReadArmingState(context.Background()); rerr == nil && got != nil {
			t.Fatalf("the identical replay repaired the cleared marker: %+v", *got)
		}
		// A changed accounting snapshot never rewrites the transaction
		// either: the replay stays no-change and the budget bytes stay
		// the initialization's own.
		before := readRawExtra(t, fresh, KeyBudgetState)
		later := RequestedSaveHooks{
			Accounting: func() *budget.State {
				return &budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
					CurrentEpoch: &budget.Epoch{ID: "later-epoch"}}
			},
			Retained: hooks.Retained,
		}
		if err := fresh.SaveRequestedDecision(context.Background(), chosen, later); !errors.Is(err, nodestate.ErrNoChange) {
			t.Fatalf("identical replay with changed accounting err = %v, want ErrNoChange without rewrite (F30)", err)
		}
		if after := readRawExtra(t, fresh, KeyBudgetState); after != before {
			t.Fatalf("the identical replay rewrote the accounting: %q became %q", before, after)
		}
		// The separate admitted accounting write owns the dirty state:
		// it persists the later snapshot on its own path.
		if err := fresh.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			return later.Accounting(), nil
		}); err != nil {
			t.Fatalf("the separate accounting write failed: %v", err)
		}
		if after := readRawExtra(t, fresh, KeyBudgetState); after == before {
			t.Fatal("the separate accounting write never persisted the later snapshot")
		}
	})

	t.Run("present-empty-budget-payload-preserved", func(t *testing.T) {
		// F28, review round 2: a trusted document with a PRESENT but
		// empty budget entry is unreadable consumer state. Every writer
		// that replaces the accounting must refuse; the bytes stay.
		journal := requestedTestJournal(t)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-seed"), hooks); err != nil {
			t.Fatal(err)
		}
		if _, err := journal.store.Update(context.Background(), func(d *nodestate.Document) error {
			d.Agent.Extra[KeyBudgetState] = ""
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// The combined requested save refuses.
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err == nil {
			t.Fatal("a save over a present-empty budget payload must refuse")
		}
		if raw := readRawExtra(t, journal, KeyBudgetState); raw != "" {
			t.Fatalf("the present-empty budget payload changed: %q", raw)
		}
		// The accounting mirror writer refuses too: present-empty is
		// not a decodable recovered state.
		if err := journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			next := budget.State{SchemaVersion: budget.SchemaVersion, HistoryKnown: true}
			return &next, nil
		}); err == nil {
			t.Fatal("a budget write over a present-empty payload must refuse")
		}
		if raw := readRawExtra(t, journal, KeyBudgetState); raw != "" {
			t.Fatalf("the present-empty budget payload changed after the refused mirror write: %q", raw)
		}
	})

	t.Run("charge-preservation-export", func(t *testing.T) {
		// The exported charge-preservation helper backs both the
		// combined save and every accounting mirror write: a disk
		// charge held for this Node survives only when memory carries
		// it (F05, review round 1).
		charged := time.Unix(1000000, 0).UTC()
		chargedForNode := budget.Attempt{
			ID: "incident-1", EpochID: "e1", Kind: budget.KindAutonomous,
			NodeUID: "node-uid", Counted: true, TS: charged,
		}
		disk := &budget.State{
			SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
			CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
			Attempts:     []budget.Attempt{chargedForNode},
		}
		if AccountingPreservesCharge(disk, nil, "node-uid") {
			t.Fatal("memory that lost a known disk charge must not pass the check")
		}
		memory := &budget.State{
			SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
			CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
			Attempts:     []budget.Attempt{chargedForNode},
		}
		if !AccountingPreservesCharge(disk, memory, "node-uid") {
			t.Fatal("memory carrying the charge must pass the check")
		}
		// A foreign epoch is droppable: the merged recovery rule owns
		// that state, and its absence in memory is intended.
		foreign := budget.Attempt{
			ID: "incident-2", EpochID: "e1", Kind: budget.KindAutonomous,
			NodeUID: "other-node", Counted: true, TS: charged,
		}
		foreignDisk := &budget.State{
			SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
			CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
			Attempts:     []budget.Attempt{foreign},
		}
		if !AccountingPreservesCharge(foreignDisk, nil, "node-uid") {
			t.Fatal("a foreign epoch charge must not block the mirror")
		}
	})
}

// requestedAccountingHooksPair returns hooks without exposing the setter to
// callers that do not use it.
func requestedAccountingHooksPair(state *budget.State) RequestedSaveHooks {
	hooks, _ := requestedAccountingHooks(state)
	return hooks
}

// unrelatedConsumerValue seeds an Agent.Extra entry the requested save must
// never touch or lose.
const unrelatedConsumerValue = "keep-me"

// firstAtTime is a fixed charge time for test accounting states.
func firstAtTime() time.Time { return time.Unix(1000000, 0).UTC() }

// writeRawRequested plants a raw payload at one retained key, bypassing the
// strict writer so the reader's filtering can be exercised on hostile input.
func writeRawRequested(t *testing.T, j *Journal, crUID, raw string) error {
	t.Helper()
	return writeRawExtra(t, j, RequestedKey(crUID), raw)
}

func writeRawExtra(t *testing.T, j *Journal, key, value string) error {
	t.Helper()
	_, err := j.store.Update(context.Background(), func(doc *nodestate.Document) error {
		if doc.Agent.Extra == nil {
			doc.Agent.Extra = make(map[string]string)
		}
		doc.Agent.Extra[key] = value
		return nil
	})
	return err
}

func readRawExtra(t *testing.T, j *Journal, key string) string {
	t.Helper()
	res, err := j.store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res.Document.Agent.Extra[key]
}

// chargedTestState is a disk accounting one node's memory may or may not
// know: a counted autonomous charge bound to node-uid from epoch e1.
func chargedTestState() *budget.State {
	charged := time.Unix(1000000, 0).UTC()
	return &budget.State{
		SchemaVersion: budget.SchemaVersion, HistoryKnown: true,
		CurrentEpoch: &budget.Epoch{ID: "e1", AutonomousCharged: true, LastChargeAt: charged},
		Attempts: []budget.Attempt{{
			ID: "incident-1", EpochID: "e1", Kind: budget.KindAutonomous,
			NodeUID: "node-uid", Counted: true, TS: charged,
		}},
	}
}

// Absent-history initialization and the independent budget writer must
// decode and check the CACHED protected accounting BEFORE replacing it
// (F33, review round 3): the last trusted document can carry a budget entry
// the live memory cannot preserve - for example after a load that timed out
// and finished later - and an absent file must not silently replace it with
// a fresh ledger that forgot a known charge or an unsupported payload.
func TestAbsentHistoryPreservesCachedAccounting(t *testing.T) {
	t.Run("the requested initializer refuses an unpreservable cached charge", func(t *testing.T) {
		journal := requestedTestJournal(t)
		// A trusted on-disk charge this process's memory does not know.
		if err := journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			return chargedTestState(), nil
		}); err != nil {
			t.Fatal(err)
		}
		// The file vanishes; the process keeps its trusted memory.
		if err := os.Remove(journal.Path()); err != nil {
			t.Fatal(err)
		}
		chosen := requestedTestState("cr-new")
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), chosen, hooks); err == nil {
			t.Fatal("an initialization over a cached charge that memory cannot preserve must refuse (F33)")
		}
		// Memory that KNOWS the charge initializes: the same cached
		// state carried in memory passes its own preservation check.
		known, _ := requestedAccountingHooks(chargedTestState())
		if err := journal.SaveRequestedDecision(context.Background(), chosen, known); err != nil {
			t.Fatalf("the preserving initialization failed: %v", err)
		}
	})

	t.Run("the requested initializer refuses an unsupported cached payload", func(t *testing.T) {
		journal := requestedTestJournal(t)
		// The timed-out-load shape: lastTrusted holds a document whose
		// budget entry is present but unreadable, and no file exists.
		cached := &nodestate.Document{}
		cached.Agent.Extra = map[string]string{KeyBudgetState: ""}
		journal.rememberTrusted(cached)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err == nil {
			t.Fatal("an initialization over an unsupported cached payload must refuse (F33)")
		}
	})

	t.Run("the budget writer feeds the cached charge to its mutation", func(t *testing.T) {
		journal := requestedTestJournal(t)
		if err := journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			return chargedTestState(), nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(journal.Path()); err != nil {
			t.Fatal(err)
		}
		sawCharge := false
		err := journal.WriteBudgetState(context.Background(), func(recovered *budget.State) (*budget.State, error) {
			sawCharge = recovered != nil && recovered.CurrentEpoch != nil && recovered.CurrentEpoch.AutonomousCharged
			if recovered != nil && !AccountingPreservesCharge(recovered, emptyAccounting(), "node-uid") {
				return nil, errors.New("the write refuses: memory cannot preserve the recovered charge")
			}
			return emptyAccounting(), nil
		})
		if !sawCharge {
			t.Fatal("the absent-history mutation did not receive the cached protected accounting (F33)")
		}
		if err == nil {
			t.Fatal("the mirror-preserving mutation accepted an unpreservable cached charge")
		}
	})

	t.Run("the requested initializer refuses an unsupported cached marker", func(t *testing.T) {
		// F37, review round 4: the last trusted document can carry an
		// active arming marker that an envelope-only reader - the budget
		// reader - preserved without decoding. Absent-history
		// initialization must not silently replace that protected
		// consumer payload: an empty, unreadable, or unsupported cached
		// marker refuses the initialization, exactly as the
		// existing-document mutation does. A supported cached marker
		// initializes normally behind the chosen choice.
		journal := requestedTestJournal(t)
		unsupported := `{"version":999,"phase":"Armed","incidentID":"cr-old","beforeBootID":"` + validTestBootID + `"}`
		cached := &nodestate.Document{}
		cached.Agent.Extra = map[string]string{KeyArmingState: unsupported}
		journal.rememberTrusted(cached)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-1"), hooks); err == nil {
			t.Fatal("an initialization over an unsupported cached marker must refuse (F37)")
		}
		// A present-but-empty cached marker refuses as well.
		empty := &nodestate.Document{}
		empty.Agent.Extra = map[string]string{KeyArmingState: ""}
		journal.rememberTrusted(empty)
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-2"), hooks); err == nil {
			t.Fatal("an initialization over a present-empty cached marker must refuse (F37)")
		}
		// A SUPPORTED cached marker initializes: the validated payload is
		// replaced by the chosen choice's marker after the check.
		supported := requestedTestState("cr-old")
		supported.Source = SourceAutonomous
		valid := &nodestate.Document{}
		valid.Agent.Extra = map[string]string{KeyArmingState: supported.String()}
		journal.rememberTrusted(valid)
		chosen := requestedTestState("cr-3")
		if err := journal.SaveRequestedDecision(context.Background(), chosen, hooks); err != nil && !errors.Is(err, nodestate.ErrNoChange) {
			t.Fatalf("the initialization over a supported cached marker failed: %v", err)
		}
		marker, err := journal.ReadArmingState(context.Background())
		if err != nil || marker == nil || marker.IncidentID != chosen.IncidentID {
			t.Fatalf("the initialized marker = (%v, %v)", marker, err)
		}
	})

	t.Run("the budget writer refuses an unsupported cached payload", func(t *testing.T) {
		journal := requestedTestJournal(t)
		cached := &nodestate.Document{}
		cached.Agent.Extra = map[string]string{KeyBudgetState: ""}
		journal.rememberTrusted(cached)
		err := journal.WriteBudgetState(context.Background(), func(*budget.State) (*budget.State, error) {
			return emptyAccounting(), nil
		})
		if err == nil {
			t.Fatal("a budget write over an unsupported cached payload must refuse (F33)")
		}
	})
}

// The first durable write of an absent-history initialization is COMPLETE:
// the chosen request's retained key lands with the marker and accounting in
// one write, without relying on the optional retained hook the caller may
// omit. A conflicting cached retained record refuses BEFORE anything is
// written, exactly as an existing-file write would.
func TestAbsentInitializationWritesTheCompleteChoice(t *testing.T) {
	t.Run("no retained hook still persists the chosen request", func(t *testing.T) {
		journal := requestedTestJournal(t) // absent file, no cached history
		chosen := requestedTestState("cr-l")
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		hooks.Retained = nil // the optional hook is omitted entirely
		if err := journal.SaveRequestedDecision(context.Background(), chosen, hooks); err != nil {
			t.Fatalf("the complete first write failed without any retained hook: %v", err)
		}
		fresh, err := NewJournal(journal.dir)
		if err != nil {
			t.Fatal(err)
		}
		arming, err := fresh.ReadRequestedHistory(context.Background(), "cr-l", "node-uid", "config-uid")
		if err != nil || arming == nil {
			t.Fatalf("the first write left the request unprovable: (%v, %v)", arming, err)
		}
	})

	t.Run("a fresh absent-history save completes as a fresh save", func(t *testing.T) {
		journal := requestedTestJournal(t)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-fresh"), hooks)
		if err != nil {
			t.Fatalf("a fresh deliberate initialization must complete, not report no-change: %v", err)
		}
		// The identical replay on the now-existing document remains a
		// no-change.
		if err := journal.SaveRequestedDecision(context.Background(), requestedTestState("cr-fresh"), hooks); !errors.Is(err, nodestate.ErrNoChange) {
			t.Fatalf("the replay = %v, want the no-change", err)
		}
	})

	t.Run("a conflicting cached retained record refuses before the first write", func(t *testing.T) {
		journal := requestedTestJournal(t)
		// lastTrusted holds an EARLIER record for the same request; the
		// file vanished after this process read it.
		stale := requestedTestState("cr-conflict")
		stale.BeforeBootID = "aaaaaaaa-1111-2222-3333-444444444444"
		cached := &nodestate.Document{}
		cached.Agent.Extra = map[string]string{RequestedKey("cr-conflict"): stale.String()}
		journal.rememberTrusted(cached)
		chosen := requestedTestState("cr-conflict")
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		err := journal.SaveRequestedDecision(context.Background(), chosen, hooks)
		if !errors.Is(err, ErrRequestedConflict) {
			t.Fatalf("the save = %v, want the retained-record conflict", err)
		}
		if _, statErr := os.Stat(journal.Path()); statErr == nil {
			t.Fatal("the refused initialization left a durable document behind")
		}
	})

	t.Run("a matching cached retained record initializes as a fresh save", func(t *testing.T) {
		journal := requestedTestJournal(t)
		chosen := requestedTestState("cr-match")
		cached := &nodestate.Document{}
		cached.Agent.Extra = map[string]string{RequestedKey("cr-match"): chosen.String()}
		journal.rememberTrusted(cached)
		hooks, _ := requestedAccountingHooks(emptyAccounting())
		if err := journal.SaveRequestedDecision(context.Background(), chosen, hooks); err != nil {
			t.Fatalf("a cached record matching the choice must initialize cleanly: %v", err)
		}
	})
}
