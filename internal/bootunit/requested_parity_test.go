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
	"testing"

	"github.com/medik8s/common/pkg/nodestate"
	"github.com/medik8s/common/pkg/nodestate/nodestatetest"
)

// TestRequestedServiceParity proves the enabled boot service's evaluator is
// source-blind: equivalent requested and autonomous markers produce identical
// arming decisions and identical rejoin-relevant evidence at every tier. The
// service grants no request permission and implements no CR boot checks; it
// only reads the active marker's form.
func TestRequestedServiceParity(t *testing.T) {
	parityJournal := func(t *testing.T, source string) *ArmingSnapshot {
		t.Helper()
		j, err := NewJournal(nodestatetest.TempStateDir(t))
		if err != nil {
			t.Fatal(err)
		}
		if err := j.WriteArmingState(context.Background(), &ArmingState{
			Version: 1, Phase: PhaseArmed, Source: source,
			IncidentID: "incident-1", NodeUID: "node-uid", BeforeBootID: validTestBootID,
		}); err != nil {
			t.Fatal(err)
		}
		return j.ReadForArming(context.Background(), "node-uid")
	}

	t.Run("an armed requested marker arms exactly like an autonomous one", func(t *testing.T) {
		autonomous := EvaluateArming(parityJournal(t, SourceAutonomous))
		requested := EvaluateArming(parityJournal(t, SourceRequested))
		if autonomous.Armed != requested.Armed {
			t.Fatalf("autonomous = %+v, requested = %+v; the evaluator is not source-blind", autonomous, requested)
		}
		if !requested.Armed {
			t.Fatal("an armed requested marker must arm the boot unit")
		}
	})

	t.Run("the marker form is identical for both sources", func(t *testing.T) {
		autonomous := parityJournal(t, SourceAutonomous)
		requested := parityJournal(t, SourceRequested)
		if !autonomous.HasArmingState() || !requested.HasArmingState() {
			t.Fatal("one of the sources lost its arming state")
		}
		a, r := autonomous.Arming(), requested.Arming()
		if a.Phase != r.Phase || a.Version != r.Version ||
			a.NodeUID != r.NodeUID || a.IncidentID != r.IncidentID ||
			a.BeforeBootID != r.BeforeBootID {
			t.Fatalf("marker forms differ: %+v vs %+v", *a, *r)
		}
		if a.Source == r.Source {
			t.Fatal("the fixtures must vary only in source")
		}
	})

	t.Run("a cleared requested marker behaves like a cleared autonomous one", func(t *testing.T) {
		for _, source := range []string{SourceAutonomous, SourceRequested} {
			j, err := NewJournal(nodestatetest.TempStateDir(t))
			if err != nil {
				t.Fatal(err)
			}
			if err := j.store.Write(context.Background(),
				nodestate.NewDocument(nodestate.ComponentSBR)); err != nil {
				t.Fatal(err)
			}
			cleared := &ArmingState{
				Version: 1, Phase: PhaseCleared, Source: source, IncidentID: "incident-1",
			}
			if _, err := j.store.Update(context.Background(), func(d *nodestate.Document) error {
				stampArming(d, cleared)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			snap := j.ReadForArming(context.Background(), "node-uid")
			if snap.HasArmingState() {
				t.Fatalf("a cleared %s marker must not arm", source)
			}
			if snap.JournalUnusable() {
				t.Fatalf("a cleared %s marker made the journal unusable", source)
			}
		}
	})
}
