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

package blockpernode

import (
	"testing"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
)

// TestRequestedServiceParity (rejoin half) proves the rejoin release is source-blind:
// a pending-reset decision of either source postpones the release identically,
// and a stale decision of either source releases identically. The rejoin path
// grants no request permission and implements no CR boot checks; it reads the
// active marker's form.
func TestRequestedServiceParity(t *testing.T) {
	const currentBoot = "11111111-1111-4111-8111-111111111111"
	const earlierBoot = "22222222-2222-4222-8222-222222222222"

	releaser := func() *RejoinReleaser {
		return &RejoinReleaser{
			Trust:    rejoinTestTrust(t),
			NodeName: "node",
			NodeUID:  "node-uid",
			BootID:   func() string { return currentBoot },
		}
	}

	t.Run("a same-boot pending reset holds the release for either source", func(t *testing.T) {
		for _, source := range []string{bootunit.SourceAutonomous, bootunit.SourceRequested} {
			r := releaser()
			arming := &bootunit.ArmingState{
				Version: 1, Phase: bootunit.PhaseArmed, Source: source,
				IncidentID: "incident-1", BeforeBootID: currentBoot,
			}
			if !r.isPendingReset(arming) {
				t.Fatalf("a same-boot %s pending reset must hold the release", source)
			}
		}
	})

	t.Run("an earlier-boot decision releases identically for either source", func(t *testing.T) {
		for _, source := range []string{bootunit.SourceAutonomous, bootunit.SourceRequested} {
			r := releaser()
			arming := &bootunit.ArmingState{
				Version: 1, Phase: bootunit.PhaseArmed, Source: source,
				IncidentID: "incident-1", BeforeBootID: earlierBoot,
			}
			if r.isPendingReset(arming) {
				t.Fatalf("an earlier-boot %s decision must not hold the release", source)
			}
		}
	})

	t.Run("a cleared marker never holds the release, for either source", func(t *testing.T) {
		for _, source := range []string{bootunit.SourceAutonomous, bootunit.SourceRequested} {
			r := releaser()
			arming := &bootunit.ArmingState{
				Version: 1, Phase: bootunit.PhaseCleared, Source: source,
				IncidentID: "incident-1", BeforeBootID: currentBoot,
			}
			if r.isPendingReset(arming) {
				t.Fatalf("a cleared %s marker must not read as a pending reset", source)
			}
		}
	})
}
