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

package e2e

// S5: the autonomous reset path (groups 10, 11, 12, 17, 28, and the ledger
// epoch mechanism of 29).
//
// A combined outage is produced with the fixture's real device fault plus a
// node-level API egress drop. The agent's own reboot command stops kubelet,
// and the standing reboot watcher completes the simulated reboot through its
// documented delay fallback. Kind cannot produce a new kernel boot ID, so
// ended-boot semantics are not reachable here; the journal and the ledger
// carry the history assertions instead, exactly as the approved design
// records for groups 28 and 29.

import (
	"encoding/json"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
)

var _ = Describe("BlockPerNode S5: autonomous reset", Ordered, SpecPriority(2), Label("e2e", "bpn", "s5"), func() {
	var workers []string

	BeforeAll(func() {
		bpnCheckSuitePreconditions("S5")
		workers = bpnWorkers()
		Expect(workers).To(HaveLen(3), "S5 needs three selected workers")
	})
	AfterEach(func() {
		for _, node := range workers {
			bpnUnblockAPIFromNode(node)
			bpnFaultBestEffort(node, "restore")
		}
	})

	It("resets in a combined outage, keeps the trusted history, and repeats only when history is unknown", func() {
		target := workers[0]
		// Startup loads decisions into memory. Remove old test history first.
		bpnClearJournal(target)
		config := bpnNewConfig(bpnConfigOptions{
			name:                   "bpn-s5-autonomous",
			peerCordonDelay:        5 * time.Second,
			peerOOSDelay:           5 * time.Second,
			gracePeriodZero:        true,
			recoveryPeriod:         20 * time.Second,
			sbrTimeoutSeconds:      10,
			maxConsecutiveFailures: 2,
		})

		By("checking the clean autonomous history")
		bootID := bpnHostBootID(target)
		firstStart := bpnContainerStart(target)
		Expect(bpnArmingState(target)).To(BeNil(), "no arming record may exist before the outage")

		By("checking the watchdog qualification evidence before the outage (group 28)")
		// A null device cannot pass real watchdog ioctls. Check the explicit
		// no-coverage result, never claim hardware qualification on Kind.
		qualifiedLogs := bpnAgentLogs(config.Name, target)
		Expect(qualifiedLogs).To(ContainSubstring("watchdog is not qualified"))
		Expect(qualifiedLogs).NotTo(ContainSubstring("Failed to pet watchdog"),
			"watchdog feeding must never fail")

		By("starting the combined outage: storage failure and API loss from the target")
		// The hang fault suspends the probe volume's mapping: I/O stalls, the
		// probe times out, and the storage-unhealthy verdict forms. The error
		// fault is avoided because error-target mappings wedge the fixture's
		// cleanup on this kernel.
		bpnFault(target, "hang")
		bpnBlockAPIFromNode(target)
		DeferCleanup(func() {
			bpnUnblockAPIFromNode(target)
			bpnFaultBestEffort(target, "restore")
		})

		By("requiring the autonomous decision before accepting a watcher restart as evidence")
		Eventually(func() map[string]any {
			return bpnArmingState(target)
		}, 2*time.Minute, 2*time.Second).ShouldNot(BeNil(),
			"API loss alone can trigger the Kind watcher, but cannot prove an autonomous decision")
		Eventually(func() map[string]any {
			return bpnBudgetState(target)
		}, 20*time.Second, time.Second).ShouldNot(BeNil(), "the real autonomous charge must reach the journal")
		decisionJournal := bpnReadJournal(target)
		bpnFault(target, "restore")

		By("waiting for the agent's own reboot to be completed by the watcher's container restart")
		Eventually(func() bool {
			return !bpnContainerStart(target).Equal(firstStart)
		}, 6*time.Minute, 10*time.Second).Should(BeTrue(),
			"the combined outage must drive the autonomous reset")
		bpnWaitNodeReady(target, 6*time.Minute)
		bpnUnblockAPIFromNode(target)
		bpnWaitAgentPreflight(config.Name, target)

		By("checking the committed decision and the charge in the journal")
		arming := bpnArmingState(target)
		Expect(arming).NotTo(BeNil(), "the autonomous decision must be recorded in the journal")
		Expect(arming["phase"]).To(Equal(string(bootunit.PhaseArmed)))
		Expect(arming["source"]).To(Equal(bootunit.SourceAutonomous))
		Expect(arming["beforeBootID"]).To(Equal(bootID))
		secondStart := bpnContainerStart(target)
		budget := bpnBudgetState(target)
		Expect(budget).NotTo(BeNil(), "the reset-budget ledger must be persisted")
		attempts, ok := budget["attempts"].([]any)
		Expect(ok).To(BeTrue(), "the ledger must hold attempts: %v", budget)
		counted := false
		for _, entry := range attempts {
			attempt, ok := entry.(map[string]any)
			Expect(ok).To(BeTrue())
			if attempt["kind"] == "Autonomous" && attempt["counted"] == true {
				counted = true
			}
		}
		Expect(counted).To(BeTrue(), "the autonomous attempt must be counted in the ledger")

		By("checking the simulated reset preserved the per-node null watchdog")
		Expect(bpnNodeExecE(target, "stat -c '%t:%T' /dev/watchdog")).To(Equal("1:3"))

		By("holding the outage again: trusted history must suppress a second reset (group 11)")
		// The strong suppression evidence is the journal, not the container
		// start time: the reboot watcher restarts the container of any node
		// that goes NotReady, and a node whose kubelet loses the API can look
		// like a reset without being one. A second reset would write a second
		// autonomous arming record and a second counted attempt.
		recordedIncident := bpnArmingState(target)["incidentID"]
		Expect(recordedIncident).NotTo(BeEmpty())
		// Kind retains the kernel boot ID. Seed only the ended-boot comparison.
		// Keep the real attempt and its charge from the deployed agent.
		arming["beforeBootID"] = bpnValidBootIDVariant(bootID)
		armingJSON, err := json.Marshal(arming)
		Expect(err).NotTo(HaveOccurred())
		decisionJournal["agent"].(map[string]any)["extra"].(map[string]any)[bootunit.KeyArmingState] = string(armingJSON)
		bpnBlockAPIFromNode(target)
		bpnWriteJournalDoc(target, decisionJournal)
		bpnUnblockAPIFromNode(target)
		bpnRestartAgentContainer(config.Name, target)
		bpnFault(target, "hang")
		bpnBlockAPIFromNode(target)
		Eventually(func() string {
			return bpnAgentLogs(config.Name, target)
		}, time.Minute, 2*time.Second).Should(
			ContainSubstring("BlockPerNode autonomous reset is not permitted; feeding continues"),
			"the saved allowance must prevent a new decision after fresh combined-outage checks")
		Consistently(func() any {
			return bpnArmingState(target)["incidentID"]
		}, 20*time.Second, 2*time.Second).Should(Equal(recordedIncident))
		bpnUnblockAPIFromNode(target)
		suppressedArming := bpnArmingState(target)
		Expect(suppressedArming).NotTo(BeNil(), "the recorded decision must survive the second outage")
		Expect(suppressedArming["incidentID"]).To(Equal(recordedIncident),
			"trusted history must keep the same recorded attempt: no second reset decision")
		suppressedBudget := bpnBudgetState(target)
		Expect(suppressedBudget).NotTo(BeNil())
		countedAttempts := 0
		suppressedAttempts, ok := suppressedBudget["attempts"].([]any)
		Expect(ok).To(BeTrue(), "the ledger must hold attempts: %v", suppressedBudget)
		for _, entry := range suppressedAttempts {
			attempt, ok := entry.(map[string]any)
			Expect(ok).To(BeTrue())
			if attempt["kind"] == "Autonomous" && attempt["counted"] == true {
				countedAttempts++
			}
		}
		Expect(countedAttempts).To(Equal(1),
			"the ledger must still hold exactly one counted autonomous attempt after the second outage")

		By("restoring storage and watching the ledger epoch clear (group 29)")
		bpnFault(target, "restore")
		bpnUnblockAPIFromNode(target)
		Eventually(func() bool {
			state := bpnBudgetState(target)
			if state == nil {
				return false
			}
			epoch, ok := state["currentEpoch"]
			return !ok || epoch == nil
		}, 2*time.Minute, 5*time.Second).Should(BeTrue(),
			"sustained healthy storage for the recovery period must clear the outage epoch")

		By("breaking the journal and restarting the agent: unknown history with the API still reachable (groups 12, 17)")
		corruptBytes := bpnJournalRaw(target)
		Expect(corruptBytes).NotTo(BeEmpty())
		bpnBreakJournal(target)
		bpnRestartAgentContainer(config.Name, target)
		bpnWaitAgentPreflight(config.Name, target)
		secondStart = bpnContainerStart(target)
		replacementPod := bpnAgentPodOn(config.Name, target)
		Expect(replacementPod).NotTo(BeNil())
		_, containerID, found := strings.Cut(replacementPod.Status.ContainerStatuses[0].ContainerID, "://")
		Expect(found).To(BeTrue())
		replacementLogs := strings.TrimSpace(bpnNodeExecE(target,
			"crictl inspect -o go-template --template '{{.status.logPath}}' "+containerID))
		Expect(replacementLogs).To(HavePrefix("/"))
		startupLogs, err := bpnReadNodeFile(target, replacementLogs)
		Expect(err).NotTo(HaveOccurred())
		Expect(startupLogs).To(ContainSubstring("Starting BlockPerNode private probe"))
		bpnFault(target, "hang")
		// The replacement agent starts with the API reachable: unknown history
		// and storage failure alone never reset (the decision table feeds).
		Consistently(func() bool {
			return bpnContainerStart(target).Equal(secondStart)
		}, 20*time.Second, 5*time.Second).Should(BeTrue(),
			"storage failure alone never resets: the decision table requires API unavailability")

		By("re-forming the combined outage: unknown history must permit a fresh attempt")
		bpnBlockAPIFromNode(target)
		Eventually(func() (string, error) {
			return bpnReadNodeFile(target, replacementLogs)
		}, 2*time.Minute, 2*time.Second).Should(ContainSubstring("continuing the committed reset"),
			"the fresh agent must choose a reset despite failed journal writes")
		bpnFault(target, "restore")
		Eventually(func() bool {
			return !bpnContainerStart(target).Equal(secondStart)
		}, 6*time.Minute, 10*time.Second).Should(BeTrue(),
			"unknown history must permit another reset after the fresh checks")
		Expect(bpnJournalRaw(target)).To(Equal("this is not json { "),
			"writing onto a corrupt journal must be refused: the corrupt bytes stay untouched")

		By("restoring the node and leaving no faults or egress rules behind")
		bpnFault(target, "restore")
		bpnUnblockAPIFromNode(target)
		bpnWaitNodeReady(target, 6*time.Minute)
		bpnWaitAgentPod(config.Name, target, 3*time.Minute)
		thirdStart := bpnContainerStart(target)
		Consistently(func() bool {
			return bpnContainerStart(target).Equal(thirdStart)
		}, 30*time.Second, 5*time.Second).Should(BeTrue(),
			"with storage and API healthy the node must keep feeding")
	})
})
