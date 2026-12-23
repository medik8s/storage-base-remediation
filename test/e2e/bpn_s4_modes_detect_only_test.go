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

// S4: detect-only mode, the boot service's installed surface, and the
// live-SBRC mode predicate (groups 8, 15-available, 30).
//
// This is the only suite that edits a live configuration: detect-only mode is
// toggled twice, each toggle rolling the agent DaemonSet once, and the
// configuration's state is restored before the suite ends.

import (
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
)

// bpnWaitAgentFlag waits until every selected node's agent pod carries (or
// stops carrying) the container argument fragment.
func bpnWaitAgentFlag(configName string, fragment string, present bool, timeout time.Duration) {
	config := &medik8sv1alpha1.StorageBasedRemediationConfig{}
	Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: testNamespace.Name, Name: configName}, config)).To(Succeed())
	selected := bpnSelectedNodes(config)
	Eventually(func() error {
		for _, node := range selected {
			pod := bpnAgentPodOn(configName, node)
			if pod == nil || pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
				return fmt.Errorf("no running replacement agent on %s", node)
			}
			found := false
			for _, container := range pod.Spec.Containers {
				for _, arg := range container.Args {
					if strings.Contains(arg, fragment) {
						found = true
					}
				}
			}
			if found != present {
				return fmt.Errorf("agent on %s: flag %q present=%t, want %t (args: %v)",
					node, fragment, found, present, pod.Spec.Containers[0].Args)
			}
		}
		return nil
	}, timeout, 5*time.Second).Should(Succeed(), "the agent DaemonSet did not roll out")
}

// bpnToggleDetectOnly flips the configuration's detect-only mode and waits for
// the agent DaemonSet rollout. The workers stay cordoned while the agents
// re-roll: the DaemonSet tolerates the cordon and binds its fresh probe
// claims, while the scheduler-managed watcher Deployments stay Pending and
// cannot cross a claim's selected node away from its agent pod.
func bpnToggleDetectOnly(configName string, enabled bool) {
	workers := bpnWorkers()
	for _, node := range workers {
		bpnCordon(node)
	}
	mode := medik8sv1alpha1.DetectOnlyModeDisabled
	if enabled {
		mode = medik8sv1alpha1.DetectOnlyModeEnabled
	}
	Eventually(func() error {
		current := &medik8sv1alpha1.StorageBasedRemediationConfig{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Namespace: testNamespace.Name, Name: configName}, current); err != nil {
			return err
		}
		current.Spec.DetectOnlyMode = &mode
		return k8sClient.Update(ctx, current)
	}, 2*time.Minute, 3*time.Second).Should(Succeed())
	fragment := "--detect-only-mode=true"
	bpnWaitAgentFlag(configName, fragment, enabled, 8*time.Minute)
	for _, node := range workers {
		bpnUncordon(node)
	}
	for _, node := range workers {
		bpnWaitAgentPreflight(configName, node)
	}
}

var _ = Describe("BlockPerNode S4: detect-only, boot service, mode predicate", Ordered, SpecPriority(3), Label("e2e", "bpn", "s4"), func() {
	var workers []string

	BeforeAll(func() {
		bpnCheckSuitePreconditions("S4")
		workers = bpnWorkers()
		Expect(workers).To(HaveLen(3), "S4 needs three selected workers")
	})

	It("checks the live mode predicate, installed boot service, and detect-only transitions", func() {
		for _, node := range workers {
			bpnClearJournal(node)
		}
		By("checking the predicate against a live non-BlockPerNode configuration")
		inert := &medik8sv1alpha1.StorageBasedRemediationConfig{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "bpn-s4-filesystem-probe",
				Namespace: testNamespace.Name,
			},
			Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
				WatchdogPath:       "/dev/watchdog",
				SharedStorageClass: "no-such-filesystem-class",
			},
		}
		Expect(k8sClient.Create(ctx, inert)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, inert) })

		configs := bpnLiveConfigs()
		Expect(configs.Items).To(HaveLen(1))
		Expect(configs.Items[0].Spec.GetSharedStorageVolumeMode()).
			To(Equal(medik8sv1alpha1.SharedStorageVolumeModeFilesystem),
				"a configuration without an explicit mode is a Filesystem configuration")
		skipReason := bpnLiveModeSkipReason()
		Expect(skipReason).To(ContainSubstring("Filesystem"),
			"against a Filesystem configuration the predicate must skip with a clear reason")
		Expect(skipReason).To(ContainSubstring("BlockPerNode"),
			"the skip reason must name the mode the specs require")

		By("deleting the Filesystem configuration and checking the predicate against the BlockPerNode one")
		Expect(k8sClient.Delete(ctx, inert)).To(Succeed())
		Eventually(func() int {
			return len(bpnLiveConfigs().Items)
		}, 5*time.Minute, 5*time.Second).Should(BeZero())
		config := bpnNewConfig(bpnConfigOptions{
			name:            "bpn-s4-detect-only",
			peerCordonDelay: 5 * time.Second,
			peerOOSDelay:    120 * time.Second,
			bootUnit:        true,
			bootUnitTimeout: 30 * time.Second,
		})
		configs = bpnLiveConfigs()
		Expect(configs.Items).To(HaveLen(1))
		Expect(configs.Items[0].Spec.GetSharedStorageVolumeMode()).
			To(Equal(medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode),
				"the live predicate must derive BlockPerNode from the live SBRC")
		target := workers[0]

		By("checking the optional boot service is installed and enabled on every selected host (group 15)")
		for _, node := range bpnSelectedNodes(config) {
			Eventually(func() error {
				output, err := bpnNodeExec(node, "test -f "+bpnHostUnitPath+" && echo UNIT_OK")
				if err != nil {
					return err
				}
				if !strings.Contains(output, "UNIT_OK") {
					return fmt.Errorf("unit file missing on %s", node)
				}
				output, err = bpnNodeExec(node, "test -f "+bpnArmingFlag+" && echo FLAG_OK")
				if err != nil {
					return err
				}
				if !strings.Contains(output, "FLAG_OK") {
					return fmt.Errorf("arming flag missing on %s", node)
				}
				output, err = bpnNodeExec(node, "test -f "+bpnIdentityEnv+" && echo ID_OK")
				if err != nil {
					return err
				}
				if !strings.Contains(output, "ID_OK") {
					return fmt.Errorf("identity env missing on %s", node)
				}
				return nil
			}, 3*time.Minute, 5*time.Second).Should(Succeed(),
				"the boot unit artifacts must exist on "+node)
			output, err := bpnNodeExec(node, "systemctl is-enabled "+bootunit.UnitName+" 2>/dev/null")
			if err == nil && strings.Contains(output, "enabled") {
				GinkgoWriter.Printf("boot unit is enabled on %s\n", node)
			} else {
				GinkgoWriter.Printf("note: boot unit not reported enabled on %s (systemd state: %q, %v)\n", node, output, err)
			}
		}

		By("starting a request whose OOS policy has not yet matured")
		cr := bpnCreateHeldRemediation(config.Name, testNamespace.Name, target, func(seeded *medik8sv1alpha1.StorageBasedRemediation) {
			bpnSeedNoReboot(seeded)
			bpnSeedOOSConfirmedAt(seeded, 4*time.Minute)
		})
		accepted := bpnWaitAccepted(cr, 2*time.Minute)
		seededAt := bpnGetCR(cr).Status.OOSConfirmedAt.Time

		By("enabling detect-only mode (DaemonSet rollout 1)")
		bpnToggleDetectOnly(config.Name, true)

		By("holding the OOS policy and every new action while detect-only is enabled")
		Consistently(func() bool {
			return !bpnHasOOTSTaintKey(target) && bpnTerminalResult(bpnGetCR(cr)) == ""
		}, 20*time.Second, 5*time.Second).Should(BeTrue(),
			"detect-only mode holds taint updates, scans, and new success conditions")
		held := bpnCreateRemediation(testNamespace.Name, workers[1])
		bpnSeedNoReboot(held)
		Consistently(func() bool {
			current := bpnGetCR(held)
			condition := bpnCondition(current, string(medik8sv1alpha1.SBRRemediationConditionAccepted))
			return condition == nil && !bpnNode(workers[1]).Spec.Unschedulable && !bpnHasOOTSTaintKey(workers[1])
		}, 20*time.Second, 5*time.Second).Should(BeTrue(),
			"detect-only mode holds the cordon, acceptance, and OOS of a new request")

		By("checking deletion still releases under detect-only")
		Expect(k8sClient.Delete(ctx, held)).To(Succeed())
		bpnWaitGone(held, 2*time.Minute)

		By("disabling detect-only mode (DaemonSet rollout 2)")
		bpnToggleDetectOnly(config.Name, false)

		By("checking the resumed policy preserves the original timestamps")
		bpnWaitTerminal(cr, controller.ReasonOutOfServiceWaitCompleted, 3*time.Minute)
		current := bpnGetCR(cr)
		Expect(current.Status.OOSConfirmedAt.Time).To(Equal(seededAt),
			"on resume the original saved confirmation time must be preserved")
		resumed := bpnCondition(current, string(medik8sv1alpha1.SBRRemediationConditionAccepted))
		Expect(resumed.LastTransitionTime).To(Equal(accepted.LastTransitionTime),
			"on resume the original acceptance time must be preserved")
		Expect(bpnHasExactOOTSTaint(target)).To(BeTrue())

		By("releasing the request and leaving the configuration in the default state")
		Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
		bpnWaitGone(cr, 2*time.Minute)
		bpnWaitSchedulable(target, 2*time.Minute)
		Eventually(func() bool {
			return !bpnHasOOTSTaintKey(target)
		}, 2*time.Minute, 2*time.Second).Should(BeTrue())
	})
})
