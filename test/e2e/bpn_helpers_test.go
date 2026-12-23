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

// BlockPerNode e2e harness (SBR-0043).
//
// The BlockPerNode suites run on the standing Kind cluster through the existing
// lanes' plumbing: LABEL_FILTER="bpn" plus the standard lane environment. All
// environment manipulation stays in test code: journal seeding and clearing
// through node exec, status seeding through the status subresource, per-node
// device faults through the existing tools target (make dev-kind-block-fault),
// and API unavailability through node-level egress rules.
//
// Set E2E_KIND=true, OPERATOR_NS=sbr-operator-system, and
// CERT_MANAGER_INSTALL_SKIP=true. Supply CONTAINER_TOOL, TOOLS_DIR,
// MEDIK8S_CLUSTER_NAME, and the fixture's absolute KIND_BLOCK_STATE_DIR.
// Start the existing kind-reboot-watcher.sh with --mode sbr --delay 30.
// Run make test-e2e LABEL_FILTER=bpn. Suite setup adds permanent OOS
// tolerations to the CSI workloads before it creates a probe configuration.

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// bpnStorageClassName is the per-node RWX Block fixture storage class the
// standing cluster provides (tools dev/kind-block.md, per-node-rwx mode).
const bpnStorageClassName = "medik8s-kind-block-per-node-rwx"

// Host paths of the node-local SBR state (bootunit constants re-declared for
// exec use).
const (
	bpnHostStateRoot = "/var/lib/medik8s/state"
	bpnJournalPath   = bpnHostStateRoot + "/sbr.json"
	bpnArmingFlag    = bpnHostStateRoot + "/sbr-armed"
	bpnIdentityEnv   = bpnHostStateRoot + "/sbr-identity.env"
	bpnHostUnitPath  = "/etc/systemd/system/" + bootunit.UnitName
)

// The exact OutOfService taint the BlockPerNode policy confirms.
var bpnOOTSTaint = corev1.Taint{
	Key:    corev1.TaintNodeOutOfService,
	Value:  "nodeshutdown",
	Effect: corev1.TaintEffectNoExecute,
}

// bpnWorkers returns the worker node names in a stable order.
func bpnWorkers() []string {
	names := make([]string, 0, len(clusterInfo.WorkerNodes))
	for _, node := range clusterInfo.WorkerNodes {
		names = append(names, node.Metadata.Name)
	}
	sort.Strings(names)
	return names
}

// bpnContainerTool returns the container CLI the harness shells out to.
func bpnContainerTool() string {
	tool := os.Getenv("CONTAINER_TOOL")
	ExpectWithOffset(1, tool).NotTo(BeEmpty(), "make must supply CONTAINER_TOOL")
	return tool
}

// bpnNodeExec runs a shell command inside the Kind node container and returns
// the combined output.
func bpnNodeExec(node, script string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	output, err := exec.CommandContext(cmdCtx, bpnContainerTool(), "exec", node, "sh", "-c", script).CombinedOutput()
	return string(output), err
}

// bpnNodeExecE runs a command and fails the test on error.
func bpnNodeExecE(node, script string) string {
	output, err := bpnNodeExec(node, script)
	ExpectWithOffset(1, err).NotTo(HaveOccurred(),
		fmt.Sprintf("node exec on %s failed; output: %s", node, output))
	return strings.TrimSpace(output)
}

// bpnContainerStart returns the node container's start time, the Kind
// equivalent of a boot timestamp: a simulated reboot is exactly a container
// restart.
func bpnContainerStart(node string) time.Time {
	cmdCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := exec.CommandContext(cmdCtx, bpnContainerTool(), "inspect",
		"--format", "{{.State.StartedAt}}", node).CombinedOutput()
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "container inspect on %s: %s", node, string(raw))
	startedAt := strings.TrimSpace(string(raw))
	started, err := time.Parse(time.RFC3339Nano, startedAt)
	if err != nil {
		started, err = time.Parse("2006-01-02 15:04:05.999999999 -0700 MST", startedAt)
	}
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "invalid container start time for %s: %q", node, startedAt)
	return started.UTC()
}

// bpnHostBootID reads the host kernel boot ID shared by all Kind nodes.
func bpnHostBootID(node string) string {
	return bpnNodeExecE(node, "cat /proc/sys/kernel/random/boot_id")
}

// bpnFaultAPIPort marks the API server port the node-level egress rules use.
const bpnAPIPort = "6443"

// bpnBlockAPIFromNode drops the node's traffic to the API server. Two rules
// cover both paths: the host-network kubelet's direct egress (OUTPUT) and the
// pod-network agents' traffic to the kubernetes service (FORWARD, matched
// after DNAT to the API server port). This is the Kind stand-in for API
// unavailability and peer ineligibility.
func bpnBlockAPIFromNode(node string) {
	script := fmt.Sprintf(
		"iptables -C OUTPUT -p tcp --dport %[1]s -j DROP 2>/dev/null || iptables -I OUTPUT -p tcp --dport %[1]s -j DROP; "+
			"iptables -C FORWARD -p tcp --dport %[1]s -j DROP 2>/dev/null || iptables -I FORWARD -p tcp --dport %[1]s -j DROP",
		bpnAPIPort)
	bpnNodeExecE(node, script)
}

// bpnUnblockAPIFromNode removes the node's API drop rules.
func bpnUnblockAPIFromNode(node string) {
	script := fmt.Sprintf(
		"iptables -D OUTPUT -p tcp --dport %[1]s -j DROP 2>/dev/null || true; "+
			"iptables -D FORWARD -p tcp --dport %[1]s -j DROP 2>/dev/null || true",
		bpnAPIPort)
	_, _ = bpnNodeExec(node, script)
}

// bpnToolsDir returns the tools checkout the fault targets run against.
func bpnToolsDir() string {
	dir := os.Getenv("TOOLS_DIR")
	if dir == "" {
		dir = "../../.tools"
	}
	absolute, err := filepath.Abs(dir)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	return absolute
}

// bpnFaultEnabled reports whether the fault tooling is available. The tools
// checkout must know the per-node-rwx fixture of the standing cluster.
func bpnFaultEnabled() bool {
	if _, err := os.Stat(filepath.Join(bpnToolsDir(), "dev", "kind_block_per_node.py")); err != nil {
		return false
	}
	return os.Getenv("MEDIK8S_CLUSTER_NAME") != ""
}

// bpnFault applies a device fault action (error, hang, restore) to the private
// probe volume whose writer is the node, through the existing tools target.
// Faults affect that volume and its readers, and no other writer's volume.
func bpnFault(node, action string) {
	ExpectWithOffset(1, bpnFaultErr(node, action)).To(Succeed())
}

// bpnFaultBestEffort applies a device fault action and only logs a failure:
// cleanup paths use it when the fixture's own lifecycle may already have
// released the volume.
func bpnFaultBestEffort(node, action string) {
	if err := bpnFaultErr(node, action); err != nil {
		GinkgoWriter.Printf("note: best-effort device fault %s on %s did not succeed: %v\n", action, node, err)
	}
}

// bpnFaultErr runs the fault action and returns its error.
func bpnFaultErr(node, action string) error {
	if !bpnFaultEnabled() {
		Skip("per-node device faults need the tools fixture (TOOLS_DIR and MEDIK8S_CLUSTER_NAME)")
	}
	args := []string{"-C", bpnToolsDir(), "dev-kind-block-fault",
		"NODE=" + node, "ACTION=" + action}
	cmdCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, "make", args...)
	cmd.Env = bpnFixtureEnvironment()
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("device fault %s on %s failed: %w, output: %s", action, node, err, string(output))
	}
	return nil
}

func bpnFixtureEnvironment() []string {
	return append(os.Environ(),
		"MEDIK8S_CLUSTER_NAME="+os.Getenv("MEDIK8S_CLUSTER_NAME"),
		"KIND_BLOCK_STORAGE=true",
		"KIND_BLOCK_MODE=per-node-rwx",
		"CONTAINER_TOOL="+bpnContainerTool(),
		"KIND_BLOCK_STATE_DIR="+bpnFixtureStateDir(),
	)
}

// bpnFixtureStateDir returns the directory that holds the Podman Machine
// fixture record of the standing cluster.
func bpnFixtureStateDir() string {
	if dir := os.Getenv("KIND_BLOCK_STATE_DIR"); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	if state := os.Getenv("XDG_STATE_HOME"); state != "" {
		return filepath.Join(state, "medik8s/kind-block", os.Getenv("MEDIK8S_CLUSTER_NAME"))
	}
	return filepath.Join(home, ".local/state/medik8s/kind-block", os.Getenv("MEDIK8S_CLUSTER_NAME"))
}

// bpnReadJournal returns the node journal document, or nil when no journal
// file exists.
func bpnReadJournal(node string) map[string]any {
	output, err := bpnReadNodeFile(node, bpnJournalPath)
	if err != nil || strings.TrimSpace(output) == "" {
		return nil
	}
	var doc map[string]any
	ExpectWithOffset(1, json.Unmarshal([]byte(output), &doc)).To(Succeed(),
		"journal on %s is not JSON: %s", node, output)
	return doc
}

// bpnJournalExtra returns the node journal's Agent.Extra map.
func bpnJournalExtra(node string) map[string]string {
	doc := bpnReadJournal(node)
	extra := map[string]string{}
	if doc == nil {
		return extra
	}
	agent, ok := doc["agent"].(map[string]any)
	if !ok {
		return extra
	}
	raw, ok := agent["extra"].(map[string]any)
	if !ok {
		return extra
	}
	for key, value := range raw {
		if text, ok := value.(string); ok {
			extra[key] = text
		}
	}
	return extra
}

// bpnArmingState returns the node journal's active armingState, or nil.
func bpnArmingState(node string) map[string]any {
	raw, ok := bpnJournalExtra(node)[bootunit.KeyArmingState]
	if !ok || raw == "" {
		return nil
	}
	var arming map[string]any
	ExpectWithOffset(1, json.Unmarshal([]byte(raw), &arming)).To(Succeed(),
		"armingState on %s is not JSON: %s", node, raw)
	return arming
}

// bpnBudgetState returns the node journal's reset-budget ledger, or nil.
func bpnBudgetState(node string) map[string]any {
	raw, ok := bpnJournalExtra(node)["sbr/resetBudget"]
	if !ok || raw == "" {
		return nil
	}
	var budget map[string]any
	ExpectWithOffset(1, json.Unmarshal([]byte(raw), &budget)).To(Succeed(),
		"reset-budget ledger on %s is not JSON: %s", node, raw)
	return budget
}

// bpnRequestedRecord returns the retained requested record of one CR UID.
func bpnRequestedRecord(node, crUID string) map[string]any {
	raw, ok := bpnJournalExtra(node)[bootunit.RequestedKey(crUID)]
	if !ok || raw == "" {
		return nil
	}
	var record map[string]any
	ExpectWithOffset(1, json.Unmarshal([]byte(raw), &record)).To(Succeed(),
		"requested record on %s is not JSON: %s", node, raw)
	return record
}

// bpnJournalRaw returns the raw bytes of the journal file, for byte-level
// preservation checks.
func bpnJournalRaw(node string) string {
	output, err := bpnReadNodeFile(node, bpnJournalPath)
	if err != nil {
		return ""
	}
	return output
}

// A reboot can stop init before exec observes the saved decision.
// Both supported container CLIs can copy a file from a stopped container.
func bpnReadNodeFile(node, path string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(cmdCtx, bpnContainerTool(), "cp", node+":"+path, "-").Output()
	if err != nil {
		return "", err
	}
	reader := tar.NewReader(bytes.NewReader(output))
	if _, err := reader.Next(); err != nil {
		return "", err
	}
	data, err := io.ReadAll(reader)
	return string(data), err
}

// bpnWriteJournalDoc writes a journal document onto the node with the
// permissions the nodestate library requires (0700 directory, 0600 file).
func bpnWriteJournalDoc(node string, doc map[string]any) {
	encoded, err := json.Marshal(doc)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	b64 := base64.StdEncoding.EncodeToString(encoded)
	bpnNodeExecE(node, fmt.Sprintf(
		"mkdir -p %[1]s && chmod 700 %[1]s && rm -f %[2]s && (echo %[3]s | base64 -d > %[2]s) && chmod 600 %[2]s",
		bpnHostStateRoot, bpnJournalPath, b64))
}

// bpnSeedRequestedRecord writes a trusted journal document that holds one
// retained requested record for the CR, with the given original boot ID.
// The document is the harness's own construction: schema version 1, no
// reconstruction marker, so the library classifies it as trusted history.
func bpnSeedRequestedRecord(node, nodeUID, configUID, crUID, beforeBootID string) {
	record := bootunit.ArmingState{
		Version:      1,
		Phase:        bootunit.PhaseArmed,
		NodeUID:      nodeUID,
		ConfigUID:    configUID,
		IncidentID:   crUID,
		BeforeBootID: beforeBootID,
		Source:       bootunit.SourceRequested,
	}
	recordJSON, err := json.Marshal(record)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	doc := map[string]any{
		"schemaVersion": 1,
		"node":          node,
		"nodeUID":       nodeUID,
		"bootID":        bpnHostBootID(node),
		"updatedAt":     time.Now().UTC().Format(time.RFC3339),
		"revision":      1,
		"agent": map[string]any{
			"component": "sbr",
			"version":   "e2e-seed",
			"startedAt": time.Now().UTC().Format(time.RFC3339),
			"extra": map[string]string{
				bootunit.KeyStateVersion:     bootunit.SBRStateVersion,
				bootunit.RequestedKey(crUID): string(recordJSON),
				"sbr/resetBudget":            `{"historyKnown":true,"attempts":[]}`,
			},
		},
		"reboots": []any{},
	}
	bpnWriteJournalDoc(node, doc)
}

// bpnClearJournal removes the journal file from the node.
func bpnClearJournal(node string) {
	bpnNodeExecE(node, "rm -f "+bpnJournalPath)
}

// bpnBreakJournal replaces the journal file with unparseable bytes, keeping
// the file and directory permissions intact.
func bpnBreakJournal(node string) {
	bpnNodeExecE(node, fmt.Sprintf(
		"mkdir -p %[1]s && chmod 700 %[1]s && printf 'this is not json { ' > %[2]s && chmod 600 %[2]s",
		bpnHostStateRoot, bpnJournalPath))
}

// bpnCleanupLeakedRemediations removes every StorageBasedRemediation CR in
// the cluster and the SBR-owned restrictions that survived it. A run that
// failed mid-flow can leave a deleting-but-stuck CR and a cordoned, tainted
// node behind; with no live configuration the release path is gone, so the
// next suite cleans the state itself before its precondition checks.
func bpnCleanupLeakedRemediations() {
	remediations := &medik8sv1alpha1.StorageBasedRemediationList{}
	ExpectWithOffset(1, k8sClient.List(ctx, remediations)).To(Succeed())
	if len(remediations.Items) == 0 {
		return
	}
	for i := range remediations.Items {
		cr := &remediations.Items[i]
		GinkgoWriter.Printf("cleaning leaked remediation %s/%s (finalizers %v)\n",
			cr.Namespace, cr.Name, cr.Finalizers)
		_ = k8sClient.Delete(ctx, cr)
	}
	Eventually(func() int {
		current := &medik8sv1alpha1.StorageBasedRemediationList{}
		if err := k8sClient.List(ctx, current); err != nil {
			return -1
		}
		for i := range current.Items {
			cr := current.Items[i]
			if len(cr.Finalizers) > 0 {
				cr.Finalizers = nil
				_ = k8sClient.Update(ctx, &cr)
			}
			_ = k8sClient.Delete(ctx, &cr)
		}
		return len(current.Items)
	}, 2*time.Minute, 5*time.Second).Should(BeZero(),
		"leaked StorageBasedRemediation CRs could not be removed")
	// The stuck release never removed the SBR-owned restrictions.
	for _, nodeName := range bpnWorkers() {
		node := bpnNode(nodeName)
		dirty := node.Spec.Unschedulable || bpnHasOOTSTaintKey(nodeName)
		if _, found := node.Annotations[noderestrictions.AnnotationKey]; found {
			dirty = true
		}
		if !dirty {
			continue
		}
		GinkgoWriter.Printf("cleaning leaked SBR restrictions on node %s\n", nodeName)
		bpnUncordon(nodeName)
		bpnRemoveOOTSTaints(nodeName)
		bpnSetOwnerAnnotation(nodeName, "")
	}
}

// bpnLiveConfigs lists every StorageBasedRemediationConfig in the cluster.
// BlockPerNode permits exactly one active configuration cluster-wide.
func bpnLiveConfigs() *medik8sv1alpha1.StorageBasedRemediationConfigList {
	configs := &medik8sv1alpha1.StorageBasedRemediationConfigList{}
	ExpectWithOffset(1, k8sClient.List(ctx, configs)).To(Succeed())
	return configs
}

// bpnLiveModeSkipReason returns a nonempty skip reason when the live
// configuration does not satisfy the BlockPerNode specs, and the empty string
// when it does (group 30). The predicate derives from the live SBRC, never
// from an environment guess.
func bpnLiveModeSkipReason() string {
	configs := bpnLiveConfigs()
	if len(configs.Items) == 0 {
		return "no live StorageBasedRemediationConfig: the BlockPerNode specs need a live BlockPerNode configuration"
	}
	mode := configs.Items[0].Spec.GetSharedStorageVolumeMode()
	if mode != medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode {
		return fmt.Sprintf("the live StorageBasedRemediationConfig %s/%s uses %s mode; "+
			"the BlockPerNode specs run only under BlockPerNode",
			configs.Items[0].Namespace, configs.Items[0].Name, mode)
	}
	return ""
}

// gateBlockPerNodeSpecs implements the live-SBRC mode predicate (group 30):
// specs run only when the live configuration uses BlockPerNode. A cluster
// without any live configuration, or with a differently-modeled one, skips
// with a clear reason instead of failing.
func gateBlockPerNodeSpecs() {
	if reason := bpnLiveModeSkipReason(); reason != "" {
		Skip(reason)
	}
}

// bpnConfigOptions tunes the per-test BlockPerNode configuration.
type bpnConfigOptions struct {
	name                   string
	nodeSelector           map[string]string
	peerCordonDelay        time.Duration
	peerOOSDelay           time.Duration
	detectOnly             bool
	bootUnit               bool
	bootUnitTimeout        time.Duration
	gracePeriod            time.Duration
	gracePeriodZero        bool
	recoveryPeriod         time.Duration
	sbrTimeoutSeconds      int32
	maxConsecutiveFailures int32
}

// bpnNewConfig creates the suite's own BlockPerNode configuration and waits
// for its agents to be ready, following the established config-per-test
// pattern. The cluster allows exactly one active BlockPerNode configuration,
// so the factory first waits for the previous test's configuration to be gone.
func bpnNewConfig(opts bpnConfigOptions) *medik8sv1alpha1.StorageBasedRemediationConfig {
	if opts.sbrTimeoutSeconds == 0 {
		opts.sbrTimeoutSeconds = 10
	}
	if opts.maxConsecutiveFailures == 0 {
		opts.maxConsecutiveFailures = 2
	}
	sc := &storagev1.StorageClass{}
	if err := k8sClient.Get(ctx, types.NamespacedName{Name: bpnStorageClassName}, sc); err != nil {
		Skip(fmt.Sprintf("the %s StorageClass is absent: this cluster provides no BlockPerNode fixture", bpnStorageClassName))
	}
	By("waiting for the cluster to hold no other StorageBasedRemediationConfig")
	Eventually(func() int {
		return len(bpnLiveConfigs().Items)
	}, 5*time.Minute, 5*time.Second).Should(BeZero(),
		"exactly one StorageBasedRemediationConfig may exist cluster-wide; a leaked configuration blocks this test")
	By("releasing orphaned fixture volumes from earlier runs")
	bpnReleaseOrphanedProbeVolumes()
	bpnCleanupStaleDeviceMappings()

	// The watcher Deployments the operator creates are scheduled by the
	// scheduler and consume the agents' probe claims read-only. When a watcher
	// pod schedules before a claim's agent pod has bound it, the WaitForFirst-
	// Consumer binding records the watcher's node as the volume's writer, and
	// the agent pod on the true node can never publish the volume for writing.
	// Cordoning the workers during the rollout removes the race: DaemonSet
	// pods tolerate the cordon and bind their claims first, while the watcher
	// Deployments stay Pending until the cordon clears.
	workers := bpnWorkers()
	for _, node := range workers {
		bpnCordon(node)
	}
	DeferCleanup(func() {
		for _, node := range workers {
			bpnUncordon(node)
		}
	})

	mode := medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode
	name := opts.name
	if name == "" {
		name = fmt.Sprintf("bpn-e2e-%d", time.Now().UnixNano())
	}
	mutate := func(config *medik8sv1alpha1.StorageBasedRemediationConfig) {
		config.Spec.WatchdogPath = "/dev/watchdog"
		config.Spec.SharedStorageClass = bpnStorageClassName
		config.Spec.SharedStorageVolumeMode = &mode
		config.Spec.IOTimeout = &metav1.Duration{Duration: time.Second}
		if opts.nodeSelector != nil {
			config.Spec.NodeSelector = opts.nodeSelector
		}
		if opts.peerCordonDelay > 0 {
			config.Spec.PeerCordonDelay = &metav1.Duration{Duration: opts.peerCordonDelay}
		}
		if opts.peerOOSDelay > 0 {
			config.Spec.PeerOOSDelay = &metav1.Duration{Duration: opts.peerOOSDelay}
		}
		if opts.detectOnly {
			enabled := medik8sv1alpha1.DetectOnlyModeEnabled
			config.Spec.DetectOnlyMode = &enabled
		}
		if opts.bootUnit {
			enabled := true
			config.Spec.BootUnitEnabled = &enabled
			timeout := opts.bootUnitTimeout
			if timeout == 0 {
				timeout = 30 * time.Second
			}
			config.Spec.BootUnitTimeout = &metav1.Duration{Duration: timeout}
		}
		if opts.gracePeriod > 0 {
			config.Spec.TotalOutageGracePeriod = &metav1.Duration{Duration: opts.gracePeriod}
		}
		if opts.gracePeriodZero {
			config.Spec.TotalOutageGracePeriod = &metav1.Duration{Duration: 0}
		}
		if opts.recoveryPeriod > 0 {
			config.Spec.AutonomousRebootRecoveryPeriod = &metav1.Duration{Duration: opts.recoveryPeriod}
		}
		if opts.sbrTimeoutSeconds > 0 {
			config.Spec.SBRTimeoutSeconds = &opts.sbrTimeoutSeconds
		}
		if opts.maxConsecutiveFailures > 0 {
			config.Spec.MaxConsecutiveFailures = &opts.maxConsecutiveFailures
		}
	}
	config, err := testNamespace.CreateStorageBasedRemediationConfig(name, mutate)
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "StorageBasedRemediationConfig creation failed")
	DeferCleanup(cleanupStorageBasedRemediationConfig, testNamespace, config)

	// The agents of the configuration must run on every selected node before
	// the watchers schedule: the cordon above keeps the volume binding race
	// out of the rollout while the DaemonSet pods bind their claims.
	selected := bpnSelectedNodes(config)
	ExpectWithOffset(1, selected).NotTo(BeEmpty(), "the configuration selected no worker nodes")
	Eventually(func() int {
		pods := &corev1.PodList{}
		if err := k8sClient.List(ctx, pods,
			client.InNamespace(testNamespace.Name),
			client.MatchingLabels{"sbrconfig": name, "app": "sbr-agent"}); err != nil {
			return 0
		}
		ready := 0
		for _, pod := range pods.Items {
			if pod.Status.Phase == corev1.PodRunning && pod.Spec.NodeName != "" {
				ready++
			}
		}
		return ready
	}, 5*time.Minute, 5*time.Second).Should(Equal(len(selected)),
		"the SBR agent DaemonSet did not mount its probes on every selected node")

	// The claims are bound with the right writers now: let the watcher
	// Deployments schedule.
	for _, node := range workers {
		bpnUncordon(node)
	}
	for _, node := range selected {
		bpnWaitAgentPod(name, node, 3*time.Minute)
	}

	By(fmt.Sprintf("waiting for the BlockPerNode configuration %s to become ready", name))
	// The BlockPerNode reconcile path publishes WatcherResourcesReady instead
	// of the classic Ready/DaemonSetReady conditions: the agent DaemonSet, the
	// watcher groups, and the probe mappings are ready together.
	Eventually(func() error {
		current := &medik8sv1alpha1.StorageBasedRemediationConfig{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Namespace: testNamespace.Name, Name: name}, current); err != nil {
			return err
		}
		condition := current.GetCondition(medik8sv1alpha1.SBRConfigConditionWatcherResourcesReady)
		if condition == nil {
			return fmt.Errorf("the watcher-resources condition is absent; conditions: %+v", current.Status.Conditions)
		}
		if condition.Status != metav1.ConditionTrue {
			return fmt.Errorf("watcher resources: %s (%s)", condition.Reason, condition.Message)
		}
		return nil
	}, 5*time.Minute, 5*time.Second).Should(Succeed(), "the BlockPerNode configuration did not become Ready")

	// The live-SBRC predicate (group 30): now that the live configuration
	// exists, the specs must confirm it runs BlockPerNode.
	gateBlockPerNodeSpecs()
	return config
}

// bpnSelectedNodes returns the worker nodes the configuration selects.
func bpnSelectedNodes(config *medik8sv1alpha1.StorageBasedRemediationConfig) []string {
	selector := config.Spec.GetNodeSelector()
	var selected []string
	for _, name := range bpnWorkers() {
		node := &corev1.Node{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Name: name}, node); err != nil {
			continue
		}
		matches := true
		for key, value := range selector {
			if node.Labels[key] != value {
				matches = false
				break
			}
		}
		if matches {
			selected = append(selected, name)
		}
	}
	return selected
}

// bpnCreateRemediation creates a StorageBasedRemediation CR for the node,
// simulating the NHC request path: no origin or owner checks gate execution.
func bpnCreateRemediation(namespace, nodeName string) *medik8sv1alpha1.StorageBasedRemediation {
	cr := &medik8sv1alpha1.StorageBasedRemediation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nodeName,
			Namespace: namespace,
		},
	}
	ExpectWithOffset(1, k8sClient.Create(ctx, cr)).To(Succeed(), "StorageBasedRemediation creation failed")
	DeferCleanup(func() {
		_ = k8sClient.Delete(ctx, cr)
	})
	return cr
}

// bpnGetCR fetches the live CR copy.
func bpnGetCR(cr *medik8sv1alpha1.StorageBasedRemediation) *medik8sv1alpha1.StorageBasedRemediation {
	current := &medik8sv1alpha1.StorageBasedRemediation{}
	ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(cr), current)).To(Succeed())
	return current
}

// bpnCondition returns the named status condition, or nil.
func bpnCondition(cr *medik8sv1alpha1.StorageBasedRemediation, name string) *metav1.Condition {
	return meta.FindStatusCondition(cr.Status.Conditions, name)
}

// bpnImmutableStatusField names the immutable status field the API rejected,
// or returns an empty string for every other error. The CEL rules of the
// request reject any change to a recorded nodeUID, configUID, beforeBootID,
// or oosConfirmedAt with the same message suffix.
func bpnImmutableStatusField(err error) string {
	if !apierrors.IsInvalid(err) {
		return ""
	}
	for _, field := range []string{"nodeUID", "configUID", "beforeBootID", "oosConfirmedAt"} {
		if strings.Contains(err.Error(), field+" cannot change or be removed") {
			return field
		}
	}
	return ""
}

// bpnSeedStatus applies a status mutation through the status subresource,
// retrying conflicts. The CEL rules make the seeded fields immutable after
// their first write, which is exactly what the cases under test rely on. An
// immutable-field rejection cannot succeed on any retry, so it stops the
// seeding at once and names the field. Only transient errors such as update
// conflicts keep retrying.
func bpnSeedStatus(cr *medik8sv1alpha1.StorageBasedRemediation, mutate func(*medik8sv1alpha1.StorageBasedRemediation)) {
	Eventually(func() error {
		current := bpnGetCR(cr)
		mutate(current)
		err := k8sClient.Status().Update(ctx, current)
		if err == nil {
			return nil
		}
		if field := bpnImmutableStatusField(err); field != "" {
			return StopTrying(fmt.Sprintf(
				"seeding is impossible: an actor recorded %s first and the API rejected every change to it",
				field)).Wrap(err)
		}
		return err
	}, 2*time.Minute, 2*time.Second).Should(Succeed(),
		"seeding the remediation status through the status subresource failed")
}

// bpnSetDetectOnly stores the configuration's detect-only mode. The stored
// spec is the hold itself: every agent gate that can act on a request
// resolves the bound configuration through the live API reader before each
// cordon, acceptance, boot ID recording, reboot choice, and OOS
// confirmation, so the stored switch binds every action the agents attempt
// afterwards. The helper does not wait for the agent DaemonSet rollout the
// change also triggers: no request gate reads the pod's command-line flag,
// so a pod that still runs the previous flag value holds the request exactly
// the same.
func bpnSetDetectOnly(configName string, enabled bool) {
	mode := medik8sv1alpha1.DetectOnlyModeDisabled
	if enabled {
		mode = medik8sv1alpha1.DetectOnlyModeEnabled
	}
	Eventually(func() error {
		current := &medik8sv1alpha1.StorageBasedRemediationConfig{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Namespace: testNamespace.Name, Name: configName}, current); err != nil {
			return err
		}
		if current.Spec.DetectOnlyMode != nil && *current.Spec.DetectOnlyMode == mode {
			return nil
		}
		current.Spec.DetectOnlyMode = &mode
		return k8sClient.Update(ctx, current)
	}, 2*time.Minute, 3*time.Second).Should(Succeed(),
		"switching the detect-only mode of the configuration failed")
}

// bpnCreateHeldRemediation creates a request no agent can act on, runs the
// seed mutations while every action is held, and then restores normal
// execution. Detect-only mode is stored before the request exists, and every
// agent gate re-reads the live configuration before each action, so no
// reconcile can cordon, accept, record status.beforeBootID, confirm OOS, or
// choose a reboot before seed returns: the hold does not depend on the
// interval between the creation and the first reconcile. The seeded
// beforeBootID differs from the live boot ID, so the executor's
// original-record comparison sees an ended boot and skips the reboot when
// execution resumes.
func bpnCreateHeldRemediation(
	configName, namespace, nodeName string,
	seed func(*medik8sv1alpha1.StorageBasedRemediation),
) *medik8sv1alpha1.StorageBasedRemediation {
	bpnSetDetectOnly(configName, true)
	cr := bpnCreateRemediation(namespace, nodeName)
	seed(cr)
	bpnSetDetectOnly(configName, false)
	return cr
}

// bpnSeedOOSConfirmedAt backdates the first OOS confirmation time. Deadline
// cases never wait a real three-minute window: the seeded time makes the
// fixed observation window already expired (backdate) or nearly expired
// (short remaining window), which is the same mechanism the envtests use.
func bpnSeedOOSConfirmedAt(cr *medik8sv1alpha1.StorageBasedRemediation, ago time.Duration) {
	bpnSeedStatus(cr, func(current *medik8sv1alpha1.StorageBasedRemediation) {
		current.Status.OOSConfirmedAt = &metav1.Time{Time: time.Now().Add(-ago)}
	})
}

// bpnWaitAccepted waits for the Accepted=True condition and returns it.
func bpnWaitAccepted(cr *medik8sv1alpha1.StorageBasedRemediation, timeout time.Duration) *metav1.Condition {
	var accepted *metav1.Condition
	Eventually(func() *metav1.Condition {
		return bpnCondition(bpnGetCR(cr), string(medik8sv1alpha1.SBRRemediationConditionAccepted))
	}, timeout, 2*time.Second).ShouldNot(BeNil(), "the remediation was never accepted")
	Eventually(func() string {
		accepted = bpnCondition(bpnGetCR(cr), string(medik8sv1alpha1.SBRRemediationConditionAccepted))
		if accepted == nil {
			return ""
		}
		return string(accepted.Status)
	}, timeout, 2*time.Second).Should(Equal(string(metav1.ConditionTrue)), "the remediation was never accepted")
	return accepted
}

// bpnTerminalResult reports the reason of the recorded terminal result, or an
// empty string when none is recorded yet.
func bpnTerminalResult(cr *medik8sv1alpha1.StorageBasedRemediation) string {
	current := bpnGetCR(cr)
	fenced := bpnCondition(current, string(medik8sv1alpha1.SBRRemediationConditionFencingSucceeded))
	if fenced == nil || fenced.Status != metav1.ConditionTrue {
		return ""
	}
	return fenced.Reason
}

// bpnWaitTerminal waits for all five terminal conditions with the reason.
func bpnWaitTerminal(cr *medik8sv1alpha1.StorageBasedRemediation, reason string, timeout time.Duration) {
	Eventually(func() error {
		current := bpnGetCR(cr)
		for _, expected := range []struct {
			conditionType medik8sv1alpha1.SBRRemediationConditionType
			status        metav1.ConditionStatus
		}{
			{medik8sv1alpha1.SBRRemediationConditionFencingSucceeded, metav1.ConditionTrue},
			{medik8sv1alpha1.SBRRemediationConditionSucceeded, metav1.ConditionTrue},
			{medik8sv1alpha1.SBRRemediationConditionReady, metav1.ConditionTrue},
			{medik8sv1alpha1.SBRRemediationConditionProcessing, metav1.ConditionFalse},
			{medik8sv1alpha1.SBRRemediationConditionFencingInProgress, metav1.ConditionFalse},
		} {
			condition := bpnCondition(current, string(expected.conditionType))
			if condition == nil {
				return fmt.Errorf("condition %s is absent", expected.conditionType)
			}
			if condition.Status != expected.status {
				return fmt.Errorf("condition %s is %s, want %s",
					expected.conditionType, condition.Status, expected.status)
			}
			if condition.Reason != reason {
				return fmt.Errorf("condition %s has reason %q, want %q",
					expected.conditionType, condition.Reason, reason)
			}
		}
		return nil
	}, timeout, 5*time.Second).Should(Succeed(), "the five terminal conditions were not written together with reason "+reason)
}

// bpnWaitGone waits for the CR's finalizer to be released and the object to
// disappear.
func bpnWaitGone(cr *medik8sv1alpha1.StorageBasedRemediation, timeout time.Duration) {
	key := client.ObjectKeyFromObject(cr)
	Eventually(func() bool {
		current := &medik8sv1alpha1.StorageBasedRemediation{}
		return apierrors.IsNotFound(k8sClient.Get(ctx, key, current))
	}, timeout, 5*time.Second).Should(BeTrue(), "the remediation CR still exists")
}

// bpnNode returns the live Node object.
func bpnNode(nodeName string) *corev1.Node {
	node := &corev1.Node{}
	ExpectWithOffset(1, k8sClient.Get(ctx, types.NamespacedName{Name: nodeName}, node)).To(Succeed())
	return node
}

// bpnHasExactOOTSTaint reports whether the node carries the exact taint.
func bpnHasExactOOTSTaint(nodeName string) bool {
	for _, taint := range bpnNode(nodeName).Spec.Taints {
		if taint.Key == bpnOOTSTaint.Key && taint.Value == bpnOOTSTaint.Value && taint.Effect == bpnOOTSTaint.Effect {
			return true
		}
	}
	return false
}

// bpnHasOOTSTaintKey reports whether the node carries any OutOfService-keyed
// taint, whatever its value.
func bpnHasOOTSTaintKey(nodeName string) bool {
	for _, taint := range bpnNode(nodeName).Spec.Taints {
		if taint.Key == bpnOOTSTaint.Key && taint.Effect == corev1.TaintEffectNoExecute {
			return true
		}
	}
	return false
}

// bpnSetExactOOTSTaint installs the exact OutOfService taint the policy
// confirms, the way the synthetic orphan case needs.
func bpnSetExactOOTSTaint(nodeName string) {
	Eventually(func() error {
		node := bpnNode(nodeName)
		node.Spec.Taints = append(node.Spec.Taints, bpnOOTSTaint)
		return k8sClient.Update(ctx, node)
	}, 2*time.Minute, 3*time.Second).Should(Succeed())
}

// bpnSetConflictingOOTSTaint installs the OutOfService key with a foreign
// value, the conflict case of the design's taint rules.
func bpnSetConflictingOOTSTaint(nodeName string) {
	Eventually(func() error {
		node := bpnNode(nodeName)
		node.Spec.Taints = append(node.Spec.Taints, corev1.Taint{
			Key:    bpnOOTSTaint.Key,
			Value:  "forced-by-e2e",
			Effect: bpnOOTSTaint.Effect,
		})
		return k8sClient.Update(ctx, node)
	}, 2*time.Minute, 3*time.Second).Should(Succeed())
}

// bpnRemoveOOTSTaints removes every OutOfService-keyed taint from the node.
func bpnRemoveOOTSTaints(nodeName string) {
	Eventually(func() error {
		node := bpnNode(nodeName)
		taints := make([]corev1.Taint, 0, len(node.Spec.Taints))
		for _, taint := range node.Spec.Taints {
			if taint.Key == bpnOOTSTaint.Key {
				continue
			}
			taints = append(taints, taint)
		}
		node.Spec.Taints = taints
		return k8sClient.Update(ctx, node)
	}, 2*time.Minute, 3*time.Second).Should(Succeed())
}

// bpnCordon cordons the node the way an administrator would.
func bpnCordon(nodeName string) {
	Eventually(func() error {
		node := bpnNode(nodeName)
		node.Spec.Unschedulable = true
		return k8sClient.Update(ctx, node)
	}, 2*time.Minute, 3*time.Second).Should(Succeed())
}

// bpnUncordon makes the node schedulable again.
func bpnUncordon(nodeName string) {
	Eventually(func() error {
		node := bpnNode(nodeName)
		node.Spec.Unschedulable = false
		return k8sClient.Update(ctx, node)
	}, 2*time.Minute, 3*time.Second).Should(Succeed())
}

// bpnWaitCordoned waits for spec.unschedulable=true.
func bpnWaitCordoned(nodeName string, timeout time.Duration) {
	Eventually(func() bool {
		return bpnNode(nodeName).Spec.Unschedulable
	}, timeout, 2*time.Second).Should(BeTrue(), "node %s was not cordoned", nodeName)
}

// bpnWaitSchedulable waits for spec.unschedulable=false.
func bpnWaitSchedulable(nodeName string, timeout time.Duration) {
	Eventually(func() bool {
		return !bpnNode(nodeName).Spec.Unschedulable
	}, timeout, 2*time.Second).Should(BeTrue(), "node %s was not made schedulable", nodeName)
}

// bpnOwnerRecord decodes the node's remediation-owner annotation.
func bpnOwnerRecord(nodeName string) *noderestrictions.Record {
	node := bpnNode(nodeName)
	record, err := noderestrictions.Decode(node.Annotations[noderestrictions.AnnotationKey])
	ExpectWithOffset(1, err).NotTo(HaveOccurred(),
		"the remediation-owner annotation on %s is unreadable: %q", nodeName,
		node.Annotations[noderestrictions.AnnotationKey])
	return record
}

// bpnHasOwnerAnnotation reports whether the annotation is present at all.
func bpnHasOwnerAnnotation(nodeName string) bool {
	_, found := bpnNode(nodeName).Annotations[noderestrictions.AnnotationKey]
	return found
}

// bpnSetOwnerAnnotation writes the raw remediation-owner annotation.
func bpnSetOwnerAnnotation(nodeName, value string) {
	Eventually(func() error {
		node := bpnNode(nodeName)
		if value == "" {
			delete(node.Annotations, noderestrictions.AnnotationKey)
		} else {
			if node.Annotations == nil {
				node.Annotations = map[string]string{}
			}
			node.Annotations[noderestrictions.AnnotationKey] = value
		}
		return k8sClient.Update(ctx, node)
	}, 2*time.Minute, 3*time.Second).Should(Succeed())
}

// bpnEvents returns the events in the test namespace that reference the
// object, newest last.
func bpnEvents(kind, name string) []corev1.Event {
	events := &corev1.EventList{}
	ExpectWithOffset(1, k8sClient.List(ctx, events, client.InNamespace(testNamespace.Name))).To(Succeed())
	var matches []corev1.Event
	for _, event := range events.Items {
		if event.InvolvedObject.Kind == kind && event.InvolvedObject.Name == name {
			matches = append(matches, event)
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		return matches[i].LastTimestamp.Before(&matches[j].LastTimestamp)
	})
	return matches
}

// bpnEventReasons returns the reasons of the object's events.
func bpnEventReasons(kind, name string) []string {
	var reasons []string
	for _, event := range bpnEvents(kind, name) {
		reasons = append(reasons, event.Reason)
	}
	return reasons
}

// bpnWaitEvent waits for an event with the reason.
func bpnWaitEvent(kind, name, reason string, timeout time.Duration) {
	Eventually(func() bool {
		for _, event := range bpnEvents(kind, name) {
			if event.Reason == reason {
				return true
			}
		}
		return false
	}, timeout, 3*time.Second).Should(BeTrue(), "event %s on %s %s never appeared", reason, kind, name)
}

// bpnAgentPodOn returns the agent pod of the configuration on the node.
func bpnAgentPodOn(configName, nodeName string) *corev1.Pod {
	pods := &corev1.PodList{}
	ExpectWithOffset(1, k8sClient.List(ctx, pods,
		client.InNamespace(testNamespace.Name),
		client.MatchingLabels{"sbrconfig": configName, "app": "sbr-agent"})).To(Succeed())
	for _, pod := range pods.Items {
		if pod.Spec.NodeName == nodeName {
			return &pod
		}
	}
	return nil
}

// Keep replacement watchers pending until the new agent mounts its own claim.
func bpnDeleteAgentPod(configName, nodeName string) {
	pod := bpnAgentPodOn(configName, nodeName)
	if pod == nil {
		return
	}
	var uncordon []string
	for _, worker := range bpnWorkers() {
		if !bpnNode(worker).Spec.Unschedulable {
			uncordon = append(uncordon, worker)
			bpnCordon(worker)
		}
	}
	defer func() {
		for _, worker := range uncordon {
			bpnUncordon(worker)
		}
	}()
	name := pod.Name
	zero := int64(0)
	policy := metav1.DeletePropagationBackground
	ExpectWithOffset(1, testClients.Clientset.CoreV1().Pods(testNamespace.Name).Delete(
		ctx, name, metav1.DeleteOptions{
			GracePeriodSeconds: &zero,
			PropagationPolicy:  &policy,
		})).To(Succeed())
	Eventually(func() bool {
		pods := &corev1.PodList{}
		if err := k8sClient.List(ctx, pods,
			client.InNamespace(testNamespace.Name),
			client.MatchingLabels{"sbrconfig": configName, "app": "sbr-agent"}); err != nil {
			return false
		}
		for _, candidate := range pods.Items {
			if candidate.Spec.NodeName == nodeName && candidate.Name == name {
				return false
			}
		}
		return true
	}, 2*time.Minute, 2*time.Second).Should(BeTrue(),
		"the agent pod %s on %s was not removed", name, nodeName)
	Eventually(func() bool {
		current := bpnAgentPodOn(configName, nodeName)
		return current != nil && current.Name != name && current.DeletionTimestamp == nil &&
			current.Status.Phase == corev1.PodRunning
	}, 2*time.Minute, time.Second).Should(BeTrue(), "the replacement agent did not mount its probe")
}

// bpnWaitAgentPod waits for a ready agent pod on the node. The pod must not
// be deleting: a deleting pod keeps its container only until its replacement
// exists, so it must never satisfy a wait that anchors later work to the
// pod it found. A pod on a node without API access stays unready, so this
// wait applies to one named node only and never to the whole DaemonSet.
func bpnWaitAgentPod(configName, nodeName string, timeout time.Duration) {
	Eventually(func() error {
		pods := &corev1.PodList{}
		if err := k8sClient.List(ctx, pods,
			client.InNamespace(testNamespace.Name),
			client.MatchingLabels{"sbrconfig": configName, "app": "sbr-agent"}); err != nil {
			return err
		}
		var pod *corev1.Pod
		for i := range pods.Items {
			if pods.Items[i].Spec.NodeName != nodeName || pods.Items[i].DeletionTimestamp != nil {
				continue
			}
			if pod != nil {
				return fmt.Errorf("two non-deleting agent pods run on %s", nodeName)
			}
			pod = &pods.Items[i]
		}
		if pod == nil {
			return fmt.Errorf("no non-deleting agent pod runs on %s", nodeName)
		}
		if pod.Status.Phase != corev1.PodRunning {
			return fmt.Errorf("the agent pod %s on %s is not running", pod.Name, nodeName)
		}
		for _, condition := range pod.Status.Conditions {
			if condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue {
				return nil
			}
		}
		return fmt.Errorf("the agent pod %s on %s is not ready", pod.Name, nodeName)
	}, timeout, 3*time.Second).Should(Succeed(), "no ready, non-deleting agent pod on %s", nodeName)
}

// bpnWaitAgentDaemonSetSettled waits until the configuration controller
// processed the generation that the configuration carries at call time, and
// until the agent DaemonSet finished the rollout of that generation's pod
// template. A detect-only mode switch changes the pod template, so the
// switch can replace an agent pod at any time before the rollout settles. A
// replacement pod owns a new ephemeral probe claim, and a device fault that
// the earlier pod's volume carried does not reach the replacement. After
// this wait returns, the pod set is stable until the configuration changes
// again. The wait does not require ready pods: a node without API access
// cannot keep its agent ready, and such a node is a valid part of the peer
// suites.
func bpnWaitAgentDaemonSetSettled(configName string, timeout time.Duration) {
	config := &medik8sv1alpha1.StorageBasedRemediationConfig{}
	ExpectWithOffset(1, k8sClient.Get(ctx, types.NamespacedName{
		Namespace: testNamespace.Name, Name: configName,
	}, config)).To(Succeed())
	generation := config.Generation
	Eventually(func() error {
		return bpnAgentDaemonSetFinalErr(configName, generation)
	}, timeout, 5*time.Second).Should(Succeed(),
		"the agent DaemonSet did not settle on the current configuration generation")
}

// bpnAgentDaemonSetFinalErr reports whether the configuration controller
// processed the given generation and the agent DaemonSet carries that
// generation's pod template fully rolled out. The controller records the
// processed generation in the ObservedGeneration of the
// WatcherResourcesReady condition, and it applies the desired DaemonSet
// template before it writes that condition. The template check compares the
// live pod template against the final state: the detect-only template is
// the only one that carries the detect-only flag, so a template from an
// earlier generation keeps this check pending.
func bpnAgentDaemonSetFinalErr(configName string, generation int64) error {
	current := &medik8sv1alpha1.StorageBasedRemediationConfig{}
	if err := k8sClient.Get(ctx, types.NamespacedName{
		Namespace: testNamespace.Name, Name: configName,
	}, current); err != nil {
		return err
	}
	condition := current.GetCondition(medik8sv1alpha1.SBRConfigConditionWatcherResourcesReady)
	if condition == nil {
		return fmt.Errorf("the watcher-resources condition is absent")
	}
	if condition.ObservedGeneration < generation {
		return fmt.Errorf("the configuration controller observed generation %d, want at least %d",
			condition.ObservedGeneration, generation)
	}
	daemonSet := &appsv1.DaemonSet{}
	if err := k8sClient.Get(ctx, types.NamespacedName{
		Namespace: testNamespace.Name,
		Name:      "sbr-agent-" + configName,
	}, daemonSet); err != nil {
		return err
	}
	for _, container := range daemonSet.Spec.Template.Spec.Containers {
		for _, arg := range container.Args {
			if strings.Contains(arg, "--detect-only-mode=true") {
				return fmt.Errorf("the agent DaemonSet still carries the detect-only pod template")
			}
		}
	}
	if daemonSet.Status.ObservedGeneration < daemonSet.Generation {
		return fmt.Errorf("observed generation %d is behind generation %d",
			daemonSet.Status.ObservedGeneration, daemonSet.Generation)
	}
	if daemonSet.Status.UpdatedNumberScheduled != daemonSet.Status.DesiredNumberScheduled {
		return fmt.Errorf("updated %d of %d pods",
			daemonSet.Status.UpdatedNumberScheduled, daemonSet.Status.DesiredNumberScheduled)
	}
	return nil
}

// bpnClearStorageCondition removes the storage condition from the node and
// confirms the absence through a live read. The agent re-publishes the
// condition while its probe is blocked, so a later True condition is fresh
// evidence that the current agent process produced. The removal retries
// because the agent can re-write the condition between the update and the
// confirming read.
func bpnClearStorageCondition(nodeName string) {
	Eventually(func() error {
		node := &corev1.Node{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
			return err
		}
		kept := make([]corev1.NodeCondition, 0, len(node.Status.Conditions))
		for _, condition := range node.Status.Conditions {
			if condition.Type == blockpernode.StorageCondition {
				continue
			}
			kept = append(kept, condition)
		}
		if len(kept) == len(node.Status.Conditions) {
			return nil
		}
		node.Status.Conditions = kept
		if err := k8sClient.Status().Update(ctx, node); err != nil {
			return err
		}
		current := &corev1.Node{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Name: nodeName}, current); err != nil {
			return err
		}
		for _, condition := range current.Status.Conditions {
			if condition.Type == blockpernode.StorageCondition {
				return fmt.Errorf("the storage condition reappeared on %s", nodeName)
			}
		}
		return nil
	}, 2*time.Minute, 3*time.Second).Should(Succeed(),
		"removing the storage condition from %s failed", nodeName)
}

// bpnProbeIdentity captures the identities of one stable agent pod and the
// probe claim it owns. The identity is selected once and stays the anchor of
// every later probe check of the case.
type bpnProbeIdentity struct {
	podName   string
	podUID    types.UID
	claimName string
	claimUID  types.UID
}

// bpnSelectProbeIdentity selects the node's current agent pod and returns the
// identities of the pod and its probe claim. The pod must not be deleting: a
// deleting pod keeps its container and its claim only until its replacement
// exists, so anchoring the proof to it would let the proof silently move to
// a different probe. Exactly one non-deleting agent pod must run on the
// node. The claim name follows the production derivation: the ephemeral
// volume blockpernode.ProbeVolume of the pod names the claim, and the claim
// must exist, be bound, and be owned by that pod.
func bpnSelectProbeIdentity(configName, nodeName string) (bpnProbeIdentity, error) {
	pods := &corev1.PodList{}
	if err := k8sClient.List(ctx, pods,
		client.InNamespace(testNamespace.Name),
		client.MatchingLabels{"sbrconfig": configName, "app": "sbr-agent"}); err != nil {
		return bpnProbeIdentity{}, err
	}
	var pod *corev1.Pod
	for i := range pods.Items {
		if pods.Items[i].Spec.NodeName != nodeName || pods.Items[i].DeletionTimestamp != nil {
			continue
		}
		if pod != nil {
			return bpnProbeIdentity{}, fmt.Errorf("two non-deleting agent pods run on %s", nodeName)
		}
		pod = &pods.Items[i]
	}
	if pod == nil {
		return bpnProbeIdentity{}, fmt.Errorf("no non-deleting agent pod runs on %s", nodeName)
	}
	if pod.Status.Phase != corev1.PodRunning {
		return bpnProbeIdentity{}, fmt.Errorf("the agent pod %s on %s is not running", pod.Name, nodeName)
	}
	identity := bpnProbeIdentity{podName: pod.Name, podUID: pod.UID}
	for _, volume := range pod.Spec.Volumes {
		if volume.Name == blockpernode.ProbeVolume && volume.Ephemeral != nil {
			identity.claimName = pod.Name + "-" + volume.Name
		}
	}
	if identity.claimName == "" {
		return bpnProbeIdentity{}, fmt.Errorf("the agent pod %s carries no ephemeral probe volume", pod.Name)
	}
	claim := &corev1.PersistentVolumeClaim{}
	if err := k8sClient.Get(ctx, types.NamespacedName{
		Namespace: pod.Namespace, Name: identity.claimName,
	}, claim); err != nil {
		return bpnProbeIdentity{}, err
	}
	if claim.Status.Phase != corev1.ClaimBound {
		return bpnProbeIdentity{}, fmt.Errorf("the probe claim %s is not bound", identity.claimName)
	}
	owned := false
	for _, owner := range claim.OwnerReferences {
		if owner.UID == pod.UID {
			owned = true
		}
	}
	if !owned {
		return bpnProbeIdentity{}, fmt.Errorf(
			"the probe claim %s is not owned by the agent pod %s", identity.claimName, pod.Name)
	}
	identity.claimUID = claim.UID
	return identity, nil
}

// bpnVerifyProbeIdentity verifies that the retained agent pod and its probe
// claim are still in place. The retained pod must still run on the node, must
// not be deleting, and must still own a bound claim with the retained claim
// identity. The verification never adopts a replacement: when the retained
// pod disappeared or started deleting, it reports the loss, so the caller
// fails the spec instead of moving the proof to a different probe.
func bpnVerifyProbeIdentity(configName, nodeName string, retained bpnProbeIdentity) error {
	pods := &corev1.PodList{}
	if err := k8sClient.List(ctx, pods,
		client.InNamespace(testNamespace.Name),
		client.MatchingLabels{"sbrconfig": configName, "app": "sbr-agent"}); err != nil {
		return err
	}
	var pod *corev1.Pod
	for i := range pods.Items {
		if pods.Items[i].Spec.NodeName == nodeName && pods.Items[i].UID == retained.podUID {
			pod = &pods.Items[i]
		}
	}
	if pod == nil {
		return fmt.Errorf("the retained agent pod %s no longer runs on %s", retained.podName, nodeName)
	}
	if pod.DeletionTimestamp != nil {
		return fmt.Errorf("the retained agent pod %s on %s is deleting", retained.podName, nodeName)
	}
	if pod.Status.Phase != corev1.PodRunning {
		return fmt.Errorf("the retained agent pod %s on %s is not running", retained.podName, nodeName)
	}
	claimName := ""
	for _, volume := range pod.Spec.Volumes {
		if volume.Name == blockpernode.ProbeVolume && volume.Ephemeral != nil {
			claimName = pod.Name + "-" + volume.Name
		}
	}
	if claimName != retained.claimName {
		return fmt.Errorf("the retained agent pod %s changed its probe claim: %s, want %s",
			retained.podName, claimName, retained.claimName)
	}
	claim := &corev1.PersistentVolumeClaim{}
	if err := k8sClient.Get(ctx, types.NamespacedName{
		Namespace: pod.Namespace, Name: claimName,
	}, claim); err != nil {
		return err
	}
	if claim.Status.Phase != corev1.ClaimBound {
		return fmt.Errorf("the retained probe claim %s is not bound", claimName)
	}
	if claim.UID != retained.claimUID {
		return fmt.Errorf("the probe claim of the retained agent pod %s was replaced: %s, want %s",
			retained.podName, claim.UID, retained.claimUID)
	}
	owned := false
	for _, owner := range claim.OwnerReferences {
		if owner.UID == pod.UID {
			owned = true
		}
	}
	if !owned {
		return fmt.Errorf("the retained probe claim %s is not owned by the retained agent pod %s",
			claimName, retained.podName)
	}
	return nil
}

// bpnSelectStableProbe selects the node's current agent pod and its probe
// claim, and returns the identities that every later probe check of the case
// anchors to. The selection waits until exactly one non-deleting agent pod
// runs on the node and owns a bound claim, so a rollout that is still
// replacing a pod keeps the selection waiting.
func bpnSelectStableProbe(configName, nodeName string) bpnProbeIdentity {
	var identity bpnProbeIdentity
	Eventually(func() error {
		current, err := bpnSelectProbeIdentity(configName, nodeName)
		if err != nil {
			return err
		}
		identity = current
		return nil
	}, 2*time.Minute, 3*time.Second).Should(Succeed(),
		fmt.Sprintf("no stable agent pod with a bound probe claim was selected on %s", nodeName))
	return identity
}

// bpnAssertBlockedProbe verifies that the retained agent pod still actively
// uses its retained probe claim and that the current probe is blocked. The
// blocked state must be fresh: the caller removes the storage condition
// before the fault is applied again, so the True condition this helper waits
// for reports the state after that removal. A probe that a replacement pod
// remounted without the fault never produces the fresh condition, so this
// check fails the spec instead of hiding the loss. The helper re-verifies
// the retained identities on every poll and never adopts a replacement, so
// a replacement during the wait fails the spec too.
func bpnAssertBlockedProbe(configName, nodeName string, retained bpnProbeIdentity) {
	Eventually(func() error {
		if err := bpnVerifyProbeIdentity(configName, nodeName, retained); err != nil {
			return err
		}
		node := &corev1.Node{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
			return err
		}
		blocked := false
		for _, condition := range node.Status.Conditions {
			if condition.Type == blockpernode.StorageCondition && condition.Status == corev1.ConditionTrue {
				blocked = true
			}
		}
		if !blocked {
			return fmt.Errorf("the storage condition on %s is not True: the probe %s of %s is not blocked",
				nodeName, retained.claimName, retained.podName)
		}
		return nil
	}, 45*time.Second, 3*time.Second).Should(Succeed(),
		fmt.Sprintf("the agent pod %s on %s never reported a fresh storage failure through probe %s",
			retained.podName, nodeName, retained.claimName))
}

// bpnAssertSameProbe verifies, immediately before the case releases the
// held lifecycle, that the retained agent pod and the retained probe claim
// are still in place and not deleting, that the storage condition is still
// True, and that the agent DaemonSet still carries the template of the
// configuration's current generation. A pod replacement, a claim
// replacement, or a template change during the verification window fails the
// spec instead of letting a different probe carry the case silently.
func bpnAssertSameProbe(configName, nodeName string, identity bpnProbeIdentity) {
	config := &medik8sv1alpha1.StorageBasedRemediationConfig{}
	ExpectWithOffset(1, k8sClient.Get(ctx, types.NamespacedName{
		Namespace: testNamespace.Name, Name: configName,
	}, config)).To(Succeed())
	generation := config.Generation
	Eventually(func() error {
		if err := bpnAgentDaemonSetFinalErr(configName, generation); err != nil {
			return err
		}
		if err := bpnVerifyProbeIdentity(configName, nodeName, identity); err != nil {
			return err
		}
		node := &corev1.Node{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Name: nodeName}, node); err != nil {
			return err
		}
		for _, condition := range node.Status.Conditions {
			if condition.Type == blockpernode.StorageCondition && condition.Status == corev1.ConditionTrue {
				return nil
			}
		}
		return fmt.Errorf("the storage condition on %s is no longer True", nodeName)
	}, 2*time.Minute, 3*time.Second).Should(Succeed(),
		"the agent pod, the probe claim, or the storage report on %s changed during the verification", nodeName)
}

// Evaluate the unchanged readiness command after a process replacement.
// The initial sixty-second probe delay does not test recovery behavior.
func bpnWaitAgentPreflight(configName, nodeName string) {
	Eventually(func() error {
		pod := bpnAgentPodOn(configName, nodeName)
		if pod == nil || len(pod.Status.ContainerStatuses) != 1 ||
			pod.Status.ContainerStatuses[0].State.Running == nil {
			return fmt.Errorf("no running agent on %s", nodeName)
		}
		_, containerID, found := strings.Cut(pod.Status.ContainerStatuses[0].ContainerID, "://")
		if !found {
			return fmt.Errorf("no agent container ID on %s", nodeName)
		}
		probe := pod.Spec.Containers[0].ReadinessProbe
		if probe == nil || probe.Exec == nil {
			return fmt.Errorf("the agent on %s has no readiness command", nodeName)
		}
		args := append([]string{"timeout", fmt.Sprint(probe.TimeoutSeconds), "crictl", "exec", containerID}, probe.Exec.Command...)
		for index := range args {
			args[index] = "'" + strings.ReplaceAll(args[index], "'", "'\\''") + "'"
		}
		output, err := bpnNodeExec(nodeName, strings.Join(args, " "))
		if err != nil {
			return fmt.Errorf("agent readiness command on %s: %w, output: %s", nodeName, err, output)
		}
		return nil
	}, time.Minute, time.Second).Should(Succeed())
}

// Restart the process without replacing its probe claim.
func bpnRestartAgentContainer(configName, nodeName string) {
	pod := bpnAgentPodOn(configName, nodeName)
	ExpectWithOffset(1, pod).NotTo(BeNil())
	ExpectWithOffset(1, pod.Status.ContainerStatuses).To(HaveLen(1))
	status := pod.Status.ContainerStatuses[0]
	_, containerID, found := strings.Cut(status.ContainerID, "://")
	ExpectWithOffset(1, found).To(BeTrue())
	bpnNodeExecE(nodeName, "crictl stop --timeout 5 "+containerID)
	Eventually(func() bool {
		current := bpnAgentPodOn(configName, nodeName)
		return current != nil && current.UID == pod.UID &&
			len(current.Status.ContainerStatuses) == 1 &&
			current.Status.ContainerStatuses[0].RestartCount > status.RestartCount &&
			current.Status.ContainerStatuses[0].State.Running != nil
	}, time.Minute, time.Second).Should(BeTrue(), "the agent process did not restart")
	Eventually(func() string {
		return bpnAgentLogs(configName, nodeName)
	}, 30*time.Second, time.Second).Should(ContainSubstring("Starting BlockPerNode private probe"))
}

// bpnAgentLogs returns the current agent logs of the pod on the node.
func bpnAgentLogs(configName, nodeName string) string {
	pod := bpnAgentPodOn(configName, nodeName)
	if pod == nil {
		return ""
	}
	logs, err := testClients.Clientset.CoreV1().Pods(testNamespace.Name).
		GetLogs(pod.Name, &corev1.PodLogOptions{}).DoRaw(ctx)
	if err != nil {
		return ""
	}
	return string(logs)
}

// bpnWaitWatchdogFree waits until the node's watchdog device accepts a new
// open. A terminating agent holds the device through its shutdown, and a
// replacement that starts too early runs without watchdog coverage. The
// probe-open itself is the watchdog-closing kind: opening starts the timer,
// and closing a non-nowayout device disarms it again.
func bpnWaitWatchdogFree(node string) {
	Eventually(func() bool {
		output, err := bpnNodeExec(node, ": > /dev/watchdog 2>/dev/null && echo FREE || true")
		return err == nil && strings.Contains(output, "FREE")
	}, 90*time.Second, 3*time.Second).Should(BeTrue(),
		"the watchdog device on %s stayed busy longer than a terminating agent should hold it", node)
}

// bpnPrepareLoopNodes re-creates the /dev/loop* device nodes a container
// restart removes. The fixture prepares a generous loop range at cluster
// creation; after the reboot watcher restarts a node container only the
// image's default nodes remain, and every later volume mapping on that node
// fails with losetup errors. The logic mirrors the tools wrapper's
// prepare_loop_nodes (max_part is 0, so the minor equals the index).
func bpnPrepareLoopNodes(node string) {
	script := `
limit=255
for entry in /sys/block/loop*; do
    index=${entry##*/loop}
    case $index in ""|*[!0-9]*) continue;; esac
    [ $((index + 256)) -le $limit ] || limit=$((index + 256))
done
i=0
while [ $i -le $limit ]; do
    if [ ! -e /dev/loop$i ]; then
        mknod -m 0600 /dev/loop$i b 7 $i 2>/dev/null || true
    fi
    i=$((i+1))
done
`
	_, _ = bpnNodeExec(node, script)
}

// bpnWaitNodeReady waits for the node to report Ready again.
func bpnWaitNodeReady(nodeName string, timeout time.Duration) {
	Eventually(func() bool {
		for _, condition := range bpnNode(nodeName).Status.Conditions {
			if condition.Type == corev1.NodeReady {
				return condition.Status == corev1.ConditionTrue
			}
		}
		return false
	}, timeout, 5*time.Second).Should(BeTrue(), "node %s did not become Ready", nodeName)
	bpnPrepareLoopNodes(nodeName)
	bpnRestoreWatchdogDevice(nodeName)
}

// bpnWaitNodeNotReady waits for the node to lose Ready.
func bpnWaitNodeNotReady(nodeName string, timeout time.Duration) {
	Eventually(func() bool {
		for _, condition := range bpnNode(nodeName).Status.Conditions {
			if condition.Type == corev1.NodeReady {
				return condition.Status != corev1.ConditionTrue
			}
		}
		return false
	}, timeout, 5*time.Second).Should(BeTrue(), "node %s never became NotReady", nodeName)
}

// bpnHasStorageCondition reports whether the node carries the SBR storage
// condition with the status.
func bpnHasStorageCondition(nodeName string, status corev1.ConditionStatus) bool {
	for _, condition := range bpnNode(nodeName).Status.Conditions {
		if condition.Type == blockpernode.StorageCondition && condition.Status == status {
			return true
		}
	}
	return false
}

// Kind uses a separate null device in each node, never the shared host watchdog.
func bpnRestoreWatchdogDevice(node string) {
	output, err := bpnNodeExec(node, "stat -c '%t:%T' /dev/watchdog 2>/dev/null")
	if err != nil || strings.TrimSpace(output) != "1:3" {
		bpnNodeExecE(node, "rm -f /dev/watchdog && mknod /dev/watchdog c 1 3 && chmod 600 /dev/watchdog")
	}
}

// clusterControlPlaneNode returns the control plane node's name.
func clusterControlPlaneNode() string {
	for _, node := range clusterInfo.ControlNodes {
		return node.Metadata.Name
	}
	return "medik8s-test-control-plane"
}

// bpnPreconditions fail fast when leaked state would poison the run: all
// nodes Ready and schedulable, no remediation CRs, no device faults, and no
// leftover API egress rules. The failure names the leaked component.
func bpnPreconditions(suite string) {
	bpnTolerateOOSForCSI()
	By("cleaning leaked remediation state from earlier runs")
	bpnCleanupLeakedRemediations()
	By("checking the BlockPerNode suite preconditions")
	for _, nodeName := range bpnWorkers() {
		bpnRestoreWatchdogDevice(nodeName)
	}
	// A Podman Machine restart resets the loop device nodes in every node
	// container, and the CSI controller's losetup needs the prepared range:
	// re-create it on every node, control plane included, before any probe
	// provisioning runs.
	for _, nodeName := range append(bpnWorkers(), clusterControlPlaneNode()) {
		bpnPrepareLoopNodes(nodeName)
	}
	for _, nodeName := range bpnWorkers() {
		node := bpnNode(nodeName)
		for _, condition := range node.Status.Conditions {
			if condition.Type == corev1.NodeReady {
				ExpectWithOffset(1, condition.Status).To(Equal(corev1.ConditionTrue),
					fmt.Sprintf("leaked component: node %s is not Ready (suite %s)", nodeName, suite))
			}
		}
		ExpectWithOffset(1, node.Spec.Unschedulable).To(BeFalse(),
			fmt.Sprintf("leaked component: node %s is cordoned (suite %s)", nodeName, suite))
		ExpectWithOffset(1, bpnHasOOTSTaintKey(nodeName)).To(BeFalse(),
			fmt.Sprintf("leaked component: node %s carries an OutOfService taint (suite %s)", nodeName, suite))
		output, err := bpnNodeExec(nodeName, fmt.Sprintf(
			"(iptables -C OUTPUT -p tcp --dport %[1]s -j DROP 2>/dev/null || iptables -C FORWARD -p tcp --dport %[1]s -j DROP 2>/dev/null) && echo BLOCKED || true", bpnAPIPort))
		ExpectWithOffset(1, err).NotTo(HaveOccurred())
		ExpectWithOffset(1, strings.TrimSpace(output)).NotTo(ContainSubstring("BLOCKED"),
			fmt.Sprintf("leaked component: node %s still blocks API egress (suite %s)", nodeName, suite))
	}
	remediations := &medik8sv1alpha1.StorageBasedRemediationList{}
	ExpectWithOffset(1, k8sClient.List(ctx, remediations)).To(Succeed())
	ExpectWithOffset(1, remediations.Items).To(BeEmpty(),
		fmt.Sprintf("leaked component: %d StorageBasedRemediation CRs exist (suite %s)",
			len(remediations.Items), suite))
	configs := bpnLiveConfigs()
	for _, config := range configs.Items {
		if config.DeletionTimestamp == nil {
			continue
		}
		ExpectWithOffset(1, config.DeletionTimestamp).To(BeNil(),
			fmt.Sprintf("leaked component: configuration %s/%s is deleting (suite %s)",
				config.Namespace, config.Name, suite))
	}
}

// bpnValidBootIDVariant returns a canonical-shaped boot ID that differs from
// the node's current one, for seeding earlier-boot records.
func bpnValidBootIDVariant(current string) string {
	ExpectWithOffset(1, bootunit.ValidBootID(current)).To(BeTrue(),
		"the host boot ID is not canonical: %q", current)
	if strings.HasSuffix(current, "0") {
		return current[:35] + "1"
	}
	return current[:35] + "0"
}

// bpnCheckSuitePreconditions is the BeforeAll body every suite shares.
func bpnCheckSuitePreconditions(suite string) {
	if configs := bpnLiveConfigs(); len(configs.Items) != 0 {
		if reason := bpnLiveModeSkipReason(); reason != "" {
			Skip(reason)
		}
		Fail(fmt.Sprintf("leaked component: configuration %s/%s exists before suite %s",
			configs.Items[0].Namespace, configs.Items[0].Name, suite))
	}
	ExpectWithOffset(1, os.Getenv("E2E_KIND")).To(Equal("true"),
		"the BlockPerNode fixture tests require E2E_KIND=true")
	bpnPreconditions(suite)
}

// bpnPollTrue waits for a best-effort observation without asserting: the
// design makes several observations best-effort (Event delivery, log
// rotation-dependent evidence). A Ginkgo assertion would mark the spec
// failed even inside a recovered panic, so this helper only polls and logs.
func bpnPollTrue(what string, check func() bool, timeout, interval time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if check() {
			GinkgoWriter.Printf("%s: observed\n", what)
			return
		}
		time.Sleep(interval)
	}
	GinkgoWriter.Printf("note: %s was not observed within %v (best-effort observation)\n", what, timeout)
}

// bpnReleaseOrphanedProbeVolumes deletes every PersistentVolume of the
// fixture storage class. A run whose probe volumes ended with crossed writers
// (a scheduler-set selected-node that did not match the writer's agent pod)
// leaves Available PVs behind, and the volume binder prefers those stale PVs
// over fresh provisioning, which would break the next run's agents. Deleting
// the PVs makes the CSI driver drop the backing device records.
func bpnReleaseOrphanedProbeVolumes() {
	pvs := &corev1.PersistentVolumeList{}
	ExpectWithOffset(1, k8sClient.List(ctx, pvs)).To(Succeed())
	stale := false
	for i := range pvs.Items {
		pv := &pvs.Items[i]
		if pv.Spec.StorageClassName != bpnStorageClassName {
			continue
		}
		if reference := pv.Spec.ClaimRef; reference != nil {
			Eventually(func() bool {
				claim := &corev1.PersistentVolumeClaim{}
				err := k8sClient.Get(ctx, types.NamespacedName{
					Namespace: reference.Namespace, Name: reference.Name,
				}, claim)
				return apierrors.IsNotFound(err)
			}, time.Minute, time.Second).Should(BeTrue(),
				"refusing to remove fixture volume %s while its claim exists or cannot be checked", pv.Name)
		}
		stale = true
		GinkgoWriter.Printf("deleting orphaned fixture volume %s (phase %s, claimRef %v)\n",
			pv.Name, pv.Status.Phase, pv.Spec.ClaimRef)
		_ = k8sClient.Delete(ctx, pv)
	}
	if !stale {
		return
	}
	Eventually(func() int {
		pvs := &corev1.PersistentVolumeList{}
		if err := k8sClient.List(ctx, pvs); err != nil {
			return -1
		}
		count := 0
		for i := range pvs.Items {
			pv := &pvs.Items[i]
			if pv.Spec.StorageClassName != bpnStorageClassName {
				continue
			}
			count++
			// A volume whose claim vanished before its binding finished is
			// Terminating forever: the provisioner refuses to delete a volume
			// without a claim reference. Its device mapping is gone, so
			// clearing the finalizer completes the deletion.
			if pv.DeletionTimestamp != nil {
				_ = k8sClient.Patch(ctx, pv, client.RawPatch(types.JSONPatchType,
					[]byte(`[{"op":"remove","path":"/metadata/finalizers"}]`)))
			} else {
				_ = k8sClient.Delete(ctx, pv)
			}
		}
		return count
	}, 3*time.Minute, 5*time.Second).Should(BeZero(),
		"orphaned fixture PersistentVolumes were not removed")
}

// Use the fixture's endpoint and persisted fixture ID, not the machine record ID.
func bpnEnsureFixtureLeaseMarker() {
	ExpectWithOffset(1, bpnFixtureOperation(`
from kind_block_per_node import RWXFixture, read_json, write_json
fixture = RWXFixture()
with fixture.locked():
    state = read_json(fixture.directory / "fixture.json")
    fixture.require(state["cluster"] == fixture.cluster and state["tool"] == fixture.tool
                    and state["endpoint"] == fixture.endpoint, "Fixture endpoint mismatch.")
    expected = {"directory": str(fixture.directory), "id": state["id"]}
    marker = fixture.lease / "fixture.json"
    if marker.exists():
        fixture.require(read_json(marker) == expected, "Preserve the conflicting fixture lease marker.")
    else:
        fixture.require((fixture.directory / "owned").read_text().strip() == state["id"],
                        "Fixture ownership mismatch.")
        write_json(marker, expected)
    fixture.load()
`)).To(Succeed())
}

// The existing tools wrapper selects the local host or the machine guest.
func bpnFixtureOperation(operation string) error {
	program := `
import os, sys
sys.path.insert(0, os.path.join(os.getcwd(), "dev"))
operation = sys.argv[1]
if sys.platform == "darwin":
    from kind_block_machine import main
    operation = "import os, sys\nsys.path.insert(0, os.path.join(os.getcwd(), 'dev'))\n" + operation
    sys.exit(main(["exec", "--", "python3", "-c", operation]))
exec(operation)
`
	cmdCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, "python3", "-c", program, operation)
	cmd.Dir = bpnToolsDir()
	cmd.Env = bpnFixtureEnvironment()
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("fixture operation failed: %w, output: %s", err, output)
	}
	return nil
}

// Run cleanup only after every fixture claim disappears.
func bpnCleanupStaleDeviceMappings() {
	claims := &corev1.PersistentVolumeClaimList{}
	if err := k8sClient.List(ctx, claims); err != nil {
		return
	}
	for i := range claims.Items {
		if claims.Items[i].Spec.StorageClassName != nil &&
			*claims.Items[i].Spec.StorageClassName == bpnStorageClassName {
			GinkgoWriter.Printf("note: fixture claims still exist, skipping the stale-mapping cleanup\n")
			return
		}
	}
	bpnEnsureFixtureLeaseMarker()
	ExpectWithOffset(1, bpnFixtureOperation(`
from kind_block_per_node import RWXFixture
fixture = RWXFixture()
with fixture.locked():
    fixture.load()
    fixture.device_action("cleanup")
`)).To(Succeed(), "stale fixture mappings remain")
	GinkgoWriter.Printf("stale-mapping cleanup completed\n")
}

// OOS must not evict the fixture driver while the test checks SBR cleanup.
func bpnTolerateOOSForCSI() {
	for _, resource := range []client.Object{
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "kind-block-csi", Name: "node"}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "kind-block-csi", Name: "controller"}},
	} {
		ExpectWithOffset(1, k8sClient.Get(ctx, client.ObjectKeyFromObject(resource), resource)).To(Succeed())
		before := resource.DeepCopyObject().(client.Object)
		var spec *corev1.PodSpec
		switch object := resource.(type) {
		case *appsv1.DaemonSet:
			spec = &object.Spec.Template.Spec
		case *appsv1.Deployment:
			spec = &object.Spec.Template.Spec
		}
		found := false
		for _, toleration := range spec.Tolerations {
			if toleration.Key == bpnOOTSTaint.Key && toleration.Effect == bpnOOTSTaint.Effect &&
				toleration.Operator == corev1.TolerationOpExists && toleration.TolerationSeconds == nil {
				found = true
			}
		}
		if !found {
			spec.Tolerations = append(spec.Tolerations, corev1.Toleration{
				Key: bpnOOTSTaint.Key, Operator: corev1.TolerationOpExists, Effect: bpnOOTSTaint.Effect,
			})
			ExpectWithOffset(1, k8sClient.Patch(ctx, resource, client.MergeFrom(before))).To(Succeed())
		}
		Eventually(func() bool {
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(resource), resource); err != nil {
				return false
			}
			switch object := resource.(type) {
			case *appsv1.DaemonSet:
				return object.Status.ObservedGeneration >= object.Generation &&
					object.Status.UpdatedNumberScheduled == object.Status.DesiredNumberScheduled &&
					object.Status.NumberAvailable == object.Status.DesiredNumberScheduled
			case *appsv1.Deployment:
				return object.Status.ObservedGeneration >= object.Generation &&
					object.Status.UpdatedReplicas == *object.Spec.Replicas &&
					object.Status.AvailableReplicas == *object.Spec.Replicas
			}
			return false
		}, time.Minute, time.Second).Should(BeTrue(), "the OOS-tolerant CSI workload is not ready: "+resource.GetName())
	}
}

// bpnSeedNoReboot prevents the target's requested reboot for a lifecycle-only
// case: it records a valid earlier boot ID in status.beforeBootID at creation
// time, so the executor's original-record comparison finds an ended boot and
// skips the software reboot. The cleanup lifecycle (cordon, OOS, window,
// terminal result, release) never depends on the reboot happening, which is
// exactly the no-boot-evidence boundary of the policy. Only the S6 requested
// execution case leaves the field empty.
func bpnSeedNoReboot(cr *medik8sv1alpha1.StorageBasedRemediation) {
	earlier := bpnValidBootIDVariant(bpnHostBootID(cr.Name))
	bpnSeedStatus(cr, func(current *medik8sv1alpha1.StorageBasedRemediation) {
		current.Status.BeforeBootID = earlier
	})
}

// bpnWaitBindings waits until the request is bound to the live Node and
// configuration identities.
func bpnWaitBindings(cr *medik8sv1alpha1.StorageBasedRemediation, timeout time.Duration) {
	Eventually(func() error {
		current := bpnGetCR(cr)
		if current.Status.NodeUID == "" {
			return fmt.Errorf("status.nodeUID is empty")
		}
		if current.Status.NodeUID != bpnNode(cr.Name).UID {
			return fmt.Errorf("status.nodeUID %q is not the live node UID", current.Status.NodeUID)
		}
		if current.Status.ConfigUID == "" {
			return fmt.Errorf("status.configUID is empty")
		}
		return nil
	}, timeout, 3*time.Second).Should(Succeed(), "the request never bound to the live identities")
}
