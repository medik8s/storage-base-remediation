package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

// agentContainerName is the agent container in the BlockPerNode DaemonSet.
const agentContainerName = "sbr-agent"

// maxOutstandingChecks matches the MaxItems of status.retirement.outstandingChecks.
const maxOutstandingChecks = 64

// restrictionHolders names the owners of SBR restrictions on the Node that peers
// still have to release: a request bound to this configuration, or an owner whose
// request no longer exists. A request of another configuration is not waited for.
func restrictionHolders(node *corev1.Node, requests []api.StorageBasedRemediation, configUID types.UID) []string {
	raw, found := node.Annotations[noderestrictions.AnnotationKey]
	if !found {
		return nil
	}
	record, err := noderestrictions.Decode(raw)
	if err != nil {
		return []string{"an unreadable restriction record"}
	}
	var holders []string
	for _, uid := range []types.UID{record.CordonOwnerUID, record.OOSOwnerUID} {
		if uid == "" {
			continue
		}
		i := slices.IndexFunc(requests, func(request api.StorageBasedRemediation) bool { return request.UID == uid })
		switch {
		case i < 0:
			holders = append(holders, "removed request "+string(uid))
		case requests[i].Status.ConfigUID == configUID:
			holders = append(holders, "request "+requests[i].Namespace+"/"+requests[i].Name)
		}
	}
	return slices.Compact(holders)
}

// configurationAgentPod reports a Pod of this configuration's agent DaemonSet.
func configurationAgentPod(config *api.StorageBasedRemediationConfig, pod *corev1.Pod) bool {
	owner := metav1.GetControllerOfNoCopy(pod)
	return pod.Labels[blockpernode.ConfigurationUIDLabel] == string(config.UID) && pod.Labels[watcherGroupLabel] == "" &&
		owner != nil && owner.Kind == "DaemonSet"
}

// savedStop returns the stop report that the agent Pod left on its Node.
func savedStop(node *corev1.Node, podUID string) (blockpernode.StopEvidence, bool) {
	var evidence blockpernode.StopEvidence
	raw, found := node.Annotations[blockpernode.StopEvidenceAnnotation(types.UID(podUID))]
	if !found || json.Unmarshal([]byte(raw), &evidence) != nil {
		return blockpernode.StopEvidence{}, false
	}
	return evidence, true
}

// trackAgentPod adds a check for an agent Pod that has run.
func trackAgentPod(status *api.RetirementStatus, pod *corev1.Pod, node *corev1.Node) {
	containerID := ""
	for _, container := range pod.Status.ContainerStatuses {
		if container.Name == agentContainerName {
			containerID = container.ContainerID
		}
	}
	i := slices.IndexFunc(status.ShutdownChecks, func(check api.RetirementShutdownCheck) bool { return check.PodUID == string(pod.UID) })
	if i < 0 {
		if containerID == "" {
			return
		}
		status.ShutdownChecks = append(status.ShutdownChecks, api.RetirementShutdownCheck{
			PodNamespace: pod.Namespace, PodName: pod.Name, PodUID: string(pod.UID), NodeUID: string(node.UID),
			ContainerName: agentContainerName, ContainerID: containerID,
		})
		return
	}
	check := &status.ShutdownChecks[i]
	if containerID != "" {
		check.ContainerID = containerID
	}
}

// stopConfirmed reports whether the agent of the check left a report that it no
// longer controls an armed watchdog, or that it had already chosen a reboot.
func stopConfirmed(check api.RetirementShutdownCheck, node *corev1.Node) bool {
	if evidence, found := savedStop(node, check.PodUID); found {
		switch evidence.Watchdog {
		case blockpernode.WatchdogDisarmedMarker, blockpernode.WatchdogNotArmedMarker, blockpernode.RebootCommittedMarker:
			return true
		}
	}
	return false
}

// bootDelaysReport reports whether any agent left a stop report on the Node, and
// whether one of them disabled future boot delays.
func bootDelaysReport(node *corev1.Node) (reported, disabled bool) {
	for key := range node.Annotations {
		podUID, found := strings.CutPrefix(key, blockpernode.StopEvidencePrefix)
		if !found {
			continue
		}
		evidence, _ := savedStop(node, podUID)
		reported = true
		disabled = disabled || evidence.BootDelaysDisabled
	}
	return reported, disabled
}

// retirementGate is the retirement progress of the Nodes leaving this configuration.
type retirementGate struct {
	status          *api.RetirementStatus
	releasesPending bool
	shutdownPending bool
	// releasedNodes are retiring Nodes that carry no request restriction any more.
	releasedNodes []string
}

func (g *retirementGate) complete() bool { return !g.releasesPending && !g.shutdownPending }

// trackRetirement records in status.retirement which retiring Nodes still carry
// request restrictions and which agent Pods have not confirmed their stop.
// ShutdownChecks holds unconfirmed Pods only, so a Pod that disappears without a
// report keeps its check.
func (r *StorageBasedRemediationConfigReconciler) trackRetirement(ctx context.Context, config *api.StorageBasedRemediationConfig, retiring []*corev1.Node) (*retirementGate, error) {
	gate := &retirementGate{status: config.Status.Retirement}
	if len(retiring) == 0 && config.Status.Retirement == nil {
		return gate, nil
	}
	status := config.Status.Retirement.DeepCopy()
	if status == nil {
		status = &api.RetirementStatus{}
	}
	var requests api.StorageBasedRemediationList
	if err := r.liveReader().List(ctx, &requests); err != nil {
		return nil, fmt.Errorf("list requests for retirement: %w", err)
	}
	var pods corev1.PodList
	if err := r.liveReader().List(ctx, &pods, client.InNamespace(config.Namespace)); err != nil {
		return nil, fmt.Errorf("list Pods for retirement: %w", err)
	}

	// Step 2: the restrictions that peers still have to release.
	var outstanding []string
	byName, byUID := map[string]*corev1.Node{}, map[string]*corev1.Node{}
	status.ReleaseChecks = nil
	for _, node := range retiring {
		byName[node.Name], byUID[string(node.UID)] = node, node
		owner, _ := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
		holders := restrictionHolders(node, requests.Items, config.UID)
		status.ReleaseChecks = append(status.ReleaseChecks, api.RetirementReleaseCheck{
			NodeName: node.Name, NodeUID: string(node.UID), OwnershipGeneration: owner.OwnershipGeneration, Completed: len(holders) == 0,
		})
		if len(holders) == 0 {
			gate.releasedNodes = append(gate.releasedNodes, node.Name)
			continue
		}
		gate.releasesPending = true
		for _, holder := range holders {
			outstanding = append(outstanding, fmt.Sprintf("Node %s: %s still owns a scheduling restriction", node.Name, holder))
		}
	}

	// Step 3: the agent Pods that have not confirmed their stop.
	running := 0
	present := map[string]bool{}
	for i := range pods.Items {
		pod := &pods.Items[i]
		if !configurationAgentPod(config, pod) {
			continue
		}
		if pod.DeletionTimestamp.IsZero() && pod.Status.Phase == corev1.PodRunning {
			running++
		}
		node := byName[pod.Spec.NodeName]
		if node == nil || pod.CreationTimestamp.Before(&node.CreationTimestamp) {
			continue
		}
		present[string(pod.UID)] = true
		trackAgentPod(status, pod, node)
	}
	waiting, stopped := map[string]bool{}, map[string]bool{}
	status.ShutdownChecks = slices.DeleteFunc(status.ShutdownChecks, func(check api.RetirementShutdownCheck) bool {
		node := byUID[check.NodeUID]
		if node == nil {
			// The original Node is gone.
			return true
		}
		if stopConfirmed(check, node) {
			stopped[check.NodeUID] = true
			return true
		}
		return false
	})
	for _, check := range status.ShutdownChecks {
		node := byUID[check.NodeUID]
		waiting[check.NodeUID] = true
		gate.shutdownPending = true
		switch {
		case !present[check.PodUID]:
			outstanding = append(outstanding, fmt.Sprintf("Node %s: agent Pod %s ended without a verified watchdog disarm", node.Name, check.PodName))
		case nodeReady(node) != corev1.ConditionTrue:
			outstanding = append(outstanding, fmt.Sprintf("Node %s is unreachable: its agent has not stopped, and saved boot settings can still apply", node.Name))
		default:
			outstanding = append(outstanding, fmt.Sprintf("Node %s: agent Pod %s has not confirmed its stop", node.Name, check.PodName))
		}
	}
	for _, node := range retiring {
		reported, disabled := bootDelaysReport(node)
		if !waiting[string(node.UID)] && (reported || stopped[string(node.UID)]) && !disabled {
			outstanding = append(outstanding, fmt.Sprintf("Node %s: the agent did not disable boot delays; saved boot settings can still apply", node.Name))
		}
	}
	if gate.releasesPending && running == 0 {
		outstanding = append(outstanding, "No agent Pod is running to release the remaining restrictions")
	}

	status.Phase = blockpernode.Shutdown
	if gate.releasesPending {
		status.Phase = blockpernode.Retiring
	}
	status.InventoryComplete = true
	if len(outstanding) > maxOutstandingChecks {
		outstanding = outstanding[:maxOutstandingChecks]
	}
	previous := status.OutstandingChecks
	status.OutstandingChecks = outstanding
	gate.status = status
	if reflect.DeepEqual(config.Status.Retirement, status) {
		return gate, nil
	}
	config.Status.Retirement = status
	if err := r.Status().Update(ctx, config); err != nil {
		return nil, err
	}
	// The status goes with the configuration. The Events remain.
	for _, message := range outstanding {
		if !slices.Contains(previous, message) {
			r.emitEventf(config, EventTypeWarning, "RetirementOutstanding", "%s", message)
		}
	}
	return gate, nil
}

// excludeReleasedAgents removes the agent Pods from retiring Nodes whose
// restrictions are released, so each agent stops and leaves its evidence.
func (r *StorageBasedRemediationConfigReconciler) excludeReleasedAgents(ctx context.Context, daemon *appsv1.DaemonSet, names []string) error {
	before := daemon.DeepCopy()
	excludeRetiringTargets(daemon, names)
	if reflect.DeepEqual(before.Spec, daemon.Spec) {
		return nil
	}
	daemon.Spec.UpdateStrategy = appsv1.DaemonSetUpdateStrategy{Type: appsv1.OnDeleteDaemonSetStrategyType}
	return r.Update(ctx, daemon)
}

// excludeRetiringTargets is restored from PR #184.
func excludeRetiringTargets(daemon *appsv1.DaemonSet, names []string) {
	names = slices.Sorted(slices.Values(names))
	if daemon.Spec.Template.Spec.Affinity == nil {
		daemon.Spec.Template.Spec.Affinity = &corev1.Affinity{}
	}
	if daemon.Spec.Template.Spec.Affinity.NodeAffinity == nil {
		daemon.Spec.Template.Spec.Affinity.NodeAffinity = &corev1.NodeAffinity{}
	}
	affinity := daemon.Spec.Template.Spec.Affinity.NodeAffinity
	if affinity.RequiredDuringSchedulingIgnoredDuringExecution == nil {
		affinity.RequiredDuringSchedulingIgnoredDuringExecution = &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{}}}
	}
	for i := range affinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms {
		term := &affinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[i]
		for _, name := range names {
			requirement := corev1.NodeSelectorRequirement{Key: "metadata.name", Operator: corev1.NodeSelectorOpNotIn, Values: []string{name}}
			if !slices.ContainsFunc(term.MatchFields, func(existing corev1.NodeSelectorRequirement) bool {
				return reflect.DeepEqual(existing, requirement)
			}) {
				term.MatchFields = append(term.MatchFields, requirement)
			}
		}
	}
}
