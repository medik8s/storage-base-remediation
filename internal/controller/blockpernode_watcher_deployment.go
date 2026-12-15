package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/medik8s/common/pkg/boundary"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

func (r *StorageBasedRemediationConfigReconciler) reconcileWatcherGroup(ctx context.Context, config *api.StorageBasedRemediationConfig, group watcherGroup, nodes []corev1.Node, daemon *appsv1.DaemonSet, producerErr error, name, image string, result *structuralResult) error {
	assignment := blockpernode.WatcherTargets{Version: 1, ConfigUID: config.UID, Group: group.ID}
	var pvs []*corev1.PersistentVolume
	discoveryErr := producerErr
	known := make([]bool, len(group.Nodes))
	for i := range group.Nodes {
		node := &group.Nodes[i]
		owner, _ := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
		target := blockpernode.WatcherTarget{Name: node.Name, UID: node.UID, OwnershipGeneration: owner.OwnershipGeneration}
		if producerErr != nil {
			assignment.Targets = append(assignment.Targets, target)
			continue
		}
		mapping, timing, pv, err := r.discoverProbe(ctx, config, daemon, node, i)
		if err != nil {
			discoveryErr = err
		} else {
			known[i] = true
			target.Probe, target.Timing = mapping, timing
			scope := "Target Node " + node.Name
			if mapping == nil {
				result.warn("ProbeClaimUnavailable", scope, "No usable bound probe claim")
			} else {
				result.mapped++
				pvs = append(pvs, pv)
				if timing == nil {
					result.warn("AssignmentIncomplete", scope, "Producer Pod has no valid literal probe timing")
				}
			}
		}
		assignment.Targets = append(assignment.Targets, target)
	}
	// Revoke a confirmed identity change before changing volume references.
	for i, target := range assignment.Targets {
		node := &group.Nodes[i]
		if known[i] && node.Annotations[blockpernode.AssignmentAnnotation] != "" && !sameProbeIdentity(node, config.UID, target.Probe) {
			if err := r.saveProbeAssignment(ctx, node, config, nil, ""); err != nil {
				return err
			}
		}
	}
	deployment := &appsv1.Deployment{}
	key := client.ObjectKey{Namespace: config.Namespace, Name: name}
	err := r.liveReader().Get(ctx, key, deployment)
	exists := err == nil
	deploymentErr := client.IgnoreNotFound(err)
	owned := exists && ownedBy(deployment, config.UID)
	if exists && !owned {
		deploymentErr = fmt.Errorf("watcher Deployment owner does not match")
	}
	liveDeployment := owned && deployment.DeletionTimestamp.IsZero()
	placement, placementErr := r.eligibleWatcherHosts(ctx, group, nodes, pvs, deployment.Spec.Template.Spec.Tolerations)
	var pods []watcherPod
	var podErr error
	if liveDeployment {
		pods, podErr = r.readWatcherPods(ctx, deployment)
	}
	podsByUID := make(map[types.UID]watcherPod, len(pods))
	for _, observed := range pods {
		podsByUID[observed.pod.UID] = observed
	}
	readErr := errors.Join(discoveryErr, deploymentErr, placementErr, podErr)
	deploymentGone := (exists || deploymentErr == nil) && !liveDeployment
	if readErr != nil || deploymentGone {
		noPossibleHost := len(placement.running) == 0 && len(placement.unknown) == 0
		for i, target := range assignment.Targets {
			node := &group.Nodes[i]
			current := blockpernode.AssignedProbe(node)
			if current.WatcherPodUID == "" {
				continue
			}
			probe := target.Probe
			if !known[i] {
				probe = &blockpernode.ProbeMapping{AgentPodUID: current.AgentPodUID, ClaimUID: current.ClaimUID}
			}
			valid := !deploymentGone && !noPossibleHost && (!known[i] || target.Probe != nil && target.Timing != nil)
			if valid && pods != nil {
				previous, found := podsByUID[current.WatcherPodUID].authorizedTarget(placement, assignment, target.UID, true)
				valid = found && previous.Probe.AgentPodUID == probe.AgentPodUID && previous.Probe.ClaimUID == probe.ClaimUID &&
					previous.Name == target.Name && previous.OwnershipGeneration == target.OwnershipGeneration &&
					(!known[i] || apiequality.Semantic.DeepEqual(previous, target))
			}
			if !valid {
				if err := r.saveProbeAssignment(ctx, node, config, probe, ""); err != nil {
					return err
				}
			}
		}
	}
	if readErr != nil {
		return readErr
	}

	var uid types.UID
	groupResult := newStructuralResult()
	if !exists || deployment.DeletionTimestamp.IsZero() {
		desired, err := buildWatcherDeployment(config, assignment, placement.schedulable, image)
		if err != nil {
			return err
		}
		desired.Spec.Template.Spec.Containers[0].Env = append(desired.Spec.Template.Spec.Containers[0].Env,
			corev1.EnvVar{Name: boundary.DefaultOperatorNamespaceEnv, Value: r.Gate.Trust().OperatorNamespace()})
		if !exists {
			deployment = desired
			if err := controllerutil.SetControllerReference(config, deployment, r.Scheme); err != nil {
				return err
			}
			if err := r.Create(ctx, deployment); err != nil {
				return err
			}
		} else if err := r.updateWatcherDeployment(ctx, deployment, desired, placement, pods); err != nil {
			return err
		}
		uid = readyWatcherUID(deployment, pods, placement, group, groupResult)
	} else {
		groupResult.warn("PodNotReady", group.eventScope(), "Watcher Deployment is terminating")
	}
	allMappedReady := len(pvs) > 0 || uid != ""
	for i, target := range assignment.Targets {
		node := &group.Nodes[i]
		chosen := uid
		if target.Timing == nil {
			chosen = ""
		} else if !podsByUID[chosen].matchesTarget(placement, assignment, target) {
			chosen = ""
		}
		if chosen == "" && target.Timing != nil {
			previous := blockpernode.AssignedProbe(node).WatcherPodUID
			if liveDeployment && podsByUID[previous].matchesTarget(placement, assignment, target) {
				chosen = previous
			}
		}
		if target.Probe != nil && chosen == "" {
			allMappedReady = false
			if target.Timing != nil && uid != "" {
				result.warn("AssignmentIncomplete", "Target Node "+target.Name, "No ready watcher Pod has the assigned probe mapping")
			}
		}
		if err := r.saveProbeAssignment(ctx, node, config, target.Probe, chosen); err != nil {
			return err
		}
	}
	if allMappedReady {
		result.ready++
	}
	if !allMappedReady && len(placement.schedulable) == 0 && uid == "" {
		result.warn("NoEligibleHost", group.eventScope(), "No host can schedule a new watcher with the required volumes")
	}
	for warning := range groupResult.warnings {
		if !allMappedReady {
			result.failures[warning.reason] = true
		}
		if !allMappedReady || warning.reason == "VolumeSetupFailed" {
			result.warnings[warning] = true
		}
	}
	return nil
}

func sameProbeIdentity(node *corev1.Node, configUID types.UID, probe *blockpernode.ProbeMapping) bool {
	current := blockpernode.AssignedProbe(node)
	return probe != nil && current.NodeUID == node.UID && current.ConfigUID == configUID &&
		current.AgentPodUID == probe.AgentPodUID && current.ClaimUID == probe.ClaimUID
}

func (r *StorageBasedRemediationConfigReconciler) updateWatcherDeployment(ctx context.Context, deployment, desired *appsv1.Deployment, placement watcherPlacement, pods []watcherPod) error {
	before := deployment.DeepCopy()
	if deployment.Labels == nil {
		deployment.Labels = map[string]string{}
	}
	if deployment.Spec.Template.Labels == nil {
		deployment.Spec.Template.Labels = map[string]string{}
	}
	for key, value := range desired.Labels {
		deployment.Labels[key] = value
		deployment.Spec.Template.Labels[key] = value
	}
	deployment.Spec.Replicas = desired.Spec.Replicas
	deployment.Spec.Strategy = desired.Spec.Strategy
	spec := &deployment.Spec.Template.Spec
	wanted := &desired.Spec.Template.Spec
	spec.ServiceAccountName = wanted.ServiceAccountName
	if spec.NodeSelector == nil {
		spec.NodeSelector = map[string]string{}
	}
	spec.NodeSelector[corev1.LabelOSStable] = wanted.NodeSelector[corev1.LabelOSStable]
	volumes, err := replaceWatcherVolumes(spec, wanted.Volumes)
	if err != nil {
		return err
	}
	spec.Volumes = volumes
	watcher := &wanted.Containers[0]
	idx := slices.IndexFunc(spec.Containers, func(c corev1.Container) bool { return c.Name == watcherAccountName })
	if idx == -1 {
		spec.Containers = append(spec.Containers, *watcher)
	} else {
		updateWatcherContainer(&spec.Containers[idx], watcher)
	}

	// A cordon or a NoSchedule taint does not evict a running watcher.
	keepPlacement := apiequality.Semantic.DeepEqual(before.Spec.Template, deployment.Spec.Template) &&
		validRunningPlacement(&before.Spec.Template, pods, placement)
	if !keepPlacement {
		if spec.Affinity == nil {
			spec.Affinity = &corev1.Affinity{}
		}
		if spec.Affinity.NodeAffinity == nil {
			spec.Affinity.NodeAffinity = &corev1.NodeAffinity{}
		}
		spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution = wanted.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution
	}
	for _, observed := range pods {
		pod := observed.pod
		if observed.matches(&deployment.Spec.Template) && pod.Spec.NodeName != "" && !placement.permits(pod) &&
			deployment.Spec.Template.Annotations[placementRepair] != string(pod.UID) {
			if deployment.Spec.Template.Annotations == nil {
				deployment.Spec.Template.Annotations = map[string]string{}
			}
			deployment.Spec.Template.Annotations[placementRepair] = string(pod.UID)
			break
		}
	}
	if apiequality.Semantic.DeepEqual(before, deployment) {
		return nil
	}
	return r.Update(ctx, deployment)
}

func replaceWatcherVolumes(spec *corev1.PodSpec, desired []corev1.Volume) ([]corev1.Volume, error) {
	managed, used := map[string]bool{}, map[string]bool{}
	for _, containers := range [][]corev1.Container{spec.Containers, spec.InitContainers} {
		for _, container := range containers {
			for _, mount := range container.VolumeMounts {
				used[mount.Name] = true
			}
			for _, device := range container.VolumeDevices {
				index, err := strconv.Atoi(strings.TrimPrefix(device.Name, "probe-"))
				if container.Name == watcherAccountName && err == nil && index >= 0 &&
					device.Name == fmt.Sprintf("probe-%d", index) && device.DevicePath == blockpernode.DevicePath(index) {
					managed[device.Name] = true
				} else {
					used[device.Name] = true
				}
			}
		}
	}
	names := make(map[string]corev1.Volume, len(desired))
	for _, volume := range desired {
		names[volume.Name] = volume
	}
	for _, volume := range spec.Volumes {
		desiredVolume, wanted := names[volume.Name]
		if wanted {
			if (!managed[volume.Name] || used[volume.Name]) && !apiequality.Semantic.DeepEqual(volume, desiredVolume) {
				return nil, fmt.Errorf("watcher probe volume %s conflicts with an existing volume", volume.Name)
			}
		} else if !managed[volume.Name] || used[volume.Name] {
			desired = append(desired, volume)
		}
	}
	return desired, nil
}

func updateWatcherContainer(current, desired *corev1.Container) {
	current.Image = desired.Image
	current.Command = desired.Command
	current.VolumeDevices = desired.VolumeDevices
	current.SecurityContext = desired.SecurityContext
	if current.Resources.Requests == nil {
		current.Resources.Requests = corev1.ResourceList{}
	}
	for key, value := range desired.Resources.Requests {
		current.Resources.Requests[key] = value
	}
	for i := range desired.Env {
		want := &desired.Env[i]
		if want.ValueFrom == nil || want.ValueFrom.FieldRef == nil {
			continue
		}
		for _, env := range current.Env {
			if env.Name == want.Name && env.ValueFrom != nil && env.ValueFrom.FieldRef != nil {
				want.ValueFrom.FieldRef.APIVersion = env.ValueFrom.FieldRef.APIVersion
			}
		}
	}
	for _, env := range current.Env {
		if !slices.ContainsFunc(desired.Env, func(want corev1.EnvVar) bool { return want.Name == env.Name }) {
			desired.Env = append(desired.Env, env)
		}
	}
	current.Env = desired.Env
}

func validRunningPlacement(template *corev1.PodTemplateSpec, pods []watcherPod, placement watcherPlacement) bool {
	affinity := template.Spec.Affinity
	if affinity == nil || affinity.NodeAffinity == nil || affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution == nil {
		return false
	}
	terms := affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	previous := map[string]bool{}
	for _, term := range terms {
		if len(term.MatchExpressions) != 0 || len(term.MatchFields) != 1 {
			return false
		}
		field := term.MatchFields[0]
		if field.Key != "metadata.name" || field.Operator != corev1.NodeSelectorOpIn || len(field.Values) != 1 {
			return false
		}
		host := field.Values[0]
		if taints, viable := placement.running[host]; !viable || !toleratesWatcherTaints(taints, template.Spec.Tolerations, true) {
			return false
		}
		previous[host] = true
	}
	for _, host := range placement.schedulable {
		if !previous[host] {
			return false
		}
	}
	return slices.ContainsFunc(pods, func(observed watcherPod) bool {
		pod := observed.pod
		return observed.matches(template) && podIsReady(pod) && previous[pod.Spec.NodeName] && !slices.Contains(placement.schedulable, pod.Spec.NodeName) && placement.permits(pod)
	})
}

// A watcher is current if its ReplicaSet still uses the Deployment template.
type watcherPod struct {
	pod       *corev1.Pod
	template  *corev1.PodTemplateSpec
	unknown   bool
	events    []corev1.Event
	configUID types.UID
	group     string
	targets   map[types.UID]blockpernode.WatcherTarget
}

func (p watcherPod) matches(template *corev1.PodTemplateSpec) bool {
	return p.template != nil && apiequality.Semantic.DeepEqual(template, p.template)
}

func (r *StorageBasedRemediationConfigReconciler) watcherReplicaTemplate(ctx context.Context, pod *corev1.Pod, deployment *appsv1.Deployment) (*corev1.PodTemplateSpec, error) {
	owner := metav1.GetControllerOfNoCopy(pod)
	if owner == nil || owner.Kind != "ReplicaSet" {
		return nil, nil
	}
	rs := &appsv1.ReplicaSet{}
	if err := r.liveReader().Get(ctx, client.ObjectKey{Namespace: pod.Namespace, Name: owner.Name}, rs); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if rs.UID != owner.UID || !ownedBy(rs, deployment.UID) {
		return nil, nil
	}
	delete(rs.Spec.Template.Labels, appsv1.DefaultDeploymentUniqueLabelKey)
	return &rs.Spec.Template, nil
}

func (r *StorageBasedRemediationConfigReconciler) readWatcherPods(ctx context.Context, deployment *appsv1.Deployment) ([]watcherPod, error) {
	var pods corev1.PodList
	if err := r.liveReader().List(ctx, &pods, client.InNamespace(deployment.Namespace), client.MatchingLabels(deployment.Spec.Selector.MatchLabels)); err != nil {
		return nil, err
	}
	observed := make([]watcherPod, 0, len(pods.Items))
	var readErr error
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.UID == "" || !pod.DeletionTimestamp.IsZero() {
			continue
		}
		template, err := r.watcherReplicaTemplate(ctx, pod, deployment)
		state := watcherPod{pod: pod, template: template, unknown: err != nil}
		if err != nil {
			readErr = err
		}
		if podIsReady(pod) && (state.template != nil || state.unknown) {
			if assignment, valid := watcherPodAssignment(&pod.Spec, pod.Spec.NodeName); valid {
				state.configUID, state.group = assignment.ConfigUID, assignment.Group
				state.targets = make(map[types.UID]blockpernode.WatcherTarget, len(assignment.Targets))
				for _, target := range assignment.Targets {
					if target.Probe != nil && target.Timing != nil {
						state.targets[target.UID] = target
					}
				}
			}
		} else if state.matches(&deployment.Spec.Template) {
			events := &corev1.EventList{}
			if err := r.liveReader().List(ctx, events, client.InNamespace(pod.Namespace), client.MatchingFields{"involvedObject.uid": string(pod.UID)}); err != nil {
				readErr = err
			}
			for _, event := range events.Items {
				if event.InvolvedObject.UID == pod.UID {
					state.events = append(state.events, event)
				}
			}
		}
		observed = append(observed, state)
	}
	return observed, readErr
}

func podIsReady(pod *corev1.Pod) bool {
	return slices.ContainsFunc(pod.Status.Conditions, func(condition corev1.PodCondition) bool {
		return condition.Type == corev1.PodReady && condition.Status == corev1.ConditionTrue
	})
}

func readyWatcherUID(deployment *appsv1.Deployment, pods []watcherPod, placement watcherPlacement, group watcherGroup, result *structuralResult) types.UID {
	var uid types.UID
	count := 0
	for _, observed := range pods {
		if !observed.matches(&deployment.Spec.Template) {
			continue
		}
		pod := observed.pod
		if podIsReady(pod) && placement.permits(pod) {
			uid = pod.UID
			count++
			continue
		}
		for _, event := range observed.events {
			cause := fmt.Sprintf("Pod %s reports %s", pod.Name, event.Reason)
			if event.Message != "" {
				cause += ": " + event.Message
			}
			if event.Reason == "FailedScheduling" && pod.Spec.NodeName == "" {
				result.warn("SchedulingFailed", group.eventScope(), cause)
			}
			if watcherVolumeEvent(event.Reason) {
				result.warn("VolumeSetupFailed", group.eventScope(), cause)
			}
		}
	}
	if count != 1 {
		result.warn("PodNotReady", group.eventScope(), "No unique ready watcher Pod from the current Deployment template")
		return ""
	}
	return uid
}

func (p watcherPod) authorizedTarget(placement watcherPlacement, assignment blockpernode.WatcherTargets, uid types.UID, preserveUnknown bool) (blockpernode.WatcherTarget, bool) {
	target, found := p.targets[uid]
	if !found || p.configUID != assignment.ConfigUID || p.group != assignment.Group {
		return blockpernode.WatcherTarget{}, false
	}
	owned := p.template != nil || preserveUnknown && p.unknown
	hostAllowed := placement.permits(p.pod) || preserveUnknown && placement.possiblyPermits(p.pod)
	return target, owned && hostAllowed
}

func (p watcherPod) matchesTarget(placement watcherPlacement, assignment blockpernode.WatcherTargets, target blockpernode.WatcherTarget) bool {
	previous, found := p.authorizedTarget(placement, assignment, target.UID, false)
	return found && apiequality.Semantic.DeepEqual(previous, target)
}

func watcherPodAssignment(spec *corev1.PodSpec, host string) (blockpernode.WatcherTargets, bool) {
	var assignment blockpernode.WatcherTargets
	for i := range spec.Containers {
		container := &spec.Containers[i]
		if container.Name != watcherAccountName {
			continue
		}
		for _, env := range container.Env {
			if env.Name != blockpernode.TargetsEnv {
				continue
			}
			valid := json.Unmarshal([]byte(env.Value), &assignment) == nil && assignment.Validate(host) == nil && validateWatcherDevices(assignment, spec, container) == nil
			return assignment, valid
		}
	}
	return assignment, false
}
