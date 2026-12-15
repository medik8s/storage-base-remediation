package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

// cleanupWatcherConfiguration revokes publication before removing any watcher workload.
// Earlier controllers shared the configuration finalizer with the agent and peer.
func (r *StorageBasedRemediationConfigReconciler) cleanupWatcherConfiguration(ctx context.Context, config *api.StorageBasedRemediationConfig, deleting bool, storageBlocked func() bool) (ctrl.Result, error) {
	retry := ctrl.Result{RequeueAfter: 30 * time.Second}
	live := &api.StorageBasedRemediationConfig{}
	if err := r.liveReader().Get(ctx, client.ObjectKeyFromObject(config), live); err != nil {
		return retry, err
	}
	if live.UID != config.UID || live.ResourceVersion != config.ResourceVersion {
		return retry, apierrors.NewConflict(api.GroupVersion.WithResource("storagebasedremediationconfigs").GroupResource(), config.Name, fmt.Errorf("configuration changed before watcher cleanup"))
	}
	var nodes corev1.NodeList
	if err := r.liveReader().List(ctx, &nodes); err != nil {
		return retry, err
	}
	selected := map[types.UID]bool{}
	if !deleting {
		for _, node := range selectedNodes(config, nodes.Items) {
			selected[node.UID] = true
		}
	}
	retirement := config.Status.Retirement
	pending := deleting && retirement != nil && retirement.Phase != blockpernode.Released
	inventoryPending := retirementInventoryPending(retirement)
	retiringGroups, activeGroups := map[string]bool{}, map[string]bool{}
	var retained []corev1.Node
	var retiring []*corev1.Node
	for i := range nodes.Items {
		node := &nodes.Items[i]
		owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
		if err != nil || owner.ConfigUID != config.UID || owner.NodeUID != node.UID || owner.Phase == blockpernode.Released {
			continue
		}
		group := node.Annotations[blockpernode.GroupAnnotation]
		if selected[node.UID] && owner.Phase == blockpernode.Active && !nodeRetirementPending(retirement, owner) {
			activeGroups[group] = true
			retained = append(retained, *node)
			continue
		}
		phase := blockpernode.Retiring
		if owner.Phase == blockpernode.Shutdown {
			phase = blockpernode.Shutdown
		}
		updated := node
		if owner.Phase != phase {
			updated, err = r.updateNodeAssignment(ctx, config, node, phase, group)
			if err != nil {
				return retry, err
			}
		}
		if err := r.saveProbeAssignment(ctx, updated, config, nil, ""); err != nil {
			return retry, err
		}
		retiringGroups[group] = true
		retiring = append(retiring, updated)
	}

	// peers release every restriction on the retiring Nodes, and
	// each agent stops with saved evidence, before watchers, agents, and
	// permissions go.
	gate, err := r.trackRetirement(ctx, config, retiring)
	if err != nil {
		return retry, err
	}
	retirement = gate.status
	inventoryPending = retirementInventoryPending(retirement)
	pending = deleting && !gate.complete()
	if deleting && gate.releasesPending {
		result := newStructuralResult()
		result.failures["RetirementPending"] = true
		return retry, r.writeWatcherStatus(ctx, config, result)
	}

	scope := []client.ListOption{client.InNamespace(config.Namespace), client.MatchingLabels{blockpernode.ConfigurationUIDLabel: string(config.UID)}}
	var deployments appsv1.DeploymentList
	if err := r.liveReader().List(ctx, &deployments, scope...); err != nil {
		return retry, err
	}
	waitingGroups := map[string]bool{}
	watcherTargets := map[types.UID]bool{}
	unknownWatcherTargets := false
	for i := range deployments.Items {
		d := &deployments.Items[i]
		group := d.Labels[watcherGroupLabel]
		if group == "" || !ownedBy(d, config.UID) {
			continue
		}
		if !deleting && retiringGroups[group] && activeGroups[group] && d.DeletionTimestamp.IsZero() && storageBlocked != nil && storageBlocked() {
			if pruneErr := r.pruneRetiredWatcherProbes(ctx, config, d, retiring); pruneErr != nil {
				placementErr := r.restrictRetiringAgentPlacements(ctx, config, retained)
				return retry, errors.Join(pruneErr, placementErr)
			}
		}
		if !deleting {
			unknownWatcherTargets = !collectWatcherReferences(&d.Spec.Template.Spec, config.UID, group, watcherTargets) || unknownWatcherTargets
		}
		if !deleting && !retiringGroups[group] {
			continue
		}
		if !deleting && activeGroups[group] {
			continue
		}
		waitingGroups[group] = true
		if deleting && gate.shutdownPending {
			//watchers stay until every agent stopped.
			continue
		}
		if d.DeletionTimestamp.IsZero() {
			err := r.Delete(ctx, d, client.PropagationPolicy(metav1.DeletePropagationForeground), client.Preconditions{UID: &d.UID, ResourceVersion: &d.ResourceVersion})
			if client.IgnoreNotFound(err) != nil {
				return retry, err
			}
		}
	}
	var daemons appsv1.DaemonSetList
	if err := r.liveReader().List(ctx, &daemons, client.InNamespace(config.Namespace)); err != nil {
		return retry, err
	}
	producerUIDs := map[types.UID]bool{}
	daemonUIDs := map[types.UID]bool{}
	for i := range daemons.Items {
		daemon := &daemons.Items[i]
		daemonUIDs[daemon.UID] = true
		if daemon.Labels[blockpernode.ConfigurationUIDLabel] == string(config.UID) || ownedBy(daemon, config.UID) {
			producerUIDs[daemon.UID] = true
		}
		if deleting && !gate.releasesPending && daemon.DeletionTimestamp.IsZero() && (legacySharedDaemonSet(config, daemon) || managedProbeDaemonSet(config, daemon)) {
			err := r.Delete(ctx, daemon, client.PropagationPolicy(metav1.DeletePropagationForeground), client.Preconditions{UID: &daemon.UID, ResourceVersion: &daemon.ResourceVersion})
			if client.IgnoreNotFound(err) != nil {
				return retry, err
			}
		}
		if !deleting && len(gate.releasedNodes) != 0 && daemon.DeletionTimestamp.IsZero() && managedProbeDaemonSet(config, daemon) {
			if err := r.excludeReleasedAgents(ctx, daemon, gate.releasedNodes); err != nil {
				return retry, err
			}
		}
	}
	var pods corev1.PodList
	if err := r.liveReader().List(ctx, &pods, client.InNamespace(config.Namespace)); err != nil {
		return retry, err
	}
	producerNodes := map[string][]*corev1.Pod{}
	for i := range pods.Items {
		pod := &pods.Items[i]
		owner := metav1.GetControllerOfNoCopy(pod)
		label := pod.Labels[blockpernode.ConfigurationUIDLabel]
		belongs := label == string(config.UID)
		group := pod.Labels[watcherGroupLabel]
		if group != "" && belongs {
			if !deleting {
				unknownWatcherTargets = !collectWatcherReferences(&pod.Spec, config.UID, group, watcherTargets) || unknownWatcherTargets
			}
			if deleting || retiringGroups[group] && !activeGroups[group] {
				waitingGroups[group] = true
			}
		} else if group == "" && (belongs || owner != nil && owner.Kind == "DaemonSet" &&
			(producerUIDs[owner.UID] || !daemonUIDs[owner.UID] && orphanedSharedAgentPod(config, pod, owner))) {
			producerNodes[pod.Spec.NodeName] = append(producerNodes[pod.Spec.NodeName], pod)
		}
	}
	if deleting && (pending || len(producerUIDs) != 0 || len(producerNodes) != 0 || len(waitingGroups) != 0) {
		result := newStructuralResult()
		result.failures["RetirementPending"] = true
		return retry, r.writeWatcherStatus(ctx, config, result)
	}
	waiting := false
	for _, node := range retiring {
		group := node.Annotations[blockpernode.GroupAnnotation]
		owner, _ := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
		hasProducer := slices.ContainsFunc(producerNodes[node.Name], func(pod *corev1.Pod) bool { return !pod.CreationTimestamp.Before(&node.CreationTimestamp) })
		if !deleting && (hasProducer || inventoryPending || nodeRetirementPending(retirement, owner) ||
			waitingGroups[group] || watcherTargets[node.UID] || unknownWatcherTargets) {
			waiting = true
			continue
		}
		if _, err := r.updateNodeAssignment(ctx, config, node, blockpernode.Released, ""); err != nil {
			return retry, err
		}
	}
	if deleting {
		if err := r.removeWatcherPermissions(ctx, config); err != nil {
			return retry, err
		}
		if err := r.removeAgentBinding(ctx, config); err != nil {
			return retry, err
		}
		delete(r.watcherWarnings, config.UID)
		if controllerutil.RemoveFinalizer(config, StorageBasedRemediationConfigFinalizerName) {
			return ctrl.Result{}, r.Update(ctx, config)
		}
	}
	if waiting {
		return retry, nil
	}
	return ctrl.Result{}, nil
}

// Keep unassigned target entries so retained probe indices and device paths do not change.
// Actual old Pod references still prevent ownership release during the Deployment rollout.
func (r *StorageBasedRemediationConfigReconciler) pruneRetiredWatcherProbes(ctx context.Context, config *api.StorageBasedRemediationConfig, deployment *appsv1.Deployment, retiring []*corev1.Node) error {
	spec := &deployment.Spec.Template.Spec
	assignment, valid := watcherPodAssignment(spec, "")
	if !valid || assignment.ConfigUID != config.UID || assignment.Group != deployment.Labels[watcherGroupLabel] {
		return fmt.Errorf("cannot prune malformed watcher assignment in Deployment %s", deployment.Name)
	}
	containerIndex, envIndex := -1, -1
	for i := range spec.Containers {
		if spec.Containers[i].Name != watcherAccountName {
			continue
		}
		if containerIndex != -1 {
			return fmt.Errorf("ambiguous watcher container in Deployment %s", deployment.Name)
		}
		containerIndex = i
		for j, env := range spec.Containers[i].Env {
			if env.Name == blockpernode.TargetsEnv {
				if envIndex != -1 || env.ValueFrom != nil {
					return fmt.Errorf("ambiguous watcher assignment in Deployment %s", deployment.Name)
				}
				envIndex = j
			}
		}
	}
	container := &spec.Containers[containerIndex]
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal([]byte(container.Env[envIndex].Value), &metadata); err != nil {
		return err
	}
	var targets []map[string]json.RawMessage
	if err := json.Unmarshal(metadata["targets"], &targets); err != nil {
		return err
	}
	removed := map[string]string{}
	changed := false
	for i, target := range assignment.Targets {
		index := slices.IndexFunc(retiring, func(node *corev1.Node) bool { return node.UID == target.UID })
		if index == -1 {
			continue
		}
		node := retiring[index]
		owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
		if err != nil || target.Name != node.Name || target.OwnershipGeneration != owner.OwnershipGeneration {
			return fmt.Errorf("retiring target identity does not match Deployment %s", deployment.Name)
		}
		if target.Probe != nil {
			removed[fmt.Sprintf("probe-%d", i)] = target.Probe.DevicePath
		}
		changed = changed || targets[i]["probe"] != nil || targets[i]["timing"] != nil
		delete(targets[i], "probe")
		delete(targets[i], "timing")
	}
	if !changed {
		return nil
	}
	for _, containers := range [][]corev1.Container{spec.Containers, spec.InitContainers} {
		for _, current := range containers {
			for _, mount := range current.VolumeMounts {
				if _, found := removed[mount.Name]; found {
					return fmt.Errorf("retired probe volume %s has another mount", mount.Name)
				}
			}
			for _, device := range current.VolumeDevices {
				if path, found := removed[device.Name]; found && (current.Name != watcherAccountName || device.DevicePath != path) {
					return fmt.Errorf("retired probe volume %s has another device reference", device.Name)
				}
			}
		}
	}
	metadata["targets"], _ = json.Marshal(targets)
	encoded, _ := json.Marshal(metadata)
	container.Env[envIndex].Value = string(encoded)
	container.VolumeDevices = slices.DeleteFunc(container.VolumeDevices, func(device corev1.VolumeDevice) bool {
		_, found := removed[device.Name]
		return found
	})
	spec.Volumes = slices.DeleteFunc(spec.Volumes, func(volume corev1.Volume) bool {
		_, found := removed[volume.Name]
		return found
	})
	if _, valid := watcherPodAssignment(spec, ""); !valid {
		return fmt.Errorf("pruned watcher assignment is invalid in Deployment %s", deployment.Name)
	}
	return r.Update(ctx, deployment)
}

func retirementInventoryPending(retirement *api.RetirementStatus) bool {
	return retirement != nil && retirement.Phase != blockpernode.Released && !retirement.InventoryComplete
}

func nodeRetirementPending(retirement *api.RetirementStatus, owner blockpernode.ConfigurationOwner) bool {
	if retirement == nil || retirement.Phase == blockpernode.Released {
		return false
	}
	return slices.ContainsFunc(retirement.ReleaseChecks, func(check api.RetirementReleaseCheck) bool {
		return check.NodeUID == string(owner.NodeUID) && !check.Completed &&
			(owner.OwnershipGeneration == "" || check.OwnershipGeneration == owner.OwnershipGeneration)
	}) || slices.ContainsFunc(retirement.ShutdownChecks, func(check api.RetirementShutdownCheck) bool {
		return check.NodeUID == string(owner.NodeUID) && shutdownPending(check)
	})
}

func shutdownPending(check api.RetirementShutdownCheck) bool {
	evidence := check.TerminationEvidence
	return evidence == nil || evidence.PodUID != check.PodUID || evidence.ContainerID != check.ContainerID ||
		!check.DisarmConfirmed && (check.DisarmRequired == nil || *check.DisarmRequired)
}

func collectWatcherReferences(spec *corev1.PodSpec, configUID types.UID, group string, references map[types.UID]bool) bool {
	assignment, valid := watcherPodAssignment(spec, "")
	if !valid || assignment.ConfigUID != configUID || assignment.Group != group {
		return false
	}
	for _, target := range assignment.Targets {
		if target.Probe != nil {
			references[target.UID] = true
		}
	}
	return true
}

func legacySharedDaemonSet(config *api.StorageBasedRemediationConfig, daemon *appsv1.DaemonSet) bool {
	owner := metav1.GetControllerOfNoCopy(daemon)
	return owner != nil && owner.APIVersion == api.GroupVersion.String() && owner.Kind == "StorageBasedRemediationConfig" &&
		owner.Name == config.Name && owner.UID == config.UID && daemon.Name == "sbr-agent-"+config.Name &&
		daemon.Labels[blockpernode.ConfigurationUIDLabel] == "" && daemon.Spec.Selector != nil &&
		len(daemon.Spec.Selector.MatchExpressions) == 0 && maps.Equal(daemon.Spec.Selector.MatchLabels, sharedAgentSelector(config.Name)) &&
		legacySharedAgentSpec(&daemon.Spec.Template.Spec)
}

func orphanedSharedAgentPod(config *api.StorageBasedRemediationConfig, pod *corev1.Pod, owner *metav1.OwnerReference) bool {
	return owner.APIVersion == appsv1.SchemeGroupVersion.String() && owner.Name == "sbr-agent-"+config.Name &&
		pod.Labels["app"] == "sbr-agent" && pod.Labels["sbrconfig"] == config.Name && legacySharedAgentSpec(&pod.Spec)
}

func legacySharedAgentSpec(spec *corev1.PodSpec) bool {
	return spec.ServiceAccountName == "sbr-agent" && !slices.ContainsFunc(spec.Volumes, func(volume corev1.Volume) bool {
		return volume.Name == blockpernode.ProbeVolume
	})
}

func (r *StorageBasedRemediationConfigReconciler) removeWatcherPermissions(ctx context.Context, config *api.StorageBasedRemediationConfig) error {
	for _, entry := range []struct{ name, role string }{{watcherAccountName, watcherRoleName}, {watcherSCCBindingName(config.Namespace), privilegedSCCRole}} {
		binding := &rbacv1.ClusterRoleBinding{}
		if err := r.liveReader().Get(ctx, client.ObjectKey{Name: entry.name}, binding); err != nil {
			if !apierrors.IsNotFound(err) {
				return err
			}
			continue
		}
		if binding.Labels[blockpernode.ConfigurationUIDLabel] != string(config.UID) {
			continue
		}
		if !bindingGrantsRole(binding, entry.role, watcherAccountName, config.Namespace) {
			return fmt.Errorf("watcher binding %s identity does not match", binding.Name)
		}
		if err := r.Delete(ctx, binding, client.Preconditions{UID: &binding.UID, ResourceVersion: &binding.ResourceVersion}); client.IgnoreNotFound(err) != nil {
			return err
		}
	}
	sa := &corev1.ServiceAccount{}
	if err := r.liveReader().Get(ctx, client.ObjectKey{Namespace: config.Namespace, Name: watcherAccountName}, sa); err != nil {
		return client.IgnoreNotFound(err)
	}
	if sa.Labels[blockpernode.ConfigurationUIDLabel] != string(config.UID) {
		return nil
	}
	return client.IgnoreNotFound(r.Delete(ctx, sa, client.Preconditions{UID: &sa.UID, ResourceVersion: &sa.ResourceVersion}))
}

func (r *StorageBasedRemediationConfigReconciler) removeAgentBinding(ctx context.Context, config *api.StorageBasedRemediationConfig) error {
	binding := &rbacv1.ClusterRoleBinding{}
	name := fmt.Sprintf("sbr-agent-%s-%s", config.Namespace, config.Name)
	if err := r.liveReader().Get(ctx, client.ObjectKey{Name: name}, binding); err != nil {
		return client.IgnoreNotFound(err)
	}
	uid := binding.Labels[blockpernode.ConfigurationUIDLabel]
	if (uid != "" && uid != string(config.UID)) || binding.Labels["sbrconfig"] != config.Name || binding.Labels["sbrconfig-namespace"] != config.Namespace ||
		!bindingGrantsRole(binding, "sbr-operator-sbr-agent-role", "sbr-agent", config.Namespace) {
		return nil
	}
	return client.IgnoreNotFound(r.Delete(ctx, binding, client.Preconditions{UID: &binding.UID, ResourceVersion: &binding.ResourceVersion}))
}

func bindingGrantsRole(binding *rbacv1.ClusterRoleBinding, role, account, namespace string) bool {
	return binding.RoleRef == (rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role}) &&
		len(binding.Subjects) == 1 && binding.Subjects[0] == (rbacv1.Subject{Kind: "ServiceAccount", Name: account, Namespace: namespace})
}
