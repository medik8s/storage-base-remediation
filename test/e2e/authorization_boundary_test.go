package e2e

import (
	"context"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/medik8s/common/pkg/boundary"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
	"github.com/medik8s/storage-based-remediation/v5/test/utils"
)

const boundaryTestLabel = "e2e.medik8s.io/authorization-boundary"
const boundaryTestFinalizer = "e2e.medik8s.io/boundary-hold"
const boundaryConfigFinalizer = "sbr-operator.medik8s.io/cleanup"
const boundaryRequestFinalizer = "medik8s.io/sbr-remediation-finalizer"

var boundaryRecoveryFailed bool

func boundaryScopedRun() bool {
	config, _ := GinkgoConfiguration()
	return strings.Contains(config.LabelFilter, "authorization-boundary") ||
		strings.Contains(config.LabelFilter, "boundary-shared") ||
		strings.Contains(config.LabelFilter, "boundary-block-per-node")
}

type boundaryFixture struct {
	mode            api.SharedStorageVolumeModeType
	view            *utils.TestNamespace
	config          *api.StorageBasedRemediationConfig
	trust           *boundary.Trust
	namespaces      []*corev1.Namespace
	foreign         []client.Object
	request         *api.StorageBasedRemediation
	requestNS       string
	target          *corev1.Node
	peer            *corev1.Node
	workerLabels    map[string]types.UID
	selectorValue   string
	recoveryPod     *corev1.Pod
	deletionTargets []client.Object
}

func boundaryPoll(message string, timeout time.Duration, check func(context.Context) (bool, error)) error {
	err := wait.PollUntilContextTimeout(ctx, time.Second, timeout, true, check)
	if err != nil {
		return fmt.Errorf("%s: %w", message, err)
	}
	return nil
}

func boundaryNodeReady(node *corev1.Node) bool {
	for _, condition := range node.Status.Conditions {
		if condition.Type == corev1.NodeReady {
			return condition.Status == corev1.ConditionTrue
		}
	}
	return false
}

func boundaryPodReady(pod *corev1.Pod) bool {
	for _, condition := range pod.Status.Conditions {
		if condition.Type == corev1.PodReady {
			return condition.Status == corev1.ConditionTrue
		}
	}
	return false
}

func (f *boundaryFixture) newNamespace(prefix string) *corev1.Namespace {
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		GenerateName: prefix, Labels: map[string]string{boundaryTestLabel: f.selectorValue},
	}}
	Expect(k8sClient.Create(ctx, namespace)).To(Succeed())
	f.namespaces = append(f.namespaces, namespace)
	return namespace
}

func (f *boundaryFixture) prepare(mode api.SharedStorageVolumeModeType, platform bool) {
	if boundaryRecoveryFailed {
		Skip("A previous release failed. Node-operator review is required before another boundary test.")
	}
	if os.Getenv("SBR_BOUNDARY_MAINTENANCE_APPROVED") != "true" {
		Skip("Set SBR_BOUNDARY_MAINTENANCE_APPROVED=true only for an isolated cluster or an approved window with affected NHC checks paused.")
	}
	f.mode = mode
	f.selectorValue = fmt.Sprintf("%d", time.Now().UnixNano())
	f.view = testNamespace.OperatorNamespace()
	var err error
	f.trust, err = boundary.NewTrust(f.view.Name)
	Expect(err).NotTo(HaveOccurred())
	if platform {
		namespace := f.newNamespace("openshift-workload-availability-")
		copy := *f.view
		copy.Name = namespace.Name
		f.view = &copy
	}
	var existing api.StorageBasedRemediationConfigList
	Expect(k8sClient.List(ctx, &existing)).To(Succeed())
	for _, config := range existing.Items {
		Expect(f.trust.IsTrusted(config.Namespace)).To(BeFalse(),
			"Remove existing trusted configs before this test. The fixture must be the only trusted config.")
	}
	var class *storagev1.StorageClass
	if mode == api.SharedStorageVolumeModeFilesystem {
		class, err = findRWXFilesystemStorageClass()
	} else if mode == api.SharedStorageVolumeModeBlockPerNode {
		class, err = findBoundaryBlockPerNodeStorageClass(ctx, k8sClient)
	} else {
		class, err = findBlockStorageClass()
	}
	Expect(err).NotTo(HaveOccurred())
	if class == nil {
		Skip(fmt.Sprintf("No compatible storage exists for authorization tests in %s mode.", mode))
	}
	if mode == api.SharedStorageVolumeModeBlockPerNode {
		f.prepareWorkers()
	}
	name := "sbr-boundary-" + f.selectorValue
	f.config, err = f.view.CreateStorageBasedRemediationConfig(name, func(config *api.StorageBasedRemediationConfig) {
		config.Spec.SharedStorageClass = class.Name
		config.Spec.SharedStorageVolumeMode = ptr.To(mode)
		config.Spec.DetectOnlyMode = ptr.To(api.DetectOnlyModeDisabled)
		if mode == api.SharedStorageVolumeModeBlockPerNode {
			config.Spec.NodeSelector = map[string]string{boundaryTestLabel: f.selectorValue}
		}
	})
	Expect(err).NotTo(HaveOccurred())
	if mode == api.SharedStorageVolumeModeBlockPerNode {
		f.waitForProbes()
	} else {
		validator := newSBRAgentValidator(f.view)
		options := defaultValidateAgentDeploymentOptions(f.config.Name)
		options.MinReadyPods = len(clusterInfo.WorkerNodes)
		Expect(validator.validateAgentDeployment(options)).To(Succeed())
	}
	f.checkWorkloadIdentity()
	namespace := &corev1.Namespace{}
	Expect(k8sClient.Get(ctx, client.ObjectKey{Name: f.config.Namespace}, namespace)).To(Succeed())
	matchingBoundaryWebhooks(namespace, "storagebasedremediationconfigs", f.config.Labels)
	matchingBoundaryWebhooks(namespace, "storagebasedremediations", nil)
	GinkgoWriter.Printf("Authorization fixture: mode=%s config=%s/%s trusted=%s\n",
		mode, f.config.Namespace, f.config.Name, f.trust.Describe())
}

func findBoundaryBlockPerNodeStorageClass(ctx context.Context, reader client.Reader) (*storagev1.StorageClass, error) {
	var classes storagev1.StorageClassList
	if err := reader.List(ctx, &classes); err != nil {
		return nil, fmt.Errorf("list BlockPerNode StorageClasses: %w", err)
	}
	for i := range classes.Items {
		class := &classes.Items[i]
		if class.Provisioner == "kubernetes.io/no-provisioner" ||
			isRWXIncompatibleProvisioner(class.Provisioner) || class.Provisioner == portworxProvisioner {
			continue
		}
		return class, nil
	}
	return nil, nil
}

func (f *boundaryFixture) prepareWorkers() {
	targetName, peerName := os.Getenv("SBR_BOUNDARY_TARGET_NODE"), os.Getenv("SBR_BOUNDARY_PEER_NODE")
	if targetName == "" || peerName == "" {
		Skip("BlockPerNode requires explicit SBR_BOUNDARY_TARGET_NODE and SBR_BOUNDARY_PEER_NODE worker names.")
	}
	Expect(targetName).NotTo(Equal(peerName))
	f.workerLabels = map[string]types.UID{}
	for _, name := range []string{targetName, peerName} {
		node := &corev1.Node{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, node)).To(Succeed())
		_, controlPlane := node.Labels["node-role.kubernetes.io/control-plane"]
		_, master := node.Labels["node-role.kubernetes.io/master"]
		_, worker := node.Labels["node-role.kubernetes.io/worker"]
		Expect(controlPlane || master).To(BeFalse(), "The test must not select a control-plane node.")
		Expect(worker).To(BeTrue(), "The approved node must be a worker.")
		Expect(boundaryNodeReady(node)).To(BeTrue())
		Expect(node.Spec.Unschedulable).To(BeFalse())
		Expect(node.Spec.Taints).To(BeEmpty(), "Reserve a worker without unrelated restrictions.")
		Expect(node.Annotations[noderestrictions.AnnotationKey]).To(BeEmpty())
		Expect(node.Annotations[bootunit.RejoinCordonAnnotation]).To(BeEmpty())
		Expect(node.Annotations[blockpernode.OwnerAnnotation]).To(BeEmpty())
		f.requireReservedWorker(node, false)
		if name == targetName {
			f.target = node.DeepCopy()
		} else {
			f.peer = node.DeepCopy()
		}
		GinkgoWriter.Printf("Reserved worker before configuration: %+v\n", node)
		before := node.DeepCopy()
		if node.Labels == nil {
			node.Labels = map[string]string{}
		}
		Expect(node.Labels).NotTo(HaveKey(boundaryTestLabel))
		node.Labels[boundaryTestLabel] = f.selectorValue
		Expect(k8sClient.Patch(ctx, node, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))).To(Succeed())
		f.workerLabels[name] = node.UID
	}
}

func (f *boundaryFixture) requireReservedWorker(node *corev1.Node, probes bool) {
	var pods corev1.PodList
	Expect(k8sClient.List(ctx, &pods, client.MatchingFields{"spec.nodeName": node.Name})).To(Succeed())
	for _, pod := range pods.Items {
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if probes && f.config != nil && pod.Namespace == f.config.Namespace && pod.Labels["sbrconfig"] == f.config.Name {
			continue
		}
		owner := metav1.GetControllerOf(&pod)
		infrastructure := (pod.Namespace == "kube-system" || strings.HasPrefix(pod.Namespace, "openshift-")) &&
			owner != nil && owner.Kind == "DaemonSet"
		Expect(infrastructure).To(BeTrue(), "The reserved worker has an application or an unexpected infrastructure pod: %s/%s", pod.Namespace, pod.Name)
	}
	var attachments storagev1.VolumeAttachmentList
	Expect(k8sClient.List(ctx, &attachments)).To(Succeed())
	assignment := blockpernode.AssignedProbe(node)
	for _, attachment := range attachments.Items {
		if attachment.Spec.NodeName != node.Name {
			continue
		}
		Expect(probes && f.config != nil && attachment.Spec.Source.PersistentVolumeName != nil).To(BeTrue(),
			"The reserved worker has an application volume attachment: %s", attachment.Name)
		volume := &corev1.PersistentVolume{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: *attachment.Spec.Source.PersistentVolumeName}, volume)).To(Succeed())
		Expect(volume.Spec.ClaimRef).NotTo(BeNil())
		Expect(volume.Spec.ClaimRef.Namespace).To(Equal(f.config.Namespace))
		if f.mode == api.SharedStorageVolumeModeBlockPerNode {
			Expect(volume.Spec.ClaimRef.UID).To(Equal(assignment.ClaimUID), "Only this worker's SBR probe attachment is permitted.")
		} else {
			claim := &corev1.PersistentVolumeClaim{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: f.config.Namespace,
				Name: f.config.Spec.GetSharedStoragePVCName(f.config.Name)}, claim)).To(Succeed())
			Expect(volume.Spec.ClaimRef.UID).To(Equal(claim.UID), "Only this config's shared storage attachment is permitted.")
		}
	}
}

func (f *boundaryFixture) prepareSharedTarget() {
	if f.target != nil {
		return
	}
	name := os.Getenv("SBR_BOUNDARY_TARGET_NODE")
	if name == "" {
		Skip("Persisted shared-mode requests require the approved SBR_BOUNDARY_TARGET_NODE worker.")
	}
	node := &corev1.Node{}
	Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, node)).To(Succeed())
	_, controlPlane := node.Labels["node-role.kubernetes.io/control-plane"]
	_, master := node.Labels["node-role.kubernetes.io/master"]
	_, worker := node.Labels["node-role.kubernetes.io/worker"]
	Expect(controlPlane || master).To(BeFalse())
	Expect(worker).To(BeTrue())
	Expect(boundaryNodeReady(node)).To(BeTrue())
	Expect(node.Spec.Unschedulable).To(BeFalse())
	Expect(node.Spec.Taints).To(BeEmpty())
	Expect(node.Annotations[noderestrictions.AnnotationKey]).To(BeEmpty())
	Expect(node.Annotations[bootunit.RejoinCordonAnnotation]).To(BeEmpty())
	f.requireReservedWorker(node, true)
	f.target = node.DeepCopy()
}

func (f *boundaryFixture) foreignNodeSafe() error {
	if f.target == nil || f.request != nil {
		return nil
	}
	node := &corev1.Node{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Name: f.target.Name}, node); err != nil {
		return err
	}
	if node.UID != f.target.UID || node.Status.NodeInfo.BootID != f.target.Status.NodeInfo.BootID ||
		node.Spec.Unschedulable || !reflect.DeepEqual(node.Spec.Taints, f.target.Spec.Taints) ||
		node.Annotations[noderestrictions.AnnotationKey] != "" ||
		node.Annotations[bootunit.RejoinCordonAnnotation] != "" {
		return fmt.Errorf("foreign request changed or rebooted reserved worker %s", node.Name)
	}
	return nil
}

func (f *boundaryFixture) waitForProbes() {
	Expect(boundaryPoll("Both approved workers need functioning probes and agents", 8*time.Minute, func(ctx context.Context) (bool, error) {
		for _, saved := range []*corev1.Node{f.target, f.peer} {
			node := &corev1.Node{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: saved.Name}, node); err != nil {
				return false, err
			}
			if node.UID != saved.UID {
				return false, fmt.Errorf("reserved worker %s was replaced", node.Name)
			}
			assignment := blockpernode.AssignedProbe(node)
			condition := blockpernode.Condition(node)
			if assignment.ConfigUID != f.config.UID || assignment.AgentPodUID == "" || assignment.ClaimUID == "" ||
				assignment.WatcherPodUID == "" || condition == nil || condition.Status != corev1.ConditionFalse {
				return false, nil
			}
		}
		return true, nil
	})).To(Succeed())
}

func (f *boundaryFixture) checkWorkloadIdentity() {
	var daemons appsv1.DaemonSetList
	Expect(k8sClient.List(ctx, &daemons, client.InNamespace(f.config.Namespace), client.MatchingLabels{"sbrconfig": f.config.Name})).To(Succeed())
	Expect(daemons.Items).NotTo(BeEmpty())
	check := func(containers []corev1.Container) {
		for _, container := range containers {
			if container.Name != "sbr-agent" && container.Name != "sbr-watcher" {
				continue
			}
			var deploymentIdentity *corev1.EnvVar
			for i := range container.Env {
				if container.Env[i].Name == boundary.DefaultOperatorNamespaceEnv {
					deploymentIdentity = &container.Env[i]
				}
			}
			Expect(deploymentIdentity).NotTo(BeNil())
			Expect(deploymentIdentity.ValueFrom).To(BeNil())
			Expect(deploymentIdentity.Value).To(Equal(f.trust.OperatorNamespace()))
			GinkgoWriter.Printf("Workload trust: namespace=%s container=%s DEPLOYMENT_NAMESPACE=%s\n",
				f.config.Namespace, container.Name, deploymentIdentity.Value)
		}
	}
	for _, daemon := range daemons.Items {
		check(daemon.Spec.Template.Spec.Containers)
	}
	var claims corev1.PersistentVolumeClaimList
	Expect(k8sClient.List(ctx, &claims, client.InNamespace(f.config.Namespace))).To(Succeed())
	Expect(claims.Items).NotTo(BeEmpty(), "The config must create its storage in its own namespace.")
	for _, claim := range claims.Items {
		GinkgoWriter.Printf("Workload storage: namespace=%s claim=%s UID=%s\n", claim.Namespace, claim.Name, claim.UID)
	}
	var deployments appsv1.DeploymentList
	Expect(k8sClient.List(ctx, &deployments, client.InNamespace(f.config.Namespace))).To(Succeed())
	watchers := 0
	for _, deployment := range deployments.Items {
		if deployment.Labels[blockpernode.ConfigurationUIDLabel] == string(f.config.UID) {
			check(deployment.Spec.Template.Spec.Containers)
			watchers++
		}
	}
	var pods corev1.PodList
	Expect(k8sClient.List(ctx, &pods, client.InNamespace(f.config.Namespace))).To(Succeed())
	agents, runningWatchers := 0, 0
	for _, pod := range pods.Items {
		if pod.Labels["sbrconfig"] != f.config.Name && pod.Labels[blockpernode.ConfigurationUIDLabel] != string(f.config.UID) {
			continue
		}
		for _, container := range pod.Spec.Containers {
			if container.Name == "sbr-agent" {
				Expect(boundaryPodReady(&pod)).To(BeTrue())
				agents++
			}
			if container.Name == "sbr-watcher" {
				Expect(boundaryPodReady(&pod)).To(BeTrue())
				runningWatchers++
			}
		}
		check(pod.Spec.Containers)
	}
	Expect(agents).To(BeNumerically(">", 0))
	if f.mode == api.SharedStorageVolumeModeBlockPerNode {
		Expect(watchers).To(BeNumerically(">", 0))
		Expect(runningWatchers).To(BeNumerically(">", 0))
	}
}

type boundaryWebhookRef struct {
	configuration string
	name          string
}

func matchingBoundaryWebhooks(namespace *corev1.Namespace, resource string, objectLabels map[string]string) []boundaryWebhookRef {
	var configurations admissionv1.ValidatingWebhookConfigurationList
	Expect(k8sClient.List(ctx, &configurations)).To(Succeed())
	var matching []boundaryWebhookRef
	for _, configuration := range configurations.Items {
		for _, webhook := range configuration.Webhooks {
			matchesRule := false
			for _, rule := range webhook.Rules {
				group := slices.Contains(rule.APIGroups, api.GroupVersion.Group) || slices.Contains(rule.APIGroups, "*")
				version := slices.Contains(rule.APIVersions, api.GroupVersion.Version) || slices.Contains(rule.APIVersions, "*")
				kind := slices.Contains(rule.Resources, resource) || slices.Contains(rule.Resources, "*") || slices.Contains(rule.Resources, "*/*")
				create := slices.Contains(rule.Operations, admissionv1.Create) || slices.Contains(rule.Operations, admissionv1.OperationAll)
				matchesRule = matchesRule || group && version && kind && create && (rule.Scope == nil || *rule.Scope != admissionv1.ClusterScope)
			}
			if !matchesRule {
				continue
			}
			nsSelector, err := metav1.LabelSelectorAsSelector(webhook.NamespaceSelector)
			Expect(err).NotTo(HaveOccurred())
			objectSelector, err := metav1.LabelSelectorAsSelector(webhook.ObjectSelector)
			Expect(err).NotTo(HaveOccurred())
			if webhook.NamespaceSelector != nil && !nsSelector.Matches(labels.Set(namespace.Labels)) ||
				webhook.ObjectSelector != nil && !objectSelector.Matches(labels.Set(objectLabels)) {
				continue
			}
			Expect(webhook.MatchConditions).To(BeEmpty(), "This test cannot evaluate custom admission match conditions.")
			Expect(webhook.ClientConfig.Service).NotTo(BeNil(), "This test requires a Service-backed admission endpoint.")
			service := webhook.ClientConfig.Service
			Expect(service.Path).NotTo(BeNil())
			Expect(*service.Path).To(ContainSubstring(resource[:len(resource)-1]))
			var endpoints discoveryv1.EndpointSliceList
			Expect(k8sClient.List(ctx, &endpoints, client.InNamespace(service.Namespace),
				client.MatchingLabels{discoveryv1.LabelServiceName: service.Name})).To(Succeed())
			ready := false
			for _, slice := range endpoints.Items {
				for _, endpoint := range slice.Endpoints {
					ready = ready || endpoint.Conditions.Ready != nil && *endpoint.Conditions.Ready && len(endpoint.Addresses) > 0
				}
			}
			Expect(ready).To(BeTrue(), "Admission is configured but its Service is not ready.")
			matching = append(matching, boundaryWebhookRef{configuration: configuration.Name, name: webhook.Name})
		}
	}
	GinkgoWriter.Printf("Admission discovery: namespace=%s resource=%s serving=%v\n", namespace.Name, resource, len(matching) > 0)
	return matching
}

func bypassBoundaryAdmission(namespace *corev1.Namespace) {
	refs := append(matchingBoundaryWebhooks(namespace, "storagebasedremediationconfigs", nil),
		matchingBoundaryWebhooks(namespace, "storagebasedremediations", nil)...)
	for _, ref := range refs {
		configuration := &admissionv1.ValidatingWebhookConfiguration{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: ref.configuration}, configuration)).To(Succeed())
		before := configuration.DeepCopy()
		selectorWasNil := false
		for i := range configuration.Webhooks {
			if configuration.Webhooks[i].Name != ref.name {
				continue
			}
			selector := configuration.Webhooks[i].NamespaceSelector
			selectorWasNil = selector == nil
			if selector == nil {
				selector = &metav1.LabelSelector{}
			}
			selector.MatchExpressions = append(selector.MatchExpressions, metav1.LabelSelectorRequirement{
				Key: boundaryTestLabel, Operator: metav1.LabelSelectorOpNotIn, Values: []string{namespace.Labels[boundaryTestLabel]},
			})
			configuration.Webhooks[i].NamespaceSelector = selector
		}
		Expect(k8sClient.Patch(ctx, configuration, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))).To(Succeed())
		DeferCleanup(func() {
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: ref.configuration}, configuration)).To(Succeed())
			before := configuration.DeepCopy()
			for i := range configuration.Webhooks {
				if configuration.Webhooks[i].Name != ref.name || configuration.Webhooks[i].NamespaceSelector == nil {
					continue
				}
				selector := configuration.Webhooks[i].NamespaceSelector
				selector.MatchExpressions = slices.DeleteFunc(selector.MatchExpressions, func(expression metav1.LabelSelectorRequirement) bool {
					return expression.Key == boundaryTestLabel && expression.Operator == metav1.LabelSelectorOpNotIn &&
						slices.Equal(expression.Values, []string{namespace.Labels[boundaryTestLabel]})
				})
				if selectorWasNil && len(selector.MatchExpressions) == 0 && len(selector.MatchLabels) == 0 {
					configuration.Webhooks[i].NamespaceSelector = nil
				}
			}
			Expect(k8sClient.Patch(ctx, configuration, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))).To(Succeed())
		})
	}
}

func waitBoundaryWarning(object client.Object) {
	Expect(boundaryPoll("The Gate warning event is absent", time.Minute, func(ctx context.Context) (bool, error) {
		var events corev1.EventList
		if err := k8sClient.List(ctx, &events, client.InNamespace(object.GetNamespace())); err != nil {
			return false, err
		}
		for _, event := range events.Items {
			if event.InvolvedObject.UID == object.GetUID() && event.Reason == boundary.EventReasonUntrustedNamespace &&
				event.Type == corev1.EventTypeWarning {
				return true, nil
			}
		}
		return false, nil
	})).To(Succeed())
}

func (f *boundaryFixture) foreignObjects(namespace string, finalizers bool) (*api.StorageBasedRemediationConfig, *api.StorageBasedRemediation) {
	config := &api.StorageBasedRemediationConfig{ObjectMeta: metav1.ObjectMeta{Name: "foreign-config", Namespace: namespace}, Spec: *f.config.Spec.DeepCopy()}
	request := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: "sbr-boundary-no-such-node", Namespace: namespace}}
	if f.target != nil {
		request.Name = f.target.Name
	}
	if finalizers {
		config.Finalizers = []string{boundaryConfigFinalizer, boundaryTestFinalizer}
		request.Finalizers = []string{boundaryRequestFinalizer, boundaryTestFinalizer}
	}
	return config, request
}

func (f *boundaryFixture) assertForeignInactive(config *api.StorageBasedRemediationConfig, request *api.StorageBasedRemediation) {
	Expect(f.foreignNodeSafe()).To(Succeed())
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(config), config)).To(Succeed())
	Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(request), request)).To(Succeed())
	Expect(config.Status).To(Equal(api.StorageBasedRemediationConfigStatus{}))
	Expect(request.Status).To(Equal(api.StorageBasedRemediationStatus{}))
	assertForeignArtifactsAbsent(config.Namespace)
}

func boundaryRejoinStatus(node *corev1.Node) []corev1.NodeCondition {
	var conditions []corev1.NodeCondition
	for _, condition := range node.Status.Conditions {
		if string(condition.Type) == bootunit.RejoinConditionType {
			conditions = append(conditions, condition)
		}
	}
	return conditions
}

func (f *boundaryFixture) checkForeignDeletion(config *api.StorageBasedRemediationConfig, request *api.StorageBasedRemediation) {
	binding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{
		Name: "sbr-agent-" + config.Namespace + "-" + config.Name,
	}, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "boundary-no-permissions-" + f.selectorValue},
		Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "sbr-agent", Namespace: config.Namespace}}}
	// The binding has the cleanup target's name but grants no existing role.
	Expect(k8sClient.Create(ctx, binding)).To(Succeed())
	f.deletionTargets = append(f.deletionTargets, binding)
	volumeMode := corev1.PersistentVolumeFilesystem
	if f.mode != api.SharedStorageVolumeModeFilesystem {
		volumeMode = corev1.PersistentVolumeBlock
	}
	claimName := config.Spec.GetSharedStoragePVCName(config.Name)
	volume := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: "sbr-boundary-" + f.selectorValue},
		Spec: corev1.PersistentVolumeSpec{
			StorageClassName: config.Spec.SharedStorageClass, PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimRetain,
			Capacity:    corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Mi")},
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany}, VolumeMode: &volumeMode,
			ClaimRef: &corev1.ObjectReference{APIVersion: "v1", Kind: "PersistentVolumeClaim", Name: claimName, Namespace: config.Namespace},
			PersistentVolumeSource: corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{
				Driver: "boundary.invalid", VolumeHandle: f.selectorValue,
			}},
		}}
	Expect(k8sClient.Create(ctx, volume)).To(Succeed())
	f.deletionTargets = append(f.deletionTargets, volume)
	claim := &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: claimName, Namespace: config.Namespace},
		Spec: corev1.PersistentVolumeClaimSpec{
			StorageClassName: ptr.To(config.Spec.SharedStorageClass), VolumeName: volume.Name, VolumeMode: &volumeMode,
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Mi")}},
		}}
	Expect(k8sClient.Create(ctx, claim)).To(Succeed())
	f.deletionTargets = append(f.deletionTargets, claim)
	Expect(boundaryPoll("The synthetic cleanup PVC did not bind", time.Minute, func(ctx context.Context) (bool, error) {
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim); err != nil {
			return false, err
		}
		return claim.Status.Phase == corev1.ClaimBound, nil
	})).To(Succeed())
	var synthetic *corev1.Node
	if f.mode != api.SharedStorageVolumeModeBlockPerNode {
		synthetic = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "sbr-boundary-synthetic-" + f.selectorValue,
			Annotations: map[string]string{boundaryTestLabel: f.selectorValue}},
			Spec: corev1.NodeSpec{Unschedulable: true, Taints: []corev1.Taint{
				{Key: corev1.TaintNodeOutOfService, Value: "nodeshutdown", Effect: corev1.TaintEffectNoExecute},
				{Key: corev1.TaintNodeUnschedulable, Effect: corev1.TaintEffectNoSchedule},
				{Key: corev1.TaintNodeNotReady, Effect: corev1.TaintEffectNoSchedule},
			}}}
		Expect(k8sClient.Create(ctx, synthetic)).To(Succeed())
		f.deletionTargets = append(f.deletionTargets, synthetic)
		synthetic.Status.Conditions = []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Reason: "SyntheticNode", LastHeartbeatTime: metav1.Now(), LastTransitionTime: metav1.Now()},
			{Type: bootunit.RejoinConditionType, Status: corev1.ConditionTrue, Reason: "SyntheticRejoin", LastHeartbeatTime: metav1.Now(), LastTransitionTime: metav1.Now()},
		}
		Expect(k8sClient.Status().Update(ctx, synthetic)).To(Succeed())
		request = &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
			Name: synthetic.Name, Namespace: config.Namespace,
			Finalizers: []string{boundaryRequestFinalizer, boundaryTestFinalizer},
		}}
		Expect(k8sClient.Create(ctx, request)).To(Succeed())
		f.foreign = append(f.foreign, request)
		request.Status.NodeUID = synthetic.UID
	} else {
		// Registered tests observe bound BlockPerNode CR release separately from authorized orphan work.
		request.Status.NodeUID = f.target.UID
	}
	request.Status.ConfigUID = f.config.UID
	request.SetCondition(api.SBRRemediationConditionAccepted, metav1.ConditionTrue, "TargetConfirmedCordon", "Synthetic deletion binding")
	Expect(k8sClient.Status().Update(ctx, request)).To(Succeed())
	beforeRequestStatus := *request.Status.DeepCopy()
	beforeBinding := binding.DeepCopy()
	beforeClaim := claim.DeepCopy()
	var beforeNode *corev1.Node
	if synthetic != nil {
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(synthetic), synthetic)).To(Succeed())
		beforeNode = synthetic.DeepCopy()
	}
	for _, object := range []client.Object{config, request} {
		Expect(k8sClient.Delete(ctx, object)).To(Succeed())
		Expect(boundaryPoll("The watch did not release only the SBR-owned finalizer", time.Minute, func(ctx context.Context) (bool, error) {
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(object), object); err != nil {
				return false, err
			}
			return slices.Equal(object.GetFinalizers(), []string{boundaryTestFinalizer}), nil
		})).To(Succeed())
	}
	Consistently(func(g Gomega) {
		g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(binding), binding)).To(Succeed())
		g.Expect(binding.RoleRef).To(Equal(beforeBinding.RoleRef))
		g.Expect(binding.Subjects).To(Equal(beforeBinding.Subjects))
		g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(claim), claim)).To(Succeed())
		g.Expect(claim.Spec).To(Equal(beforeClaim.Spec))
		g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(volume), volume)).To(Succeed())
		g.Expect(volume.Spec.PersistentVolumeReclaimPolicy).To(Equal(corev1.PersistentVolumeReclaimRetain))
		g.Expect(volume.Spec.ClaimRef.UID).To(Equal(claim.UID))
		g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(request), request)).To(Succeed())
		g.Expect(request.Status).To(Equal(beforeRequestStatus))
		g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(config), config)).To(Succeed())
		g.Expect(config.Status).To(Equal(api.StorageBasedRemediationConfigStatus{}))
		var jobs batchv1.JobList
		g.Expect(k8sClient.List(ctx, &jobs, client.InNamespace(config.Namespace))).To(Succeed())
		g.Expect(jobs.Items).To(BeEmpty())
		if synthetic != nil {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(synthetic), synthetic)).To(Succeed())
			g.Expect(synthetic.Spec).To(Equal(beforeNode.Spec))
			g.Expect(boundaryRejoinStatus(synthetic)).To(Equal(boundaryRejoinStatus(beforeNode)))
			g.Expect(synthetic.Annotations[boundaryTestLabel]).To(Equal(beforeNode.Annotations[boundaryTestLabel]))
		}
		g.Expect(f.foreignNodeSafe()).To(Succeed())
	}, 2*time.Second, 100*time.Millisecond).Should(Succeed())
}

func assertForeignArtifactsAbsent(namespace string) {
	for _, list := range []client.ObjectList{
		&appsv1.DaemonSetList{}, &appsv1.DeploymentList{}, &batchv1.JobList{}, &corev1.ServiceAccountList{},
		&corev1.PersistentVolumeClaimList{}, &rbacv1.RoleBindingList{}, &networkingv1.NetworkPolicyList{},
	} {
		Expect(k8sClient.List(ctx, list, client.InNamespace(namespace))).To(Succeed())
		Expect(reflect.ValueOf(list).Elem().FieldByName("Items").Len()).To(Equal(0), "Foreign config created %T", list)
	}
	var bindings rbacv1.ClusterRoleBindingList
	Expect(k8sClient.List(ctx, &bindings)).To(Succeed())
	for _, binding := range bindings.Items {
		if !strings.HasPrefix(binding.Name, "sbr-") {
			continue
		}
		for _, subject := range binding.Subjects {
			Expect(subject.Namespace).NotTo(Equal(namespace), "Foreign config received binding %s", binding.Name)
		}
	}
}

func (f *boundaryFixture) checkPreflight(config *api.StorageBasedRemediationConfig, request *api.StorageBasedRemediation) {
	deployment := &appsv1.Deployment{}
	key := client.ObjectKey{Namespace: f.trust.OperatorNamespace(), Name: "sbr-operator-controller-manager"}
	Expect(k8sClient.Get(ctx, key, deployment)).To(Succeed())
	before := deployment.DeepCopy()
	restarted := metav1.Now()
	if deployment.Spec.Template.Annotations == nil {
		deployment.Spec.Template.Annotations = map[string]string{}
	}
	deployment.Spec.Template.Annotations[boundaryTestLabel] = f.selectorValue
	Expect(k8sClient.Patch(ctx, deployment, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))).To(Succeed())
	Expect(boundaryPoll("The operator restart did not report both excluded CRs", 4*time.Minute, func(ctx context.Context) (bool, error) {
		current := &appsv1.Deployment{}
		if err := k8sClient.Get(ctx, key, current); err != nil {
			return false, err
		}
		count := int32(1)
		if current.Spec.Replicas != nil {
			count = *current.Spec.Replicas
		}
		if current.Status.ObservedGeneration < current.Generation || current.Status.UpdatedReplicas != count ||
			current.Status.ReadyReplicas != count || current.Status.Replicas != count {
			return false, nil
		}
		pods, err := testClients.Clientset.CoreV1().Pods(key.Namespace).List(ctx, metav1.ListOptions{
			LabelSelector: labels.SelectorFromSet(current.Spec.Selector.MatchLabels).String(),
		})
		if err != nil {
			return false, err
		}
		for _, pod := range pods.Items {
			stream, err := testClients.Clientset.CoreV1().Pods(key.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{
				Container: "manager", SinceTime: &restarted,
			}).Stream(ctx)
			if err != nil {
				continue
			}
			logs, readErr := io.ReadAll(stream)
			_ = stream.Close()
			if readErr == nil && strings.Contains(string(logs), "outside the trusted namespaces will be ignored") &&
				strings.Contains(string(logs), config.Namespace+"/"+config.Name) &&
				strings.Contains(string(logs), request.Namespace+"/"+request.Name) {
				GinkgoWriter.Printf("Preflight evidence: %s\n", logs)
				return true, nil
			}
		}
		return false, nil
	})).To(Succeed())
}

func (f *boundaryFixture) releaseRequest() error {
	if f.request == nil {
		return nil
	}
	uid := f.request.UID
	if err := k8sClient.Delete(ctx, f.request, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	return boundaryPoll("The trusted request did not release normally", 8*time.Minute, func(ctx context.Context) (bool, error) {
		current := &api.StorageBasedRemediation{}
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: f.requestNS, Name: f.request.Name}, current)
		if err == nil {
			if current.UID != uid {
				return false, fmt.Errorf("the request was replaced")
			}
			return false, nil
		}
		if !apierrors.IsNotFound(err) {
			return false, err
		}
		node := &corev1.Node{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: f.target.Name}, node); err != nil {
			return false, err
		}
		if node.UID != f.target.UID {
			return false, fmt.Errorf("the target Node was replaced")
		}
		record := &noderestrictions.Record{}
		if raw, exists := node.Annotations[noderestrictions.AnnotationKey]; exists {
			record, err = noderestrictions.Decode(raw)
			if err != nil {
				return false, err
			}
		}
		if record.CordonOwnerUID == uid || record.OOSOwnerUID == uid || node.Spec.Unschedulable ||
			node.Annotations[bootunit.RejoinCordonAnnotation] != "" {
			return false, nil
		}
		for _, taint := range node.Spec.Taints {
			if taint.Key == corev1.TaintNodeOutOfService && taint.Effect == corev1.TaintEffectNoExecute {
				return false, nil
			}
		}
		for _, condition := range node.Status.Conditions {
			if string(condition.Type) == "SBRRejoinPending" && condition.Status == corev1.ConditionTrue {
				return false, nil
			}
		}
		return boundaryNodeReady(node), nil
	})
}

func (f *boundaryFixture) collectFailure() {
	for _, object := range []client.Object{f.config, f.request, f.target, f.peer} {
		if reflect.ValueOf(object).IsNil() {
			continue
		}
		_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(object), object)
		GinkgoWriter.Printf("Boundary failure object: %+v\n", object)
	}
	if f.config == nil {
		return
	}
	var pods corev1.PodList
	_ = k8sClient.List(ctx, &pods, client.InNamespace(f.config.Namespace))
	for _, pod := range pods.Items {
		if pod.Labels["sbrconfig"] != f.config.Name && pod.Labels[blockpernode.ConfigurationUIDLabel] != string(f.config.UID) {
			continue
		}
		for _, container := range pod.Spec.Containers {
			stream, err := testClients.Clientset.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{
				Container: container.Name, TailLines: ptr.To[int64](1000),
			}).Stream(ctx)
			if err == nil {
				logs, _ := io.ReadAll(stream)
				_ = stream.Close()
				GinkgoWriter.Printf("Boundary logs %s/%s/%s:\n%s\n", pod.Namespace, pod.Name, container.Name, logs)
			}
		}
	}
}

func (f *boundaryFixture) cleanup() error {
	if err := f.releaseRequest(); err != nil {
		return err
	}
	if f.recoveryPod != nil {
		uid := f.recoveryPod.UID
		if err := k8sClient.Delete(ctx, f.recoveryPod, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	for _, object := range f.foreign {
		uid := object.GetUID()
		if err := k8sClient.Delete(ctx, object, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		if err := boundaryPoll("The foreign object's owned finalizer did not release", time.Minute, func(ctx context.Context) (bool, error) {
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(object), object); err != nil {
				return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
			}
			if object.GetUID() != uid {
				return false, fmt.Errorf("the foreign fixture was replaced")
			}
			for _, finalizer := range object.GetFinalizers() {
				if finalizer == boundaryConfigFinalizer || finalizer == boundaryRequestFinalizer {
					return false, nil
				}
			}
			before := object.DeepCopyObject().(client.Object)
			object.SetFinalizers(slices.DeleteFunc(object.GetFinalizers(), func(value string) bool { return value == boundaryTestFinalizer }))
			if err := k8sClient.Patch(ctx, object, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
				return false, err
			}
			return false, nil
		}); err != nil {
			return err
		}
	}
	if err := f.foreignNodeSafe(); err != nil {
		return err
	}
	for i := len(f.deletionTargets) - 1; i >= 0; i-- {
		object := f.deletionTargets[i]
		uid := object.GetUID()
		if err := k8sClient.Delete(ctx, object, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	if f.config != nil {
		uid := f.config.UID
		if err := k8sClient.Delete(ctx, f.config, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		if err := boundaryPoll("The trusted config did not complete cleanup", 8*time.Minute, func(ctx context.Context) (bool, error) {
			err := k8sClient.Get(ctx, client.ObjectKeyFromObject(f.config), &api.StorageBasedRemediationConfig{})
			return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
		}); err != nil {
			return err
		}
	}
	for name, uid := range f.workerLabels {
		node := &corev1.Node{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, node); err != nil {
			return err
		}
		if node.UID != uid || node.Labels[boundaryTestLabel] != f.selectorValue {
			return fmt.Errorf("worker %s or its test label changed", name)
		}
		before := node.DeepCopy()
		delete(node.Labels, boundaryTestLabel)
		if err := k8sClient.Patch(ctx, node, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return err
		}
	}
	for _, namespace := range f.namespaces {
		uid := namespace.UID
		if err := k8sClient.Delete(ctx, namespace, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		if err := boundaryPoll("The test-owned namespace did not disappear", 3*time.Minute, func(ctx context.Context) (bool, error) {
			current := &corev1.Namespace{}
			err := k8sClient.Get(ctx, client.ObjectKey{Name: namespace.Name}, current)
			if err == nil && current.UID != uid {
				return false, fmt.Errorf("the test namespace was replaced")
			}
			return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (f *boundaryFixture) positiveBlockPerNodeCycle() {
	namespace := f.newNamespace("openshift-workload-availability-")
	f.requestNS = namespace.Name
	live := &corev1.Node{}
	Expect(k8sClient.Get(ctx, client.ObjectKey{Name: f.target.Name}, live)).To(Succeed())
	f.requireReservedWorker(live, true)
	f.request = &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
		GenerateName: "sbr-boundary-", Namespace: f.requestNS,
		Annotations: map[string]string{"remediation.medik8s.io/node-name": f.target.Name},
	}}
	Expect(k8sClient.Create(ctx, f.request)).To(Succeed())
	uid := f.request.UID
	Expect(boundaryPoll("The trusted request was not accepted", 3*time.Minute, func(ctx context.Context) (bool, error) {
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: f.requestNS, Name: f.request.Name}, f.request); err != nil {
			return false, err
		}
		accepted := f.request.GetCondition(api.SBRRemediationConditionAccepted)
		return f.request.UID == uid && f.request.Status.NodeUID == f.target.UID && f.request.Status.ConfigUID == f.config.UID &&
			slices.Contains(f.request.Finalizers, boundaryRequestFinalizer) && accepted != nil && accepted.Status == metav1.ConditionTrue, nil
	})).To(Succeed())
	Expect(k8sClient.Get(ctx, client.ObjectKey{Name: f.target.Name}, live)).To(Succeed())
	record, err := noderestrictions.Decode(live.Annotations[noderestrictions.AnnotationKey])
	Expect(err).NotTo(HaveOccurred())
	Expect(live.Spec.Unschedulable).To(BeTrue())
	Expect(record.CordonOwnerUID).To(Equal(uid))
	Expect(boundaryPoll("The peer did not confirm OutOfService and terminal processing", 5*time.Minute, func(ctx context.Context) (bool, error) {
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: f.requestNS, Name: f.request.Name}, f.request); err != nil {
			return false, err
		}
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: f.target.Name}, live); err != nil {
			return false, err
		}
		record, err := noderestrictions.Decode(live.Annotations[noderestrictions.AnnotationKey])
		if err != nil {
			return false, err
		}
		tainted := slices.ContainsFunc(live.Spec.Taints, func(taint corev1.Taint) bool {
			return taint.Key == corev1.TaintNodeOutOfService && taint.Value == "nodeshutdown" && taint.Effect == corev1.TaintEffectNoExecute
		})
		return f.request.Status.OOSConfirmedAt != nil && tainted && record.CordonOwnerUID == uid && record.OOSOwnerUID == uid &&
			f.request.IsSucceeded() && f.request.IsFencingSucceeded() && f.request.IsReady(), nil
	})).To(Succeed())
	accepted := f.request.GetCondition(api.SBRRemediationConditionAccepted)
	Expect(f.request.Status.OOSConfirmedAt.Time.Before(accepted.LastTransitionTime.Add(f.config.Spec.GetPeerOOSDelay()))).To(BeFalse())
	Expect(f.releaseRequest()).To(Succeed())
	f.waitForProbes()
	f.recoveryPod = &corev1.Pod{ObjectMeta: metav1.ObjectMeta{GenerateName: "sbr-boundary-recovery-", Namespace: testNamespace.Name},
		Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: ptr.To(true),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
			Affinity: &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
				NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchFields: []corev1.NodeSelectorRequirement{{
					Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{f.target.Name},
				}}}},
			}}},
			Containers: []corev1.Container{{Name: "recovery", Image: "registry.k8s.io/pause:3.10",
				SecurityContext: &corev1.SecurityContext{AllowPrivilegeEscalation: ptr.To(false), ReadOnlyRootFilesystem: ptr.To(true),
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}}}},
		}}
	Expect(f.recoveryPod.Spec.NodeName).To(BeEmpty())
	Expect(k8sClient.Create(ctx, f.recoveryPod)).To(Succeed())
	Expect(boundaryPoll("The scheduler did not restore target placement", 3*time.Minute, func(ctx context.Context) (bool, error) {
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(f.recoveryPod), f.recoveryPod); err != nil {
			return false, err
		}
		return f.recoveryPod.Spec.NodeName == f.target.Name && boundaryPodReady(f.recoveryPod), nil
	})).To(Succeed())
	Expect(k8sClient.Delete(ctx, f.recoveryPod)).To(Succeed())
	Expect(boundaryPoll("The recovery pod did not disappear", time.Minute, func(ctx context.Context) (bool, error) {
		err := k8sClient.Get(ctx, client.ObjectKeyFromObject(f.recoveryPod), &corev1.Pod{})
		return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
	})).To(Succeed())
	f.recoveryPod = nil
}

var _ = Describe("Authorization boundary", Serial, Label("e2e", "authorization-boundary"), func() {
	register := func(mode api.SharedStorageVolumeModeType, runtimeLabel string) {
		Context(string(mode), Label(runtimeLabel), func() {
			for _, platform := range []bool{false, true} {
				Context(fmt.Sprintf("platform config=%v", platform), func() {
					var fixture *boundaryFixture
					BeforeEach(func() {
						fixture = &boundaryFixture{}
						fixture.prepare(mode, platform)
					})
					AfterEach(func() {
						if fixture == nil {
							return
						}
						if CurrentSpecReport().Failed() {
							fixture.collectFailure()
						}
						if err := fixture.cleanup(); err != nil {
							boundaryRecoveryFailed = true
							fixture.collectFailure()
							Fail("Normal boundary cleanup failed. Keep the config and agents available for node-operator review: " + err.Error())
						}
					})
					It("deploys trusted workloads with the operator trust root", func() {
						fixture.checkWorkloadIdentity()
					})
					It("denies foreign admission or persists only inactive foreign objects", func() {
						namespace := fixture.newNamespace("sbr-boundary-tenant-")
						config, request := fixture.foreignObjects(namespace.Name, false)
						configServing := len(matchingBoundaryWebhooks(namespace, "storagebasedremediationconfigs", config.Labels)) > 0
						requestServing := len(matchingBoundaryWebhooks(namespace, "storagebasedremediations", request.Labels)) > 0
						for _, entry := range []struct {
							object  client.Object
							serving bool
						}{{config, configServing}, {request, requestServing}} {
							err := k8sClient.Create(ctx, entry.object)
							if err == nil {
								fixture.foreign = append(fixture.foreign, entry.object)
							}
							if entry.serving {
								Expect(err).To(HaveOccurred())
								Expect(err.Error()).To(ContainSubstring("trusted namespaces"))
								copy := entry.object.DeepCopyObject().(client.Object)
								Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(copy), copy))).To(BeTrue())
							} else {
								Expect(err).NotTo(HaveOccurred())
								waitBoundaryWarning(entry.object)
								Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(entry.object), entry.object)).To(Succeed())
								Expect(entry.object.GetFinalizers()).To(BeEmpty())
								switch object := entry.object.(type) {
								case *api.StorageBasedRemediationConfig:
									Expect(object.Status).To(Equal(api.StorageBasedRemediationConfigStatus{}))
								case *api.StorageBasedRemediation:
									Expect(object.Status).To(Equal(api.StorageBasedRemediationStatus{}))
								}
							}
						}
						assertForeignArtifactsAbsent(namespace.Name)
						Expect(fixture.foreignNodeSafe()).To(Succeed())
						if !configServing && !requestServing {
							fixture.assertForeignInactive(config, request)
							Expect(config.Finalizers).To(BeEmpty())
							Expect(request.Finalizers).To(BeEmpty())
						}
					})
					It("enforces both gates with admission bypassed only for its test namespace", func() {
						if fixture.mode != api.SharedStorageVolumeModeBlockPerNode {
							fixture.prepareSharedTarget()
						}
						namespace := fixture.newNamespace("sbr-boundary-tenant-")
						bypassBoundaryAdmission(namespace)
						config, request := fixture.foreignObjects(namespace.Name, true)
						Expect(boundaryPoll("Admission did not exclude the dedicated test namespace", time.Minute, func(ctx context.Context) (bool, error) {
							for _, object := range []client.Object{config, request} {
								copy := object.DeepCopyObject().(client.Object)
								if err := k8sClient.Create(ctx, copy, client.DryRunAll); err != nil {
									if strings.Contains(err.Error(), "trusted namespaces") {
										return false, nil
									}
									return false, err
								}
							}
							return true, nil
						})).To(Succeed())
						Expect(k8sClient.Create(ctx, config)).To(Succeed())
						fixture.foreign = append(fixture.foreign, config)
						Expect(k8sClient.Create(ctx, request)).To(Succeed())
						fixture.foreign = append(fixture.foreign, request)
						waitBoundaryWarning(config)
						waitBoundaryWarning(request)
						fixture.assertForeignInactive(config, request)
						Expect(config.Finalizers).To(ConsistOf(boundaryConfigFinalizer, boundaryTestFinalizer))
						Expect(request.Finalizers).To(ConsistOf(boundaryRequestFinalizer, boundaryTestFinalizer))
						fixture.checkPreflight(config, request)
						fixture.checkForeignDeletion(config, request)
					})
					if mode == api.SharedStorageVolumeModeBlockPerNode {
						It("accepts a trusted cross-namespace request and restores scheduling after release", func() {
							fixture.positiveBlockPerNodeCycle()
						})
					}
				})
			}
		})
	}
	register(api.SharedStorageVolumeModeFilesystem, "boundary-shared")
	register(api.SharedStorageVolumeModeBlock, "boundary-shared")
	register(api.SharedStorageVolumeModeBlockPerNode, "boundary-block-per-node")
})
