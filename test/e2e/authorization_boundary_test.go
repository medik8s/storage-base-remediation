package e2e

import (
	"fmt"
	"os/exec"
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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/agent"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockformat"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
	"github.com/medik8s/storage-based-remediation/v5/test/utils"
)

type boundaryE2EFixture struct {
	cleanup []func()
}

func (f *boundaryE2EFixture) add(cleanup func()) {
	f.cleanup = append(f.cleanup, cleanup)
}

func (f *boundaryE2EFixture) namespace(prefix string) *corev1.Namespace {
	GinkgoHelper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: prefix}}
	Expect(k8sClient.Create(ctx, ns)).To(Succeed())
	f.add(func() { Expect(cleanupNamespace(boundaryNamespaceView(ns.Name))).To(Succeed()) })
	return ns
}

func boundaryNamespaceView(namespace string) *utils.TestNamespace {
	return &utils.TestNamespace{Name: namespace, Clients: testClients, ArtifactsDir: testNamespace.ArtifactsDir}
}

func (f *boundaryE2EFixture) primaryConfig() *medik8sv1alpha1.StorageBasedRemediationConfig {
	GinkgoHelper()
	assertBoundaryNoTrustedConfigs()
	config := testBasicStorageBasedRemediationConfiguration()
	f.add(func() { Expect(cleanupStorageBasedRemediationConfig(operatorNamespace, config)).To(Succeed()) })
	return config
}

var _ = Describe("Authorization boundary", Serial, Label("e2e", "authorization-boundary"), func() {
	var fixture *boundaryE2EFixture
	BeforeEach(func() {
		fixture = &boundaryE2EFixture{}
		selected = selectWorkerNode(clusterInfo)
		AddReportEntry("Boundary worker", selected.Metadata.Name)
		pinnedWorkloadPod = &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "sbr-boundary-workload-", Namespace: testNamespace.Name},
			Spec: corev1.PodSpec{
				NodeName: selected.Metadata.Name, RestartPolicy: corev1.RestartPolicyNever,
				Containers: []corev1.Container{{
					Name: "workload", Image: "registry.access.redhat.com/ubi9/ubi-minimal:latest",
					Command: []string{"/bin/bash", "-c", "sleep 3600"},
				}},
			},
		}
	})
	AfterEach(func() {
		// Release requests before global cleanup removes their active agent fixture.
		for index := len(fixture.cleanup) - 1; index >= 0; index-- {
			fixture.cleanup[index]()
		}
	})

	Context("admission feedback", func() {
		It("checks each served webhook and proves denied foreign requests never persist", func() {
			ns := fixture.namespace("sbr-boundary-tenant-")
			primary := fixture.primaryConfig()
			config := boundaryForeignConfig(primary, ns.Name)
			request := boundaryForeignRequest(ns.Name, "sbr-boundary-fake-node")
			for _, obj := range []client.Object{config, request} {
				refs := boundaryAdmissionFor(ns, obj)
				if len(refs) == 0 {
					By(fmt.Sprintf("No admission entry selects %T. The Gate-only test covers this kind.", obj))
					continue
				}
				err := k8sClient.Create(ctx, obj)
				Expect(err).To(HaveOccurred())
				Expect(err.Error()).To(ContainSubstring("trusted namespaces"))
				Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj.DeepCopyObject().(client.Object)))).To(BeTrue())
			}
		})
	})

	Context("controller enforcement with and without admission", func() {
		It("keeps both foreign kinds inactive and releases only their owned finalizers", func() {
			ns := fixture.namespace("sbr-boundary-tenant-")
			primary := fixture.primaryConfig()
			config := boundaryForeignConfig(primary, ns.Name)
			request := boundaryForeignRequest(ns.Name, selected.Metadata.Name)
			node := &corev1.Node{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: selected.Metadata.Name}, node)).To(Succeed())
			Expect(node.Spec.Unschedulable).To(BeFalse())
			Expect(node.Status.NodeInfo.BootID).NotTo(BeEmpty())
			checkFence := boundaryFenceSnapshot(primary)
			refs := append(boundaryAdmissionFor(ns, config), boundaryAdmissionFor(ns, request)...)
			excludeBoundaryAdmission(ns.Name, refs)
			for _, obj := range []client.Object{config, request} {
				Eventually(func() error {
					return k8sClient.Create(ctx, obj.DeepCopyObject().(client.Object), client.DryRunAll)
				}, time.Minute, time.Second).Should(Succeed())
				Expect(k8sClient.Create(ctx, obj)).To(Succeed())
				fixture.add(func() { cleanupBoundaryForeignObject(obj) })
				waitBoundaryEvent(obj)
			}
			Consistently(func(g Gomega) {
				assertBoundaryForeignConfig(g, config)
				assertBoundaryForeignNode(g, request, node)
				checkFence(g)
			}, 2*time.Minute, 5*time.Second).Should(Succeed())
			checkBoundaryStartupReport(config, request)
			assertBoundaryNodeUnchanged(NewWithT(GinkgoT()), node)
			checkFence(NewWithT(GinkgoT()))
			restrictedNode := &corev1.Node{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "sbr-boundary-restricted-"},
				Spec: corev1.NodeSpec{Unschedulable: true, Taints: []corev1.Taint{
					{Key: corev1.TaintNodeOutOfService, Value: "nodeshutdown", Effect: corev1.TaintEffectNoExecute},
					{Key: "boundary-test.medik8s.io/preserve", Value: "test", Effect: corev1.TaintEffectNoSchedule},
				}},
			}
			Expect(k8sClient.Create(ctx, restrictedNode)).To(Succeed())
			fixture.add(func() { Expect(k8sClient.Delete(ctx, restrictedNode)).To(Succeed()) })
			restrictedRequest := boundaryForeignRequest(ns.Name, restrictedNode.Name)
			Expect(k8sClient.Create(ctx, restrictedRequest)).To(Succeed())
			fixture.add(func() { cleanupBoundaryForeignObject(restrictedRequest) })
			waitBoundaryEvent(restrictedRequest)
			for _, entry := range []struct {
				object    client.Object
				finalizer string
			}{
				{config, controller.StorageBasedRemediationConfigFinalizerName},
				{restrictedRequest, controller.SBRRemediationFinalizer},
			} {
				checkBoundaryFinalizers(entry.object, entry.finalizer, restrictedNode)
				assertBoundaryNodeUnchanged(NewWithT(GinkgoT()), node)
				checkFence(NewWithT(GinkgoT()))
			}
		})
	})

	Context("operator-namespace remediation", func() {
		It("retains the existing trusted remediation scenario", func() {
			fixture.primaryConfig()
			fixture.add(func() { releaseBoundaryRequest(operatorNamespace.Name, selected.Metadata.Name) })
			testNodeRemediationRequest(clusterInfo, operatorNamespace.Name)
		})
	})

	Context("platform-prefix remediation with operator-namespace agents", func() {
		It("processes the request through its actual platform namespace", func() {
			ns := fixture.namespace("openshift-workload-availability-boundary-request-")
			fixture.primaryConfig()
			fixture.add(func() { releaseBoundaryRequest(ns.Name, selected.Metadata.Name) })
			testNodeRemediationRequest(clusterInfo, ns.Name)
		})
	})

	Context("platform-prefix config placement", func() {
		It("deploys agents and PVCs locally while retaining the literal operator identity", func() {
			ns := fixture.namespace("openshift-workload-availability-boundary-config-")
			view := boundaryNamespaceView(ns.Name)
			assertBoundaryNoTrustedConfigs()
			storageClass, err := findRWXFilesystemStorageClass()
			Expect(err).NotTo(HaveOccurred())
			Expect(storageClass).NotTo(BeNil(), "an available RWX StorageClass is required")
			config, err := view.CreateStorageBasedRemediationConfig("boundary-config", func(config *medik8sv1alpha1.StorageBasedRemediationConfig) {
				config.Spec.SharedStorageClass = storageClass.Name
			})
			Expect(err).NotTo(HaveOccurred())
			fixture.add(func() { cleanupBoundaryPlacedConfig(config) })
			validator := newSBRAgentValidator(view)
			options := defaultValidateAgentDeploymentOptions(config.Name)
			options.MinReadyPods = len(clusterInfo.WorkerNodes)
			Expect(validator.validateAgentDeployment(options)).To(Succeed())
			pvc := &corev1.PersistentVolumeClaim{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: config.Spec.GetSharedStoragePVCName(config.Name), Namespace: ns.Name}, pvc)).To(Succeed())
			Expect(pvc.Namespace).To(Equal(ns.Name))
			ds := &appsv1.DaemonSet{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "sbr-agent-" + config.Name, Namespace: ns.Name}, ds)).To(Succeed())
			checkBoundaryAgentIdentity(ds.Spec.Template.Spec.Containers[0].Env, ns.Name)
			pods := &corev1.PodList{}
			Expect(k8sClient.List(ctx, pods, client.InNamespace(ns.Name), client.MatchingLabels{"app": "sbr-agent", "sbrconfig": config.Name})).To(Succeed())
			Expect(pods.Items).NotTo(BeEmpty())
			for _, pod := range pods.Items {
				Expect(pod.Namespace).To(Equal(ns.Name))
				checkBoundaryAgentIdentity(pod.Spec.Containers[0].Env, ns.Name)
				output, err := exec.CommandContext(ctx, "kubectl", "-n", pod.Namespace, "exec", pod.Name, "--", "printenv", "POD_NAMESPACE").CombinedOutput()
				Expect(err).NotTo(HaveOccurred(), string(output))
				Expect(strings.TrimSpace(string(output))).To(Equal(ns.Name))
			}
		})
	})
})

func boundaryForeignConfig(primary *medik8sv1alpha1.StorageBasedRemediationConfig, namespace string) *medik8sv1alpha1.StorageBasedRemediationConfig {
	return &medik8sv1alpha1.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "boundary-foreign-config", Namespace: namespace},
		Spec:       *primary.Spec.DeepCopy(),
	}
}

func assertBoundaryNoTrustedConfigs() {
	GinkgoHelper()
	configs := &medik8sv1alpha1.StorageBasedRemediationConfigList{}
	Expect(k8sClient.List(ctx, configs)).To(Succeed())
	trust, err := boundary.NewTrust(operatorNamespace.Name)
	Expect(err).NotTo(HaveOccurred())
	for _, config := range configs.Items {
		Expect(trust.IsTrusted(config.Namespace)).To(BeFalse(),
			"the boundary suite needs a sole primary config, but %s/%s already exists", config.Namespace, config.Name)
	}
}

func boundaryForeignRequest(namespace, name string) *medik8sv1alpha1.StorageBasedRemediation {
	return &medik8sv1alpha1.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace}}
}

type boundaryAdmissionRef struct {
	configuration string
	name          string
	selector      *metav1.LabelSelector
}

func boundaryAdmissionFor(namespace *corev1.Namespace, obj client.Object) []boundaryAdmissionRef {
	GinkgoHelper()
	resource := "storagebasedremediations"
	if _, ok := obj.(*medik8sv1alpha1.StorageBasedRemediationConfig); ok {
		resource = "storagebasedremediationconfigs"
	}
	configurations := &admissionv1.ValidatingWebhookConfigurationList{}
	Expect(k8sClient.List(ctx, configurations)).To(Succeed())
	var result []boundaryAdmissionRef
	for _, configuration := range configurations.Items {
		for _, webhook := range configuration.Webhooks {
			matches := false
			for _, rule := range webhook.Rules {
				group := false
				version := false
				target := false
				create := false
				for _, value := range rule.APIGroups {
					group = group || value == medik8sv1alpha1.GroupVersion.Group
				}
				for _, value := range rule.APIVersions {
					version = version || value == "*" || value == medik8sv1alpha1.GroupVersion.Version
				}
				for _, value := range rule.Resources {
					target = target || value == "*" || value == resource
				}
				for _, value := range rule.Operations {
					create = create || value == admissionv1.OperationAll || value == admissionv1.Create
				}
				matches = matches || group && version && target && create
			}
			if !matches || !boundarySelectorMatches(webhook.NamespaceSelector, namespace.Labels) ||
				!boundarySelectorMatches(webhook.ObjectSelector, obj.GetLabels()) {
				continue
			}
			Expect(webhook.MatchConditions).To(BeEmpty(), "the boundary test cannot evaluate admission CEL conditions")
			expectedPolicy := admissionv1.Ignore
			if resource == "storagebasedremediationconfigs" {
				expectedPolicy = admissionv1.Fail
			}
			Expect(webhook.FailurePolicy).To(Equal(&expectedPolicy))
			service := webhook.ClientConfig.Service
			Expect(service).NotTo(BeNil(), "the boundary test requires a served webhook Service")
			Expect(service.Path).NotTo(BeNil())
			Expect(*service.Path).To(Equal("/validate-storage-based-remediation-medik8s-io-v1alpha1-" + resource[:len(resource)-1]))
			serviceObject := &corev1.Service{}
			Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: service.Namespace, Name: service.Name},
				serviceObject)).To(Succeed())
			servicePort := int32(443)
			if service.Port != nil {
				servicePort = *service.Port
			}
			Expect(serviceObject.Spec.Ports).To(ContainElement(HaveField("Port", Equal(servicePort))))
			Eventually(func() bool {
				slices := &discoveryv1.EndpointSliceList{}
				if err := k8sClient.List(ctx, slices, client.InNamespace(service.Namespace),
					client.MatchingLabels{discoveryv1.LabelServiceName: service.Name}); err != nil {
					return false
				}
				for _, slice := range slices.Items {
					for _, endpoint := range slice.Endpoints {
						if endpoint.Conditions.Ready != nil && *endpoint.Conditions.Ready && len(endpoint.Addresses) > 0 {
							return true
						}
					}
				}
				return false
			}, time.Minute, time.Second).Should(BeTrue(), "the matching webhook Service must have ready endpoints")
			result = append(result, boundaryAdmissionRef{configuration.Name, webhook.Name, webhook.NamespaceSelector.DeepCopy()})
		}
	}
	AddReportEntry("Admission mode for "+resource, fmt.Sprintf("%d served entries select namespace %s", len(result), namespace.Name))
	return result
}

func boundarySelectorMatches(selector *metav1.LabelSelector, values map[string]string) bool {
	if selector == nil {
		return true
	}
	match, err := metav1.LabelSelectorAsSelector(selector)
	Expect(err).NotTo(HaveOccurred())
	return match.Matches(labels.Set(values))
}

func excludeBoundaryAdmission(namespace string, refs []boundaryAdmissionRef) {
	GinkgoHelper()
	for _, ref := range refs {
		DeferCleanup(setBoundaryAdmissionSelector, ref, ref.selector)
		selector := ref.selector.DeepCopy()
		if selector == nil {
			selector = &metav1.LabelSelector{}
		}
		selector.MatchExpressions = append(selector.MatchExpressions, metav1.LabelSelectorRequirement{
			Key: corev1.LabelMetadataName, Operator: metav1.LabelSelectorOpNotIn, Values: []string{namespace},
		})
		setBoundaryAdmissionSelector(ref, selector)
	}
}

func setBoundaryAdmissionSelector(ref boundaryAdmissionRef, selector *metav1.LabelSelector) {
	GinkgoHelper()
	Eventually(func() error {
		configuration := &admissionv1.ValidatingWebhookConfiguration{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: ref.configuration}, configuration); err != nil {
			return err
		}
		base := configuration.DeepCopy()
		found := false
		for index := range configuration.Webhooks {
			if configuration.Webhooks[index].Name == ref.name {
				configuration.Webhooks[index].NamespaceSelector = selector
				found = true
			}
		}
		if !found {
			return fmt.Errorf("webhook %s disappeared from %s", ref.name, ref.configuration)
		}
		return k8sClient.Patch(ctx, configuration, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
	}, time.Minute, time.Second).Should(Succeed())
}

func waitBoundaryEvent(obj client.Object) {
	GinkgoHelper()
	Eventually(func() bool {
		events := &corev1.EventList{}
		Expect(k8sClient.List(ctx, events, client.InNamespace(obj.GetNamespace()))).To(Succeed())
		for _, event := range events.Items {
			if event.InvolvedObject.UID == obj.GetUID() && event.Type == corev1.EventTypeWarning &&
				event.Reason == boundary.EventReasonUntrustedNamespace {
				return true
			}
		}
		return false
	}, time.Minute, time.Second).Should(BeTrue(), "the production watch must deliver the Gate warning")
}

func assertBoundaryForeignConfig(g Gomega, config *medik8sv1alpha1.StorageBasedRemediationConfig) {
	for _, artifact := range []client.Object{
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent", Namespace: config.Namespace}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + config.Namespace + "-" + config.Name}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "sbr-operator-sbr-agent-privileged-scc-" + config.Namespace}},
		&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: config.Spec.GetSharedStoragePVCName(config.Name), Namespace: config.Namespace}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + config.Name, Namespace: config.Namespace}},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + config.Name, Namespace: config.Namespace}},
	} {
		g.Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(artifact), artifact))).To(BeTrue())
	}
	jobs := &batchv1.JobList{}
	g.Expect(k8sClient.List(ctx, jobs, client.InNamespace(config.Namespace))).To(Succeed())
	g.Expect(jobs.Items).To(BeEmpty())
	current := &medik8sv1alpha1.StorageBasedRemediationConfig{}
	g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(config), current)).To(Succeed())
	g.Expect(current.Finalizers).To(BeEmpty())
	g.Expect(current.Status.Conditions).To(BeEmpty())
}

func assertBoundaryForeignNode(g Gomega, request *medik8sv1alpha1.StorageBasedRemediation, node *corev1.Node) {
	current := &medik8sv1alpha1.StorageBasedRemediation{}
	g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(request), current)).To(Succeed())
	g.Expect(current.Finalizers).To(BeEmpty())
	g.Expect(current.Status.Conditions).To(BeEmpty())
	assertBoundaryNodeUnchanged(g, node)
}

func assertBoundaryNodeUnchanged(g Gomega, before *corev1.Node) {
	current := &corev1.Node{}
	g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(before), current)).To(Succeed())
	g.Expect(current.Spec.Unschedulable).To(Equal(before.Spec.Unschedulable))
	g.Expect(current.Spec.Taints).To(Equal(before.Spec.Taints))
	g.Expect(current.Status.NodeInfo.BootID).To(Equal(before.Status.NodeInfo.BootID))
}

func boundaryFenceSnapshot(config *medik8sv1alpha1.StorageBasedRemediationConfig) func(Gomega) {
	GinkgoHelper()
	pods := &corev1.PodList{}
	Expect(k8sClient.List(ctx, pods, client.InNamespace(config.Namespace),
		client.MatchingLabels{"app": "sbr-agent", "sbrconfig": config.Name})).To(Succeed())
	podName, err := firstReadyAgentPod(pods.Items)
	Expect(err).NotTo(HaveOccurred())
	path := fmt.Sprintf("%s/%s%s", config.Spec.GetSharedStorageMountPath(),
		agent.SharedStorageSBRDeviceFile, agent.SharedStorageFenceDeviceSuffix)
	args := []string{"-n", config.Namespace, "exec", podName, "--", "dd",
		"if=" + path, "bs=512", "count=256", "status=none"}
	if config.Spec.IsBlockMode() {
		args = []string{"-n", config.Namespace, "exec", podName, "--", "dd",
			"if=" + agent.SharedStorageBlockDevicePath, fmt.Sprintf("bs=%d", blockformat.BlockSlotSize),
			fmt.Sprintf("skip=%d", blockformat.BlockFenceRegionOffset/blockformat.BlockSlotSize),
			fmt.Sprintf("count=%d", blockformat.BlockMaxNodes), "iflag=direct", "status=none"}
	}
	read := func() ([]byte, error) {
		return exec.CommandContext(ctx, "kubectl", args...).Output()
	}
	before, err := read()
	Expect(err).NotTo(HaveOccurred())
	Expect(before).NotTo(BeEmpty())
	return func(g Gomega) {
		current, err := read()
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(current).To(Equal(before), "foreign requests must not change fence slots")
	}
}

func checkBoundaryFinalizers(obj client.Object, owned string, restrictedNode *corev1.Node) {
	GinkgoHelper()
	prototype := obj.DeepCopyObject().(client.Object)
	for _, unrelated := range []bool{true, false} {
		if !unrelated {
			obj = prototype.DeepCopyObject().(client.Object)
			obj.SetResourceVersion("")
			obj.SetUID("")
			obj.SetFinalizers([]string{owned})
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		} else {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			obj.SetFinalizers([]string{owned, "boundary-test.medik8s.io/unrelated"})
			Expect(k8sClient.Update(ctx, obj)).To(Succeed())
		}
		Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
		Eventually(func(g Gomega) {
			currentNode := &corev1.Node{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(restrictedNode), currentNode)).To(Succeed())
			g.Expect(currentNode.Spec.Unschedulable).To(BeTrue())
			for _, taint := range restrictedNode.Spec.Taints {
				g.Expect(currentNode.Spec.Taints).To(ContainElement(taint))
			}
			err := k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)
			if !unrelated {
				g.Expect(apierrors.IsNotFound(err)).To(BeTrue())
				return
			}
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(obj.GetFinalizers()).To(ConsistOf("boundary-test.medik8s.io/unrelated"))
		}, time.Minute, time.Second).Should(Succeed())
		if unrelated {
			obj.SetFinalizers(nil)
			Expect(k8sClient.Update(ctx, obj)).To(Succeed())
			Eventually(func() bool {
				return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj))
			}, time.Minute, time.Second).Should(BeTrue())
		}
	}
}

func cleanupBoundaryForeignObject(obj client.Object) {
	GinkgoHelper()
	current := obj.DeepCopyObject().(client.Object)
	err := k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), current)
	if apierrors.IsNotFound(err) {
		return
	}
	Expect(err).NotTo(HaveOccurred())
	Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, current))).To(Succeed())
	Eventually(func() error {
		err := k8sClient.Get(ctx, client.ObjectKeyFromObject(current), current)
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		current.SetFinalizers(nil)
		return k8sClient.Update(ctx, current)
	}, time.Minute, time.Second).Should(Succeed())
}

func releaseBoundaryRequest(namespace, name string) {
	GinkgoHelper()
	request := boundaryForeignRequest(namespace, name)
	Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, request))).To(Succeed())
	Eventually(func() bool {
		return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(request), request))
	}, 3*time.Minute, 5*time.Second).Should(BeTrue())
}

func cleanupBoundaryPlacedConfig(config *medik8sv1alpha1.StorageBasedRemediationConfig) {
	GinkgoHelper()
	Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, config))).To(Succeed())
	Eventually(func() bool {
		return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(config), config))
	}, 5*time.Minute, 5*time.Second).Should(BeTrue())
	Eventually(func() int {
		pods := &corev1.PodList{}
		Expect(k8sClient.List(ctx, pods, client.InNamespace(config.Namespace), client.MatchingLabels{"sbrconfig": config.Name})).To(Succeed())
		return len(pods.Items)
	}, 5*time.Minute, 5*time.Second).Should(BeZero())
	resetReleasedPVs(boundaryNamespaceView(config.Namespace))
}

func checkBoundaryAgentIdentity(envs []corev1.EnvVar, namespace string) {
	GinkgoHelper()
	Expect(envs).To(ContainElement(corev1.EnvVar{Name: "DEPLOYMENT_NAMESPACE", Value: operatorNamespace.Name}))
	Expect(envs).To(ContainElement(corev1.EnvVar{
		Name: "POD_NAMESPACE", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.namespace"}},
	}), "POD_NAMESPACE must identify the actual config namespace %s", namespace)
}

func checkBoundaryStartupReport(config *medik8sv1alpha1.StorageBasedRemediationConfig, request *medik8sv1alpha1.StorageBasedRemediation) {
	GinkgoHelper()
	deployments := &appsv1.DeploymentList{}
	Expect(k8sClient.List(ctx, deployments, client.InNamespace(operatorNamespace.Name),
		client.MatchingLabels{"control-plane": "controller-manager", "app.kubernetes.io/name": "sbr-operator"})).To(Succeed())
	Expect(deployments.Items).To(HaveLen(1))
	deployment := &deployments.Items[0]
	base := deployment.DeepCopy()
	if deployment.Spec.Template.Annotations == nil {
		deployment.Spec.Template.Annotations = map[string]string{}
	}
	deployment.Spec.Template.Annotations["boundary-test.medik8s.io/restarted-at"] = time.Now().UTC().Format(time.RFC3339Nano)
	Expect(k8sClient.Patch(ctx, deployment, client.MergeFrom(base))).To(Succeed())
	Eventually(func() bool {
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(deployment), deployment); err != nil {
			return false
		}
		return deployment.Status.ObservedGeneration >= deployment.Generation &&
			deployment.Status.UpdatedReplicas == *deployment.Spec.Replicas &&
			deployment.Status.ReadyReplicas == *deployment.Spec.Replicas
	}, 3*time.Minute, 5*time.Second).Should(BeTrue())
	selector, err := metav1.LabelSelectorAsSelector(deployment.Spec.Selector)
	Expect(err).NotTo(HaveOccurred())
	Eventually(func() bool {
		pods := &corev1.PodList{}
		Expect(k8sClient.List(ctx, pods, client.InNamespace(deployment.Namespace), client.MatchingLabelsSelector{Selector: selector})).To(Succeed())
		for _, pod := range pods.Items {
			if pod.DeletionTimestamp != nil {
				continue
			}
			logs, err := testClients.Clientset.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, &corev1.PodLogOptions{Container: "manager"}).DoRaw(ctx)
			if err == nil && strings.Contains(string(logs), "outside the trusted namespaces") &&
				strings.Contains(string(logs), config.Namespace+"/"+config.Name) &&
				strings.Contains(string(logs), request.Namespace+"/"+request.Name) {
				return true
			}
		}
		return false
	}, time.Minute, 5*time.Second).Should(BeTrue(), "startup preflight must report both foreign kinds")
}
