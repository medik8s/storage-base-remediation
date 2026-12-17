package controller

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/medik8s/common/pkg/boundary"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

var _ = Describe("Cluster-wide authorization boundary", func() {
	It("enforces both registered controllers and reports both foreign kinds before startup", func() {
		suffix := fmt.Sprintf("%d", time.Now().UnixNano())
		operatorNS := "boundary-operator-" + suffix
		platformNS := "openshift-workload-availability-" + suffix
		foreignNS := "boundary-tenant-" + suffix
		for _, namespace := range []string{operatorNS, platformNS, foreignNS} {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, ns)).To(Succeed()) })
		}
		GinkgoT().Setenv("RELATED_IMAGE_AGENT", testAgentImage)
		sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "boundary-sc-" + suffix},
			Provisioner: "openshift-storage.cephfs.csi.ceph.com"}
		Expect(k8sClient.Create(ctx, sc)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, sc)).To(Succeed()) })
		configFixture := defaultStorageBasedRemediationConfig("boundary-config", operatorNS)
		configFixture.Spec.SharedStorageClass = sc.Name
		trust, err := boundary.NewTrust(operatorNS)
		Expect(err).NotTo(HaveOccurred())
		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
		})
		Expect(err).NotTo(HaveOccurred())
		configGate, err := boundary.NewGate(trust, boundary.WithClient(mgr.GetClient()),
			boundary.WithRecorder(mgr.GetEventRecorderFor("boundary-config")),
			boundary.WithKind("StorageBasedRemediationConfig"),
			boundary.WithOwnedFinalizers(StorageBasedRemediationConfigFinalizerName))
		Expect(err).NotTo(HaveOccurred())
		configReconciler := &StorageBasedRemediationConfigReconciler{
			Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Gate: configGate,
			Recorder: mgr.GetEventRecorderFor("boundary-config"),
		}
		Expect(configReconciler.SetupWithManager(mgr)).To(Succeed())
		remediationReconciler := registerBoundaryRemediationController(mgr, trust, operatorNS, suffix)

		var trustedConfigs []*medik8sv1alpha1.StorageBasedRemediationConfig
		for _, namespace := range []string{operatorNS, platformNS} {
			config := configFixture.DeepCopy()
			config.Namespace = namespace
			Expect(k8sClient.Create(ctx, config)).To(Succeed())
			config.Status.StorageValidation = &medik8sv1alpha1.StorageValidationStatus{ConcurrentWriteable: new(true)}
			Expect(k8sClient.Status().Update(ctx, config)).To(Succeed())
			trustedConfigs = append(trustedConfigs, config)
		}
		foreignConfig := configFixture.DeepCopy()
		foreignConfig.Namespace = foreignNS
		foreignRequest, foreignNode := createBoundaryRemediation(foreignNS, "boundary-target-"+suffix)
		_, err = remediationReconciler.nodeManager.GetNodeIDForNode(foreignNode.Name)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Create(ctx, foreignConfig)).To(Succeed())
		configVersion, requestVersion := foreignConfig.ResourceVersion, foreignRequest.ResourceVersion
		report, err := boundary.Preflight(ctx, mgr.GetAPIReader(), trust,
			&medik8sv1alpha1.StorageBasedRemediationConfigList{}, &medik8sv1alpha1.StorageBasedRemediationList{})
		Expect(err).NotTo(HaveOccurred())
		Expect(report.Ignored).To(ContainElements(
			boundary.IgnoredObject{Kind: "StorageBasedRemediationConfig", Namespace: foreignNS, Name: foreignConfig.Name},
			boundary.IgnoredObject{Kind: "StorageBasedRemediation", Namespace: foreignNS, Name: foreignRequest.Name},
		))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(foreignConfig), foreignConfig)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(foreignRequest), foreignRequest)).To(Succeed())
		Expect(foreignConfig.ResourceVersion).To(Equal(configVersion))
		Expect(foreignRequest.ResourceVersion).To(Equal(requestVersion))

		runCtx, stop := context.WithCancel(ctx)
		managerDone := make(chan error, 1)
		go func() { managerDone <- mgr.Start(runCtx) }()
		var stopOnce sync.Once
		stopManager := func() {
			stopOnce.Do(func() {
				stop()
				Eventually(managerDone, 10*time.Second).Should(Receive(Succeed()))
			})
		}
		DeferCleanup(stopManager)
		Expect(mgr.GetCache().WaitForCacheSync(runCtx)).To(BeTrue())
		for _, config := range trustedConfigs {
			DeferCleanup(func() {
				stopManager()
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(config), config)).To(Succeed())
				config.Finalizers = nil
				Expect(k8sClient.Update(ctx, config)).To(Succeed())
				Expect(k8sClient.Delete(ctx, config)).To(Succeed())
			})
			job := &batchv1.Job{}
			Eventually(func() error {
				return k8sClient.Get(ctx, client.ObjectKey{Name: config.Name + "-sbr-device-init", Namespace: config.Namespace}, job)
			}, 15*time.Second, 100*time.Millisecond).Should(Succeed())
			job.Status.Succeeded = 1
			Expect(k8sClient.Status().Update(ctx, job)).To(Succeed())
			ds := &appsv1.DaemonSet{}
			Eventually(func() error {
				return k8sClient.Get(ctx, client.ObjectKey{Name: "sbr-agent-" + config.Name, Namespace: config.Namespace}, ds)
			}, 15*time.Second, 100*time.Millisecond).Should(Succeed())
			Expect(ds.Namespace).To(Equal(config.Namespace))
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(config), config)).To(Succeed())
			Expect(config.Spec).To(Equal(foreignConfig.Spec))
			Expect(config.Status.StorageValidation.ConcurrentWriteable).To(Equal(new(true)))
			Expect(ds.Spec.Template.Spec.Containers[0].Env).To(ContainElement(corev1.EnvVar{
				Name: "DEPLOYMENT_NAMESPACE", Value: operatorNS,
			}))
		}
		expectBoundaryWarning(foreignConfig)
		expectBoundaryWarning(foreignRequest)
		Consistently(func(g Gomega) {
			assertForeignConfigInactive(g, foreignConfig)
			assertForeignRemediationInactive(g, remediationReconciler, foreignRequest, foreignNode)
		}, time.Second, 100*time.Millisecond).Should(Succeed())
		checkBoundaryFinalizerRelease(foreignNS, suffix, remediationReconciler, configFixture)
		checkBoundaryRestrictedNodeFinalizerRelease(foreignNS, suffix, remediationReconciler)
		assertForeignConfigInactive(NewWithT(GinkgoT()), foreignConfig)
		assertForeignRemediationInactive(NewWithT(GinkgoT()), remediationReconciler, foreignRequest, foreignNode)
		proveTrustedRemediationEffects(remediationReconciler, operatorNS, platformNS, foreignRequest, foreignNode)
	})
})

func expectBoundaryWarning(obj client.Object) {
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
	}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())
}

func assertForeignConfigInactive(g Gomega, obj *medik8sv1alpha1.StorageBasedRemediationConfig) {
	for _, artifact := range []client.Object{
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent", Namespace: obj.Namespace}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + obj.Namespace + "-" + obj.Name}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "sbr-operator-sbr-agent-privileged-scc-" + obj.Namespace}},
		&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: obj.Name + "-shared-storage", Namespace: obj.Namespace}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + obj.Name, Namespace: obj.Namespace}},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + obj.Name, Namespace: obj.Namespace}},
	} {
		g.Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(artifact), artifact))).To(BeTrue())
	}
	jobs := &batchv1.JobList{}
	g.Expect(k8sClient.List(ctx, jobs, client.InNamespace(obj.Namespace))).To(Succeed())
	g.Expect(jobs.Items).To(BeEmpty())
	current := &medik8sv1alpha1.StorageBasedRemediationConfig{}
	g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), current)).To(Succeed())
	g.Expect(current.Finalizers).To(BeEmpty())
	g.Expect(current.Status.Conditions).To(BeEmpty())
}
