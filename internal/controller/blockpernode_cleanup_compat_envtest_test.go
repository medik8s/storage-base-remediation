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

package controller

import (
	"os"
	"path/filepath"
	"time"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
	"github.com/medik8s/storage-based-remediation/v5/internal/sbdprotocol"
)

// Compatibility of the feature with everything around it: cases A32 and A33
// at the approved API boundary.
var _ = Describe("BlockPerNode bounded cleanup: shared modes and manifests", func() {
	Describe("the agent manifest of a BlockPerNode configuration", func() {
		It("carries the permanent OutOfService toleration in the submitted DaemonSet", func() {
			// The configuration controller requires the single BlockPerNode
			// configuration of the cluster, so this spec runs against its
			// own API server: the shared suite environment holds the
			// configurations of many other specs.
			environment := &envtest.Environment{
				CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
				ErrorIfCRDPathMissing: true,
			}
			// Use the suite's binary lookup so IDE and bare go test runs work
			// without KUBEBUILDER_ASSETS.
			if getFirstFoundEnvTestBinaryDir() != "" {
				environment.BinaryAssetsDirectory = getFirstFoundEnvTestBinaryDir()
			}
			restConfig, err := environment.Start()
			Expect(err).NotTo(HaveOccurred())
			defer func() {
				Expect(environment.Stop()).To(Succeed())
			}()
			isolatedScheme := k8sruntime.NewScheme()
			for _, add := range []func(*k8sruntime.Scheme) error{
				medik8sv1alpha1.AddToScheme, corev1.AddToScheme, appsv1.AddToScheme,
				batchv1.AddToScheme, storagev1.AddToScheme, rbacv1.AddToScheme,
			} {
				Expect(add(isolatedScheme)).To(Succeed())
			}
			isolated, err := client.New(restConfig, client.Options{Scheme: isolatedScheme})
			Expect(err).NotTo(HaveOccurred())

			namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: envClaimName("ns")}}
			Expect(isolated.Create(ctx, namespace)).To(Succeed())
			mode := medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode
			class := &storagev1.StorageClass{
				ObjectMeta:  metav1.ObjectMeta{Name: envClaimName("sc")},
				Provisioner: "driver.example.test",
			}
			Expect(isolated.Create(ctx, class)).To(Succeed())
			config := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: envClaimName("cfg"), Namespace: namespace.Name},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageVolumeMode: &mode,
					SharedStorageClass:      class.Name,
				},
			}
			Expect(isolated.Create(ctx, config)).To(Succeed())

			// The DaemonSet submission reads the agent image from the
			// related-image environment, exactly as a real deployment does.
			restoreEnv := EnvVarSet(medik8sv1alpha1.RelatedImageAgent, "example.test/sbr-agent:test")
			defer restoreEnv()

			configReconciler := &StorageBasedRemediationConfigReconciler{
				Gate:        testBoundaryGate(GinkgoT(), config.Namespace, isolated, StorageBasedRemediationConfigFinalizerName),
				Client:      isolated,
				APIReader:   isolated,
				Scheme:      isolatedScheme,
				Recorder:    record.NewFakeRecorder(100),
				isOpenShift: ptrToFalse(),
			}
			request := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(config)}

			// Drive the configuration reconciliation until the API holds
			// the submitted agent manifest.
			var daemon *appsv1.DaemonSet
			Eventually(func() error {
				if _, err := configReconciler.Reconcile(ctx, request); err != nil {
					GinkgoWriter.Printf("A32 reconcile error: %v\n", err)
					return err
				}
				daemon = &appsv1.DaemonSet{}
				return isolated.Get(ctx, typesNamespacedName(namespace.Name, "sbr-agent-"+config.Name), daemon)
			}, 60*time.Second, 500*time.Millisecond).Should(Succeed())

			// The submitted payload keeps the permanent tolerance for
			// agents working under their own policy: no tolerationSeconds.
			live := &medik8sv1alpha1.StorageBasedRemediationConfig{}
			Expect(isolated.Get(ctx, request.NamespacedName, live)).To(Succeed())
			Expect(daemon.Labels[blockpernode.ConfigurationUIDLabel]).To(Equal(string(live.UID)))
			toleration := findToleration(daemon, corev1.TaintNodeOutOfService)
			Expect(toleration).NotTo(BeNil())
			Expect(toleration.Operator).To(Equal(corev1.TolerationOpExists))
			Expect(toleration.Effect).To(Equal(corev1.TaintEffectNoExecute))
			Expect(toleration.TolerationSeconds).To(BeNil(),
				"the agent must tolerate its own policy permanently")
		})
	})

	Describe("the shared storage modes", func() {
		sharedDrive := func(blockMode bool) *SBRRemediationReconciler {
			device := mocks.NewMockBlockDevice("/tmp/test-cleanup-shared", 1024*1024)
			r := &SBRRemediationReconciler{
				Client:   k8sClient,
				Scheme:   k8sClient.Scheme(),
				Recorder: record.NewFakeRecorder(64),
			}
			r.SetSBRDevices(device, device)
			if blockMode {
				r.SetBlockMode(true, testBlockSlotSize,
					make([]byte, testBlockSlotSize), make([]byte, testBlockSlotSize))
			}
			manager, err := sbdprotocol.NewNodeManager(device, sbdprotocol.NodeManagerConfig{
				ClusterName:        "test-cluster",
				SyncInterval:       30 * time.Second,
				StaleNodeTimeout:   10 * time.Minute,
				Logger:             logr.Discard(),
				FileLockingEnabled: true,
			})
			Expect(err).NotTo(HaveOccurred())
			for index := 1; index <= 5; index++ {
				_, err := manager.GetNodeIDForNode(nodeName(index))
				Expect(err).NotTo(HaveOccurred())
			}
			r.SetNodeManager(manager)
			r.SetOwnNodeInfo(2, "worker-2")
			return r
		}

		acceptsSharedSuccess := func(blockMode bool) {
			// The shared target Node name is fixed by the SBD node manager;
			// the first variant of this spec may leave it after a requeue.
			target := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-1"}}
			Expect(client.IgnoreAlreadyExists(k8sClient.Create(ctx, target))).To(Succeed())
			namespace := envClaimNamespace()
			request := &medik8sv1alpha1.StorageBasedRemediation{
				ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Namespace: namespace},
			}
			Expect(k8sClient.Create(ctx, request)).To(Succeed())
			live := envClaimLiveRequest(request)
			live.Finalizers = append(live.Finalizers, SBRRemediationFinalizer, "test.medik8s.io/hold")
			Expect(k8sClient.Update(ctx, live)).To(Succeed())
			live = envClaimLiveRequest(request)
			live.Status.Conditions = append(live.Status.Conditions, metav1.Condition{
				Type:               string(medik8sv1alpha1.SBRRemediationConditionFencingInProgress),
				Status:             metav1.ConditionTrue,
				Reason:             ReasonInProgress,
				Message:            "Fencing node worker-1",
				LastTransitionTime: metav1.Time{Time: time.Now()},
				ObservedGeneration: live.Generation,
			})
			Expect(k8sClient.Status().Update(ctx, live)).To(Succeed())

			r := sharedDrive(blockMode)
			result, err := r.Reconcile(ctx, reconcile.Request{
				NamespacedName: client.ObjectKeyFromObject(request),
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(result.RequeueAfter).To(BeZero(),
				"the shared mode completes within the reconcile that proves the fence")

			stored := envClaimLiveRequest(request)
			methods := map[medik8sv1alpha1.SBRRemediationConditionType]metav1.ConditionStatus{
				medik8sv1alpha1.SBRRemediationConditionFencingSucceeded:  metav1.ConditionTrue,
				medik8sv1alpha1.SBRRemediationConditionSucceeded:         metav1.ConditionTrue,
				medik8sv1alpha1.SBRRemediationConditionReady:             metav1.ConditionTrue,
				medik8sv1alpha1.SBRRemediationConditionProcessing:        metav1.ConditionFalse,
				medik8sv1alpha1.SBRRemediationConditionFencingInProgress: metav1.ConditionFalse,
			}
			for conditionType, status := range methods {
				condition := stored.GetCondition(conditionType)
				Expect(condition).NotTo(BeNil(), "shared mode %s keeps its conditions", conditionType)
				Expect(condition.Status).To(Equal(status))
				Expect(condition.Reason).To(Equal(ReasonCompleted),
					"the shared mode keeps its own success reason")
			}
			Expect(stored.Status.OOSConfirmedAt).To(BeNil(),
				"oosConfirmedAt belongs to the BlockPerNode policy only")
			Expect(stored.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded).Message).
				NotTo(ContainSubstring(ReasonWorkloadCleanupObserved))
			Expect(stored.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded).Reason).
				NotTo(Equal(ReasonOutOfServiceWaitCompleted))
		}

		It("completes a Filesystem remediation with the unchanged shared reasons", func() {
			acceptsSharedSuccess(false)
		})

		It("completes a shared Block remediation with the unchanged shared reasons", func() {
			acceptsSharedSuccess(true)
		})
	})

	Describe("the terminal reports of the bounded cleanup", func() {
		// A59 checks the existing policy end to end through the API: both
		// terminal reasons appear with their published messages, and neither
		// message claims shutdown, detach, or replacement readiness.
		It("A59: publishes both terminal reasons with their unchanged messages", func() {
			By("the deadline result of a window that ended")
			pending := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond, confirmedAgo: 4 * time.Minute,
			})
			cleanupPod(pending, "remaining-workload")
			_, err := cleanupPass(cleanupPeer(pending), pending)
			Expect(err).NotTo(HaveOccurred())
			cleanupRequireResult(pending, ReasonOutOfServiceWaitCompleted)

			waitCompleted := envClaimLiveRequest(pending.request).
				GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)
			Expect(waitCompleted.Message).To(Equal(cleanupMessageWaitCompleted),
				"the wait-completed message stays the published one")
			Expect(waitCompleted.Message).To(ContainSubstring("does not prove shutdown"),
				"no report claims a stronger guarantee")

			By("the early result of a complete empty scan")
			observed := cleanupSetup(cleanupOptions{
				acceptedAgo: time.Hour, oosDelay: time.Millisecond, confirmedAgo: time.Second,
			})
			Eventually(func() bool {
				_, err := cleanupPass(cleanupPeer(observed), observed)
				if err != nil {
					return false
				}
				condition := envClaimLiveRequest(observed.request).
					GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)
				return condition != nil
			}, 20*time.Second, 200*time.Millisecond).Should(BeTrue())
			cleanupRequireResult(observed, ReasonWorkloadCleanupObserved)
			observedCondition := envClaimLiveRequest(observed.request).
				GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)
			Expect(observedCondition.Message).To(Equal(cleanupMessageObserved),
				"the observed-empty message stays the published one")
			Expect(observedCondition.Message).To(ContainSubstring("does not prove shutdown"),
				"no report claims a stronger guarantee")
		})
	})
})

func typesNamespacedName(namespace, name string) client.ObjectKey {
	return client.ObjectKey{Namespace: namespace, Name: name}
}

func ptrToFalse() *bool {
	return &[]bool{false}[0]
}

// EnvVarSet sets an environment variable for the current test process.
func EnvVarSet(name, value string) func() {
	previous, existed := os.LookupEnv(name)
	Expect(os.Setenv(name, value)).To(Succeed())
	return func() {
		if existed {
			Expect(os.Setenv(name, previous)).To(Succeed())
		} else {
			Expect(os.Unsetenv(name)).To(Succeed())
		}
	}
}
