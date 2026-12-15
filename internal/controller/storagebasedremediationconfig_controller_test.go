/*
Copyright 2025.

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
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	agent "github.com/medik8s/storage-based-remediation/v5/internal/agent"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
)

const (
	defaultReconcileCount     = 5
	defaultRequeueAfter       = 500000000
	validSharedStorageClass   = "test-ceph-sc"
	invalidSharedStorageClass = "invalid-storage-class"
	testOperatorImage         = "test-sbr-operator:latest"
	testAgentImage            = "test-sbr-agent:latest"
)

func checkForDefaultReconcile(counter int, result reconcile.Result, err error) {
	Expect(err).NotTo(HaveOccurred())
	Expect(result).To(Equal(reconcile.Result{}))
	Expect(counter).To(BeNumerically("==", 7))
}

// hasEvent reports whether events contains at least one event with the given reason and type.
func hasEvent(events []mocks.Event, reason, eventType string) bool {
	for _, event := range events {
		if event.Reason == reason && event.EventType == eventType {
			return true
		}
	}
	return false
}

func defaultStorageBasedRemediationConfig(resourceName, namespace string) *medik8sv1alpha1.StorageBasedRemediationConfig {
	return &medik8sv1alpha1.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{
			Name:      resourceName,
			Namespace: namespace,
		},
		Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
			WatchdogPath:       "/dev/watchdog",
			SharedStorageClass: validSharedStorageClass,
		},
	}
}
func runReconcile(
	ctx context.Context, controllerReconciler *StorageBasedRemediationConfigReconciler, typeNamespacedName types.NamespacedName) (
	int, reconcile.Result, error) {
	var result reconcile.Result
	var err error
	counter := 0
	stop := false
	for !stop && counter < 20 {
		counter++
		result, err = controllerReconciler.Reconcile(ctx, reconcile.Request{
			NamespacedName: typeNamespacedName,
		})
		if err != nil {
			stop = true
		} else if result.RequeueAfter == 0 && !result.Requeue {
			stop = true
		}
	}
	By(fmt.Sprintf("Examining the results: counter: %d, result: %+v, err: %v", counter, result, err))
	return counter, result, err
}

func reconcileWithJob(
	ctx context.Context,
	controllerReconciler *StorageBasedRemediationConfigReconciler,
	typeNamespacedName types.NamespacedName,
) (int, reconcile.Result, error) {
	var result reconcile.Result
	var err error

	counter, result, err := runReconcile(ctx, controllerReconciler, typeNamespacedName)
	if err != nil && strings.Contains(err.Error(), "DaemonSet creation will be delayed until job completes") {
		By("looking for the init job")
		jobs := &batchv1.JobList{}
		Expect(k8sClient.List(ctx, jobs, client.InNamespace(typeNamespacedName.Namespace))).To(Succeed())
		Expect(jobs.Items).To(HaveLen(1))
		job := &jobs.Items[0]
		Expect(jobs.Items).To(HaveLen(1))

		By(fmt.Sprintf("updating job %s to be completed", job.Name))
		job.Status.Succeeded = 1
		Expect(k8sClient.Status().Update(ctx, job)).To(Succeed())

		By("looking for the init job")
		jobs = &batchv1.JobList{}
		Expect(k8sClient.List(ctx, jobs, client.InNamespace(typeNamespacedName.Namespace))).To(Succeed())
		Expect(jobs.Items).To(HaveLen(1))
		job = &jobs.Items[0]
		Expect(jobs.Items).To(HaveLen(1))
		Expect(job.Status.Succeeded).To(BeNumerically("==", 1))

		By("Reconciling the StorageBasedRemediationConfig again")
		partial := 0
		partial, result, err = runReconcile(ctx, controllerReconciler, typeNamespacedName)
		counter = counter + partial
	}
	return counter, result, err
}

var _ = Describe("StorageBasedRemediationConfig Controller", func() {
	Context("When reconciling a resource", func() {
		const (
			resourceName = "test-sbrconfig"
			timeout      = time.Second * 10
			interval     = time.Millisecond * 250
		)

		var namespace string

		ctx := context.Background()

		// typeNamespacedName will be set dynamically in tests since namespace is set in BeforeEach
		var typeNamespacedName types.NamespacedName

		var controllerReconciler *StorageBasedRemediationConfigReconciler

		BeforeEach(func() {
			// Generate unique namespace for each test to avoid conflicts
			namespace = fmt.Sprintf("test-sbr-system-%d", time.Now().UnixNano())

			// Set the typeNamespacedName now that we have the namespace
			typeNamespacedName = types.NamespacedName{
				Name:      resourceName,
				Namespace: namespace,
			}

			By("creating the test namespace")
			testNamespace := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: namespace,
				},
			}
			Expect(k8sClient.Create(ctx, testNamespace)).To(Succeed())

			By("initializing controller reconciler")
			controllerReconciler = &StorageBasedRemediationConfigReconciler{
				Gate:   testBoundaryGate(GinkgoT(), "sbr-operator-system", k8sClient, StorageBasedRemediationConfigFinalizerName),
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			// Populate k8s with a fake Ceph shared storage class
			reclaimPolicy := corev1.PersistentVolumeReclaimRetain
			storageClass := &storagev1.StorageClass{
				ObjectMeta: metav1.ObjectMeta{
					Name: validSharedStorageClass,
				},
				Provisioner:   "openshift-storage.cephfs.csi.ceph.com",
				ReclaimPolicy: &reclaimPolicy,
				Parameters: map[string]string{
					"clusterID": "openshift-storage",
					"csi.storage.k8s.io/controller-expand-secret-name":      "rook-csi-cephfs-provisioner",
					"csi.storage.k8s.io/controller-expand-secret-namespace": "openshift-storage",
					"csi.storage.k8s.io/node-stage-secret-name":             "rook-csi-cephfs-node",
					"csi.storage.k8s.io/node-stage-secret-namespace":        "openshift-storage",
					"csi.storage.k8s.io/provisioner-secret-name":            "rook-csi-cephfs-provisioner",
					"csi.storage.k8s.io/provisioner-secret-namespace":       "openshift-storage",
					"fsName": "ocs-storagecluster-cephfilesystem",
					"pool":   "ocs-storagecluster-cephfilesystem-data0",
				},
			}
			err := k8sClient.Create(ctx, storageClass)
			if err != nil && !errors.IsAlreadyExists(err) {
				Expect(err).NotTo(HaveOccurred())
			}

			// set environment variable for the operator image
			err = os.Setenv("OPERATOR_IMAGE", testOperatorImage)
			Expect(err).NotTo(HaveOccurred())
			err = os.Setenv("POD_NAMESPACE", namespace)
			Expect(err).NotTo(HaveOccurred())

			err = os.Setenv("RELATED_IMAGE_AGENT", testAgentImage)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() {
				_ = os.Unsetenv("RELATED_IMAGE_AGENT")
			})
		})

		AfterEach(func() {
			By("cleaning up the specific resource instance StorageBasedRemediationConfig")
			resource := &medik8sv1alpha1.StorageBasedRemediationConfig{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			if err == nil {
				Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
			}

			By("cleaning up the test namespace")
			testNamespace := &corev1.Namespace{}
			err = k8sClient.Get(ctx, types.NamespacedName{Name: namespace}, testNamespace)
			if err == nil {
				Expect(k8sClient.Delete(ctx, testNamespace)).To(Succeed())
			}
		})

		It("should successfully reconcile an existing resource", func() {
			By("creating the custom resource for the Kind StorageBasedRemediationConfig")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("reconciling the created resource")
			counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			checkForDefaultReconcile(counter, result, err)

			By("verifying the resource still exists")
			sbrconfig := &medik8sv1alpha1.StorageBasedRemediationConfig{}
			err = k8sClient.Get(ctx, typeNamespacedName, sbrconfig)
			Expect(err).NotTo(HaveOccurred())
			Expect(sbrconfig.Name).To(Equal(resourceName))
		})

		It("should set ActiveDeadlineSeconds and BackoffLimit on device-init Job", func() {
			By("creating the StorageBasedRemediationConfig resource")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("reconciling until the init Job appears")
			_, _, err := runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("DaemonSet creation will be delayed until job completes"))

			By("fetching the init Job")
			jobs := &batchv1.JobList{}
			Expect(k8sClient.List(ctx, jobs, client.InNamespace(namespace))).To(Succeed())
			Expect(jobs.Items).To(HaveLen(1))
			job := &jobs.Items[0]

			By("verifying ActiveDeadlineSeconds is set")
			Expect(job.Spec.ActiveDeadlineSeconds).NotTo(BeNil())
			Expect(*job.Spec.ActiveDeadlineSeconds).To(Equal(DeviceInitJobDeadline))

			By("verifying BackoffLimit is set")
			Expect(job.Spec.BackoffLimit).NotTo(BeNil())
			Expect(*job.Spec.BackoffLimit).To(Equal(DeviceInitJobBackoffLimit))
		})

		It("should emit a warning event and recreate the init Job on failure", func() {
			By("setting up mock event recorder")
			mockRecorder := mocks.NewMockEventRecorder()
			controllerReconciler.Recorder = mockRecorder

			By("creating the StorageBasedRemediationConfig resource")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("reconciling until the init Job appears")
			_, _, err := runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("DaemonSet creation will be delayed until job completes"))

			By("fetching the init Job")
			jobs := &batchv1.JobList{}
			Expect(k8sClient.List(ctx, jobs, client.InNamespace(namespace))).To(Succeed())
			Expect(jobs.Items).To(HaveLen(1))
			job := &jobs.Items[0]

			By("simulating Job failure")
			now := metav1.Now()
			job.Status.StartTime = &now
			job.Status.Failed = 1
			job.Status.Conditions = []batchv1.JobCondition{
				{
					Type:               batchv1.JobFailureTarget,
					Status:             corev1.ConditionTrue,
					Reason:             "DeadlineExceeded",
					Message:            "Job was active longer than specified deadline",
					LastTransitionTime: now,
				},
				{
					Type:               batchv1.JobFailed,
					Status:             corev1.ConditionTrue,
					Reason:             "DeadlineExceeded",
					Message:            "Job was active longer than specified deadline",
					LastTransitionTime: now,
				},
			}
			Expect(k8sClient.Status().Update(ctx, job)).To(Succeed())

			By("reconciling after Job failure — controller deletes the Job and requeues")
			mockRecorder.Reset()
			_, _, err = runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("is terminating"))

			By("verifying a warning event was emitted for the failure")
			events := mockRecorder.GetEvents()
			failureEventFound := false
			for _, event := range events {
				if event.Reason == ReasonSBRDeviceInitFailed && event.EventType == EventTypeWarning {
					failureEventFound = true
					Expect(event.Message).To(ContainSubstring("failed"))
					break
				}
			}
			Expect(failureEventFound).To(BeTrue(), "expected a Warning event with reason SBRDeviceInitFailed")

			By("verifying the failed Job has a deletion timestamp")
			deletedJob := &batchv1.Job{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(job), deletedJob)).To(Succeed())
			Expect(deletedJob.DeletionTimestamp).NotTo(BeNil(), "expected the failed Job to be marked for deletion")

			By("stripping finalizers so envtest can complete deletion (no Job controller in envtest)")
			jobKey := client.ObjectKeyFromObject(job)
			staleJob := &batchv1.Job{}
			Expect(k8sClient.Get(ctx, jobKey, staleJob)).To(Succeed())
			if len(staleJob.Finalizers) > 0 {
				patch := client.MergeFrom(staleJob.DeepCopy())
				staleJob.Finalizers = nil
				Expect(k8sClient.Patch(ctx, staleJob, patch)).To(Succeed())
			}
			Eventually(func() bool {
				return errors.IsNotFound(k8sClient.Get(ctx, jobKey, &batchv1.Job{}))
			}, timeout, interval).Should(BeTrue(), "expected the deleted Job to be removed")

			By("reconciling again — controller should recreate the init Job")
			_, _, err = runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("DaemonSet creation will be delayed until job completes"))

			By("verifying a new Job was created")
			newJobs := &batchv1.JobList{}
			Expect(k8sClient.List(ctx, newJobs, client.InNamespace(namespace))).To(Succeed())
			Expect(newJobs.Items).To(HaveLen(1))
			newJob := &newJobs.Items[0]
			Expect(newJob.DeletionTimestamp).To(BeNil(), "new Job should not be marked for deletion")
			Expect(*newJob.Spec.ActiveDeadlineSeconds).To(Equal(DeviceInitJobDeadline))
		})

		It("should handle BackoffLimitExceeded failure the same as DeadlineExceeded", func() {
			By("creating the StorageBasedRemediationConfig resource")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("reconciling until the init Job appears")
			_, _, err := runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("DaemonSet creation will be delayed until job completes"))

			By("fetching the init Job")
			jobs := &batchv1.JobList{}
			Expect(k8sClient.List(ctx, jobs, client.InNamespace(namespace))).To(Succeed())
			Expect(jobs.Items).To(HaveLen(1))
			job := &jobs.Items[0]

			By("simulating BackoffLimitExceeded failure")
			mockRecorder := mocks.NewMockEventRecorder()
			controllerReconciler.Recorder = mockRecorder

			now := metav1.Now()
			job.Status.StartTime = &now
			job.Status.Failed = 2
			job.Status.Conditions = []batchv1.JobCondition{
				{
					Type:               batchv1.JobFailureTarget,
					Status:             corev1.ConditionTrue,
					Reason:             "BackoffLimitExceeded",
					Message:            "Job has reached the specified backoff limit",
					LastTransitionTime: now,
				},
				{
					Type:               batchv1.JobFailed,
					Status:             corev1.ConditionTrue,
					Reason:             "BackoffLimitExceeded",
					Message:            "Job has reached the specified backoff limit",
					LastTransitionTime: now,
				},
			}
			Expect(k8sClient.Status().Update(ctx, job)).To(Succeed())

			By("reconciling after BackoffLimitExceeded — same behavior as DeadlineExceeded")
			_, _, err = runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("is terminating"))

			By("verifying a warning event was emitted")
			events := mockRecorder.GetEvents()
			failureEventFound := false
			for _, event := range events {
				if event.Reason == ReasonSBRDeviceInitFailed && event.EventType == EventTypeWarning {
					failureEventFound = true
					Expect(event.Message).To(ContainSubstring("BackoffLimitExceeded"))
					break
				}
			}
			Expect(failureEventFound).To(BeTrue(), "expected a Warning event with reason SBRDeviceInitFailed")
		})

		It("should handle reconciling a non-existent resource", func() {
			nonExistentName := types.NamespacedName{
				Name:      "non-existent-sbrconfig",
				Namespace: namespace,
			}

			By("reconciling a non-existent resource")
			_, result, err := runReconcile(ctx, controllerReconciler, nonExistentName)
			Expect(err).NotTo(HaveOccurred())
			Expect(result).To(Equal(reconcile.Result{}))
		})

		It("should configure sbr-device flag correctly for shared storage", func() {
			By("creating an StorageBasedRemediationConfig with shared storage")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)

			By("testing the buildSBRAgentArgs method")
			args := controllerReconciler.buildSBRAgentArgs(resource)

			By("verifying the sbr-device flag is set correctly")
			expectedSBRDevice := fmt.Sprintf("--%s=%s/%s",
				agent.FlagSBRDevice, agent.SharedStorageSBRDeviceDirectory, agent.SharedStorageSBRDeviceFile)
			Expect(args).To(ContainElement(expectedSBRDevice))

			By("verifying file locking is enabled for shared storage")
			expectedFileLocking := fmt.Sprintf("--%s=true", agent.FlagSBRFileLocking)
			Expect(args).To(ContainElement(expectedFileLocking))

			expectedMaxFailures := fmt.Sprintf("--%s=%d", agent.FlagMaxConsecutiveFailures, medik8sv1alpha1.DefaultMaxConsecutiveFailures)
			Expect(args).To(ContainElement(expectedMaxFailures))

			expectedTimeout := fmt.Sprintf("--%s=%d", agent.FlagSBRTimeoutSeconds, medik8sv1alpha1.DefaultSBRTimeoutSeconds)
			Expect(args).To(ContainElement(expectedTimeout))

			expectedUpdateInterval := fmt.Sprintf("--%s=%s", agent.FlagSBRUpdateInterval, resource.Spec.GetSBRUpdateInterval().String())
			Expect(args).To(ContainElement(expectedUpdateInterval))
		})

		It("should successfully reconcile after resource deletion", func() {
			By("creating the custom resource for the Kind StorageBasedRemediationConfig")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("deleting the resource first")
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())

			By("reconciling the deleted resource")
			counter, result, err := runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).NotTo(HaveOccurred())
			Expect(result).To(Equal(reconcile.Result{}))
			Expect(counter).To(BeNumerically("==", 1))
		})
	})

	Context("When testing DaemonSet management", func() {
		const (
			resourceName = "test-daemonset-sbrconfig"
			timeout      = time.Second * 30
			interval     = time.Millisecond * 250
		)

		var namespace string
		ctx := context.Background()

		// typeNamespacedName will be set dynamically in BeforeEach
		var typeNamespacedName types.NamespacedName

		var controllerReconciler *StorageBasedRemediationConfigReconciler

		BeforeEach(func() {
			// Generate unique namespace for each test to avoid conflicts
			namespace = fmt.Sprintf("test-daemonset-system-%d", time.Now().UnixNano())

			// Set the typeNamespacedName now that we have the namespace
			typeNamespacedName = types.NamespacedName{
				Name:      resourceName,
				Namespace: namespace,
			}

			By("creating the test namespace")
			testNamespace := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: namespace,
				},
			}
			Expect(k8sClient.Create(ctx, testNamespace)).To(Succeed())

			By("initializing controller reconciler")
			controllerReconciler = &StorageBasedRemediationConfigReconciler{
				Gate:   testBoundaryGate(GinkgoT(), "sbr-operator-system", k8sClient, StorageBasedRemediationConfigFinalizerName),
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			err := os.Setenv("RELATED_IMAGE_AGENT", testAgentImage)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() {
				_ = os.Unsetenv("RELATED_IMAGE_AGENT")
			})
		})

		AfterEach(func() {
			By("cleaning up the specific resource instance StorageBasedRemediationConfig")
			resource := &medik8sv1alpha1.StorageBasedRemediationConfig{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			if err == nil {
				Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
			}

			By("cleaning up the test namespace")
			testNamespace := &corev1.Namespace{}
			err = k8sClient.Get(ctx, types.NamespacedName{Name: namespace}, testNamespace)
			if err == nil {
				Expect(k8sClient.Delete(ctx, testNamespace)).To(Succeed())
			}
		})

		It("should create a DaemonSet when StorageBasedRemediationConfig is applied", func() {
			By("creating the StorageBasedRemediationConfig resource")
			sbrConfig := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("reconciling the StorageBasedRemediationConfig multiple times for finalizer and resource creation")
			counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			checkForDefaultReconcile(counter, result, err)

			By("verifying the DaemonSet was created")
			expectedDaemonSetName := fmt.Sprintf("sbr-agent-%s", resourceName)
			daemonSet := &appsv1.DaemonSet{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedDaemonSetName,
					Namespace: namespace,
				}, daemonSet)
			}, timeout, interval).Should(Succeed())

			By("verifying the DaemonSet has correct configuration")
			Expect(daemonSet.Name).To(Equal(expectedDaemonSetName))
			Expect(daemonSet.Namespace).To(Equal(namespace))
			Expect(daemonSet.Labels["app"]).To(Equal("sbr-agent"))
			Expect(daemonSet.Labels["sbrconfig"]).To(Equal(resourceName))
			Expect(daemonSet.Labels["managed-by"]).To(Equal("sbr-operator"))

			By("verifying the DaemonSet has the correct owner reference")
			Expect(daemonSet.OwnerReferences).To(HaveLen(1))
			Expect(daemonSet.OwnerReferences[0].Name).To(Equal(resourceName))
			Expect(daemonSet.OwnerReferences[0].Kind).To(Equal("StorageBasedRemediationConfig"))
			Expect(*daemonSet.OwnerReferences[0].Controller).To(BeTrue())

			By("verifying the DaemonSet pod template has correct configuration")
			container := daemonSet.Spec.Template.Spec.Containers[0]
			Expect(container.Name).To(Equal("sbr-agent"))
			Expect(container.Image).To(Equal(testAgentImage))
			Expect(container.Args).To(ContainElement("--watchdog-path=/dev/watchdog"))

			By("verifying the DaemonSet has correct volume mounts")
			// Not an exact count: adding a mount must not require editing
			// this spec (the boot unit's own name-based assertions live in
			// bootunit_mounts_test.go). What matters is that every mount
			// the agent needs is present.
			volumeMountNames := make([]string, len(container.VolumeMounts))
			for i, vm := range container.VolumeMounts {
				volumeMountNames[i] = vm.Name
			}
			// The first four carry the agent's storage and host access. This
			// configuration is Filesystem mode, so the journal and the boot
			// unit are disabled and none of their host surface (host-state,
			// host-systemd, host-usr-local, host-etc-kubernetes) may appear.
			Expect(volumeMountNames).To(ContainElements(
				"dev", "sys", "proc", "shared-storage"))
			Expect(volumeMountNames).NotTo(ContainElements(
				"host-systemd", "host-usr-local", "host-etc-kubernetes", "host-state"))

			By("verifying the DaemonSet has correct volumes")
			volumeNames := make([]string, len(daemonSet.Spec.Template.Spec.Volumes))
			for i, v := range daemonSet.Spec.Template.Spec.Volumes {
				volumeNames[i] = v.Name
			}
			Expect(volumeNames).To(ContainElements(
				"dev", "sys", "proc", "shared-storage"))
			Expect(volumeNames).NotTo(ContainElements(
				"host-systemd", "host-usr-local", "host-etc-kubernetes", "host-state"))

			By("verifying the DaemonSet has correct security context")
			Expect(*container.SecurityContext.Privileged).To(BeTrue())
			Expect(*container.SecurityContext.RunAsUser).To(BeEquivalentTo(0))

			By("verifying the DaemonSet does not use host networking")
			Expect(daemonSet.Spec.Template.Spec.HostNetwork).To(BeFalse())
			Expect(daemonSet.Spec.Template.Spec.DNSPolicy).To(Equal(corev1.DNSClusterFirst))

			By("verifying the DaemonSet declares container ports")
			Expect(container.Ports).To(HaveLen(2))
			Expect(container.Ports[0].Name).To(Equal("runtime-metrics"))
			Expect(container.Ports[0].ContainerPort).To(BeEquivalentTo(8080))
			Expect(container.Ports[1].Name).To(Equal("agent-metrics"))
			Expect(container.Ports[1].ContainerPort).To(BeEquivalentTo(agent.DefaultMetricsPort))
		})

		It("should create a NetworkPolicy for the agent pods when StorageBasedRemediationConfig is applied", func() {
			By("creating the StorageBasedRemediationConfig resource")
			sbrConfig := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("reconciling the StorageBasedRemediationConfig multiple times for finalizer and resource creation")
			counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			checkForDefaultReconcile(counter, result, err)

			By("verifying the NetworkPolicy was created")
			expectedName := fmt.Sprintf("sbr-agent-%s", resourceName)
			networkPolicy := &networkingv1.NetworkPolicy{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedName,
					Namespace: namespace,
				}, networkPolicy)
			}, timeout, interval).Should(Succeed())

			By("verifying the NetworkPolicy has the correct owner reference")
			Expect(networkPolicy.OwnerReferences).To(HaveLen(1))
			Expect(networkPolicy.OwnerReferences[0].Name).To(Equal(resourceName))
			Expect(networkPolicy.OwnerReferences[0].Kind).To(Equal("StorageBasedRemediationConfig"))
			Expect(*networkPolicy.OwnerReferences[0].Controller).To(BeTrue())

			By("verifying the NetworkPolicy selects the agent pods")
			Expect(networkPolicy.Spec.PodSelector.MatchLabels).To(HaveKeyWithValue("app", "sbr-agent"))
			Expect(networkPolicy.Spec.PodSelector.MatchLabels).To(HaveKeyWithValue("sbrconfig", resourceName))

			By("verifying the NetworkPolicy restricts both ingress and egress")
			Expect(networkPolicy.Spec.PolicyTypes).To(ConsistOf(
				networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress))

			By("verifying ingress is limited to the two metrics ports")
			Expect(networkPolicy.Spec.Ingress).To(HaveLen(1))
			ingressPorts := networkPolicy.Spec.Ingress[0].Ports
			Expect(ingressPorts).To(HaveLen(2))
			Expect(ingressPorts[0].Port.IntValue()).To(Equal(RuntimeMetricsPort))
			Expect(*ingressPorts[0].Protocol).To(Equal(corev1.ProtocolTCP))
			Expect(ingressPorts[1].Port.IntValue()).To(Equal(agent.DefaultMetricsPort))
			Expect(*ingressPorts[1].Protocol).To(Equal(corev1.ProtocolTCP))

			By("verifying ingress to the metrics ports is scoped to namespaces labeled metrics: enabled")
			ingressFrom := networkPolicy.Spec.Ingress[0].From
			Expect(ingressFrom).To(HaveLen(1))
			Expect(ingressFrom[0].PodSelector).To(BeNil())
			Expect(ingressFrom[0].IPBlock).To(BeNil())
			Expect(ingressFrom[0].NamespaceSelector).NotTo(BeNil())
			Expect(ingressFrom[0].NamespaceSelector.MatchLabels).To(HaveKeyWithValue(
				MetricsNamespaceSelectorLabelKey, MetricsNamespaceSelectorLabelValue))

			By("verifying egress is intentionally left unrestricted (documents the allow-all decision; " +
				"see buildNetworkPolicy's Egress comment for rationale)")
			Expect(networkPolicy.Spec.Egress).To(HaveLen(1))
			Expect(networkPolicy.Spec.Egress[0].To).To(BeEmpty())
			Expect(networkPolicy.Spec.Egress[0].Ports).To(BeEmpty())
		})

		It("should recreate the NetworkPolicy if it is deleted out-of-band", func() {
			By("creating the StorageBasedRemediationConfig resource")
			sbrConfig := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("reconciling the StorageBasedRemediationConfig multiple times for finalizer and resource creation")
			counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			checkForDefaultReconcile(counter, result, err)

			expectedName := fmt.Sprintf("sbr-agent-%s", resourceName)
			networkPolicy := &networkingv1.NetworkPolicy{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedName,
					Namespace: namespace,
				}, networkPolicy)
			}, timeout, interval).Should(Succeed())

			By("deleting the NetworkPolicy directly")
			Expect(k8sClient.Delete(ctx, networkPolicy)).To(Succeed())
			Eventually(func() bool {
				return errors.IsNotFound(k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedName,
					Namespace: namespace,
				}, &networkingv1.NetworkPolicy{}))
			}, timeout, interval).Should(BeTrue())

			By("reconciling again — the controller should recreate the NetworkPolicy")
			_, _, err = runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).NotTo(HaveOccurred())

			recreated := &networkingv1.NetworkPolicy{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedName,
					Namespace: namespace,
				}, recreated)
			}, timeout, interval).Should(Succeed())
			Expect(recreated.Spec.Ingress).To(HaveLen(1))
		})

		It("should restore a manually-modified NetworkPolicy spec back to the desired state on reconcile", func() {
			By("creating the StorageBasedRemediationConfig resource")
			sbrConfig := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("reconciling the StorageBasedRemediationConfig multiple times for finalizer and resource creation")
			counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			checkForDefaultReconcile(counter, result, err)

			expectedName := fmt.Sprintf("sbr-agent-%s", resourceName)
			networkPolicy := &networkingv1.NetworkPolicy{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedName,
					Namespace: namespace,
				}, networkPolicy)
			}, timeout, interval).Should(Succeed())

			By("manually widening the ingress rule to drop the namespace restriction (simulated drift)")
			networkPolicy.Spec.Ingress[0].From = nil
			Expect(k8sClient.Update(ctx, networkPolicy)).To(Succeed())

			By("reconciling again — CreateOrUpdate should overwrite the drifted spec")
			action, err := controllerReconciler.ensureNetworkPolicy(ctx, sbrConfig, logr.Discard())
			Expect(err).NotTo(HaveOccurred())
			Expect(action).To(Equal(controllerutil.OperationResultUpdated))

			By("verifying the namespace-scoped ingress rule was restored")
			restored := &networkingv1.NetworkPolicy{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name:      expectedName,
				Namespace: namespace,
			}, restored)).To(Succeed())
			Expect(restored.Spec.Ingress[0].From).To(HaveLen(1))
			Expect(restored.Spec.Ingress[0].From[0].NamespaceSelector.MatchLabels).To(HaveKeyWithValue(
				MetricsNamespaceSelectorLabelKey, MetricsNamespaceSelectorLabelValue))
		})

		It("should report OperationResultCreated then OperationResultNone from ensureNetworkPolicy "+
			"(idempotent reconciliation)", func() {
			By("creating the StorageBasedRemediationConfig resource")
			sbrConfig := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("first call creates the NetworkPolicy")
			action, err := controllerReconciler.ensureNetworkPolicy(ctx, sbrConfig, logr.Discard())
			Expect(err).NotTo(HaveOccurred())
			Expect(action).To(Equal(controllerutil.OperationResultCreated))

			By("second call with no changes is a no-op")
			action, err = controllerReconciler.ensureNetworkPolicy(ctx, sbrConfig, logr.Discard())
			Expect(err).NotTo(HaveOccurred())
			Expect(action).To(Equal(controllerutil.OperationResultNone))
		})

		It("should update DaemonSet when StorageBasedRemediationConfig is modified", func() {
			By("creating the StorageBasedRemediationConfig resource")
			sbrConfig := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("reconciling the StorageBasedRemediationConfig multiple times for finalizer and resource creation")
			counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			checkForDefaultReconcile(counter, result, err)

			By("verifying the DaemonSet was created")
			expectedDaemonSetName := fmt.Sprintf("sbr-agent-%s", resourceName)
			daemonSet := &appsv1.DaemonSet{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedDaemonSetName,
					Namespace: namespace,
				}, daemonSet)
			}, timeout, interval).Should(Succeed())

			By("updating the StorageBasedRemediationConfig watchdog path")
			// Fetch the latest version to avoid conflicts
			err = k8sClient.Get(ctx, typeNamespacedName, sbrConfig)
			Expect(err).NotTo(HaveOccurred())
			sbrConfig.Spec.WatchdogPath = "/dev/watchdog1"
			Expect(k8sClient.Update(ctx, sbrConfig)).To(Succeed())

			By("reconciling the updated StorageBasedRemediationConfig")
			counter, result, err = runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).NotTo(HaveOccurred())
			Expect(result).To(Equal(reconcile.Result{}))
			Expect(counter).To(BeNumerically("==", 1))

			By("verifying the DaemonSet was updated with new watchdog path")
			Eventually(func() []string {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedDaemonSetName,
					Namespace: namespace,
				}, daemonSet)
				if err != nil {
					return nil
				}
				return daemonSet.Spec.Template.Spec.Containers[0].Args
			}, timeout, interval).Should(ContainElement("--watchdog-path=/dev/watchdog1"))
		})

		Context("storage write check status", func() {
			var daemonSet *appsv1.DaemonSet
			expectedDaemonSetName := fmt.Sprintf("sbr-agent-%s", resourceName)

			// patchDaemonSetStatus sets NumberReady/DesiredNumberScheduled on the DaemonSet the
			// controller created, simulating what the (unavailable in envtest) DaemonSet
			// controller and kubelet would otherwise report.
			patchDaemonSetStatus := func(ready, desired int32) {
				Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name: expectedDaemonSetName, Namespace: namespace,
				}, daemonSet)).To(Succeed())
				daemonSet.Status.NumberReady = ready
				daemonSet.Status.DesiredNumberScheduled = desired
				Expect(k8sClient.Status().Update(ctx, daemonSet)).To(Succeed())
			}

			// runStatusUpdate re-fetches the config CR, runs updateStatus, and returns the
			// refreshed config so assertions see the persisted status/conditions.
			runStatusUpdate := func() *medik8sv1alpha1.StorageBasedRemediationConfig {
				sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{}
				Expect(k8sClient.Get(ctx, typeNamespacedName, sbrConfig)).To(Succeed())
				Expect(controllerReconciler.updateStatus(ctx, sbrConfig, daemonSet)).To(Succeed())
				Expect(k8sClient.Get(ctx, typeNamespacedName, sbrConfig)).To(Succeed())
				return sbrConfig
			}

			BeforeEach(func() {
				By("creating the StorageBasedRemediationConfig and its DaemonSet")
				sbrConfig := defaultStorageBasedRemediationConfig(resourceName, namespace)
				Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

				counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
				checkForDefaultReconcile(counter, result, err)

				daemonSet = &appsv1.DaemonSet{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name: expectedDaemonSetName, Namespace: namespace,
					}, daemonSet)
				}, timeout, interval).Should(Succeed())
			})

			It("rule 1+2: stays unconfirmed while fewer than min(2, desired) agents are ready", func() {
				patchDaemonSetStatus(1, 3)
				sbrConfig := runStatusUpdate()

				Expect(sbrConfig.IsStorageWriteable()).To(BeFalse())
				Expect(sbrConfig.Status.StorageValidation).NotTo(BeNil())
				Expect(sbrConfig.Status.StorageValidation.ConcurrentWriteable).To(BeNil())
			})

			It("rule 1+2: confirms storage write capability once 2 agents are ready and records ProbedNodeCount", func() {
				patchDaemonSetStatus(2, 3)
				sbrConfig := runStatusUpdate()

				Expect(sbrConfig.IsStorageWriteable()).To(BeTrue())
				Expect(sbrConfig.Status.StorageValidation.ConcurrentWriteable).NotTo(BeNil())
				Expect(*sbrConfig.Status.StorageValidation.ConcurrentWriteable).To(BeTrue())
				Expect(sbrConfig.Status.StorageValidation.ProbedNodeCount).To(Equal(int32(3)))
				Expect(sbrConfig.Status.StorageValidation.LastProbeTime).NotTo(BeNil())
			})

			It("rule 1: a single-node cluster only needs 1 of 1 agents ready", func() {
				patchDaemonSetStatus(1, 1)
				sbrConfig := runStatusUpdate()

				Expect(sbrConfig.IsStorageWriteable()).To(BeTrue())
			})

			It("rule 3: does not clear a confirmed pass when readiness later dips", func() {
				patchDaemonSetStatus(3, 3)
				sbrConfig := runStatusUpdate()
				Expect(sbrConfig.IsStorageWriteable()).To(BeTrue())

				By("a node rebooting or being fenced drops readiness to 0")
				patchDaemonSetStatus(0, 3)
				sbrConfig = runStatusUpdate()

				Expect(sbrConfig.IsStorageWriteable()).To(BeTrue())
				Expect(*sbrConfig.Status.StorageValidation.ConcurrentWriteable).To(BeTrue())
				Expect(sbrConfig.Status.StorageValidation.ProbedNodeCount).To(Equal(int32(3)))
			})

			It("rule 4: requires a fresh full-ready confirmation once the node count grows", func() {
				patchDaemonSetStatus(3, 3)
				sbrConfig := runStatusUpdate()
				Expect(sbrConfig.IsStorageWriteable()).To(BeTrue())
				Expect(sbrConfig.Status.StorageValidation.ProbedNodeCount).To(Equal(int32(3)))

				By("a new node joins, growing DesiredNumberScheduled past ProbedNodeCount; readiness " +
					"drops below rule 1's min(2, desired) threshold while the new nodes catch up")
				patchDaemonSetStatus(1, 4)
				sbrConfig = runStatusUpdate()

				Expect(sbrConfig.IsStorageWriteable()).To(BeFalse())
				Expect(sbrConfig.Status.StorageValidation.ConcurrentWriteable).To(BeNil())

				By("once min(2, desired) agents are ready again, the check is confirmed at the new count")
				patchDaemonSetStatus(2, 4)
				sbrConfig = runStatusUpdate()

				Expect(sbrConfig.IsStorageWriteable()).To(BeTrue())
				Expect(sbrConfig.Status.StorageValidation.ProbedNodeCount).To(Equal(int32(4)))
			})

			It("rule 1: a growing node count that stays above min(2, desired) re-confirms immediately "+
				"without a False dip in between (the threshold is capped at 2, not tied to full readiness)", func() {
				patchDaemonSetStatus(3, 3)
				sbrConfig := runStatusUpdate()
				Expect(sbrConfig.IsStorageWriteable()).To(BeTrue())

				By("growing to 4 desired while 3 stay ready still satisfies min(2, 4)")
				patchDaemonSetStatus(3, 4)
				sbrConfig = runStatusUpdate()

				Expect(sbrConfig.IsStorageWriteable()).To(BeTrue())
				Expect(sbrConfig.Status.StorageValidation.ProbedNodeCount).To(Equal(int32(4)))
			})

			It("folds storage validation into the overall Ready condition", func() {
				By("DaemonSet fully ready but write check not yet confirmed")
				patchDaemonSetStatus(1, 3)
				sbrConfig := runStatusUpdate()
				Expect(sbrConfig.IsConditionTrue(medik8sv1alpha1.SBRConfigConditionReady)).To(BeFalse())

				By("write check confirmed alongside full DaemonSet readiness")
				patchDaemonSetStatus(3, 3)
				sbrConfig = runStatusUpdate()
				Expect(sbrConfig.IsConditionTrue(medik8sv1alpha1.SBRConfigConditionReady)).To(BeTrue())
			})
		})

		It("should set correct owner reference for garbage collection", func() {
			By("creating the StorageBasedRemediationConfig resource")
			sbrConfig := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("reconciling the StorageBasedRemediationConfig multiple times for finalizer and resource creation")
			counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			checkForDefaultReconcile(counter, result, err)

			By("verifying the DaemonSet was created")
			expectedDaemonSetName := fmt.Sprintf("sbr-agent-%s", resourceName)
			daemonSet := &appsv1.DaemonSet{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedDaemonSetName,
					Namespace: namespace,
				}, daemonSet)
			}, timeout, interval).Should(Succeed())

			By("verifying the DaemonSet has correct owner reference before deletion")
			err = k8sClient.Get(ctx, types.NamespacedName{
				Name:      expectedDaemonSetName,
				Namespace: namespace,
			}, daemonSet)
			Expect(err).NotTo(HaveOccurred())
			Expect(daemonSet.OwnerReferences).To(HaveLen(1))
			Expect(daemonSet.OwnerReferences[0].Name).To(Equal(resourceName))
			Expect(daemonSet.OwnerReferences[0].Kind).To(Equal("StorageBasedRemediationConfig"))
			Expect(*daemonSet.OwnerReferences[0].Controller).To(BeTrue())

			By("deleting the StorageBasedRemediationConfig")
			Expect(k8sClient.Delete(ctx, sbrConfig)).To(Succeed())

			By("reconciling the StorageBasedRemediationConfig deletion to handle finalizer cleanup")
			counter, result, err = reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			Expect(counter).To(BeNumerically("==", 1))
			Expect(result).To(Equal(reconcile.Result{}))
			Expect(err).NotTo(HaveOccurred())

			By("verifying the StorageBasedRemediationConfig is deleted")
			Eventually(func() bool {
				err := k8sClient.Get(ctx, typeNamespacedName, sbrConfig)
				return errors.IsNotFound(err)
			}, timeout, interval).Should(BeTrue())

			// Note: In test environments, garbage collection may not run automatically
			// The important verification is that the owner reference was correctly set above
		})

		It("should handle default values correctly", func() {
			By("creating the StorageBasedRemediationConfig resource with minimal spec")
			sbrConfig := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("reconciling the StorageBasedRemediationConfig multiple times for finalizer and resource creation")
			counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			checkForDefaultReconcile(counter, result, err)

			By("verifying the DaemonSet was created with default values")
			expectedDaemonSetName := fmt.Sprintf("sbr-agent-%s", resourceName)
			daemonSet := &appsv1.DaemonSet{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      expectedDaemonSetName,
					Namespace: namespace, // deployed to same namespace as StorageBasedRemediationConfig
				}, daemonSet)
			}, timeout, interval).Should(Succeed())

			Expect(daemonSet.Spec.Template.Spec.Containers[0].Image).To(Equal(testAgentImage))
			Expect(daemonSet.Namespace).To(Equal(namespace))
		})
	})

	Context("When testing event emission", func() {
		const (
			resourceName = "test-events-sbrconfig"
			timeout      = time.Second * 10
			interval     = time.Millisecond * 250
		)

		var namespace string
		ctx := context.Background()
		var typeNamespacedName types.NamespacedName

		var controllerReconciler *StorageBasedRemediationConfigReconciler
		var mockRecorder *mocks.MockEventRecorder

		BeforeEach(func() {
			// Generate unique namespace for each test to avoid conflicts
			namespace = fmt.Sprintf("test-events-system-%d", time.Now().UnixNano())

			// Set the typeNamespacedName now that we have the namespace
			typeNamespacedName = types.NamespacedName{
				Name:      resourceName,
				Namespace: namespace,
			}

			By("creating the test namespace")
			testNamespace := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: namespace,
				},
			}
			Expect(k8sClient.Create(ctx, testNamespace)).To(Succeed())

			mockRecorder = mocks.NewMockEventRecorder()
			controllerReconciler = &StorageBasedRemediationConfigReconciler{
				Gate:     testBoundaryGate(GinkgoT(), "sbr-operator-system", k8sClient, StorageBasedRemediationConfigFinalizerName),
				Client:   k8sClient,
				Scheme:   k8sClient.Scheme(),
				Recorder: mockRecorder,
			}

			err := os.Setenv("RELATED_IMAGE_AGENT", testAgentImage)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() {
				_ = os.Unsetenv("RELATED_IMAGE_AGENT")
			})
		})

		AfterEach(func() {
			// Clean up resources
			resource := &medik8sv1alpha1.StorageBasedRemediationConfig{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			if err == nil {
				_ = k8sClient.Delete(ctx, resource)
			}

			testNamespace := &corev1.Namespace{}
			err = k8sClient.Get(ctx, types.NamespacedName{Name: namespace}, testNamespace)
			if err == nil {
				_ = k8sClient.Delete(ctx, testNamespace)
			}
		})

		It("should emit events during successful reconciliation", func() {
			By("creating the StorageBasedRemediationConfig resource")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("reconciling the resource multiple times for finalizer and resource creation")
			counter, result, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			checkForDefaultReconcile(counter, result, err)

			By("verifying events were emitted")
			events := mockRecorder.GetEvents()
			Expect(len(events)).To(BeNumerically(">=", 2))

			// Check for DaemonSet management event
			daemonSetEvent := false
			for _, event := range events {
				if event.Reason == ReasonDaemonSetManaged && event.EventType == EventTypeNormal {
					daemonSetEvent = true
					Expect(event.Message).To(ContainSubstring("DaemonSet"))
					break
				}
			}
			Expect(daemonSetEvent).To(BeTrue(), "DaemonSet management event should be emitted")

			// Check for NetworkPolicy management event
			networkPolicyEvent := false
			for _, event := range events {
				if event.Reason == ReasonNetworkPolicyManaged && event.EventType == EventTypeNormal {
					networkPolicyEvent = true
					Expect(event.Message).To(ContainSubstring("NetworkPolicy"))
					break
				}
			}
			Expect(networkPolicyEvent).To(BeTrue(), "NetworkPolicy management event should be emitted")

			// Check for reconciliation success event
			reconcileEvent := false
			for _, event := range events {
				if event.Reason == ReasonStorageBasedRemediationConfigReconciled && event.EventType == EventTypeNormal {
					reconcileEvent = true
					Expect(event.Message).To(ContainSubstring(resourceName))
					break
				}
			}
			Expect(reconcileEvent).To(BeTrue(), "StorageBasedRemediationConfig reconciled event should be emitted")
			Expect(hasEvent(events, ReasonServiceAccountCreated, EventTypeNormal)).To(BeTrue(),
				"ServiceAccountCreated event should be emitted on first service account creation")
			Expect(hasEvent(events, ReasonClusterRoleBindingCreated, EventTypeNormal)).To(BeTrue(),
				"ClusterRoleBindingCreated event should be emitted on first ClusterRoleBinding creation")
			Expect(hasEvent(events, ReasonPVCManaged, EventTypeNormal)).To(BeTrue(),
				"PVCManaged event should be emitted when the shared-storage PVC is created")
			Expect(hasEvent(events, ReasonSBRDeviceInitialized, EventTypeNormal)).To(BeTrue(),
				"SBRDeviceInitialized event should be emitted when the device-init Job is created")
			Expect(hasEvent(events, ReasonSBRDeviceInitWaiting, EventTypeWarning)).To(BeTrue(),
				"SBRDeviceInitWaiting event should be emitted while the device-init Job is still running")
		})

		It("should emit a ValidationError warning event when the spec fails validation", func() {
			By("creating an StorageBasedRemediationConfig with an invalid StorageClass name")
			blockMode := medik8sv1alpha1.SharedStorageVolumeModeBlock
			resource := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: resourceName, Namespace: namespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					WatchdogPath:            "/dev/watchdog",
					SharedStorageVolumeMode: &blockMode,
					SharedStorageClass:      "-invalid-storage-class",
				},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("reconciling — the first call adds the finalizer, the second fails ValidateAll")
			_, _, err := runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("validation failed"))

			By("verifying a ValidationError warning event was emitted")
			events := mockRecorder.GetEvents()
			Expect(hasEvent(events, ReasonValidationError, EventTypeWarning)).To(BeTrue(),
				"expected a Warning event with reason ValidationError")
		})

		It("should emit a CleanupCompleted event on successful deletion", func() {
			By("creating an StorageBasedRemediationConfig without shared storage " +
				"(HasSharedStorage()==false skips the node-map-cleanup Job, which would otherwise " +
				"block for CleanupJobPollTimeout since envtest has no Job controller to complete it)")
			resource := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: resourceName, Namespace: namespace},
				Spec:       medik8sv1alpha1.StorageBasedRemediationConfigSpec{WatchdogPath: "/dev/watchdog"},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("adding the finalizer directly (equivalent to the controller's first reconcile; the " +
				"forward reconcile for a config with no shared storage fails fast at storage-class " +
				"validation, so we don't rely on it to reach a 'created' state here)")
			controllerutil.AddFinalizer(resource, StorageBasedRemediationConfigFinalizerName)
			Expect(k8sClient.Update(ctx, resource)).To(Succeed())

			By("deleting the resource and reconciling the deletion through the normal Reconcile entrypoint")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())

			mockRecorder.Reset()
			_, result, err := runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).NotTo(HaveOccurred())
			Expect(result).To(Equal(reconcile.Result{}))

			By("verifying a CleanupCompleted event was emitted")
			events := mockRecorder.GetEvents()
			Expect(hasEvent(events, ReasonCleanupCompleted, EventTypeNormal)).To(BeTrue(),
				"expected a Normal event with reason CleanupCompleted")
		})

		It("should emit a CleanupError warning event when finalizer removal hits a conflict", func() {
			By("creating an StorageBasedRemediationConfig without shared storage")
			resource := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: resourceName, Namespace: namespace},
				Spec:       medik8sv1alpha1.StorageBasedRemediationConfigSpec{WatchdogPath: "/dev/watchdog"},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("adding the finalizer directly (equivalent to the controller's first reconcile)")
			Expect(k8sClient.Get(ctx, typeNamespacedName, resource)).To(Succeed())
			controllerutil.AddFinalizer(resource, StorageBasedRemediationConfigFinalizerName)
			Expect(k8sClient.Update(ctx, resource)).To(Succeed())

			By("capturing a stale copy before a concurrent update advances the ResourceVersion")
			staleCopy := resource.DeepCopy()

			By("simulating a concurrent update (e.g. another controller/user) that bumps the ResourceVersion")
			Expect(k8sClient.Get(ctx, typeNamespacedName, resource)).To(Succeed())
			if resource.Labels == nil {
				resource.Labels = map[string]string{}
			}
			resource.Labels["concurrent-update"] = "true"
			Expect(k8sClient.Update(ctx, resource)).To(Succeed())

			By("deleting the resource — DeletionTimestamp is set but the finalizer blocks removal")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())

			By("calling handleDeletion directly with the stale copy — finalizer removal should conflict")
			mockRecorder.Reset()
			_, err := controllerReconciler.handleDeletion(ctx, staleCopy, logr.Discard())
			Expect(err).To(HaveOccurred())
			Expect(errors.IsConflict(err)).To(BeTrue())

			By("verifying a CleanupError warning event was emitted")
			events := mockRecorder.GetEvents()
			Expect(hasEvent(events, ReasonCleanupError, EventTypeWarning)).To(BeTrue(),
				"expected a Warning event with reason CleanupError")

			By("cleaning up: removing the finalizer so the namespace teardown in AfterEach isn't blocked")
			Expect(k8sClient.Get(ctx, typeNamespacedName, resource)).To(Succeed())
			controllerutil.RemoveFinalizer(resource, StorageBasedRemediationConfigFinalizerName)
			Expect(k8sClient.Update(ctx, resource)).To(Succeed())
		})

		It("should emit a DaemonSetError warning event when DaemonSet management hits an ownership conflict", func() {
			By("creating the StorageBasedRemediationConfig resource")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("pre-creating a DaemonSet with the expected name, owned by an unrelated controller")
			conflictingOwner := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "conflicting-owner-ds", Namespace: namespace},
			}
			Expect(k8sClient.Create(ctx, conflictingOwner)).To(Succeed())

			conflictingDS := &appsv1.DaemonSet{
				ObjectMeta: metav1.ObjectMeta{
					Name:      fmt.Sprintf("sbr-agent-%s", resourceName),
					Namespace: namespace,
				},
				Spec: appsv1.DaemonSetSpec{
					Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "conflict"}},
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "conflict"}},
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{{Name: "conflict", Image: "busybox"}},
						},
					},
				},
			}
			Expect(controllerutil.SetControllerReference(conflictingOwner, conflictingDS, controllerReconciler.Scheme)).To(Succeed())
			Expect(k8sClient.Create(ctx, conflictingDS)).To(Succeed())

			By("reconciling — once the device-init Job completes, DaemonSet management should fail " +
				"on the ownership conflict")
			_, _, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())

			By("verifying a DaemonSetError warning event was emitted")
			events := mockRecorder.GetEvents()
			Expect(hasEvent(events, ReasonDaemonSetError, EventTypeWarning)).To(BeTrue(),
				"expected a Warning event with reason DaemonSetError")
		})

		It("should emit a NetworkPolicyError warning event when NetworkPolicy management hits an ownership conflict", func() {
			By("creating the StorageBasedRemediationConfig resource")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("pre-creating a NetworkPolicy with the expected name, owned by an unrelated controller")
			conflictingOwner := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "conflicting-owner-np", Namespace: namespace},
			}
			Expect(k8sClient.Create(ctx, conflictingOwner)).To(Succeed())

			conflictingNP := &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name:      fmt.Sprintf("sbr-agent-%s", resourceName),
					Namespace: namespace,
				},
				Spec: networkingv1.NetworkPolicySpec{
					PodSelector: metav1.LabelSelector{},
				},
			}
			Expect(controllerutil.SetControllerReference(conflictingOwner, conflictingNP, controllerReconciler.Scheme)).To(Succeed())
			Expect(k8sClient.Create(ctx, conflictingNP)).To(Succeed())

			By("reconciling — once the device-init Job completes, NetworkPolicy management should " +
				"fail on the ownership conflict")
			_, _, err := reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("NetworkPolicy"))

			By("verifying a NetworkPolicyError warning event was emitted")
			events := mockRecorder.GetEvents()
			Expect(hasEvent(events, ReasonNetworkPolicyError, EventTypeWarning)).To(BeTrue(),
				"expected a Warning event with reason NetworkPolicyError")
		})

		It("should emit a ServiceAccountError warning event when service account creation fails", func() {
			By("creating the StorageBasedRemediationConfig resource")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("wrapping the client so creating the sbr-agent ServiceAccount fails")
			watchClient, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			controllerReconciler.Client = interceptor.NewClient(watchClient, interceptor.Funcs{
				Create: func(
					ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption,
				) error {
					if _, ok := obj.(*corev1.ServiceAccount); ok {
						return fmt.Errorf("mock service account creation failure")
					}
					return c.Create(ctx, obj, opts...)
				},
			})

			By("reconciling — service account creation should fail")
			_, _, err = runReconcile(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("mock service account creation failure"))

			By("verifying a ServiceAccountError warning event was emitted")
			events := mockRecorder.GetEvents()
			Expect(hasEvent(events, ReasonServiceAccountError, EventTypeWarning)).To(BeTrue(),
				"expected a Warning event with reason ServiceAccountError")
		})

		It("should emit a ReconcileError warning event when the status update fails", func() {
			By("creating the StorageBasedRemediationConfig resource")
			resource := defaultStorageBasedRemediationConfig(resourceName, namespace)
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			By("wrapping the client so the StorageBasedRemediationConfig status update fails")
			watchClient, err := client.NewWithWatch(cfg, client.Options{Scheme: k8sClient.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			controllerReconciler.Client = interceptor.NewClient(watchClient, interceptor.Funcs{
				SubResourceUpdate: func(
					ctx context.Context, c client.Client, subResourceName string, obj client.Object,
					opts ...client.SubResourceUpdateOption,
				) error {
					if subResourceName == "status" {
						if _, ok := obj.(*medik8sv1alpha1.StorageBasedRemediationConfig); ok {
							return fmt.Errorf("mock status update failure")
						}
					}
					return c.Status().Update(ctx, obj, opts...)
				},
			})

			By("reconciling — once the device-init Job completes, the status update should fail")
			_, _, err = reconcileWithJob(ctx, controllerReconciler, typeNamespacedName)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("mock status update failure"))

			By("verifying a ReconcileError warning event was emitted")
			events := mockRecorder.GetEvents()
			Expect(hasEvent(events, ReasonReconcileError, EventTypeWarning)).To(BeTrue(),
				"expected a Warning event with reason ReconcileError")
		})

		It("should emit events for helper methods", func() {
			By("testing emitEvent helper")
			resource := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      resourceName,
					Namespace: namespace,
				},
			}

			controllerReconciler.emitEvent(resource, EventTypeNormal, "TestReason", "Test message")

			events := mockRecorder.GetEvents()
			Expect(events).To(HaveLen(1))
			Expect(events[0].EventType).To(Equal(EventTypeNormal))
			Expect(events[0].Reason).To(Equal("TestReason"))
			Expect(events[0].Message).To(Equal("Test message"))

			By("testing emitEventf helper")
			mockRecorder.Reset()
			controllerReconciler.emitEventf(resource, EventTypeWarning, "TestFormat", "Formatted message: %s", "test-value")

			events = mockRecorder.GetEvents()
			Expect(events).To(HaveLen(1))
			Expect(events[0].EventType).To(Equal(EventTypeWarning))
			Expect(events[0].Reason).To(Equal("TestFormat"))
			Expect(events[0].Message).To(Equal("Formatted message: test-value"))
		})

		It("should handle nil recorder gracefully", func() {
			By("setting recorder to nil")
			controllerReconciler.Recorder = nil

			resource := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: resourceName},
			}

			By("calling event methods with nil recorder")
			// These should not panic
			controllerReconciler.emitEvent(resource, EventTypeNormal, "TestReason", "Test message")
			controllerReconciler.emitEventf(resource, EventTypeWarning, "TestFormat", "Formatted message: %s", "test-value")

			// No events should be recorded
			events := mockRecorder.GetEvents()
			Expect(events).To(BeEmpty())
		})
	})

	Context("When testing controller initialization", func() {
		var namespace string

		BeforeEach(func() {
			// Generate unique namespace for each test to avoid conflicts
			namespace = fmt.Sprintf("test-events-system-%d", time.Now().UnixNano())

			// Create the test namespace
			testNamespace := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: namespace,
				},
			}
			Expect(k8sClient.Create(ctx, testNamespace)).To(Succeed())

			err := os.Setenv("RELATED_IMAGE_AGENT", testAgentImage)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() {
				_ = os.Unsetenv("RELATED_IMAGE_AGENT")
			})
		})

		AfterEach(func() {
			// Clean up the test namespace
			testNamespace := &corev1.Namespace{}
			err := k8sClient.Get(ctx, types.NamespacedName{Name: namespace}, testNamespace)
			if err == nil {
				Expect(k8sClient.Delete(ctx, testNamespace)).To(Succeed())
			}
		})

		It("should create a controller reconciler successfully", func() {
			reconciler := &StorageBasedRemediationConfigReconciler{
				Gate:   testBoundaryGate(GinkgoT(), "sbr-operator-system", k8sClient, StorageBasedRemediationConfigFinalizerName),
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			Expect(reconciler.Client).NotTo(BeNil())
			Expect(reconciler.Scheme).NotTo(BeNil())
		})
	})

	Context("When validating storage classes", func() {
		const (
			timeout  = time.Second * 10
			interval = time.Millisecond * 250
		)

		var validationReconciler *StorageBasedRemediationConfigReconciler
		var mockEventRecorder *mocks.MockEventRecorder
		var validationNamespace string

		BeforeEach(func() {
			validationNamespace = fmt.Sprintf("validation-test-%d", time.Now().UnixNano())

			// Create the test namespace
			testNamespace := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: validationNamespace,
				},
			}
			Expect(k8sClient.Create(ctx, testNamespace)).To(Succeed())

			// Create reconciler with mock event recorder
			mockEventRecorder = mocks.NewMockEventRecorder()
			validationReconciler = &StorageBasedRemediationConfigReconciler{
				Gate:     testBoundaryGate(GinkgoT(), "sbr-operator-system", k8sClient, StorageBasedRemediationConfigFinalizerName),
				Client:   k8sClient,
				Scheme:   k8sClient.Scheme(),
				Recorder: mockEventRecorder,
			}

			err := os.Setenv("RELATED_IMAGE_AGENT", testAgentImage)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() {
				_ = os.Unsetenv("RELATED_IMAGE_AGENT")
			})
		})

		AfterEach(func() {
			// Clean up test namespace
			testNamespace := &corev1.Namespace{}
			err := k8sClient.Get(ctx, types.NamespacedName{Name: validationNamespace}, testNamespace)
			if err == nil {
				Expect(k8sClient.Delete(ctx, testNamespace)).To(Succeed())
			}
		})

		It("should reject gp3-csi storage class (ReadWriteOnce only)", func() {
			By("creating a gp3-csi storage class")
			gp3StorageClass := &storagev1.StorageClass{
				ObjectMeta: metav1.ObjectMeta{
					Name: "gp3-csi",
				},
				Provisioner: "ebs.csi.aws.com",
				Parameters: map[string]string{
					"type": "gp3",
				},
				AllowVolumeExpansion: &[]bool{true}[0],
			}
			Expect(k8sClient.Create(ctx, gp3StorageClass)).To(Succeed())

			By("creating StorageBasedRemediationConfig with gp3-csi storage class")
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-gp3-validation",
					Namespace: validationNamespace,
				},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass: "gp3-csi",
				},
			}
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("performing first reconciliation (adds finalizer)")
			counter, result, err := runReconcile(ctx, validationReconciler, types.NamespacedName{
				Name:      sbrConfig.Name,
				Namespace: sbrConfig.Namespace,
			})
			By("expecting reconciliation to fail due to storage class incompatibility")
			Expect(err).To(HaveOccurred())
			Expect(counter).To(BeNumerically("==", 4))
			Expect(result).To(Equal(reconcile.Result{}))
			Expect(err.Error()).To(ContainSubstring("only supports ReadWriteOnce"))

			By("verifying warning event was emitted")
			Eventually(func() bool {
				events := mockEventRecorder.GetEvents()
				for _, event := range events {
					if event.EventType == EventTypeWarning && event.Reason == ReasonPVCError {
						return true
					}
				}
				return false
			}, timeout, interval).Should(BeTrue())

			By("cleaning up test storage class")
			Expect(k8sClient.Delete(ctx, gp3StorageClass)).To(Succeed())
		})

		It("should reject non-existent storage class", func() {
			By("creating StorageBasedRemediationConfig with non-existent storage class")
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-missing-sc",
					Namespace: validationNamespace,
				},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass: "non-existent-storage-class",
				},
			}
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("performing reconciliation")
			_, _, err := runReconcile(ctx, validationReconciler, types.NamespacedName{
				Name:      sbrConfig.Name,
				Namespace: sbrConfig.Namespace,
			})

			By("expecting reconciliation to fail due to missing storage class")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("not found"))

			By("verifying warning event was emitted")
			Eventually(func() bool {
				events := mockEventRecorder.GetEvents()
				for _, event := range events {
					if event.EventType == EventTypeWarning && event.Reason == ReasonPVCError {
						return true
					}
				}
				return false
			}, timeout, interval).Should(BeTrue())
		})

		It("should skip validation when no shared storage is configured", func() {
			By("creating StorageBasedRemediationConfig without shared storage")
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-no-shared-storage",
					Namespace: validationNamespace,
				},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					// No SharedStorageClass specified
				},
			}
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("reconciling the StorageBasedRemediationConfig")
			counter, result, err := reconcileWithJob(ctx, validationReconciler, types.NamespacedName{
				Name:      sbrConfig.Name,
				Namespace: sbrConfig.Namespace,
			})
			Expect(counter).To(BeNumerically("==", 4))
			Expect(result).To(Equal(reconcile.Result{}))
			Expect(err.Error()).To(ContainSubstring("no shared storage configured"))
		})

		It("should recognize known RWX-incompatible provisioners", func() {
			testCases := []struct {
				name         string
				provisioner  string
				incompatible bool
			}{
				{"AWS EBS", "ebs.csi.aws.com", true},
				{"Azure Disk", "disk.csi.azure.com", true},
				{"GCP Persistent Disk", "pd.csi.storage.gke.io", true},
				{"VMware vSphere", "csi.vsphere.vmware.com", true},
				{"OpenStack Cinder", "cinder.csi.openstack.org", true},
				{"AWS EFS", "efs.csi.aws.com", false},
				{"Azure Files", "file.csi.azure.com", false},
				{"Unknown provisioner", "unknown.provisioner.example.com", false},
			}

			for _, tc := range testCases {
				By(fmt.Sprintf("testing %s provisioner (%s)", tc.name, tc.provisioner))

				incompatible := validationReconciler.isRWXIncompatibleProvisioner(tc.provisioner)
				Expect(incompatible).To(Equal(tc.incompatible),
					fmt.Sprintf("Expected %s (%s) to be incompatible=%t", tc.name, tc.provisioner, tc.incompatible))
			}
		})

		Context("When using unknown provisioners", func() {
			It("should accept unknown provisioners and let the storage write check validate at runtime", func() {
				By("creating a custom storage class with unknown provisioner")
				customStorageClass := &storagev1.StorageClass{
					ObjectMeta: metav1.ObjectMeta{
						Name: "custom-unknown-provisioner",
					},
					Provisioner: "custom.example.com/unknown-provisioner",
					Parameters: map[string]string{
						"type": "custom",
					},
				}
				Expect(k8sClient.Create(ctx, customStorageClass)).To(Succeed())

				By("validating that the unknown provisioner passes StorageClass validation")
				sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "test-unknown-provisioner",
						Namespace: validationNamespace,
					},
					Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
						SharedStorageClass: "custom-unknown-provisioner",
					},
				}
				err := validationReconciler.validateStorageClass(ctx, sbrConfig, logr.Discard())
				Expect(err).NotTo(HaveOccurred(),
					"unknown provisioners should be accepted; the storage write check validates at runtime")
			})
		})

	})

	Context("When verifying PV reclaim-policy cleanup (RHWA-1017)", func() {
		const (
			pvPatchCephSCName      = "pv-patch-ceph-sc"
			pvPatchCephProvisioner = "openshift-storage.cephfs.csi.ceph.com"
		)

		var (
			pvPatchNamespace  string
			pvPatchReconciler *StorageBasedRemediationConfigReconciler
		)

		ctx := context.Background()

		BeforeEach(func() {
			pvPatchNamespace = fmt.Sprintf("pv-patch-test-%d", time.Now().UnixNano())
			Expect(k8sClient.Create(ctx, &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{Name: pvPatchNamespace},
			})).To(Succeed())

			pvPatchReconciler = &StorageBasedRemediationConfigReconciler{
				Gate:   testBoundaryGate(GinkgoT(), "sbr-operator-system", k8sClient, StorageBasedRemediationConfigFinalizerName),
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			reclaimPolicy := corev1.PersistentVolumeReclaimRetain
			cephSC := &storagev1.StorageClass{
				ObjectMeta:    metav1.ObjectMeta{Name: pvPatchCephSCName},
				Provisioner:   pvPatchCephProvisioner,
				ReclaimPolicy: &reclaimPolicy,
				Parameters: map[string]string{
					"clusterID": "openshift-storage",
					"fsName":    "ocs-storagecluster-cephfilesystem",
				},
			}
			err := k8sClient.Create(ctx, cephSC)
			if err != nil && !errors.IsAlreadyExists(err) {
				Expect(err).NotTo(HaveOccurred())
			}

			Expect(os.Setenv("RELATED_IMAGE_AGENT", testAgentImage)).To(Succeed())
			DeferCleanup(func() {
				_ = os.Unsetenv("RELATED_IMAGE_AGENT")
				ns := &corev1.Namespace{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: pvPatchNamespace}, ns); err == nil {
					_ = k8sClient.Delete(ctx, ns)
				}
			})
		})

		// Covers the handleDeletion fix: shared-storage PV with Retain policy is patched to
		// Delete before the SBRConfig finalizer is removed, preventing Released PV accumulation.
		It("should patch the shared-storage PV reclaimPolicy to Delete during SBRConfig deletion", func() {
			const sbrConfigName = "test-deletion-pv-patch"
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: sbrConfigName, Namespace: pvPatchNamespace},
				Spec:       medik8sv1alpha1.StorageBasedRemediationConfigSpec{SharedStorageClass: pvPatchCephSCName},
			}
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			By("running reconcile until the init-job waiting error; the shared-storage PVC is created by then")
			_, _, _ = runReconcile(ctx, pvPatchReconciler, types.NamespacedName{
				Name: sbrConfigName, Namespace: pvPatchNamespace,
			})

			sharedPVCName := sbrConfig.Spec.GetSharedStoragePVCName(sbrConfigName)
			sharedPVC := &corev1.PersistentVolumeClaim{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: sharedPVCName, Namespace: pvPatchNamespace,
			}, sharedPVC)).To(Succeed())

			By("creating a Retain PV and binding the shared-storage PVC to it")
			// PersistentVolume is cluster-scoped, so derive the name from the unique namespace.
			sharedPVName := fmt.Sprintf("test-shared-pv-%s", pvPatchNamespace)
			sharedPV := &corev1.PersistentVolume{
				ObjectMeta: metav1.ObjectMeta{Name: sharedPVName},
				Spec: corev1.PersistentVolumeSpec{
					Capacity:                      corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Mi")},
					AccessModes:                   []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
					PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimRetain,
					PersistentVolumeSource: corev1.PersistentVolumeSource{
						NFS: &corev1.NFSVolumeSource{Server: "fake-nfs", Path: "/shared"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, sharedPV)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, sharedPV) })

			pvcPatch := client.MergeFrom(sharedPVC.DeepCopy())
			sharedPVC.Spec.VolumeName = sharedPVName
			Expect(k8sClient.Patch(ctx, sharedPVC, pvcPatch)).To(Succeed())

			By("deleting the SBRConfig and running the finalizer-removal reconcile")
			Expect(k8sClient.Get(ctx, types.NamespacedName{
				Name: sbrConfigName, Namespace: pvPatchNamespace,
			}, sbrConfig)).To(Succeed())
			Expect(k8sClient.Delete(ctx, sbrConfig)).To(Succeed())

			_, result, err := runReconcile(ctx, pvPatchReconciler, types.NamespacedName{
				Name: sbrConfigName, Namespace: pvPatchNamespace,
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(result).To(Equal(reconcile.Result{}))

			By("verifying the shared-storage PV reclaim policy was patched to Delete")
			fetchedPV := &corev1.PersistentVolume{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: sharedPVName}, fetchedPV)).To(Succeed())
			Expect(fetchedPV.Spec.PersistentVolumeReclaimPolicy).To(
				Equal(corev1.PersistentVolumeReclaimDelete),
				"shared-storage PV reclaim policy must be patched to Delete during SBRConfig deletion",
			)
		})
	})

	Context("When testing block volume mode support", func() {
		var blockReconciler *StorageBasedRemediationConfigReconciler
		var blockNamespace string
		const blockStorageClass = "test-rbd-sc"

		ctx := context.Background()

		BeforeEach(func() {
			blockNamespace = fmt.Sprintf("block-test-%d", time.Now().UnixNano())

			testNamespace := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{Name: blockNamespace},
			}
			Expect(k8sClient.Create(ctx, testNamespace)).To(Succeed())

			blockReconciler = &StorageBasedRemediationConfigReconciler{
				Gate:   testBoundaryGate(GinkgoT(), "sbr-operator-system", k8sClient, StorageBasedRemediationConfigFinalizerName),
				Client: k8sClient,
				Scheme: k8sClient.Scheme(),
			}

			// Create a Ceph RBD storage class for block mode tests
			reclaimPolicy := corev1.PersistentVolumeReclaimDelete
			sc := &storagev1.StorageClass{
				ObjectMeta:    metav1.ObjectMeta{Name: blockStorageClass},
				Provisioner:   "openshift-storage.rbd.csi.ceph.com",
				ReclaimPolicy: &reclaimPolicy,
			}
			err := k8sClient.Create(ctx, sc)
			if err != nil && !errors.IsAlreadyExists(err) {
				Expect(err).NotTo(HaveOccurred())
			}

			Expect(os.Setenv("RELATED_IMAGE_AGENT", testAgentImage)).To(Succeed())
			DeferCleanup(func() { _ = os.Unsetenv("RELATED_IMAGE_AGENT") })
		})

		AfterEach(func() {
			ns := &corev1.Namespace{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: blockNamespace}, ns); err == nil {
				Expect(k8sClient.Delete(ctx, ns)).To(Succeed())
			}
		})

		It("should configure agent args for block mode", func() {
			blockMode := medik8sv1alpha1.SharedStorageVolumeModeBlock
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "block-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass:      blockStorageClass,
					SharedStorageVolumeMode: &blockMode,
				},
			}

			args := blockReconciler.buildSBRAgentArgs(sbrConfig)

			By("verifying block device path is used instead of filesystem path")
			expectedDevice := fmt.Sprintf("--%s=%s", agent.FlagSBRDevice, agent.SharedStorageBlockDevicePath)
			Expect(args).To(ContainElement(expectedDevice))

			By("verifying file locking is disabled for block mode")
			expectedLocking := fmt.Sprintf("--%s=false", agent.FlagSBRFileLocking)
			Expect(args).To(ContainElement(expectedLocking))
		})

		It("should configure agent args for filesystem mode", func() {
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "fs-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass: validSharedStorageClass,
				},
			}

			args := blockReconciler.buildSBRAgentArgs(sbrConfig)

			By("verifying filesystem path is used")
			expectedDevice := fmt.Sprintf("--%s=%s/%s",
				agent.FlagSBRDevice, agent.SharedStorageSBRDeviceDirectory, agent.SharedStorageSBRDeviceFile)
			Expect(args).To(ContainElement(expectedDevice))

			By("verifying file locking is enabled for filesystem mode")
			expectedLocking := fmt.Sprintf("--%s=true", agent.FlagSBRFileLocking)
			Expect(args).To(ContainElement(expectedLocking))
		})

		It("should gate readiness on the pre-flight sentinel file (docs/design/storage-validation.md section 4.2)", func() {
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "readiness-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass: validSharedStorageClass,
				},
			}

			daemonSet := blockReconciler.buildDaemonSet(sbrConfig, testAgentImage)
			container := daemonSet.Spec.Template.Spec.Containers[0]

			Expect(container.ReadinessProbe).NotTo(BeNil())
			Expect(container.ReadinessProbe.Exec).NotTo(BeNil())
			probeCommand := strings.Join(container.ReadinessProbe.Exec.Command, " ")
			Expect(probeCommand).To(ContainSubstring(fmt.Sprintf("test -f %s", agent.PreflightSentinelPath)),
				"readiness probe must wait for the pre-flight sentinel so a pod that failed its "+
					"storage write check never becomes Ready")

			for _, mode := range []medik8sv1alpha1.SharedStorageVolumeModeType{
				medik8sv1alpha1.SharedStorageVolumeModeFilesystem,
				medik8sv1alpha1.SharedStorageVolumeModeBlock,
			} {
				sbrConfig.Spec.SharedStorageVolumeMode = &mode
				for _, detectOnly := range []*medik8sv1alpha1.DetectOnlyModeType{
					nil,
					new(medik8sv1alpha1.DetectOnlyModeEnabled),
					new(medik8sv1alpha1.DetectOnlyModeDisabled),
				} {
					sbrConfig.Spec.DetectOnlyMode = detectOnly
					ds := blockReconciler.buildDaemonSet(sbrConfig, testAgentImage)
					command := ds.Spec.Template.Spec.Containers[0].ReadinessProbe.Exec.Command[2]
					Expect(command).To(ContainSubstring("test -f " + agent.PreflightSentinelPath))
					if sbrConfig.Spec.GetDetectOnlyMode() {
						Expect(command).NotTo(ContainSubstring("test -c"))
					} else {
						Expect(command).To(ContainSubstring("test -c " + getEffectiveWatchdogPath(sbrConfig)))
					}
				}
				for _, mount := range blockReconciler.buildVolumeMounts(sbrConfig) {
					Expect(strings.HasPrefix(agent.PreflightSentinelPath, mount.MountPath+"/")).To(BeFalse(),
						"sentinel must stay in the container filesystem, outside mounted volumes")
				}
			}
		})

		It("should not set a liveness or startup probe on the agent container", func() {
			// A liveness or startup probe restarts the agent, and a restart releases the
			// watchdog. If that lands while the node is cut off from shared storage the
			// replacement cannot pass pre-flight, so nothing is left to reboot a node its
			// peers have already fenced. The agent is the container ENTRYPOINT, so genuine
			// agent death already exits the container and kubelet restarts it.
			for _, mode := range []medik8sv1alpha1.SharedStorageVolumeModeType{
				medik8sv1alpha1.SharedStorageVolumeModeFilesystem,
				medik8sv1alpha1.SharedStorageVolumeModeBlock,
			} {
				for _, detectOnly := range []*medik8sv1alpha1.DetectOnlyModeType{
					nil,
					new(medik8sv1alpha1.DetectOnlyModeEnabled),
					new(medik8sv1alpha1.DetectOnlyModeDisabled),
				} {
					sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
						ObjectMeta: metav1.ObjectMeta{Name: "probe-test", Namespace: blockNamespace},
						Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
							SharedStorageClass:      validSharedStorageClass,
							SharedStorageVolumeMode: &mode,
							DetectOnlyMode:          detectOnly,
						},
					}

					container := blockReconciler.buildDaemonSet(sbrConfig, testAgentImage).Spec.Template.Spec.Containers[0]

					Expect(container.LivenessProbe).To(BeNil(),
						"agent must not carry a liveness probe (volumeMode=%s, detectOnly=%v)",
						mode, sbrConfig.Spec.GetDetectOnlyMode())
					Expect(container.StartupProbe).To(BeNil(),
						"agent must not carry a startup probe (volumeMode=%s, detectOnly=%v)",
						mode, sbrConfig.Spec.GetDetectOnlyMode())
				}
			}
		})

		It("should not scan the host process table in any agent probe", func() {
			// "grep -l sbr-agent /proc/*/cmdline" is self-matching under hostPID (the probe's
			// own sh and grep carry the string), so it can never detect a dead agent, and it
			// exits 2 whenever a process disappears mid-scan. Its only reachable outcome is a
			// false positive.
			for _, mode := range []medik8sv1alpha1.SharedStorageVolumeModeType{
				medik8sv1alpha1.SharedStorageVolumeModeFilesystem,
				medik8sv1alpha1.SharedStorageVolumeModeBlock,
			} {
				for _, detectOnly := range []*medik8sv1alpha1.DetectOnlyModeType{
					nil,
					new(medik8sv1alpha1.DetectOnlyModeEnabled),
					new(medik8sv1alpha1.DetectOnlyModeDisabled),
				} {
					sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
						ObjectMeta: metav1.ObjectMeta{Name: "probe-proc-test", Namespace: blockNamespace},
						Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
							SharedStorageClass:      validSharedStorageClass,
							SharedStorageVolumeMode: &mode,
							DetectOnlyMode:          detectOnly,
						},
					}

					container := blockReconciler.buildDaemonSet(sbrConfig, testAgentImage).Spec.Template.Spec.Containers[0]

					for name, probe := range map[string]*corev1.Probe{
						"liveness":  container.LivenessProbe,
						"readiness": container.ReadinessProbe,
						"startup":   container.StartupProbe,
					} {
						if probe == nil || probe.Exec == nil {
							continue
						}
						command := strings.Join(probe.Exec.Command, " ")
						Expect(command).NotTo(ContainSubstring("/proc"),
							"%s probe must not scan the host process table", name)
						Expect(command).NotTo(ContainSubstring("grep"),
							"%s probe must not grep for the agent process", name)
					}
				}
			}
		})

		It("should keep the agent readiness probe tuning unchanged", func() {
			// Guards against an unintended behavioural change alongside the probe removal:
			// readiness itself is untouched apart from dropping the process-table clause.
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "probe-tuning-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass: validSharedStorageClass,
				},
			}

			container := blockReconciler.buildDaemonSet(sbrConfig, testAgentImage).Spec.Template.Spec.Containers[0]

			Expect(container.ReadinessProbe).NotTo(BeNil())
			Expect(container.ReadinessProbe.Exec).NotTo(BeNil())
			Expect(container.ReadinessProbe.Exec.Command[0]).To(Equal("/bin/sh"))
			Expect(container.ReadinessProbe.Exec.Command[1]).To(Equal("-c"))
			Expect(container.ReadinessProbe.InitialDelaySeconds).To(Equal(int32(60)))
			Expect(container.ReadinessProbe.PeriodSeconds).To(Equal(int32(10)))
			Expect(container.ReadinessProbe.TimeoutSeconds).To(Equal(int32(5)))
			Expect(container.ReadinessProbe.FailureThreshold).To(Equal(int32(6)))
			Expect(container.ReadinessProbe.SuccessThreshold).To(Equal(int32(1)))

			By("verifying the readiness command is exactly the sentinel and watchdog checks")
			Expect(container.ReadinessProbe.Exec.Command[2]).To(Equal(fmt.Sprintf(
				"test -f %s && test -c %s", agent.PreflightSentinelPath, getEffectiveWatchdogPath(sbrConfig))))
		})

		It("should use volumeDevices for block mode DaemonSet", func() {
			blockMode := medik8sv1alpha1.SharedStorageVolumeModeBlock
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "block-ds-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass:      blockStorageClass,
					SharedStorageVolumeMode: &blockMode,
				},
			}

			By("verifying volumeDevices contains block device path")
			devices := blockReconciler.buildVolumeDevices(sbrConfig)
			Expect(devices).To(HaveLen(1))
			Expect(devices[0].Name).To(Equal("shared-storage"))
			Expect(devices[0].DevicePath).To(Equal(agent.SharedStorageBlockDevicePath))

			By("verifying volumeMounts does NOT contain shared-storage")
			mounts := blockReconciler.buildVolumeMounts(sbrConfig)
			for _, m := range mounts {
				Expect(m.Name).NotTo(Equal("shared-storage"))
			}
		})

		It("should not place block device path under any hostPath mount", func() {
			blockMode := medik8sv1alpha1.SharedStorageVolumeModeBlock
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "block-overlap-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass:      blockStorageClass,
					SharedStorageVolumeMode: &blockMode,
				},
			}

			By("verifying block device path does not overlap with any volume mount path")
			mounts := blockReconciler.buildVolumeMounts(sbrConfig)
			devices := blockReconciler.buildVolumeDevices(sbrConfig)
			Expect(devices).To(HaveLen(1))
			devicePath := devices[0].DevicePath
			for _, m := range mounts {
				Expect(strings.HasPrefix(devicePath, m.MountPath)).To(BeFalse(),
					"block device path %q must not be under mount path %q — hostPath mount would shadow the volumeDevice",
					devicePath, m.MountPath)
			}
		})

		It("should mount host /dev at /host-dev and resolve the watchdog there in block mode", func() {
			blockMode := medik8sv1alpha1.SharedStorageVolumeModeBlock
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "block-hostdev-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass:      blockStorageClass,
					SharedStorageVolumeMode: &blockMode,
				},
			}

			By("verifying host /dev is mounted at /host-dev, never over /dev")
			mounts := blockReconciler.buildVolumeMounts(sbrConfig)
			var hostDev *corev1.VolumeMount
			for i := range mounts {
				Expect(mounts[i].MountPath).NotTo(Equal("/dev"),
					"a bind mount at /dev makes the OCI runtime skip creating the CSI block device node")
				if mounts[i].Name == "host-dev" {
					hostDev = &mounts[i]
				}
			}
			Expect(hostDev).NotTo(BeNil(), "block mode must mount host /dev at a side path")
			Expect(hostDev.MountPath).To(Equal(BlockModeHostDevMountPath))

			By("verifying the agent resolves the watchdog under /host-dev")
			args := blockReconciler.buildSBRAgentArgs(sbrConfig)
			Expect(args).To(ContainElement(
				fmt.Sprintf("--%s=%s/watchdog", agent.FlagWatchdogPath, BlockModeHostDevMountPath)))
		})

		It("should use volumeMounts for filesystem mode DaemonSet", func() {
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "fs-ds-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass: validSharedStorageClass,
				},
			}

			By("verifying volumeDevices is nil for filesystem mode")
			devices := blockReconciler.buildVolumeDevices(sbrConfig)
			Expect(devices).To(BeNil())

			By("verifying volumeMounts contains shared-storage")
			mounts := blockReconciler.buildVolumeMounts(sbrConfig)
			found := false
			for _, m := range mounts {
				if m.Name == "shared-storage" {
					found = true
					Expect(m.MountPath).To(Equal(agent.SharedStorageSBRDeviceDirectory))
				}
			}
			Expect(found).To(BeTrue(), "shared-storage mount not found in filesystem mode")
		})

		It("should build block init job with sbr-agent --init", func() {
			blockMode := medik8sv1alpha1.SharedStorageVolumeModeBlock
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "block-init-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass:      blockStorageClass,
					SharedStorageVolumeMode: &blockMode,
				},
			}

			job := blockReconciler.buildBlockInitJob(sbrConfig, "test-init-job", "test-pvc")

			By("verifying the init job uses the agent image")
			Expect(job.Spec.Template.Spec.Containers).To(HaveLen(1))
			container := job.Spec.Template.Spec.Containers[0]
			Expect(container.Image).To(Equal(testAgentImage))

			By("verifying --init flag is set")
			expectedInit := fmt.Sprintf("--%s=true", agent.FlagInit)
			Expect(container.Args).To(ContainElement(expectedInit))

			By("verifying --sbr-device points to block device path")
			expectedDevice := fmt.Sprintf("--%s=%s", agent.FlagSBRDevice, agent.SharedStorageBlockDevicePath)
			Expect(container.Args).To(ContainElement(expectedDevice))

			By("verifying volumeDevices is used instead of volumeMounts")
			Expect(container.VolumeMounts).To(BeNil())
			Expect(container.VolumeDevices).To(HaveLen(1))
			Expect(container.VolumeDevices[0].DevicePath).To(Equal(agent.SharedStorageBlockDevicePath))
		})

		It("should build filesystem init job with sbr-agent --init", func() {
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "fs-init-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass: blockStorageClass,
					// No SharedStorageVolumeMode — defaults to filesystem
				},
			}

			mountPath := sbrConfig.Spec.GetSharedStorageMountPath()
			job := blockReconciler.buildFSInitJob(sbrConfig, "test-fs-init-job", "test-pvc")

			By("verifying the init job uses the agent image")
			Expect(job.Spec.Template.Spec.Containers).To(HaveLen(1))
			container := job.Spec.Template.Spec.Containers[0]
			Expect(container.Image).To(Equal(testAgentImage))

			By("verifying --init flag is set")
			expectedInit := fmt.Sprintf("--%s=true", agent.FlagInit)
			Expect(container.Args).To(ContainElement(expectedInit))

			By("verifying --sbr-device points to mount path (directory for auto-detection)")
			expectedDevice := fmt.Sprintf("--%s=%s", agent.FlagSBRDevice, mountPath)
			Expect(container.Args).To(ContainElement(expectedDevice))

			By("verifying volumeMounts is used instead of volumeDevices")
			Expect(container.VolumeDevices).To(BeNil())
			Expect(container.VolumeMounts).To(HaveLen(1))
			Expect(container.VolumeMounts[0].Name).To(Equal("shared-storage"))
			Expect(container.VolumeMounts[0].MountPath).To(Equal(mountPath))

			By("verifying PVC volume is configured")
			Expect(job.Spec.Template.Spec.Volumes).To(HaveLen(1))
			Expect(job.Spec.Template.Spec.Volumes[0].PersistentVolumeClaim.ClaimName).To(Equal("test-pvc"))

			By("verifying resource requests and limits")
			Expect(container.Resources.Requests).ToNot(BeEmpty())
			Expect(container.Resources.Limits).ToNot(BeEmpty())
		})

		It("should set volumeMode Block on PVC for block mode", func() {
			blockMode := medik8sv1alpha1.SharedStorageVolumeModeBlock
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "block-pvc-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass:      blockStorageClass,
					SharedStorageVolumeMode: &blockMode,
				},
			}
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			_, err := blockReconciler.ensurePVC(ctx, sbrConfig, logr.Discard())
			Expect(err).NotTo(HaveOccurred())

			pvc := &corev1.PersistentVolumeClaim{}
			pvcName := sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name)
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: pvcName, Namespace: blockNamespace}, pvc)).To(Succeed())
			Expect(pvc.Spec.VolumeMode).NotTo(BeNil())
			Expect(*pvc.Spec.VolumeMode).To(Equal(corev1.PersistentVolumeBlock))
		})

		It("should not set volumeMode on PVC for filesystem mode", func() {
			sbrConfig := &medik8sv1alpha1.StorageBasedRemediationConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "fs-pvc-test", Namespace: blockNamespace},
				Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
					SharedStorageClass: validSharedStorageClass,
				},
			}
			Expect(k8sClient.Create(ctx, sbrConfig)).To(Succeed())

			_, err := blockReconciler.ensurePVC(ctx, sbrConfig, logr.Discard())
			Expect(err).NotTo(HaveOccurred())

			pvc := &corev1.PersistentVolumeClaim{}
			pvcName := sbrConfig.Spec.GetSharedStoragePVCName(sbrConfig.Name)
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: pvcName, Namespace: blockNamespace}, pvc)).To(Succeed())
			// API server defaults VolumeMode to Filesystem when not explicitly set
			Expect(pvc.Spec.VolumeMode).NotTo(BeNil())
			Expect(*pvc.Spec.VolumeMode).To(Equal(corev1.PersistentVolumeFilesystem))
		})
	})
})
