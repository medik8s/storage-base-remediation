package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/boundary"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
	"github.com/medik8s/storage-based-remediation/v5/internal/sbdprotocol"
)

var _ = Describe("Authorization boundary reboot observation", func() {
	It("invokes the target reboot command only for trusted requests with the same active fixtures", func() {
		suffix := fmt.Sprintf("%d", time.Now().UnixNano())
		operatorNS := "reboot-operator-" + suffix
		platformNS := "openshift-workload-availability-reboot-" + suffix
		foreignNS := "reboot-tenant-" + suffix
		for _, namespace := range []string{operatorNS, platformNS, foreignNS} {
			ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
			Expect(k8sClient.Create(ctx, ns)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, ns)).To(Succeed()) })
		}
		sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "reboot-sc-" + suffix},
			Provisioner: "openshift-storage.cephfs.csi.ceph.com"}
		Expect(k8sClient.Create(ctx, sc)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, sc)).To(Succeed()) })
		config := &medik8sv1alpha1.StorageBasedRemediationConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "reboot-config", Namespace: operatorNS},
			Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
				WatchdogPath: "/dev/watchdog", SharedStorageClass: sc.Name,
			},
		}
		Expect(k8sClient.Create(ctx, config)).To(Succeed())
		config.Status.StorageValidation = &medik8sv1alpha1.StorageValidationStatus{ConcurrentWriteable: new(true)}
		Expect(k8sClient.Status().Update(ctx, config)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, config)).To(Succeed()) })

		trust, err := boundary.NewTrust(operatorNS)
		Expect(err).NotTo(HaveOccurred())
		dir := GinkgoT().TempDir()
		heartbeat := mocks.NewMockBlockDevice(filepath.Join(dir, "heartbeat"), 1024*1024)
		fence := mocks.NewMockBlockDevice(filepath.Join(dir, "fence"), 1024*1024)
		nodeManager, err := sbdprotocol.NewNodeManager(heartbeat, sbdprotocol.NodeManagerConfig{
			ClusterName: "boundary-reboot", SyncInterval: time.Second, StaleNodeTimeout: time.Minute,
			Logger: logr.Discard(), FileLockingEnabled: true,
		})
		Expect(err).NotTo(HaveOccurred())
		peerName := "reboot-peer-" + suffix
		peerID, err := nodeManager.GetNodeIDForNode(peerName)
		Expect(err).NotTo(HaveOccurred())
		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "reboot-target-" + suffix}}
		Expect(k8sClient.Create(ctx, node)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, node)).To(Succeed()) })
		targetID, err := nodeManager.GetNodeIDForNode(node.Name)
		Expect(err).NotTo(HaveOccurred())

		// Intercept every command path before the real agent can request a host reboot.
		commandDir := filepath.Join(dir, "commands")
		Expect(os.Mkdir(commandDir, 0700)).To(Succeed())
		marker := filepath.Join(dir, "reboot-invocations")
		command := "#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> " + strconv.Quote(marker) + "\n"
		for _, name := range []string{"systemctl", "nsenter", "reboot", "sh"} {
			Expect(os.WriteFile(filepath.Join(commandDir, name), []byte(command), 0700)).To(Succeed())
		}
		GinkgoT().Setenv("PATH", commandDir)
		recorder := mocks.NewMockEventRecorder()
		target := &SBRAgent{
			ctx: ctx, trust: trust, nodeName: node.Name, nodeID: targetID,
			heartbeatDevice: heartbeat, fenceDevice: fence,
			recorder: recorder, recorderObject: node, rebootMethod: RebootMethodSystemctlReboot,
		}
		readTargetFence := func() error {
			if err := heartbeat.WritePeerHeartbeat(targetID, uint64(time.Now().UnixNano()), 1); err != nil {
				return err
			}
			return target.readOwnSlotForFenceMessage()
		}
		rebootCalls := func() int {
			data, err := os.ReadFile(marker)
			if os.IsNotExist(err) {
				return 0
			}
			Expect(err).NotTo(HaveOccurred())
			return len(strings.Split(strings.TrimSpace(string(data)), "\n"))
		}

		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
		})
		Expect(err).NotTo(HaveOccurred())
		peer := &SBRAgent{
			ctx: ctx, trust: trust, k8sClient: k8sClient, controllerManager: mgr,
			heartbeatDevice: heartbeat, fenceDevice: fence, nodeManager: nodeManager,
			nodeName: peerName, nodeID: peerID, controllerNamespace: suffix,
			sbrConfigName: config.Name, sbrConfigNamespace: config.Namespace,
		}
		Expect(peer.addSBRRemediationController()).To(Succeed())
		managerCtx, stop := context.WithCancel(ctx)
		managerDone := make(chan error, 1)
		go func() { managerDone <- mgr.Start(managerCtx) }()
		var stopOnce sync.Once
		stopManager := func() {
			stopOnce.Do(func() {
				stop()
				Eventually(managerDone, 10*time.Second).Should(Receive(Succeed()))
			})
		}
		DeferCleanup(stopManager)
		Expect(mgr.GetCache().WaitForCacheSync(managerCtx)).To(BeTrue())
		for _, fixture := range []struct {
			namespace string
			reboots   bool
		}{{foreignNS, false}, {operatorNS, true}, {platformNS, true}} {
			target.setSelfFenceDetected(false)
			_, err := fence.WriteAt(make([]byte, sbdprotocol.SBD_SLOT_SIZE), target.slotOffset(targetID))
			Expect(err).NotTo(HaveOccurred())
			Expect(heartbeat.WritePeerHeartbeat(targetID, uint64(time.Now().UnixNano()), 1)).To(Succeed())
			previousCalls := rebootCalls()
			request := &medik8sv1alpha1.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
				Name: node.Name, Namespace: fixture.namespace,
			}}
			Expect(k8sClient.Create(ctx, request)).To(Succeed())
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, request))).To(Succeed())
			})
			if !fixture.reboots {
				Eventually(func() bool {
					events := &corev1.EventList{}
					Expect(k8sClient.List(ctx, events, client.InNamespace(request.Namespace))).To(Succeed())
					for _, event := range events.Items {
						if event.InvolvedObject.UID == request.UID && event.Type == corev1.EventTypeWarning &&
							event.Reason == boundary.EventReasonUntrustedNamespace {
							return true
						}
					}
					return false
				}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())
				Consistently(func(g Gomega) {
					g.Expect(readTargetFence()).To(Succeed())
					g.Expect(rebootCalls()).To(Equal(previousCalls))
					g.Expect(target.isSelfFenceDetected()).To(BeFalse())
					g.Expect(recorder.GetEvents()).NotTo(ContainElement(
						HaveField("Reason", EventReasonSelfFenceInitiated)))
					current := &corev1.Node{}
					g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(node), current)).To(Succeed())
					g.Expect(current.Spec).To(Equal(node.Spec))
					currentRequest := &medik8sv1alpha1.StorageBasedRemediation{}
					g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(request), currentRequest)).To(Succeed())
					g.Expect(currentRequest.Finalizers).To(BeEmpty())
					g.Expect(currentRequest.Status.Conditions).To(BeEmpty())
				}, time.Second, 50*time.Millisecond).Should(Succeed())
			} else {
				Eventually(func(g Gomega) {
					g.Expect(readTargetFence()).To(Succeed())
					g.Expect(rebootCalls()).To(Equal(previousCalls + 1))
					g.Expect(target.isSelfFenceDetected()).To(BeTrue())
				}, 15*time.Second, 50*time.Millisecond).Should(Succeed())
				data, err := os.ReadFile(marker)
				Expect(err).NotTo(HaveOccurred())
				Expect(string(data)).To(ContainSubstring("systemctl reboot --force --force"))
				Expect(recorder.GetEvents()).To(ContainElement(HaveField("Reason", EventReasonSelfFenceInitiated)))
			}
			Expect(k8sClient.Delete(ctx, request)).To(Succeed())
			Eventually(func(g Gomega) {
				g.Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(request),
					&medik8sv1alpha1.StorageBasedRemediation{}))).To(BeTrue())
				current := &corev1.Node{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(node), current)).To(Succeed())
				g.Expect(current.Spec).To(Equal(node.Spec))
			}, 10*time.Second, 100*time.Millisecond).Should(Succeed())
		}
		stopManager()
	})
})
