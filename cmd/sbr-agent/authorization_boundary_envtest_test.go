package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/boundary"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
	"github.com/medik8s/storage-based-remediation/v5/internal/sbdprotocol"
)

const boundaryRebootObservation = 4 * time.Second

func boundaryRebootObjects(perNode bool) (*api.StorageBasedRemediationConfig, *corev1.Node, *boundary.Trust, []string) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	namespaces := []string{"reboot-tenant-" + suffix, "reboot-operator-" + suffix,
		"openshift-workload-availability-reboot-" + suffix}
	for _, namespace := range namespaces {
		object := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}}
		Expect(k8sClient.Create(ctx, object)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, object)).To(Succeed()) })
	}
	config := &api.StorageBasedRemediationConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "reboot-config", Namespace: namespaces[1]},
		Spec:       api.StorageBasedRemediationConfigSpec{SharedStorageClass: "reboot-storage"},
	}
	if perNode {
		config.Spec.SharedStorageVolumeMode = ptr.To(api.SharedStorageVolumeModeBlockPerNode)
	}
	Expect(k8sClient.Create(ctx, config)).To(Succeed())
	if !perNode {
		config.Status.StorageValidation = &api.StorageValidationStatus{ConcurrentWriteable: ptr.To(true)}
		Expect(k8sClient.Status().Update(ctx, config)).To(Succeed())
	}
	DeferCleanup(func() { Expect(k8sClient.Delete(ctx, config)).To(Succeed()) })
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "reboot-target-" + suffix}}
	Expect(k8sClient.Create(ctx, node)).To(Succeed())
	DeferCleanup(func() { Expect(k8sClient.Delete(ctx, node)).To(Succeed()) })
	if perNode {
		value, err := json.Marshal(blockpernode.ConfigurationOwner{
			Version: 1, NodeUID: node.UID, ConfigUID: config.UID, OwnershipGeneration: "1", Phase: blockpernode.Active,
		})
		Expect(err).NotTo(HaveOccurred())
		node.Annotations = map[string]string{blockpernode.OwnerAnnotation: string(value)}
		Expect(k8sClient.Update(ctx, node)).To(Succeed())
	}
	trust, err := boundary.NewTrust(config.Namespace)
	Expect(err).NotTo(HaveOccurred())
	return config, node, trust, namespaces
}

func startBoundaryRebootManager(mgr ctrl.Manager) func() {
	managerCtx, cancelManager := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- mgr.Start(managerCtx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancelManager()
			Eventually(done, 10*time.Second).Should(Receive(Succeed()))
		})
	}
	DeferCleanup(stop)
	Expect(mgr.GetCache().WaitForCacheSync(managerCtx)).To(BeTrue())
	return stop
}

func waitBoundaryRebootWarning(request *api.StorageBasedRemediation) {
	Eventually(func() bool {
		var events corev1.EventList
		Expect(k8sClient.List(ctx, &events, client.InNamespace(request.Namespace))).To(Succeed())
		for _, event := range events.Items {
			if event.InvolvedObject.UID == request.UID && event.Type == corev1.EventTypeWarning &&
				event.Reason == boundary.EventReasonUntrustedNamespace {
				return true
			}
		}
		return false
	}, 10*time.Second, 50*time.Millisecond).Should(BeTrue())
}

func releaseBoundaryRebootRequest(request *api.StorageBasedRemediation, node *corev1.Node) {
	Expect(k8sClient.Delete(ctx, request)).To(Succeed())
	Eventually(func(g Gomega) {
		g.Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(request),
			&api.StorageBasedRemediation{}))).To(BeTrue())
		current := &corev1.Node{}
		g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(node), current)).To(Succeed())
		g.Expect(current.Spec).To(Equal(node.Spec))
	}, 15*time.Second, 50*time.Millisecond).Should(Succeed())
}

var _ = Describe("Authorization boundary reboot observation", func() {
	It("executes the shared target fence reader and records a reboot only for trusted requests", func() {
		config, node, trust, namespaces := boundaryRebootObjects(false)
		dir := GinkgoT().TempDir()
		heartbeat := mocks.NewMockBlockDevice(filepath.Join(dir, "heartbeat"), 1024*1024)
		fence := mocks.NewMockBlockDevice(filepath.Join(dir, "fence"), 1024*1024)
		nodeMap, err := sbdprotocol.NewNodeManager(heartbeat, sbdprotocol.NodeManagerConfig{
			ClusterName: "boundary-reboot", SyncInterval: time.Second, StaleNodeTimeout: time.Minute,
			Logger: logr.Discard(), FileLockingEnabled: true,
		})
		Expect(err).NotTo(HaveOccurred())
		targetID, err := nodeMap.GetNodeIDForNode(node.Name)
		Expect(err).NotTo(HaveOccurred())
		peerID, err := nodeMap.GetNodeIDForNode("boundary-peer")
		Expect(err).NotTo(HaveOccurred())
		commandDir := filepath.Join(dir, "commands")
		Expect(os.Mkdir(commandDir, 0700)).To(Succeed())
		marker := filepath.Join(dir, "reboot-calls")
		command := "#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> " + strconv.Quote(marker) + "\n"
		// No executable in the selected production reboot sequence can reach the host.
		for _, name := range []string{"systemctl", "nsenter", "reboot", "sh"} {
			Expect(os.WriteFile(filepath.Join(commandDir, name), []byte(command), 0700)).To(Succeed())
		}
		GinkgoT().Setenv("PATH", commandDir)
		rebootCalls := func() []string {
			data, err := os.ReadFile(marker)
			if os.IsNotExist(err) {
				return nil
			}
			Expect(err).NotTo(HaveOccurred())
			return strings.Split(strings.TrimSpace(string(data)), "\n")
		}
		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
		})
		Expect(err).NotTo(HaveOccurred())
		peer := &SBRAgent{ctx: ctx, trust: trust, k8sClient: k8sClient, controllerManager: mgr,
			heartbeatDevice: heartbeat, fenceDevice: fence, nodeManager: nodeMap,
			nodeName: "boundary-peer", nodeID: peerID, controllerNamespace: config.Namespace,
			sbrConfigName: config.Name, sbrConfigNamespace: config.Namespace}
		Expect(peer.addSBRRemediationController()).To(Succeed())
		stop := startBoundaryRebootManager(mgr)
		for _, namespace := range namespaces {
			_, err := fence.WriteAt(make([]byte, sbdprotocol.SBD_SLOT_SIZE), int64(targetID)*sbdprotocol.SBD_SLOT_SIZE)
			Expect(err).NotTo(HaveOccurred())
			target := &SBRAgent{ctx: ctx, trust: trust, nodeName: node.Name, nodeID: targetID,
				heartbeatDevice: heartbeat, fenceDevice: fence, recorder: mocks.NewMockEventRecorder(),
				recorderObject: node, rebootMethod: RebootMethodSystemctlReboot}
			before := len(rebootCalls())
			request := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: namespace}}
			Expect(k8sClient.Create(ctx, request)).To(Succeed())
			if !trust.IsTrusted(namespace) {
				waitBoundaryRebootWarning(request)
			}
			Consistently(func(g Gomega) {
				g.Expect(heartbeat.WritePeerHeartbeat(targetID, uint64(time.Now().UnixNano()), 1)).To(Succeed())
				if !target.isSelfFenceDetected() {
					g.Expect(target.readOwnSlotForFenceMessage()).To(Succeed())
				}
				if !trust.IsTrusted(namespace) {
					g.Expect(rebootCalls()).To(HaveLen(before))
					g.Expect(target.isSelfFenceDetected()).To(BeFalse())
				}
			}, boundaryRebootObservation, 50*time.Millisecond).Should(Succeed())
			if trust.IsTrusted(namespace) {
				Expect(rebootCalls()).To(HaveLen(before + 1))
				Expect(rebootCalls()[before]).To(HaveSuffix("systemctl reboot --force --force"))
				Expect(target.isSelfFenceDetected()).To(BeTrue())
			}
			releaseBoundaryRebootRequest(request, node)
		}
		stop()
	})

	It("invokes the active requested executor only for trusted local-target BlockPerNode requests", func() {
		config, node, trust, namespaces := boundaryRebootObjects(true)
		const hostBootID = "11111111-1111-4111-8111-111111111111"
		for _, namespace := range namespaces {
			mgr, err := ctrl.NewManager(cfg, ctrl.Options{
				Scheme: k8sClient.Scheme(), Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
			})
			Expect(err).NotTo(HaveOccurred())
			gate, err := setupRemediationBoundary(mgr, trust)
			Expect(err).NotTo(HaveOccurred())
			reconciler := &controller.SBRRemediationReconciler{
				Gate: gate, Client: mgr.GetClient(), Scheme: mgr.GetScheme(), Recorder: mgr.GetEventRecorderFor("boundary-reboot"),
			}
			reconciler.SetOwnNodeInfo(1, node.Name)
			reconciler.SetSBRConfigRef(config.Name, config.Namespace)
			kube, err := kubernetes.NewForConfig(cfg)
			Expect(err).NotTo(HaveOccurred())
			reconciler.SetBlockPerNode(mgr.GetAPIReader(), noderestrictions.Writer{
				Nodes: kube.CoreV1().Nodes(),
				Retry: noderestrictions.Retry{Attempts: 3, Delay: time.Millisecond, CallTimeout: time.Second},
			})
			journal, err := bootunit.NewJournal(GinkgoT().TempDir())
			Expect(err).NotTo(HaveOccurred())
			var stops atomic.Int32
			var callsMu sync.Mutex
			var calls []string
			reconciler.SetRequestedExecutor(&blockpernode.RequestedExecutor{
				History: &blockPerNodeRequestedHistory{journal: journal}, BootID: func() string { return hostBootID },
				NewEpoch:    func() (string, error) { return "boundary-reboot", nil },
				StopFeeding: func() { stops.Add(1) },
				Reboot: func(reason string) {
					callsMu.Lock()
					defer callsMu.Unlock()
					calls = append(calls, reason)
				},
			})
			rebootCalls := func() []string {
				callsMu.Lock()
				defer callsMu.Unlock()
				return append([]string(nil), calls...)
			}
			Expect(reconciler.SetupWithManager(mgr, fmt.Sprintf("boundary-reboot-%d", time.Now().UnixNano()))).To(Succeed())
			stop := startBoundaryRebootManager(mgr)
			request := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
				Name: "generated-boundary-request", Namespace: namespace,
				Annotations: map[string]string{"remediation.medik8s.io/node-name": node.Name},
			}}
			Expect(k8sClient.Create(ctx, request)).To(Succeed())
			if !trust.IsTrusted(namespace) {
				waitBoundaryRebootWarning(request)
			}
			Consistently(func(g Gomega) {
				if !trust.IsTrusted(namespace) {
					g.Expect(rebootCalls()).To(BeEmpty())
					g.Expect(stops.Load()).To(BeZero())
					current := &corev1.Node{}
					g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(node), current)).To(Succeed())
					g.Expect(current.Spec).To(Equal(node.Spec))
				}
			}, boundaryRebootObservation, 50*time.Millisecond).Should(Succeed())
			if trust.IsTrusted(namespace) {
				Expect(rebootCalls()).To(Equal([]string{"requested reboot for remediation " + string(request.UID)}))
				Expect(stops.Load()).To(Equal(int32(1)))
				current := &api.StorageBasedRemediation{}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(request), current)).To(Succeed())
				Expect(current.Status.NodeUID).To(Equal(node.UID))
				Expect(current.Status.ConfigUID).To(Equal(config.UID))
				Expect(current.Status.BeforeBootID).To(Equal(hostBootID))
				Expect(current.GetCondition(api.SBRRemediationConditionAccepted).Status).To(Equal(metav1.ConditionTrue))
			}
			releaseBoundaryRebootRequest(request, node)
			stop()
		}
	})
})
