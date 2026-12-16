package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/boundary"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	runtimecontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
	"github.com/medik8s/storage-based-remediation/v5/internal/sbdprotocol"
)

type boundaryConflictClient struct {
	client.Client
	attempts atomic.Int32
}

func (c *boundaryConflictClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if obj.GetNamespace() == "tenant" && !obj.GetDeletionTimestamp().IsZero() && c.attempts.Add(1) == 1 {
		return apierrors.NewConflict(schema.GroupResource{Resource: "storagebasedremediations"}, obj.GetName(), errors.New("another agent patched"))
	}
	return c.Client.Patch(ctx, obj, patch, opts...)
}

func TestRegisteredRemediationBoundary(t *testing.T) {
	for _, bpn := range []bool{false, true} {
		for _, namespace := range []string{"sbr-operator-system", "openshift-workload-availability-eu", "tenant"} {
			t.Run(fmt.Sprintf("block-per-node=%v/%s", bpn, namespace), func(t *testing.T) {
				f := newOperatorCacheFixture(t)
				config := &api.StorageBasedRemediationConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "boundary", Namespace: "sbr-operator-system"},
					Spec:       api.StorageBasedRemediationConfigSpec{SharedStorageClass: "rwx"},
				}
				if bpn {
					config.Spec.SharedStorageVolumeMode = ptr.To(api.SharedStorageVolumeModeBlockPerNode)
					config.Spec.PeerCordonDelay = &metav1.Duration{Duration: time.Millisecond}
					config.Spec.PeerOOSDelay = &metav1.Duration{Duration: time.Millisecond}
				}
				f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: config.Namespace}})
				if namespace != config.Namespace {
					f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})
				}
				f.create(config)
				if !bpn {
					config.Status.StorageValidation = &api.StorageValidationStatus{ConcurrentWriteable: ptr.To(true)}
					if err := f.client.Status().Update(f.ctx, config); err != nil {
						t.Fatal(err)
					}
				}
				target := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker-2"}}
				f.create(target)
				if bpn {
					value, err := json.Marshal(blockpernode.ConfigurationOwner{
						Version: 1, NodeUID: target.UID, ConfigUID: config.UID, OwnershipGeneration: "1", Phase: blockpernode.Active,
					})
					if err != nil {
						t.Fatal(err)
					}
					target.Annotations = map[string]string{blockpernode.OwnerAnnotation: string(value)}
					if err := f.client.Update(f.ctx, target); err != nil {
						t.Fatal(err)
					}
				}
				initialNode := target.DeepCopy()
				mgr, err := ctrl.NewManager(f.config, ctrl.Options{Scheme: f.scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
				if err != nil {
					t.Fatal(err)
				}
				trust, err := boundary.NewTrust(config.Namespace)
				if err != nil {
					t.Fatal(err)
				}
				conflicts := &boundaryConflictClient{Client: mgr.GetClient()}
				gate, err := boundary.NewGate(trust, boundary.WithClient(conflicts),
					boundary.WithRecorder(mgr.GetEventRecorderFor("boundary")), boundary.WithKind("StorageBasedRemediation"),
					boundary.WithOwnedFinalizers(SBRRemediationFinalizer))
				if err != nil {
					t.Fatal(err)
				}
				heartbeat := mocks.NewMockBlockDevice(filepath.Join(t.TempDir(), "heartbeat"), 1024*1024)
				fence := mocks.NewMockBlockDevice(filepath.Join(t.TempDir(), "fence"), 1024*1024)
				nodeMap, err := sbdprotocol.NewNodeManager(heartbeat, sbdprotocol.NodeManagerConfig{
					ClusterName: "boundary", SyncInterval: time.Minute, StaleNodeTimeout: time.Hour,
					Logger: logr.Discard(), FileLockingEnabled: true,
				})
				if err != nil {
					t.Fatal(err)
				}
				targetID, err := nodeMap.GetNodeIDForNode(target.Name)
				if err != nil {
					t.Fatal(err)
				}
				ownID, err := nodeMap.GetNodeIDForNode("worker-1")
				if err != nil {
					t.Fatal(err)
				}
				copies := 1
				if namespace == "tenant" && !bpn {
					copies = 2
				}
				for i := 0; i < copies; i++ {
					r := &SBRRemediationReconciler{Gate: gate, Client: mgr.GetClient(), Scheme: f.scheme, Recorder: mgr.GetEventRecorderFor("boundary")}
					r.SetOwnNodeInfo(ownID, "worker-1")
					r.SetNodeManager(nodeMap)
					r.SetSBRDevices(heartbeat, fence)
					r.SetSBRConfigRef(config.Name, config.Namespace)
					if bpn {
						kube, err := kubernetes.NewForConfig(f.config)
						if err != nil {
							t.Fatal(err)
						}
						r.SetBlockPerNode(mgr.GetAPIReader(), noderestrictions.Writer{
							Nodes: kube.CoreV1().Nodes(), Retry: noderestrictions.Retry{Attempts: 3, Delay: time.Millisecond, CallTimeout: time.Second},
						})
					}
					if err := r.SetupWithManager(mgr, fmt.Sprintf("boundary-%d-%d", time.Now().UnixNano(), i)); err != nil {
						t.Fatal(err)
					}
				}
				ctx, cancel := context.WithCancel(f.ctx)
				done := make(chan struct{})
				go func() { defer close(done); _ = mgr.Start(ctx) }()
				t.Cleanup(func() { cancel(); <-done })
				if !mgr.GetCache().WaitForCacheSync(ctx) {
					t.Fatal("remediation cache did not synchronize")
				}
				for _, kind := range []client.Object{&api.StorageBasedRemediationConfig{}, &api.StorageBasedRemediation{}} {
					if _, err := mgr.GetCache().GetInformer(ctx, kind); err != nil {
						t.Fatal(err)
					}
				}
				request := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: target.Name, Namespace: namespace}}
				if bpn {
					request.Name = "generated-request"
					request.Annotations = map[string]string{"remediation.medik8s.io/node-name": target.Name}
				}
				beforeFence := append([]byte(nil), fence.GetData()...)
				f.create(request)
				if namespace != "tenant" {
					cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
						if f.client.Get(ctx, client.ObjectKeyFromObject(request), request) != nil {
							return false
						}
						if bpn {
							return request.Status.NodeUID == target.UID && request.Status.ConfigUID == config.UID &&
								request.GetCondition(api.SBRRemediationConditionAccepted) != nil
						}
						buf := make([]byte, sbdprotocol.SBD_HEADER_SIZE)
						_, _ = fence.ReadAt(buf, int64(targetID)*sbdprotocol.SBD_SLOT_SIZE)
						header, err := sbdprotocol.Unmarshal(buf)
						return err == nil && header.Type == sbdprotocol.SBD_MSG_TYPE_FENCE
					}, "trusted remediation did not reach normal processing")
					return
				}
				cacheEventually(t, time.Now().Add(20*time.Second), func() bool { return boundaryWarning(f, request) }, "foreign remediation received no Gate event")
				assertInactive := func() {
					t.Helper()
					if err := f.client.Get(ctx, client.ObjectKeyFromObject(request), request); err != nil {
						t.Fatal(err)
					}
					if len(request.Status.Conditions) != 0 || request.Status.NodeUID != "" || request.Status.ConfigUID != "" {
						t.Fatalf("foreign request received status: %+v", request.Status)
					}
					live := &corev1.Node{}
					if err := f.client.Get(ctx, client.ObjectKeyFromObject(target), live); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(live.Spec, initialNode.Spec) || !reflect.DeepEqual(live.Status, initialNode.Status) ||
						!reflect.DeepEqual(live.Annotations, initialNode.Annotations) ||
						!bytes.Equal(beforeFence, fence.GetData()) {
						t.Fatal("foreign request changed the node or fence device")
					}
				}
				assertInactive()
				if len(request.Finalizers) != 0 {
					t.Fatal("foreign request acquired a finalizer")
				}
				request.Finalizers = []string{SBRRemediationFinalizer, "example.test/keep"}
				if err := f.client.Update(ctx, request); err != nil {
					t.Fatal(err)
				}
				if err := f.client.Delete(ctx, request); err != nil {
					t.Fatal(err)
				}
				cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
					return f.client.Get(ctx, client.ObjectKeyFromObject(request), request) == nil &&
						slices.Equal(request.Finalizers, []string{"example.test/keep"})
				}, "foreign remediation retained its owned finalizer")
				if conflicts.attempts.Load() < 2 {
					t.Fatal("the manager did not retry the finalizer conflict")
				}
				assertInactive()
				ownNode := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Namespace: namespace, Finalizers: []string{SBRRemediationFinalizer}}}
				f.create(ownNode)
				cacheEventually(t, time.Now().Add(20*time.Second), func() bool { return boundaryWarning(f, ownNode) }, "own-node shortcut bypassed the gate")
				if err := f.client.Delete(ctx, ownNode); err != nil {
					t.Fatal(err)
				}
				cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
					return apierrors.IsNotFound(f.client.Get(ctx, client.ObjectKeyFromObject(ownNode), ownNode))
				}, "foreign request with only the owned finalizer did not disappear")
			})
		}
	}
}

type boundaryDeletionClient struct {
	client.Client
	request        client.ObjectKey
	delegated      sync.Map
	delegatedReads atomic.Int32
	crWrites       atomic.Int32
	orphanWrites   atomic.Int32
}

func (c *boundaryDeletionClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := c.Client.Get(ctx, key, obj, opts...)
	if _, request := obj.(*api.StorageBasedRemediation); request && err == nil && key == c.request {
		c.delegatedReads.Add(1)
		c.delegated.Store(runtimecontroller.ReconcileIDFromContext(ctx), true)
	}
	return err
}

func (c *boundaryDeletionClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if _, node := obj.(*corev1.Node); node {
		c.crWrites.Add(1)
	}
	return c.Client.Update(ctx, obj, opts...)
}

type boundaryDeletionNodes struct {
	noderestrictions.NodeClient
	observer *boundaryDeletionClient
}

func (n boundaryDeletionNodes) Patch(ctx context.Context, name string, kind types.PatchType, data []byte,
	options metav1.PatchOptions, subresources ...string) (*corev1.Node, error) {
	if _, cr := n.observer.delegated.Load(runtimecontroller.ReconcileIDFromContext(ctx)); !cr {
		// A foreign synthetic owner is absent from trusted evidence. Observe its authorized orphan route separately.
		n.observer.orphanWrites.Add(1)
		return nil, errors.New("the synthetic orphan observer holds this write")
	}
	n.observer.crWrites.Add(1)
	return n.NodeClient.Patch(ctx, name, kind, data, options, subresources...)
}

func TestRegisteredRemediationDeletionBoundary(t *testing.T) {
	for _, bpn := range []bool{false, true} {
		for _, namespace := range []string{"sbr-operator-system", "openshift-workload-availability-eu", "tenant"} {
			t.Run(fmt.Sprintf("block-per-node=%v/%s", bpn, namespace), func(t *testing.T) {
				f := newOperatorCacheFixture(t)
				config := &api.StorageBasedRemediationConfig{
					ObjectMeta: metav1.ObjectMeta{Name: "deletion", Namespace: "sbr-operator-system"},
					Spec:       api.StorageBasedRemediationConfigSpec{SharedStorageClass: "synthetic"},
				}
				if bpn {
					config.Spec.SharedStorageVolumeMode = ptr.To(api.SharedStorageVolumeModeBlockPerNode)
				}
				f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: config.Namespace}})
				if namespace != config.Namespace {
					f.create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})
				}
				f.create(config)
				node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "synthetic-deletion-target",
					Annotations: map[string]string{"example.test/unchanged": "present"}},
					Spec: corev1.NodeSpec{Unschedulable: true, Taints: []corev1.Taint{{
						Key: corev1.TaintNodeOutOfService, Value: "nodeshutdown", Effect: corev1.TaintEffectNoExecute,
					}}},
				}
				f.create(node)
				node.Status.Conditions = []corev1.NodeCondition{{
					Type: bootunit.RejoinConditionType, Status: corev1.ConditionTrue, Reason: "SyntheticRejoin",
					LastHeartbeatTime: metav1.Now(), LastTransitionTime: metav1.Now(),
				}}
				if err := f.client.Status().Update(f.ctx, node); err != nil {
					t.Fatal(err)
				}
				request := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
					Name: node.Name, Namespace: namespace, Finalizers: []string{SBRRemediationFinalizer, "example.test/keep"},
				}}
				f.create(request)
				request.Status.NodeUID, request.Status.ConfigUID = node.UID, config.UID
				request.SetCondition(api.SBRRemediationConditionAccepted, metav1.ConditionTrue, "TargetConfirmedCordon", "Synthetic acceptance")
				now := metav1.Now()
				request.Status.OOSConfirmedAt = &now
				if err := f.client.Status().Update(f.ctx, request); err != nil {
					t.Fatal(err)
				}
				beforeStatus := request.Status.DeepCopy()
				if bpn {
					owned, err := json.Marshal(noderestrictions.Record{
						CordonOwnerUID: request.UID, OOSOwnerUID: request.UID,
					})
					if err != nil {
						t.Fatal(err)
					}
					node.Annotations[noderestrictions.AnnotationKey] = string(owned)
					if err := f.client.Update(f.ctx, node); err != nil {
						t.Fatal(err)
					}
				}
				before := node.DeepCopy()
				if err := f.client.Delete(f.ctx, request); err != nil {
					t.Fatal(err)
				}
				mgr, err := ctrl.NewManager(f.config, ctrl.Options{
					Scheme: f.scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
				})
				if err != nil {
					t.Fatal(err)
				}
				observer := &boundaryDeletionClient{Client: mgr.GetClient(), request: client.ObjectKeyFromObject(request)}
				gate := testBoundaryGate(t, config.Namespace, mgr.GetClient(), SBRRemediationFinalizer)
				r := &SBRRemediationReconciler{Client: observer, Scheme: f.scheme, Gate: gate}
				r.SetOwnNodeInfo(1, "synthetic-peer")
				r.SetSBRConfigRef(config.Name, config.Namespace)
				if bpn {
					kube, err := kubernetes.NewForConfig(f.config)
					if err != nil {
						t.Fatal(err)
					}
					r.SetBlockPerNode(mgr.GetAPIReader(), noderestrictions.Writer{
						Nodes: boundaryDeletionNodes{NodeClient: kube.CoreV1().Nodes(), observer: observer},
						Retry: noderestrictions.Retry{Attempts: 1, CallTimeout: time.Second},
					})
				}
				if err := r.SetupWithManager(mgr, fmt.Sprintf("synthetic-deletion-%d", time.Now().UnixNano())); err != nil {
					t.Fatal(err)
				}
				managerCtx, cancel := context.WithCancel(f.ctx)
				done := make(chan struct{})
				go func() { defer close(done); _ = mgr.Start(managerCtx) }()
				t.Cleanup(func() { cancel(); <-done })
				cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
					return f.client.Get(f.ctx, client.ObjectKeyFromObject(request), request) == nil &&
						slices.Equal(request.Finalizers, []string{"example.test/keep"})
				}, "the synthetic terminating request retained the owned finalizer")
				if bpn && namespace == "tenant" {
					cacheEventually(t, time.Now().Add(20*time.Second), func() bool {
						return observer.orphanWrites.Load() > 0
					}, "the separate synthetic orphan observer did not run")
				}
				if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(node), node); err != nil {
					t.Fatal(err)
				}
				if namespace == "tenant" {
					if observer.delegatedReads.Load() != 0 || observer.crWrites.Load() != 0 ||
						!reflect.DeepEqual(&request.Status, beforeStatus) ||
						!reflect.DeepEqual(node.Spec, before.Spec) ||
						!reflect.DeepEqual(node.Status, before.Status) || !reflect.DeepEqual(node.Annotations, before.Annotations) {
						t.Fatal("foreign CR deletion changed the synthetic Node")
					}
				} else {
					if observer.crWrites.Load() == 0 || node.Spec.Unschedulable || slices.ContainsFunc(node.Spec.Taints,
						func(taint corev1.Taint) bool { return taint.Key == corev1.TaintNodeOutOfService }) {
						t.Fatal("the trusted deletion did not activate Node cleanup")
					}
					if bpn {
						if _, exists := node.Annotations[noderestrictions.AnnotationKey]; exists {
							t.Fatal("trusted BlockPerNode deletion retained a synthetic restriction owner")
						}
						for _, condition := range node.Status.Conditions {
							if condition.Type == bootunit.RejoinConditionType && condition.Status == corev1.ConditionTrue {
								t.Fatal("trusted BlockPerNode deletion retained the rejoin condition")
							}
						}
					}
				}
			})
		}
	}
}
