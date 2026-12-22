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
	"context"
	"sync"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

// cleanupScanRegistry tracks the cleanup scans that are in flight, so a
// watch event that invalidates a scan can cancel it at once. Entries are
// keyed by the remediation CR UID; a cancellation callback never changes a
// Node or removes a finalizer: it only ends the scan's context, and the
// reconcile that owned the scan reacts by reading live state.
type cleanupScanRegistry struct {
	mu      sync.Mutex
	entries map[types.UID]cleanupScanEntry
}

// cleanupScanEntry is one registered scan.
type cleanupScanEntry struct {
	key       types.NamespacedName
	configUID types.UID
	nodeName  string
	nodeUID   types.UID
	cancel    context.CancelFunc
}

func newCleanupScanRegistry() *cleanupScanRegistry {
	return &cleanupScanRegistry{entries: map[types.UID]cleanupScanEntry{}}
}

// register records the scan and returns how to remove it. The scan also
// names its bound Node identity, so a Node event that invalidated that
// identity can cancel it.
func (r *cleanupScanRegistry) register(
	crUID types.UID, key types.NamespacedName, configUID types.UID,
	nodeName string, nodeUID types.UID, cancel context.CancelFunc,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[crUID] = cleanupScanEntry{
		key: key, configUID: configUID, nodeName: nodeName, nodeUID: nodeUID, cancel: cancel,
	}
}

// unregister removes the scan entry. It is a no-op when the scan already
// ended, including after a cancellation pass removed the entry.
func (r *cleanupScanRegistry) unregister(crUID types.UID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.entries, crUID)
}

// cancelForCR cancels the scan of the CR with the UID, when one is running.
func (r *cleanupScanRegistry) cancelForCR(crUID types.UID) {
	r.mu.Lock()
	entry, found := r.entries[crUID]
	r.mu.Unlock()
	if found && entry.cancel != nil {
		entry.cancel()
	}
}

// cancelForConfig cancels every scan bound to the configuration with the UID.
func (r *cleanupScanRegistry) cancelForConfig(configUID types.UID) {
	r.mu.Lock()
	var entries []cleanupScanEntry
	for uid, entry := range r.entries {
		if entry.configUID == configUID {
			entries = append(entries, entry)
			delete(r.entries, uid)
		}
	}
	r.mu.Unlock()
	for _, entry := range entries {
		if entry.cancel != nil {
			entry.cancel()
		}
	}
}

// cancelInvalidatedNode cancels every scan whose bound Node identity no
// longer matches the Node that produced the event. A liveUID of empty means
// the Node is gone, so every scan bound to its name is invalidated; a
// non-empty liveUID keeps the scans bound to that identity and cancels the
// scans of a replaced Node under the same name.
func (r *cleanupScanRegistry) cancelInvalidatedNode(nodeName string, liveUID types.UID) {
	if nodeName == "" {
		return
	}
	r.mu.Lock()
	var cancels []context.CancelFunc
	for uid, entry := range r.entries {
		if entry.nodeName != nodeName {
			continue
		}
		if liveUID != "" && entry.nodeUID == liveUID {
			continue
		}
		cancels = append(cancels, entry.cancel)
		delete(r.entries, uid)
	}
	r.mu.Unlock()
	for _, cancel := range cancels {
		if cancel != nil {
			cancel()
		}
	}
}

// setupBlockPerNodeCleanupWatches adds the BlockPerNode-only watch wiring:
// remediation CRs through a handler that also cancels affected scans, the
// configurations that bound them, and the Nodes that carry them. Watch
// handlers schedule reconciliation; live reads inside the reconcile make
// every decision. Outside BlockPerNode the controller keeps its shared-mode
// watches untouched.
func (r *SBRRemediationReconciler) setupBlockPerNodeCleanupWatches(
	mgr ctrl.Manager, blder *builder.Builder,
) error {
	// The bound-request indexes let the configuration and Node handlers
	// select reconciliation keys from the manager's cache alone: the Node
	// handler looks up requests by their saved Node UID and by the name of
	// the Node they target.
	for field, extract := range map[string]func(*medik8sv1alpha1.StorageBasedRemediation) []string{
		"status.configUID": func(sbr *medik8sv1alpha1.StorageBasedRemediation) []string {
			return []string{string(sbr.Status.ConfigUID)}
		},
		"status.nodeUID": func(sbr *medik8sv1alpha1.StorageBasedRemediation) []string {
			return []string{string(sbr.Status.NodeUID)}
		},
		"targetNodeName": func(sbr *medik8sv1alpha1.StorageBasedRemediation) []string {
			return []string{targetNodeName(sbr)}
		},
	} {
		if err := mgr.GetFieldIndexer().IndexField(context.Background(),
			&medik8sv1alpha1.StorageBasedRemediation{}, field,
			func(object client.Object) []string {
				return extract(object.(*medik8sv1alpha1.StorageBasedRemediation))
			}); err != nil {
			return err
		}
	}

	// The remediation request itself: enqueue like the default handler, and
	// also cancel the scan that events invalidated.
	blder.Watches(&medik8sv1alpha1.StorageBasedRemediation{}, r.cleanupRequestHandler())

	// The bound configuration: cancel its scans when it stops permitting this
	// policy, and enqueue the requests that are bound to it.
	blder.Watches(&medik8sv1alpha1.StorageBasedRemediationConfig{},
		handler.EnqueueRequestsFromMapFunc(r.mapConfigEvent), builder.WithPredicates(configPermitsCleanupChange{}))

	// The target Nodes: enqueue the requests that name the Node or are bound
	// to its UID, and cancel the scans whose bound Node identity the event
	// invalidated: a deleted Node, or a replacement with a new UID under the
	// same name, ends every scan bound to the old identity.
	blder.Watches(&corev1.Node{}, r.cleanupNodeHandler())
	return nil
}

// cleanupRequestHandler enqueues the request that changed, and cancels the
// scan that the change invalidated. On deletion it also enqueues the target
// Node for orphan reconciliation. The reporting annotation alone cancels
// nothing and enqueues nothing: it cannot change cleanup eligibility, and a
// report reservation would otherwise re-run a full scan on every peer for
// the cost of an annotation write.
func (r *SBRRemediationReconciler) cleanupRequestHandler() handler.EventHandler {
	return handler.Funcs{
		CreateFunc: func(_ context.Context, e event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueueRequest(q, e.Object)
		},
		UpdateFunc: func(ctx context.Context, e event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			oldRequest, okOld := e.ObjectOld.(*medik8sv1alpha1.StorageBasedRemediation)
			newRequest, okNew := e.ObjectNew.(*medik8sv1alpha1.StorageBasedRemediation)
			if okOld && okNew && cleanupReportingOnlyChange(oldRequest, newRequest) {
				return
			}
			enqueueRequest(q, e.ObjectNew)
			r.cancelScanOnChange(e.ObjectOld, e.ObjectNew)
			log.FromContext(ctx).V(1).Info("BlockPerNode request event", "request", nameOf(e.ObjectNew))
		},
		DeleteFunc: func(_ context.Context, e event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueueRequest(q, e.Object)
			if sbr, ok := e.Object.(*medik8sv1alpha1.StorageBasedRemediation); ok {
				r.cleanupScans.cancelForCR(sbr.UID)
				if nodeName := targetNodeName(sbr); nodeName != "" {
					q.Add(reconcile.Request{NamespacedName: types.NamespacedName{Name: nodeName}})
				}
			}
		},
		GenericFunc: func(_ context.Context, e event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueueRequest(q, e.Object)
		},
	}
}

// cleanupReportingOnlyChange reports whether an update changed nothing but
// the reporting annotation: such an update cannot change cleanup
// eligibility, so it must not enqueue another peer reconciliation.
func cleanupReportingOnlyChange(oldRequest, newRequest *medik8sv1alpha1.StorageBasedRemediation) bool {
	if oldRequest.UID != newRequest.UID {
		return false
	}
	annotations := func(request *medik8sv1alpha1.StorageBasedRemediation) map[string]string {
		copied := map[string]string{}
		for key, value := range request.Annotations {
			if key != cleanupFindingsHashAnnotation {
				copied[key] = value
			}
		}
		return copied
	}
	return equality.Semantic.DeepEqual(oldRequest.Spec, newRequest.Spec) &&
		equality.Semantic.DeepEqual(oldRequest.Status, newRequest.Status) &&
		equality.Semantic.DeepEqual(oldRequest.Labels, newRequest.Labels) &&
		equality.Semantic.DeepEqual(annotations(oldRequest), annotations(newRequest)) &&
		equality.Semantic.DeepEqual(oldRequest.Finalizers, newRequest.Finalizers) &&
		oldRequest.DeletionTimestamp.Equal(newRequest.DeletionTimestamp)
}

func enqueueRequest(q workqueue.TypedRateLimitingInterface[reconcile.Request], object client.Object) {
	if object == nil {
		return
	}
	q.Add(reconcile.Request{NamespacedName: types.NamespacedName{
		Namespace: object.GetNamespace(), Name: object.GetName(),
	}})
}

func nameOf(object client.Object) types.NamespacedName {
	if object == nil {
		return types.NamespacedName{}
	}
	return types.NamespacedName{Namespace: object.GetNamespace(), Name: object.GetName()}
}

// cancelScanOnChange cancels the scan of a request whose live state removed
// its cleanup eligibility: deletion, a moved target, a lost finalizer, a
// changed saved binding or acceptance, a changed confirmation time, or a new
// terminal result. The reporting annotation is excluded on purpose.
func (r *SBRRemediationReconciler) cancelScanOnChange(oldObject, newObject client.Object) {
	oldRequest, okOld := oldObject.(*medik8sv1alpha1.StorageBasedRemediation)
	newRequest, okNew := newObject.(*medik8sv1alpha1.StorageBasedRemediation)
	if !okOld || !okNew || oldRequest.UID != newRequest.UID {
		// A replacement destroyed the old request's identity, including the
		// delete-and-recreate case that a watch reports as one update. The
		// running scan is registered under the OLD UID, so that UID is the
		// one the cancellation must reach. The new UID is cancelled as well:
		// a scan that an earlier reconcile of the replacement registered
		// also observes the replacement.
		if okOld {
			r.cleanupScans.cancelForCR(oldRequest.UID)
		}
		if okNew && oldRequest.UID != newRequest.UID {
			r.cleanupScans.cancelForCR(newRequest.UID)
		}
		return
	}
	switch {
	case !newRequest.DeletionTimestamp.IsZero(),
		targetNodeName(oldRequest) != targetNodeName(newRequest),
		hasFinalizer(oldRequest) && !hasFinalizer(newRequest),
		oldRequest.Status.NodeUID != newRequest.Status.NodeUID,
		oldRequest.Status.ConfigUID != newRequest.Status.ConfigUID,
		!sameAcceptedCondition(oldRequest, newRequest),
		!equalTimes(oldRequest.Status.OOSConfirmedAt, newRequest.Status.OOSConfirmedAt),
		!sameTerminalResult(oldRequest, newRequest):
		r.cleanupScans.cancelForCR(newRequest.UID)
	}
}

func hasFinalizer(sbr *medik8sv1alpha1.StorageBasedRemediation) bool {
	for _, finalizer := range sbr.Finalizers {
		if finalizer == SBRRemediationFinalizer {
			return true
		}
	}
	return false
}

// sameAcceptedCondition compares the acceptance facts that OOS eligibility
// depends on: presence, status, and transition time.
func sameAcceptedCondition(a, b *medik8sv1alpha1.StorageBasedRemediation) bool {
	return sameConditionFacts(
		a.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted),
		b.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted))
}

// sameTerminalResult compares the presence and facts of the terminal result.
func sameTerminalResult(a, b *medik8sv1alpha1.StorageBasedRemediation) bool {
	return sameConditionFacts(
		a.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded),
		b.GetCondition(medik8sv1alpha1.SBRRemediationConditionSucceeded)) &&
		sameConditionFacts(
			a.GetCondition(medik8sv1alpha1.SBRRemediationConditionFencingSucceeded),
			b.GetCondition(medik8sv1alpha1.SBRRemediationConditionFencingSucceeded))
}

func sameConditionFacts(a, b *metav1.Condition) bool {
	switch {
	case a == nil || b == nil:
		return a == nil && b == nil
	default:
		return a.Status == b.Status && a.Reason == b.Reason &&
			a.LastTransitionTime.Equal(&b.LastTransitionTime)
	}
}

func equalTimes(a, b *metav1.Time) bool {
	presentA, presentB := a != nil, b != nil
	if presentA != presentB {
		return false
	}
	return !presentA || a.Equal(b)
}

// configPermitsCleanupChange passes configuration events that can change
// whether this policy may act: entering detect-only mode, starting deletion,
// or leaving BlockPerNode mode. Status-only updates pass nothing: they
// cannot change cleanup eligibility, and cancelling bound scans for them
// only takes away their chance to finish early.
type configPermitsCleanupChange struct{}

func (configPermitsCleanupChange) Create(_ event.CreateEvent) bool { return false }
func (configPermitsCleanupChange) Delete(_ event.DeleteEvent) bool { return true }
func (configPermitsCleanupChange) Update(e event.UpdateEvent) bool {
	oldConfig, okOld := e.ObjectOld.(*medik8sv1alpha1.StorageBasedRemediationConfig)
	newConfig, okNew := e.ObjectNew.(*medik8sv1alpha1.StorageBasedRemediationConfig)
	if !okOld || !okNew {
		return true
	}
	return oldConfig.Spec.IsBlockPerNodeMode() != newConfig.Spec.IsBlockPerNodeMode() ||
		oldConfig.Spec.GetDetectOnlyMode() != newConfig.Spec.GetDetectOnlyMode() ||
		!oldConfig.DeletionTimestamp.Equal(newConfig.DeletionTimestamp)
}
func (configPermitsCleanupChange) Generic(_ event.GenericEvent) bool { return false }

// mapConfigEvent cancels the scans bound to a configuration that no longer
// permits this policy, and enqueues every request bound to it. The events
// only trigger reconciliation: every action re-checks live state.
func (r *SBRRemediationReconciler) mapConfigEvent(
	ctx context.Context, object client.Object,
) []reconcile.Request {
	config, ok := object.(*medik8sv1alpha1.StorageBasedRemediationConfig)
	if !ok || r.cleanupScans == nil {
		return nil
	}
	r.cleanupScans.cancelForConfig(config.UID)

	var bound medik8sv1alpha1.StorageBasedRemediationList
	if err := r.List(ctx, &bound, client.MatchingFields{"status.configUID": string(config.UID)}); err != nil {
		log.FromContext(ctx).Error(err, "BlockPerNode configuration event: cannot list bound requests")
		return nil
	}
	requests := make([]reconcile.Request, 0, len(bound.Items))
	for i := range bound.Items {
		requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{
			Namespace: bound.Items[i].Namespace, Name: bound.Items[i].Name,
		}})
	}
	return requests
}

// cleanupNodeHandler routes Node events to the requests that name the Node
// or are bound to its UID, and cancels the scans whose bound Node identity
// the event invalidated. A Node event for an unchanged identity never
// cancels a scan; the reconcile that the event schedules re-checks
// everything live.
func (r *SBRRemediationReconciler) cleanupNodeHandler() handler.EventHandler {
	enqueue := func(
		ctx context.Context, object client.Object,
		q workqueue.TypedRateLimitingInterface[reconcile.Request],
	) {
		for _, request := range r.mapNodeEvent(ctx, object) {
			q.Add(request)
		}
	}
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, e event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			// A Node appeared under a name that older scans may still be
			// bound to with another UID: those scans observe a replaced
			// Node and are cancelled.
			if node, ok := e.Object.(*corev1.Node); ok {
				r.cleanupScans.cancelInvalidatedNode(node.Name, node.UID)
			}
			enqueue(ctx, e.Object, q)
		},
		UpdateFunc: func(ctx context.Context, e event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if oldNode, okOld := e.ObjectOld.(*corev1.Node); okOld {
				if newNode, okNew := e.ObjectNew.(*corev1.Node); okNew && newNode.UID != oldNode.UID {
					// The name carries a new identity: only scans bound to
					// the live UID may continue.
					r.cleanupScans.cancelInvalidatedNode(oldNode.Name, newNode.UID)
				}
			}
			enqueue(ctx, e.ObjectNew, q)
		},
		DeleteFunc: func(ctx context.Context, e event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			if node, ok := e.Object.(*corev1.Node); ok {
				// The Node is gone: every scan bound to its name is
				// invalidated, whatever UID each one captured.
				r.cleanupScans.cancelInvalidatedNode(node.Name, "")
			}
			enqueue(ctx, e.Object, q)
		},
		GenericFunc: func(ctx context.Context, e event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(ctx, e.Object, q)
		},
	}
}

// mapNodeEvent enqueues the requests whose target name or saved Node UID
// selects the Node that changed. The indexed cache lookups select the
// reconciliation keys; the reconcile reads the live Node before it decides
// anything. A request that names the Node but is bound to another UID holds
// on its own gates, so its events are not scheduled here.
//
// The handler also appends the independent Node work: a Node whose observed
// record names saved owner UIDs schedules the orphan route with a key of its
// own - an empty namespace and the Node name. The orphan key does not depend
// on the request lookups succeeding, so a failed cache read still schedules
// Node work, and the initial informer list creates the same events a later
// change would, which covers owners that already exist when the peer starts.
func (r *SBRRemediationReconciler) mapNodeEvent(
	ctx context.Context, object client.Object,
) []reconcile.Request {
	node, ok := object.(*corev1.Node)
	if !ok || node.Name == "" {
		return nil
	}
	keyed := map[types.NamespacedName]reconcile.Request{}
	if node.UID != "" {
		// Every request bound to the Node identity, including requests that
		// target the Node under another name. A failed cache lookup logs and
		// continues so the independent Node work below still schedules.
		var bound medik8sv1alpha1.StorageBasedRemediationList
		if err := r.List(ctx, &bound, client.MatchingFields{"status.nodeUID": string(node.UID)}); err != nil {
			log.FromContext(ctx).Error(err, "BlockPerNode Node event: cannot list UID-bound requests")
		}
		for i := range bound.Items {
			key := types.NamespacedName{Namespace: bound.Items[i].Namespace, Name: bound.Items[i].Name}
			keyed[key] = reconcile.Request{NamespacedName: key}
		}
	}
	// Every request that targets the Node by name and is not bound to
	// another Node identity.
	var named medik8sv1alpha1.StorageBasedRemediationList
	if err := r.List(ctx, &named, client.MatchingFields{"targetNodeName": node.Name}); err != nil {
		log.FromContext(ctx).Error(err, "BlockPerNode Node event: cannot list name-bound requests")
	}
	for i := range named.Items {
		sbr := &named.Items[i]
		if sbr.Status.NodeUID != "" && sbr.Status.NodeUID != node.UID {
			continue
		}
		key := types.NamespacedName{Namespace: sbr.Namespace, Name: sbr.Name}
		keyed[key] = reconcile.Request{NamespacedName: key}
	}
	mapped := make([]reconcile.Request, 0, len(keyed))
	for _, request := range keyed {
		mapped = append(mapped, request)
	}
	if nodeHasSavedOwners(node) {
		mapped = append(mapped, reconcile.Request{NamespacedName: types.NamespacedName{
			Name: node.Name,
		}})
	}
	return mapped
}
