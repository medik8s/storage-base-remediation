package controller

import (
	"context"
	"fmt"
	"reflect"
	"strings"

	"github.com/medik8s/common/pkg/boundary"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

// soleBlockPerNodeConfig selects the single configuration for watcher and future agent workloads.
func soleBlockPerNodeConfig(ctx context.Context, reader client.Reader, trust *boundary.Trust) (*api.StorageBasedRemediationConfig, error) {
	if trust == nil {
		return nil, fmt.Errorf("singleton selection requires namespace trust")
	}
	var config *api.StorageBasedRemediationConfig
	token := ""
	for {
		var configs api.StorageBasedRemediationConfigList
		if err := reader.List(ctx, &configs, client.Limit(2), client.Continue(token)); err != nil {
			return nil, err
		}
		for i := range configs.Items {
			if !trust.IsTrusted(configs.Items[i].Namespace) {
				continue
			}
			if config != nil {
				return nil, nil
			}
			config = &configs.Items[i]
		}
		if configs.Continue == "" {
			break
		}
		token = configs.Continue
	}
	if config == nil {
		return nil, nil
	}
	if !config.Spec.IsBlockPerNodeMode() || config.DeletionTimestamp != nil {
		return nil, nil
	}
	return config, nil
}

func (r *StorageBasedRemediationConfigReconciler) blockPerNodeEvents() handler.EventHandler {
	enqueue := func(ctx context.Context, queue workqueue.TypedRateLimitingInterface[ctrl.Request], objects ...client.Object) {
		if r.Gate == nil {
			return
		}
		for _, object := range objects {
			if !blockPerNodeEventRelevant(object) {
				continue
			}
			config, err := soleBlockPerNodeConfig(ctx, r.liveReader(), r.Gate.Trust())
			if err == nil && config != nil {
				queue.Add(ctrl.Request{NamespacedName: client.ObjectKeyFromObject(config)})
			}
			return
		}
	}
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, e event.CreateEvent, q workqueue.TypedRateLimitingInterface[ctrl.Request]) {
			enqueue(ctx, q, e.Object)
		},
		UpdateFunc: func(ctx context.Context, e event.UpdateEvent, q workqueue.TypedRateLimitingInterface[ctrl.Request]) {
			enqueue(ctx, q, e.ObjectNew, e.ObjectOld)
		},
		DeleteFunc: func(ctx context.Context, e event.DeleteEvent, q workqueue.TypedRateLimitingInterface[ctrl.Request]) {
			enqueue(ctx, q, e.Object)
		},
		GenericFunc: func(ctx context.Context, e event.GenericEvent, q workqueue.TypedRateLimitingInterface[ctrl.Request]) {
			enqueue(ctx, q, e.Object)
		},
	}
}

func blockPerNodeEventRelevant(object client.Object) bool {
	const probeSuffix = "-" + blockpernode.ProbeVolume
	switch o := object.(type) {
	case *corev1.Node, *storagev1.StorageClass, *storagev1.CSINode, *storagev1.CSIDriver, *api.StorageBasedRemediationConfig:
		return true
	case *corev1.Pod:
		owner := metav1.GetControllerOfNoCopy(o)
		return o.Labels[watcherGroupLabel] != "" || owner != nil && owner.Kind == "DaemonSet" && strings.HasPrefix(owner.Name, "sbr-agent-")
	case *appsv1.ReplicaSet:
		return o.Labels[watcherGroupLabel] != "" || o.Spec.Template.Labels[watcherGroupLabel] != ""
	case *appsv1.DaemonSet:
		return strings.HasPrefix(o.Name, "sbr-agent-") && o.Labels[blockpernode.ConfigurationUIDLabel] != ""
	case *corev1.PersistentVolumeClaim:
		owner := metav1.GetControllerOfNoCopy(o)
		return owner != nil && owner.Kind == "Pod" && o.Name == owner.Name+probeSuffix
	case *corev1.PersistentVolume:
		return o.Spec.ClaimRef != nil && strings.HasSuffix(o.Spec.ClaimRef.Name, probeSuffix)
	}
	return false
}

func watcherVolumeEvent(reason string) bool {
	return strings.HasPrefix(reason, "FailedMount") || strings.HasPrefix(reason, "FailedAttachVolume") || reason == "FailedMapVolume"
}

func blockPerNodeNodePredicate() predicate.Predicate {
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		old, ok1 := e.ObjectOld.(*corev1.Node)
		current, ok2 := e.ObjectNew.(*corev1.Node)
		if !ok1 || !ok2 {
			return true
		}
		return old.UID != current.UID || !reflect.DeepEqual(old.Labels, current.Labels) || !reflect.DeepEqual(old.Spec, current.Spec) || !reflect.DeepEqual(old.DeletionTimestamp, current.DeletionTimestamp) || old.Annotations[blockpernode.OwnerAnnotation] != current.Annotations[blockpernode.OwnerAnnotation] || old.Annotations[blockpernode.GroupAnnotation] != current.Annotations[blockpernode.GroupAnnotation] || old.Annotations[blockpernode.AssignmentAnnotation] != current.Annotations[blockpernode.AssignmentAnnotation] || nodeReady(old) != nodeReady(current)
	}}
}

func nodeReady(node *corev1.Node) corev1.ConditionStatus {
	for _, condition := range node.Status.Conditions {
		if condition.Type == corev1.NodeReady {
			return condition.Status
		}
	}
	return corev1.ConditionUnknown
}
