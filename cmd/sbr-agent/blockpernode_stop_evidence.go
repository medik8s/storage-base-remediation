package main

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
)

// retirementReadTimeout bounds the reads at stop: the Pod has a 30-second grace period.
const retirementReadTimeout = 5 * time.Second

// Bounds for one report of the stop outcome on the Node.
const (
	stopEvidenceTimeout    = 4 * time.Second
	stopEvidenceRetryDelay = 500 * time.Millisecond
)

// assignmentRetiring reports whether the agent stops because its assignment is
// retiring: the configuration is gone or deleting, or this Node left its
// selection. A label change can stop the agent before the controller marks the
// assignment, so the selector counts too. A failed read reports false: an
// unconfirmed retirement keeps the boot unit gate, and the controller reports
// the host.
func assignmentRetiring(c client.Client, nodeName, configName, namespace string, log logr.Logger) bool {
	if c == nil || configName == "" || namespace == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), retirementReadTimeout)
	defer cancel()
	config := &v1alpha1.StorageBasedRemediationConfig{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: configName}, config); err != nil {
		if apierrors.IsNotFound(err) {
			return true
		}
		log.Error(err, "Cannot read the configuration at stop; future boot delays stay as they are")
		return false
	}
	if !config.DeletionTimestamp.IsZero() {
		return true
	}
	node := &corev1.Node{}
	if err := c.Get(ctx, client.ObjectKey{Name: nodeName}, node); err != nil {
		log.Error(err, "Cannot read the Node at stop; future boot delays stay as they are")
		return false
	}
	owner, err := blockpernode.DecodeOwner(node.Annotations[blockpernode.OwnerAnnotation])
	if err != nil || owner.NodeUID != node.UID || owner.ConfigUID != config.UID {
		return false
	}
	selected := labels.SelectorFromSet(config.Spec.GetNodeSelector()).Matches(labels.Set(node.Labels))
	return owner.Phase != blockpernode.Active || !selected
}

// stopIsFinal reports whether this Pod is being deleted or is already gone. A
// container that stops in a live Pod starts again and can arm the watchdog, so
// its stop is no evidence for the Pod.
func stopIsFinal(ctx context.Context, c client.Client, key client.ObjectKey, podUID types.UID) (bool, error) {
	pod := &corev1.Pod{}
	if err := c.Get(ctx, key, pod); err != nil {
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	}
	return pod.UID != podUID || !pod.DeletionTimestamp.IsZero(), nil
}

// saveStopEvidence writes the stop outcome to this Node's annotation for the
// Pod. It retries until stopEvidenceTimeout. Without a saved report the
// controller keeps waiting and reports the Node.
func saveStopEvidence(c client.Client, nodeName, namespace string, evidence blockpernode.StopEvidence, log logr.Logger) {
	podName, podUID := os.Getenv("POD_NAME"), types.UID(os.Getenv(blockpernode.PodUIDEnv))
	if c == nil || podName == "" || podUID == "" {
		log.Info("Cannot report the agent stop: the API client or the Pod identity is missing")
		return
	}
	value, err := json.Marshal(evidence)
	if err != nil {
		log.Error(err, "Encode the agent stop report")
		return
	}
	// A merge patch changes this Pod's key alone, so it needs no resourceVersion.
	patch, err := json.Marshal(map[string]any{"metadata": map[string]any{
		"annotations": map[string]string{blockpernode.StopEvidenceAnnotation(podUID): string(value)},
	}})
	if err != nil {
		log.Error(err, "Encode the agent stop patch")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopEvidenceTimeout)
	defer cancel()
	for {
		final, err := stopIsFinal(ctx, c, client.ObjectKey{Namespace: namespace, Name: podName}, podUID)
		if err == nil && !final {
			return
		}
		if err == nil {
			node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: nodeName}}
			err = c.Patch(ctx, node, client.RawPatch(types.MergePatchType, patch))
		}
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			log.Error(err, "Cannot report the agent stop on the Node")
			return
		case <-time.After(stopEvidenceRetryDelay):
		}
	}
}
