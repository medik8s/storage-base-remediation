package controller

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestWatcherKeepsOperatorTrustRoot(t *testing.T) {
	config := watcherConfig()
	config.Namespace = "openshift-workload-availability-eu"
	config.Spec.NodeSelector = map[string]string{"selected": "true"}
	target, host := watcherNode("target"), watcherNode("host")
	target.Labels["selected"] = "true"
	r := watcherReconciler(config, &target, &host, csiFor(host))
	r.Gate = testBoundaryGate(t, "sbr-operator-system", r.Client, StorageBasedRemediationConfigFinalizerName)
	for i := 0; i < 3; i++ {
		if _, err := r.reconcileBlockPerNode(context.Background(), config, "example.test/sbr:boundary"); err != nil {
			t.Fatal(err)
		}
	}
	var deployments appsv1.DeploymentList
	if err := r.List(context.Background(), &deployments, client.InNamespace(config.Namespace)); err != nil {
		t.Fatal(err)
	}
	if len(deployments.Items) != 1 {
		t.Fatalf("expected one watcher, got %d", len(deployments.Items))
	}
	requireDeploymentEnv(t, deployments.Items[0].Spec.Template.Spec.Containers[0].Env)
}
