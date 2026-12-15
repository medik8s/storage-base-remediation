package blockpernode

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func TestRejoinClaimBoundary(t *testing.T) {
	for _, namespace := range []string{"sbr", "openshift-workload-availability-eu", "tenant"} {
		for _, claim := range []string{"name", "annotation", "uid"} {
			node := rejoinTestNode()
			request := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: namespace}}
			switch claim {
			case "annotation":
				request.Name = "generated"
				request.Annotations = map[string]string{"remediation.medik8s.io/node-name": node.Name}
			case "uid":
				request.Name = "other-name"
				request.Status.NodeUID = node.UID
			}
			c := fake.NewClientBuilder().WithScheme(rejoinTestScheme(t)).WithObjects(request).Build()
			r := &RejoinReleaser{Trust: rejoinTestTrust(t), Client: c, NodeName: node.Name, NodeUID: string(node.UID)}
			claimed, err := r.claimedByRemediation(context.Background(), node)
			if err != nil || claimed != (namespace != "tenant") {
				t.Fatalf("namespace=%s claim=%s: %v, %v", namespace, claim, claimed, err)
			}
			r.Trust = nil
			if claimed, err := r.claimedByRemediation(context.Background(), node); claimed || err == nil {
				t.Fatal("missing trust became an empty claim set")
			}
			if released, err := r.Release(context.Background()); released || err == nil {
				t.Fatal("missing trust authorized release")
			}
		}
	}
}
