package e2e

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

func TestBoundaryReleasedRequest(t *testing.T) {
	originalClient, originalContext := k8sClient, ctx
	t.Cleanup(func() { k8sClient, ctx = originalClient, originalContext })
	ctx = context.Background()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		record  *string
		invalid bool
	}{
		{name: "removed ownership annotation"},
		{name: "empty ownership record", record: ptr.To("{}")},
		{name: "invalid ownership record", record: ptr.To("{"), invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			node := &corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "released-target", UID: "target-uid"},
				Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{
					Type: corev1.NodeReady, Status: corev1.ConditionTrue,
				}}},
			}
			if test.record != nil {
				node.Annotations = map[string]string{noderestrictions.AnnotationKey: *test.record}
			}
			k8sClient = fake.NewClientBuilder().WithScheme(scheme).WithObjects(node).Build()
			fixture := &boundaryFixture{
				target: node, requestNS: "trusted",
				request: &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
					Name: "deleted-request", Namespace: "trusted", UID: "request-uid",
				}},
			}
			err := fixture.releaseRequest()
			if test.invalid {
				if !errors.Is(err, noderestrictions.ErrInvalid) {
					t.Fatalf("invalid ownership did not stop release: %v", err)
				}
			} else if err != nil {
				t.Fatalf("the released request did not complete: %v", err)
			}
		})
	}
}
