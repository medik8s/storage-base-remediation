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
	"testing"

	"github.com/medik8s/common/pkg/annotations"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func TestCleanupRequestHandlerDelete(t *testing.T) {
	for _, tc := range []struct {
		name       string
		crName     string
		annotation string
		wantNode   string
	}{
		{name: "annotated target", crName: "request", annotation: "target", wantNode: "target"},
		{name: "request name fallback", crName: "request", wantNode: "request"},
		{name: "empty target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := &medik8sv1alpha1.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
				Name:        tc.crName,
				Namespace:   "requests",
				UID:         "owner",
				Annotations: map[string]string{annotations.NodeNameAnnotation: tc.annotation},
			}}
			crKey := types.NamespacedName{Namespace: request.Namespace, Name: request.Name}
			r := &SBRRemediationReconciler{cleanupScans: newCleanupScanRegistry()}
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			r.cleanupScans.register(request.UID, crKey, "", "", "", cancel)
			queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
			t.Cleanup(queue.ShutDown)

			r.cleanupRequestHandler().Delete(t.Context(), event.DeleteEvent{Object: request}, queue)

			wantKeys := []types.NamespacedName{crKey}
			if tc.wantNode != "" {
				wantKeys = append(wantKeys, types.NamespacedName{Name: tc.wantNode})
			}
			if queue.Len() != len(wantKeys) {
				t.Fatalf("queued %d keys, want %v", queue.Len(), wantKeys)
			}
			for _, want := range wantKeys {
				got, _ := queue.Get()
				queue.Done(got)
				if got.NamespacedName != want {
					t.Errorf("queued key = %#v, want %#v", got.NamespacedName, want)
				}
			}
			if ctx.Err() != context.Canceled {
				t.Error("deleting the request did not cancel its scan")
			}
		})
	}
}
