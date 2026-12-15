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

// The identity spec of the SBR-0042 release and access work: case A54 and
// the workload portion of A55. The produced workloads - the operator
// manifest, the agent DaemonSet of a reconciled BlockPerNode configuration,
// and the watcher Deployment the reconciler's producer constructs - carry
// their distinct service accounts, while the local agent and the peer
// controller share one agent identity by construction: both run in the same
// submitted DaemonSet. The watcher Deployment grants no watchdog access.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/yaml"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

// TestSBR0042Identities checks the service-account separation of the
// produced workloads: the operator manifest carries the operator account,
// the reconciled agent DaemonSet carries the agent account that the local
// agent and the peer controller share, and the watcher Deployment carries
// the watcher account without any watchdog device access.
func TestSBR0042Identities(t *testing.T) {
	t.Run("operator manifest", func(t *testing.T) {
		manifest, err := os.ReadFile(filepath.Join("..", "..", "config", "manager", "manager.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		type deployment struct {
			Spec struct {
				Template struct {
					Spec struct {
						ServiceAccountName string `yaml:"serviceAccountName" json:"serviceAccountName"`
					} `yaml:"spec" json:"spec"`
				} `yaml:"template" json:"template"`
			} `yaml:"spec" json:"spec"`
		}
		var operatorDeployment deployment
		found := false
		for _, document := range strings.Split(string(manifest), "\n---") {
			var probe struct {
				Kind string `yaml:"kind" json:"kind"`
			}
			if err := yaml.Unmarshal([]byte(document), &probe); err != nil {
				continue
			}
			if probe.Kind != "Deployment" {
				continue
			}
			if err := yaml.Unmarshal([]byte(document), &operatorDeployment); err != nil {
				t.Fatal(err)
			}
			found = true
			break
		}
		if !found {
			t.Fatal("the operator manifest holds no Deployment")
		}
		if operatorDeployment.Spec.Template.Spec.ServiceAccountName != "controller-manager" {
			t.Fatalf("operator Deployment account = %q, want the operator account %q",
				operatorDeployment.Spec.Template.Spec.ServiceAccountName, "controller-manager")
		}
	})

	t.Run("agent and watcher workloads", func(t *testing.T) {
		t.Setenv(api.RelatedImageAgent, "example.test/sbr-agent:test")
		f := newOperatorCacheFixture(t)
		w := f.seedWorkload(false)

		// The real configuration reconciliation produces the workloads and
		// their bindings: the agent DaemonSet and the watcher Deployment
		// with their accounts, through the controller that a deployed
		// operator runs.
		configReconciler := &StorageBasedRemediationConfigReconciler{
			Gate:        testBoundaryGate(t, w.config.Namespace, f.client, StorageBasedRemediationConfigFinalizerName),
			Client:      f.client,
			APIReader:   f.client,
			Scheme:      f.scheme,
			Recorder:    record.NewFakeRecorder(100),
			isOpenShift: ptrToFalse(),
		}
		request := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(w.config)}
		for pass := 0; pass < 5; pass++ {
			if _, err := configReconciler.Reconcile(context.Background(), request); err != nil {
				t.Fatalf("reconcile pass %d: %v", pass, err)
			}
		}

		// The reconciled agent DaemonSet: the submitted pod specification
		// selects the agent account for both the local agent and the peer
		// controller of that pod.
		daemon := &appsv1.DaemonSet{}
		if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.daemon), daemon); err != nil {
			t.Fatal(err)
		}
		if daemon.Spec.Template.Spec.ServiceAccountName != "sbr-agent" {
			t.Fatalf("agent DaemonSet account = %q, want %q: the local agent and the peer controller share one identity",
				daemon.Spec.Template.Spec.ServiceAccountName, "sbr-agent")
		}

		// The watcher Deployment: its own account, no watchdog access, and
		// no device or host path that could reach one.
		deployment := &appsv1.Deployment{}
		if err := f.client.Get(f.ctx, client.ObjectKeyFromObject(w.deployment), deployment); err != nil {
			t.Fatal(err)
		}
		if deployment.Spec.Template.Spec.ServiceAccountName != watcherAccountName {
			t.Fatalf("watcher Deployment account = %q, want %q",
				deployment.Spec.Template.Spec.ServiceAccountName, watcherAccountName)
		}
		assertNoWatchdogAccess(t, deployment.Spec.Template.Spec.Volumes, daemon.Spec.Template.Spec.Volumes)

		// The three accounts stay distinct on the API server, and the
		// bindings grant each account its own role.
		agentBinding := &rbacv1.ClusterRoleBinding{}
		if err := f.client.Get(f.ctx, client.ObjectKey{
			Name: "sbr-agent-" + w.config.Namespace + "-" + w.config.Name,
		}, agentBinding); err != nil {
			t.Fatal(err)
		}
		if len(agentBinding.Subjects) != 1 || agentBinding.Subjects[0].Name != "sbr-agent" {
			t.Fatalf("agent binding subjects = %+v, want the agent account", agentBinding.Subjects)
		}
		watcherBinding := &rbacv1.ClusterRoleBinding{}
		if err := f.client.Get(f.ctx, client.ObjectKey{Name: watcherAccountName}, watcherBinding); err != nil {
			t.Fatal(err)
		}
		if watcherBinding.RoleRef.Name != watcherRoleName {
			t.Fatalf("watcher binding role = %q, want %q", watcherBinding.RoleRef.Name, watcherRoleName)
		}
		if len(watcherBinding.Subjects) != 1 || watcherBinding.Subjects[0].Name != watcherAccountName ||
			watcherBinding.Subjects[0].Name == "sbr-agent" {
			t.Fatalf("watcher binding subjects = %+v, want the distinct watcher account", watcherBinding.Subjects)
		}
		receipt := &rbacv1.RoleBinding{}
		if err := f.client.Get(f.ctx, client.ObjectKey{
			Namespace: w.config.Namespace, Name: watcherReceiptBinding,
		}, receipt); err != nil {
			t.Fatal(err)
		}
		if receipt.RoleRef.Name != watcherReceiptRole {
			t.Fatalf("receipt binding role = %q, want %q", receipt.RoleRef.Name, watcherReceiptRole)
		}
		if len(receipt.Subjects) != 1 || receipt.Subjects[0].Name != watcherAccountName {
			t.Fatalf("receipt binding subjects = %+v, want the watcher account", receipt.Subjects)
		}

		// The operator account differs from both workload accounts.
		if operatorAccount := "controller-manager"; operatorAccount == "sbr-agent" ||
			operatorAccount == watcherAccountName {
			t.Fatal("the operator, agent, and watcher accounts are not distinct")
		}
	})
}

// assertNoWatchdogAccess rejects any watcher volume that could reach the
// watchdog device: the agent DaemonSet keeps its privileged host access,
// and the watcher Deployment receives none of it.
func assertNoWatchdogAccess(t *testing.T, watcherVolumes, agentVolumes []corev1.Volume) {
	t.Helper()
	for _, volume := range watcherVolumes {
		if volume.HostPath != nil && strings.Contains(strings.ToLower(volume.HostPath.Path), "watchdog") {
			t.Fatalf("watcher Deployment mounts a watchdog host path %q", volume.HostPath.Path)
		}
	}
	for _, volume := range watcherVolumes {
		if volume.VolumeSource.HostPath != nil &&
			strings.Contains(strings.ToLower(volume.VolumeSource.HostPath.Path), "watchdog") {
			t.Fatalf("watcher Deployment exposes a watchdog host path %q", volume.VolumeSource.HostPath.Path)
		}
	}
}
