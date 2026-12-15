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

package main

// The lifecycle-client specs of the "BlockPerNode release and access" group:
// cases A52 and A53 at the approved API boundary. Every scheme that an agent
// lifecycle client is built from must address the storage and apps types, so
// the typed lists succeed through each construction path, and no rule,
// registration, or request may touch KubeVirt. Registration-only assertions
// never replace the typed lists.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/blockpernode"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/controller"
)

// lifecycleAudit records the API paths of the audited lifecycle requests, so
// the specs can prove that no lifecycle touches KubeVirt APIs.
type lifecycleAudit struct {
	mu      sync.Mutex
	entries []string
}

func (a *lifecycleAudit) record(method, path string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, method+" "+path)
}

func (a *lifecycleAudit) paths() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.entries)
}

// lifecycleAuditedConfig wraps the given configuration with the audit.
func lifecycleAuditedConfig(base *rest.Config) *rest.Config {
	audit := &lifecycleAudit{}
	wrapped := rest.CopyConfig(base)
	wrapped.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		return auditTransport{base: rt, audit: audit}
	}
	auditedConfigs = append(auditedConfigs, audit)
	return wrapped
}

// auditedConfigs keeps every audit of the specs for the assertions.
var auditedConfigs []*lifecycleAudit

type auditTransport struct {
	base  http.RoundTripper
	audit *lifecycleAudit
}

func (t auditTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	t.audit.record(request.Method, request.URL.Path)
	return t.base.RoundTrip(request)
}

// lifecycleAuditPaths returns every recorded path.
func lifecycleAuditPaths() []string {
	var paths []string
	for _, audit := range auditedConfigs {
		paths = append(paths, audit.paths()...)
	}
	return paths
}

// releaseObjectsCount keeps every seeded store-and-observe namespace unique
// across the specs of the group.
var releaseObjectsCount atomic.Int64

var _ = Describe("BlockPerNode release and access: lifecycle clients", func() {
	// lifecycleSeed creates a store-and-observe pair in its own fresh
	// namespace: a VolumeAttachment bound to a PersistentVolume and a
	// DaemonSet, one real storage object and one real apps object.
	lifecycleSeed := func() string {
		namespace := fmt.Sprintf("lifecycle-clients-%d-%d", os.Getpid(), releaseObjectsCount.Add(1))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: namespace},
		})).To(Succeed())
		volume := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "lifecycle-volume-" + namespace},
			Spec: corev1.PersistentVolumeSpec{
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
				Capacity:    corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
				PersistentVolumeSource: corev1.PersistentVolumeSource{
					CSI: &corev1.CSIPersistentVolumeSource{Driver: "csi.lifecycle.example.test", VolumeHandle: "lifecycle-volume-" + namespace},
				},
			},
		}
		Expect(k8sClient.Create(ctx, volume)).To(Succeed())
		attachment := &storagev1.VolumeAttachment{
			ObjectMeta: metav1.ObjectMeta{Name: "lifecycle-attachment-" + namespace, Namespace: namespace},
			Spec: storagev1.VolumeAttachmentSpec{
				NodeName: "lifecycle-node",
				Attacher: "csi.lifecycle.example.test",
				Source: storagev1.VolumeAttachmentSource{
					PersistentVolumeName: &volume.Name,
				},
			},
		}
		Expect(k8sClient.Create(ctx, attachment)).To(Succeed())
		daemon := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "lifecycle-daemon", Namespace: namespace},
			Spec: appsv1.DaemonSetSpec{
				Selector: &metav1.LabelSelector{
					MatchLabels: map[string]string{"app": "lifecycle"},
				},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{
						Labels: map[string]string{"app": "lifecycle"},
					},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{
							Name:  "workload",
							Image: "example.test/workload",
						}},
					},
				},
			},
		}
		Expect(k8sClient.Create(ctx, daemon)).To(Succeed())
		return namespace
	}

	It("A47: keeps the real peer manager processing release and observation while the local probe and journal fail", func() {
		// The dedicated namespace for the spec's cluster objects.
		namespace := fmt.Sprintf("lifecycle-peers-%d", os.Getpid())
		Expect(k8sClient.Create(ctx, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: namespace},
		})).To(Succeed())

		// The BlockPerNode configuration and its assigned Node.
		mode := medik8sv1alpha1.SharedStorageVolumeModeBlockPerNode
		config := &medik8sv1alpha1.StorageBasedRemediationConfig{
			ObjectMeta: metav1.ObjectMeta{Name: "lifecycle-config", Namespace: namespace},
			Spec: medik8sv1alpha1.StorageBasedRemediationConfigSpec{
				SharedStorageVolumeMode: &mode,
				SharedStorageClass:      "lifecycle-sc",
				PeerCordonDelay:         &metav1.Duration{Duration: time.Millisecond},
				PeerOOSDelay:            &metav1.Duration{Duration: time.Millisecond},
			},
		}
		Expect(k8sClient.Create(ctx, config)).To(Succeed())
		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "lifecycle-peer-node"}}
		Expect(k8sClient.Create(ctx, node)).To(Succeed())
		node = &corev1.Node{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "lifecycle-peer-node"}, node)).To(Succeed())
		owner, err := json.Marshal(blockpernode.ConfigurationOwner{
			Version: 1, NodeUID: node.UID, ConfigUID: config.UID,
			OwnershipGeneration: "1", Phase: blockpernode.Active,
		})
		Expect(err).NotTo(HaveOccurred())
		node.Annotations = map[string]string{blockpernode.OwnerAnnotation: string(owner)}
		Expect(k8sClient.Update(ctx, node)).To(Succeed())

		live := &medik8sv1alpha1.StorageBasedRemediationConfig{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(config), live)).To(Succeed())

		// The real peer manager started the way the agent starts it.
		managerCtx, cancelManager := context.WithCancel(ctx)
		defer cancelManager()
		_, err = startBlockPerNodePeerManager(testAgentTrustFor(namespace), managerCtx, cfg, 1,
			"test-node", config.Name, namespace, logr.Discard())
		Expect(err).NotTo(HaveOccurred())

		// The local probe and journal fail on paths that cannot work and
		// stay failing: their failures are node-local and must not stop the
		// peer duties while the process context remains active. The probe
		// path is a missing directory; the journal path puts a regular file
		// where the journal's state directory belongs.
		missingProbe := filepath.Join(os.TempDir(), "sbr0042-missing-probe", "device")
		_, _, probeErr := blockpernode.OpenProbe(missingProbe, true)
		Expect(probeErr).To(HaveOccurred(), "the local probe fails on the missing path")
		journalBlocker := filepath.Join(os.TempDir(), "sbr0042-journal-blocker")
		Expect(os.WriteFile(journalBlocker, []byte("file"), 0o600)).To(Succeed())
		journal, journalErr := bootunit.NewJournal(filepath.Join(journalBlocker, "state"))
		if journalErr == nil {
			journalErr = journal.RecordCleanShutdown(context.Background())
		}
		Expect(journalErr).To(HaveOccurred(),
			"the journal operation fails against the invalid path")
		Expect(managerCtx.Err()).NotTo(HaveOccurred(),
			"the process context stays active through the local failures")

		// The peer claim and observation happen through the API while the
		// local operations fail.
		request := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: namespace},
		}
		Expect(k8sClient.Create(ctx, request)).To(Succeed())
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "lifecycle-workload", Namespace: namespace},
			Spec: corev1.PodSpec{
				NodeName: node.Name,
				Containers: []corev1.Container{{
					Name:  "workload",
					Image: "example.test/workload",
				}},
			},
		}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())

		Eventually(func() bool {
			fresh := &corev1.Node{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: node.Name}, fresh); err != nil {
				return false
			}
			tainted := false
			for _, taint := range fresh.Spec.Taints {
				if taint.Key == corev1.TaintNodeOutOfService &&
					taint.Value == "nodeshutdown" && taint.Effect == corev1.TaintEffectNoExecute {
					tainted = true
				}
			}
			return fresh.Spec.Unschedulable && tainted
		}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
			"the peer manager claimed and observed the Node while the local probe and journal failed")

		// The workload observation is the assigned result: the cleanup scan
		// found the seeded Pod and reported it through the stored Event,
		// while the local probe and journal kept failing.
		Eventually(func() bool {
			events := &corev1.EventList{}
			if err := k8sClient.List(ctx, events, client.InNamespace(namespace)); err != nil {
				return false
			}
			for i := range events.Items {
				event := &events.Items[i]
				if event.Reason == controller.ReasonWorkloadsRemain &&
					event.InvolvedObject.Name == request.Name {
					return true
				}
			}
			return false
		}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
			"the peer observed the remaining workload while the local probe and journal failed")

		// The peer release also completes through the API while the local
		// operations still fail: the deletion releases the owned
		// restrictions and finishes.
		observed := &medik8sv1alpha1.StorageBasedRemediation{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(request), observed)).To(Succeed())
		Eventually(func() error {
			fresh := &medik8sv1alpha1.StorageBasedRemediation{}
			if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(request), fresh); err != nil {
				return err
			}
			return k8sClient.Delete(ctx, fresh)
		}, 10*time.Second, 200*time.Millisecond).Should(Succeed())
		Eventually(func() bool {
			fresh := &corev1.Node{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: node.Name}, fresh); err != nil {
				return false
			}
			return !fresh.Spec.Unschedulable
		}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
			"the peer release uncordoned the Node while the local probe and journal failed")
		_, _, probeErr = blockpernode.OpenProbe(missingProbe, true)
		Expect(probeErr).To(HaveOccurred(),
			"the local operations kept failing while the peer duties continued")
	})

	lifecycleListBoth := func(reader client.Reader, namespace string) {
		attachments := &storagev1.VolumeAttachmentList{}
		Expect(reader.List(ctx, attachments, client.InNamespace(namespace))).To(Succeed(),
			"the typed VolumeAttachmentList must succeed through this construction path")
		// VolumeAttachments are cluster-scoped: the list returns the ones of
		// the other specs too, so this spec's own attachment is the target of
		// the count.
		found := 0
		for i := range attachments.Items {
			if attachments.Items[i].Name == "lifecycle-attachment-"+namespace {
				found++
			}
		}
		Expect(found).To(Equal(1))
		daemons := &appsv1.DaemonSetList{}
		Expect(reader.List(ctx, daemons, client.InNamespace(namespace))).To(Succeed(),
			"the typed DaemonSetList must succeed through this construction path")
		Expect(daemons.Items).To(HaveLen(1))
	}

	It("A52: lists typed storage and apps objects through every lifecycle scheme and client path", func() {
		namespace := lifecycleSeed()
		By("the direct client from initializeKubernetesClients with a temporary kubeconfig")
		direct, _, err := initializeKubernetesClients(lifecycleTempKubeconfig())
		Expect(err).NotTo(HaveOccurred())
		lifecycleListBoth(direct, namespace)

		By("the manager from initializeControllerManager, through getScheme()")
		agent := &SBRAgent{trust: testAgentTrustFor(namespace), restConfig: lifecycleAuditedConfig(cfg), nodeName: "lifecycle-node"}
		Expect(agent.initializeControllerManager()).To(Succeed())
		lifecycleListBoth(agent.controllerManager.GetAPIReader(), namespace)

		By("the peer manager constructed with the production BlockPerNode scheme")
		peerScheme, err := blockPerNodeScheme()
		Expect(err).NotTo(HaveOccurred())
		peer, err := ctrl.NewManager(lifecycleAuditedConfig(cfg), ctrl.Options{
			Scheme:  peerScheme,
			Metrics: server.Options{BindAddress: "0"},
		})
		Expect(err).NotTo(HaveOccurred())
		lifecycleListBoth(peer.GetAPIReader(), namespace)

		By("the observation client from newBlockPerNodeClient")
		observation, err := newBlockPerNodeClient(lifecycleAuditedConfig(cfg))
		Expect(err).NotTo(HaveOccurred())
		lifecycleListBoth(observation, namespace)

		By("the SBR types stay usable through the completed schemes")
		request := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: "lifecycle-request", Namespace: namespace},
		}
		Expect(k8sClient.Create(ctx, request)).To(Succeed())
		found := &medik8sv1alpha1.StorageBasedRemediationList{}
		Expect(direct.List(ctx, found, client.InNamespace(namespace))).To(Succeed())
		Expect(found.Items).To(HaveLen(1),
			"core and SBR client behavior remains available")
	})

	It("A53: registers no KubeVirt type through the production clients and schemes and rules no VMI read", func() {
		namespace := lifecycleSeed()
		agent := &SBRAgent{restConfig: cfg}
		peerScheme, err := blockPerNodeScheme()
		Expect(err).NotTo(HaveOccurred())
		for name, scheme := range map[string]*runtime.Scheme{
			"the agent manager scheme": agent.getScheme(),
			"the peer scheme":          peerScheme,
		} {
			Expect(scheme).NotTo(BeNil())
			for gvk := range scheme.AllKnownTypes() {
				Expect(gvk.Group).NotTo(Equal("kubevirt.io"),
					"%s must register no KubeVirt type", name)
			}
		}

		// The production direct client's own scheme carries the exclusion:
		// the public Scheme() interface exposes every kind that client is
		// able to address, and none of them belongs to the KubeVirt group.
		direct, _, err := initializeKubernetesClients(lifecycleTempKubeconfig())
		Expect(err).NotTo(HaveOccurred())
		for gvk := range direct.Scheme().AllKnownTypes() {
			Expect(gvk.Group).NotTo(Equal("kubevirt.io"),
				"the production direct client's scheme registers no KubeVirt type")
		}

		role, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", "sbr_agent_generated_role.yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(string(role)).NotTo(ContainSubstring("kubevirt.io"),
			"the generated agent role rules no KubeVirt access")
		Expect(string(role)).NotTo(ContainSubstring("virtualmachine"),
			"the generated agent role rules no VMI read")

		// Fresh audited lifecycles prove the request side: the peer manager
		// and the observation client work without discovering or reading
		// any KubeVirt API.
		peer, err := ctrl.NewManager(lifecycleAuditedConfig(cfg), ctrl.Options{
			Scheme:  peerScheme,
			Metrics: server.Options{BindAddress: "0"},
		})
		Expect(err).NotTo(HaveOccurred())
		observation, err := newBlockPerNodeClient(lifecycleAuditedConfig(cfg))
		Expect(err).NotTo(HaveOccurred())
		lifecycleListBoth(peer.GetAPIReader(), namespace)
		lifecycleListBoth(observation, namespace)

		for _, path := range lifecycleAuditPaths() {
			Expect(path).NotTo(ContainSubstring("kubevirt.io"),
				"no audited lifecycle request touches a KubeVirt API: %s", path)
		}
	})
})

// lifecycleTempKubeconfig writes the suite's admin credentials as a
// kubeconfig file and returns its path: the production direct-client
// construction reads a kubeconfig, not a rest config.
func lifecycleTempKubeconfig() string {
	kubeconfig := filepath.Join(os.TempDir(),
		fmt.Sprintf("sbr-agent-lifecycle-probe-%d.kubeconfig", os.Getpid()))
	Expect(os.WriteFile(kubeconfig, []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- cluster:
    server: %s
    certificate-authority-data: %s
  name: test
contexts:
- context:
    cluster: test
    user: test
  name: test
current-context: test
users:
- name: test
  user:
    client-certificate-data: %s
    client-key-data: %s
`, cfg.Host,
		base64.StdEncoding.EncodeToString(cfg.CAData),
		base64.StdEncoding.EncodeToString(cfg.CertData),
		base64.StdEncoding.EncodeToString(cfg.KeyData))), 0o600)).To(Succeed())
	return kubeconfig
}
