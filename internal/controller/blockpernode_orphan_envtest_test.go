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

// The orphan specs of the "BlockPerNode release and access" group: cases
// A34 through A42 at the approved API boundary. Each spec uses the dedicated
// production-scope fixture: its own API server, its own configuration,
// request, and workload namespaces, and a real manager whose cache has the
// production cluster-wide scope. The specs change API objects only and
// observe Node state, records, and audited API operations - no synthetic
// queue key or helper call is evidence.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/medik8s/common/pkg/annotations"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

var _ = Describe("BlockPerNode release and access: orphaned owners", func() {
	// goneOwner creates a request in the scope's request namespace and
	// removes it before anything can schedule its own release: its real UID
	// is the absent owner of the specs.
	goneOwner := func(scope *releaseScope) types.UID {
		request := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: releaseName("gone"), Namespace: scope.requestNS},
		}
		Expect(scope.admin.Create(scope.ctx, request)).To(Succeed())
		uid := request.UID
		// The deletion takes the finalizer-free path: nothing re-reconciles
		// the request, so nothing releases what the Node later names.
		Expect(scope.admin.Delete(scope.ctx, request)).To(Succeed())
		Eventually(func() bool {
			err := scope.admin.Get(scope.ctx, client.ObjectKeyFromObject(request),
				&medik8sv1alpha1.StorageBasedRemediation{})
			return err != nil
		}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())
		return uid
	}

	// liveOwner creates a request that stays: its UID protects whatever the
	// record names it for.
	liveOwner := func(scope *releaseScope) *medik8sv1alpha1.StorageBasedRemediation {
		request := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: releaseName("live"), Namespace: scope.requestNS},
		}
		Expect(scope.admin.Create(scope.ctx, request)).To(Succeed())
		return scope.releaseLiveRequest(request)
	}

	exactTaint := func() []corev1.Taint {
		return []corev1.Taint{{
			Key: corev1.TaintNodeOutOfService, Value: "nodeshutdown", Effect: corev1.TaintEffectNoExecute,
		}}
	}

	It("A34: releases only the matching restriction of a late owner write after the request disappeared", func() {
		scope := startReleaseScope()
		node := scope.releaseNode(releaseName("node"))
		absent := goneOwner(scope)
		live := liveOwner(scope)
		scope.startManager(false)

		// The late write: the cordon names an owner that is already gone,
		// and the exact taint names a live owner in another namespace.
		scope.releaseSeedRestrictions(node.Name, noderestrictions.Record{
			CordonOwnerUID: absent, OOSOwnerUID: live.UID,
		}, true, exactTaint())

		Eventually(func() bool {
			return !scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"Node observation releases the cordon of the absent owner")

		fresh := scope.releaseLiveNode(node.Name)
		Expect(cleanupExactTaint(fresh)).NotTo(BeNil(),
			"the taint of the live owner stays")
		Expect(scope.releaseRecord(node.Name)).To(Equal(noderestrictions.Record{OOSOwnerUID: live.UID}),
			"only the released owner field leaves the record")
	})

	It("A35: releases orphaned restrictions on request deletion without a later Node write", func() {
		scope := startReleaseScope()
		// An unassigned Node keeps the controller from adding its own
		// finalizer and releasing restrictions before the request disappears.
		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: releaseName("node")}}
		Expect(scope.admin.Create(scope.ctx, node)).To(Succeed())
		owner := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{
				Name:      releaseName("owner"),
				Namespace: scope.requestNS,
				Annotations: map[string]string{
					annotations.NodeNameAnnotation: node.Name,
				},
				Finalizers: []string{"test.medik8s.io/hold"},
			},
		}
		Expect(scope.admin.Create(scope.ctx, owner)).To(Succeed())
		scope.startManager(false)

		// The ownership is written while the owner lives: the checks must
		// protect it.
		scope.releaseSeedRestrictions(node.Name,
			noderestrictions.Record{CordonOwnerUID: owner.UID, OOSOwnerUID: owner.UID}, true, exactTaint())
		Consistently(func() bool {
			return scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 2*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"a live owner protects its restriction")

		// The deletion starts and hangs on the finalizer: the owner is
		// deleting but still live.
		Expect(scope.admin.Delete(scope.ctx, owner)).To(Succeed())
		Consistently(func() bool {
			return scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 2*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"a deleting owner still counts as live before the removal")

		// Remove the test finalizer to complete deletion while the Node
		// still carries the owner's restrictions.
		live := scope.releaseLiveRequest(owner)
		Expect(live.DeletionTimestamp.IsZero()).To(BeFalse())
		Expect(live.Finalizers).To(Equal([]string{"test.medik8s.io/hold"}))
		live.Finalizers = nil
		Expect(scope.admin.Update(scope.ctx, live)).To(Succeed())
		Eventually(func() bool {
			err := scope.admin.Get(scope.ctx, client.ObjectKeyFromObject(owner),
				&medik8sv1alpha1.StorageBasedRemediation{})
			return apierrors.IsNotFound(err)
		}, 10*time.Second, 100*time.Millisecond).Should(BeTrue(),
			"the forced finalizer removal completed the deletion")

		Eventually(func() bool {
			fresh := scope.releaseLiveNode(node.Name)
			_, owned := fresh.Annotations[noderestrictions.AnnotationKey]
			return !fresh.Spec.Unschedulable && cleanupExactTaint(fresh) == nil && !owned
		}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the request deletion releases the cordon, taint, and owner record without a later Node write")
	})

	It("A36: protects a cross-namespace owner through its whole lifetime, including its deletion window", func() {
		scope := startReleaseScope()
		node := scope.releaseNode(releaseName("node"))
		owner := liveOwner(scope)
		scope.startManager(false)

		scope.releaseSeedRestrictions(node.Name,
			noderestrictions.Record{CordonOwnerUID: owner.UID}, true, nil)

		// The owner lives outside the configuration namespace: no release.
		scope.releaseSeedAnnotation(node.Name, "example.test/trigger", "1")
		Consistently(func() bool {
			return scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 2*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"a live cross-namespace owner is not orphaned")

		// The owner enters deletion but stays observable: still not an
		// absent owner.
		live := scope.releaseLiveRequest(owner)
		live.Finalizers = append(live.Finalizers, "test.medik8s.io/hold")
		Expect(scope.admin.Update(scope.ctx, live)).To(Succeed())
		Expect(scope.admin.Delete(scope.ctx, scope.releaseLiveRequest(owner))).To(Succeed())
		scope.releaseSeedAnnotation(node.Name, "example.test/trigger", "2")
		Consistently(func() bool {
			return scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 2*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"a deleting owner still counts as live")

		// The owner goes completely: the orphan check finally authorizes the
		// release.
		live = scope.releaseLiveRequest(owner)
		live.Finalizers = nil
		Expect(scope.admin.Update(scope.ctx, live)).To(Succeed())
		scope.releaseSeedAnnotation(node.Name, "example.test/trigger", "3")
		Eventually(func() bool {
			return !scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the disappearance of the cross-namespace owner permits the release")
	})

	It("A37: releases an old-UID orphan beside the protected restrictions of a same-name replacement", func() {
		scope := startReleaseScope()
		node := scope.releaseNode(releaseName("node"))

		// The original owner goes; a same-name replacement with another UID
		// protects its own restriction.
		original := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: releaseName("same"), Namespace: scope.requestNS},
		}
		Expect(scope.admin.Create(scope.ctx, original)).To(Succeed())
		oldUID := original.UID
		Expect(scope.admin.Delete(scope.ctx, original)).To(Succeed())
		Eventually(func() bool {
			err := scope.admin.Get(scope.ctx, client.ObjectKeyFromObject(original),
				&medik8sv1alpha1.StorageBasedRemediation{})
			return err != nil
		}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())
		replacement := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: original.Name, Namespace: scope.requestNS},
		}
		Expect(scope.admin.Create(scope.ctx, replacement)).To(Succeed())
		newLive := scope.releaseLiveRequest(replacement)
		Expect(newLive.UID).NotTo(Equal(oldUID))
		scope.startManager(false)

		scope.releaseSeedRestrictions(node.Name, noderestrictions.Record{
			CordonOwnerUID: oldUID, OOSOwnerUID: newLive.UID,
		}, true, exactTaint())

		Eventually(func() bool {
			return !scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the old UID qualifies as absent beside its same-name replacement")
		fresh := scope.releaseLiveNode(node.Name)
		Expect(cleanupExactTaint(fresh)).NotTo(BeNil(),
			"the restriction of the new UID stays protected")
		Expect(scope.releaseRecord(node.Name)).To(Equal(noderestrictions.Record{OOSOwnerUID: newLive.UID}))
	})

	It("A38: releases nothing while the cluster-wide owner search fails or returns an incomplete list, and never falls back to a namespace", func() {
		scope := startReleaseScope()
		node := scope.releaseNode(releaseName("node"))
		absent := goneOwner(scope)
		harness := scope.startManager(true)

		harness.transport.cleanupAddFilter(func(request *http.Request, _ http.RoundTripper) (*http.Response, error, bool) {
			if request.Method != http.MethodGet ||
				!strings.HasSuffix(request.URL.Path, "/storagebasedremediations") {
				return nil, nil, false
			}
			body, err := json.Marshal(&metav1.Status{
				Status:  metav1.StatusFailure,
				Code:    http.StatusForbidden,
				Reason:  metav1.StatusReasonForbidden,
				Message: "injected by the orphan spec",
			})
			Expect(err).NotTo(HaveOccurred())
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Body:       io.NopCloser(strings.NewReader(string(body))),
				Header:     http.Header{"Content-Type": []string{"application/json"}},
			}, nil, true
		})

		scope.releaseSeedRestrictions(node.Name,
			noderestrictions.Record{CordonOwnerUID: absent}, true, nil)

		Consistently(func() bool {
			fresh := scope.releaseLiveNode(node.Name)
			return fresh.Spec.Unschedulable &&
				scope.releaseRecord(node.Name).CordonOwnerUID == absent
		}, 3*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"a failed or incomplete owner search never establishes absence")

		// Every audited request of the blocked search covered the cluster:
		// none was namespace-limited, so no fallback list ran.
		blocked := false
		for _, entry := range harness.transport.cleanupEntries() {
			if entry.method != http.MethodGet ||
				!strings.HasSuffix(entry.path, "/storagebasedremediations") {
				continue
			}
			blocked = true
			Expect(strings.Contains(entry.path, "/namespaces/")).To(BeFalse(),
				"a blocked owner search never falls back to a namespaced list")
		}
		Expect(blocked).To(BeTrue(), "the spec actually blocked the cluster-wide search")

		// The incomplete-list half: a SUCCESSFUL first page that reports a
		// continuation token is an incomplete result. The orphan check
		// follows the continuation, and the denied follow-up page marks the
		// whole search unknown - the same "no absence" answer as the denied
		// first page, never a release on the items the truncated page
		// happened to carry.
		incompleteNode := scope.releaseNode(releaseName("node"))
		incompleteAbsent := goneOwner(scope)
		incompleteHarness := scope.startManager(true)
		incompleteHarness.transport.cleanupAddFilter(cleanupOnce(
			func(request *http.Request, base http.RoundTripper) (*http.Response, error, bool) {
				if request.Method != http.MethodGet ||
					!strings.HasSuffix(request.URL.Path, "/storagebasedremediations") ||
					strings.Contains(request.URL.RawQuery, "continue=") {
					return nil, nil, false
				}
				response, err := base.RoundTrip(request)
				if err != nil || response == nil {
					return response, err, true
				}
				body, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil {
					return nil, readErr, true
				}
				list := &medik8sv1alpha1.StorageBasedRemediationList{}
				if err := json.Unmarshal(body, list); err != nil {
					return nil, err, true
				}
				list.Items = nil
				list.Continue = "incomplete-remaining-items"
				list.ResourceVersion = ""
				rewritten, err := json.Marshal(list)
				Expect(err).NotTo(HaveOccurred())
				return &http.Response{
					StatusCode: response.StatusCode,
					Body:       io.NopCloser(bytes.NewReader(rewritten)),
					Header:     http.Header{"Content-Type": []string{"application/json"}},
				}, nil, true
			}))
		incompleteHarness.transport.cleanupAddFilter(func(request *http.Request, _ http.RoundTripper) (*http.Response, error, bool) {
			if request.Method != http.MethodGet ||
				!strings.HasSuffix(request.URL.Path, "/storagebasedremediations") {
				return nil, nil, false
			}
			body, err := json.Marshal(&metav1.Status{
				Status:  metav1.StatusFailure,
				Code:    http.StatusForbidden,
				Reason:  metav1.StatusReasonForbidden,
				Message: "injected by the orphan spec: the incomplete page never becomes absence",
			})
			Expect(err).NotTo(HaveOccurred())
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Body:       io.NopCloser(strings.NewReader(string(body))),
				Header:     http.Header{"Content-Type": []string{"application/json"}},
			}, nil, true
		})

		scope.releaseSeedRestrictions(incompleteNode.Name,
			noderestrictions.Record{CordonOwnerUID: incompleteAbsent}, true, nil)

		Consistently(func() bool {
			fresh := scope.releaseLiveNode(incompleteNode.Name)
			return fresh.Spec.Unschedulable &&
				scope.releaseRecord(incompleteNode.Name).CordonOwnerUID == incompleteAbsent
		}, 4*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"a successful but incomplete owner list never establishes absence")
		follow := false
		for _, entry := range incompleteHarness.transport.cleanupEntries() {
			if entry.method == http.MethodGet &&
				strings.HasSuffix(entry.path, "/storagebasedremediations") &&
				strings.Contains(entry.query, "continue=incomplete-remaining-items") {
				follow = true
			}
			Expect(strings.Contains(entry.path, "/namespaces/")).To(BeFalse(),
				"the incomplete page kept the search cluster-wide")
		}
		Expect(follow).To(BeTrue(),
			"the orphan check followed the continuation instead of trusting the truncated page")
	})

	It("A39: preserves a replacement Node and a changed owner through the fresh checks after the absence decision", func() {
		By("a Node replacement while the orphan release is in flight")
		scope := startReleaseScope()
		orphaned := scope.releaseNode(releaseName("node"))
		absent := goneOwner(scope)
		originalUID := orphaned.UID
		harness := scope.startManager(true)

		harness.transport.cleanupAddFilter(releaseMutateOnNodePatch(orphaned.Name, func() {
			defer GinkgoRecover()
			fresh := scope.releaseLiveNode(orphaned.Name)
			Expect(scope.admin.Delete(scope.ctx, fresh)).To(Succeed())
			Eventually(func() bool {
				err := scope.admin.Get(scope.ctx, client.ObjectKey{Name: orphaned.Name}, &corev1.Node{})
				return err != nil
			}, 10*time.Second, 100*time.Millisecond).Should(BeTrue())
			replacement := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: orphaned.Name}}
			Expect(scope.admin.Create(scope.ctx, replacement)).To(Succeed())
		}))

		scope.releaseSeedRestrictions(orphaned.Name,
			noderestrictions.Record{CordonOwnerUID: absent}, true, nil)

		// The in-flight release conflicts with the replacement: the writer's
		// fresh read refuses the replacement identity, so the replacement
		// appears and then stays unchanged.
		Eventually(func() bool {
			return scope.releaseLiveNode(orphaned.Name).UID != originalUID
		}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the competing replacement landed while the orphan release was in flight")
		Consistently(func() bool {
			fresh := scope.releaseLiveNode(orphaned.Name)
			return !fresh.Spec.Unschedulable &&
				scope.releaseRecord(orphaned.Name) == (noderestrictions.Record{})
		}, 3*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the fresh checks keep the replacement Node unchanged")

		By("an owner change while the orphan release is in flight")
		changed := scope.releaseNode(releaseName("node"))
		live := liveOwner(scope)
		harness.transport.cleanupAddFilter(releaseMutateOnNodePatch(changed.Name, func() {
			defer GinkgoRecover()
			fresh := scope.releaseLiveNode(changed.Name)
			if fresh.UID != changed.UID {
				return
			}
			encoded, err := (&noderestrictions.Record{CordonOwnerUID: live.UID}).Encode()
			Expect(err).NotTo(HaveOccurred())
			fresh.Annotations[noderestrictions.AnnotationKey] = encoded
			Expect(scope.admin.Update(scope.ctx, fresh)).To(Succeed())
		}))

		scope.releaseSeedRestrictions(changed.Name,
			noderestrictions.Record{CordonOwnerUID: absent}, true, nil)

		Consistently(func() bool {
			return scope.releaseLiveNode(changed.Name).Spec.Unschedulable
		}, 4*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"a changed owner invalidates the old absence decision")
		Expect(scope.releaseRecord(changed.Name).CordonOwnerUID).To(Equal(live.UID))
	})

	It("A40: controls the next attempt with fresh CR-absence and Node checks after conflicts and lost responses", func() {
		By("a competing change that conflicts the orphan release")
		scope := startReleaseScope()
		node := scope.releaseNode(releaseName("node"))
		absent := goneOwner(scope)
		harness := scope.startManager(true)

		harness.transport.cleanupAddFilter(releaseMutateOnNodePatch(node.Name, func() {
			defer GinkgoRecover()
			fresh := scope.releaseLiveNode(node.Name)
			if _, touched := fresh.Labels["example.test/competing"]; touched {
				return
			}
			fresh.Labels = map[string]string{"example.test/competing": "write"}
			Expect(scope.admin.Update(scope.ctx, fresh)).To(Succeed())
		}))
		scope.releaseSeedRestrictions(node.Name,
			noderestrictions.Record{CordonOwnerUID: absent}, true, nil)

		Eventually(func() bool {
			return !scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the conflict retry repeats the checks and releases")
		Expect(scope.releaseRecord(node.Name)).To(Equal(noderestrictions.Record{}))

		By("a lost orphan-release response")
		lostScope := startReleaseScope()
		lost := lostScope.releaseNode(releaseName("node"))
		lostAbsent := goneOwner(lostScope)
		lostHarness := lostScope.startManager(true)
		lostHarness.transport.cleanupAddFilter(cleanupLoseResponse(http.MethodPatch,
			"/api/v1/nodes/"+lost.Name))
		lostScope.releaseSeedRestrictions(lost.Name,
			noderestrictions.Record{CordonOwnerUID: lostAbsent}, true, nil)

		Eventually(func() bool {
			return !lostScope.releaseLiveNode(lost.Name).Spec.Unschedulable
		}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the release committed although its response was lost")
		committed := lostScope.releaseLiveNode(lost.Name)
		Expect(lostScope.releaseRecord(lost.Name)).To(Equal(noderestrictions.Record{}))
		Consistently(func() bool {
			return lostScope.releaseLiveNode(lost.Name).ResourceVersion == committed.ResourceVersion
		}, 3*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the next attempt repeats the fresh checks and writes nothing new")
	})

	It("A41: releases an orphan that exists before the manager starts, through initial synchronization alone", func() {
		scope := startReleaseScope()
		node := scope.releaseNode(releaseName("node"))
		absent := goneOwner(scope)
		// The orphan exists before the manager: nothing changes it after
		// this seed.
		scope.releaseSeedRestrictions(node.Name,
			noderestrictions.Record{CordonOwnerUID: absent}, true, nil)

		scope.startManager(false)

		Eventually(func() bool {
			return !scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
			"the initial informer list schedules the release without a later object change")
		Expect(scope.releaseRecord(node.Name)).To(Equal(noderestrictions.Record{}))
	})

	It("A42: keeps the boot unit's keyed cordon while it clears the bookkeeping of an absent owner", func() {
		scope := startReleaseScope()
		node := scope.releaseNode(releaseName("node"))
		absent := goneOwner(scope)
		scope.startManager(false)

		// The Node carries the boot unit's keyed cordon and a cordon owner
		// that no live CR carries anywhere: an episode write adopted the
		// keyed cordon's bookkeeping, and the episode is gone. Only the
		// rejoin protocol may release the key, never this route. The boot
		// key is seeded FIRST: seeded the other way around, the route can
		// correctly release the not-yet-keyed cordon between the two
		// writes, and the spec would race its own seed.
		scope.releaseSeedBoot(node.Name, "incident-42", false)
		scope.releaseSeedRestrictions(node.Name,
			noderestrictions.Record{CordonOwnerUID: absent}, true, nil)

		Eventually(func() bool {
			return scope.releaseRecord(node.Name) == (noderestrictions.Record{})
		}, 20*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the orphan release clears the absent owner's bookkeeping")
		Consistently(func() bool {
			fresh := scope.releaseLiveNode(node.Name)
			return fresh.Spec.Unschedulable &&
				fresh.Annotations[bootunit.RejoinCordonAnnotation] == "incident-42"
		}, 3*time.Second, 200*time.Millisecond).Should(BeTrue(),
			"the keyed cordon stays cordoned with the rejoin protocol that owns it")
	})
})
