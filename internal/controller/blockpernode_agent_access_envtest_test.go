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

// The access specs of the "BlockPerNode release and access" group: cases
// A48, A49, and A51 at the approved API boundary. The generated agent role
// is both inspected as a published permission set and exercised as a live
// grant: a non-administrator identity under that role patches the live
// request's finalizers and runs a BlockPerNode manager whose informers
// synchronize, survive a broken watch stream, and keep processing events
// outside the configuration namespace.

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

// accessRule identifies one RBAC rule for comparison.
type accessRule struct {
	group     string
	resources []string
	verbs     []string
}

// accessReadRole reads and decodes the generated agent role.
func accessReadRole() *rbacv1.ClusterRole {
	raw, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", "sbr_agent_generated_role.yaml"))
	Expect(err).NotTo(HaveOccurred())
	role := &rbacv1.ClusterRole{}
	Expect(yaml.Unmarshal(raw, role)).To(Succeed())
	Expect(role.Rules).NotTo(BeEmpty())
	return role
}

// accessMarkerRules decodes the kubebuilder RBAC markers of the agent
// command, the inputs the role is generated from.
func accessMarkerRules() []accessRule {
	rulePattern := regexp.MustCompile(
		`//\s*\+kubebuilder:rbac:groups=([^,]+),resources=([^,]+),verbs=(\S+)`)
	var rules []accessRule
	err := filepath.Walk(filepath.Join("..", "..", "cmd", "sbr-agent"),
		func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") ||
				strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, match := range rulePattern.FindAllStringSubmatch(string(data), -1) {
				// The core group is written as the empty string, quoted in
				// the marker: strip the quotes so the group names match the
				// ones the generated role carries.
				group := strings.Trim(strings.TrimSpace(match[1]), `"`)
				rules = append(rules, accessRule{
					group:     group,
					resources: strings.Split(strings.TrimSpace(match[2]), ";"),
					verbs:     strings.Split(strings.TrimSpace(match[3]), ";"),
				})
			}
			return nil
		})
	Expect(err).NotTo(HaveOccurred())
	Expect(rules).NotTo(BeEmpty())
	return rules
}

// accessRoleRules converts the role's rules for comparison.
func accessRoleRules(role *rbacv1.ClusterRole) []accessRule {
	var rules []accessRule
	for _, rule := range role.Rules {
		rules = append(rules, accessRule{
			group:     strings.Join(rule.APIGroups, ","),
			resources: rule.Resources,
			verbs:     rule.Verbs,
		})
	}
	return rules
}

var _ = Describe("BlockPerNode release and access: agent access", func() {
	// accessGrant installs the generated role and binds it to the given user
	// on the scope's API server.
	accessGrant := func(scope *releaseScope, user string) {
		role := accessReadRole()
		Expect(scope.admin.Create(scope.ctx, role)).To(Succeed())
		binding := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: releaseName("agent-access-binding")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
			Subjects:   []rbacv1.Subject{{Kind: "User", Name: user}},
		}
		Expect(scope.admin.Create(scope.ctx, binding)).To(Succeed())
	}

	accessImpersonated := func(scope *releaseScope, user string) *rest.Config {
		watched := rest.CopyConfig(scope.restConfig)
		watched.Impersonate = rest.ImpersonationConfig{UserName: user}
		return watched
	}

	Describe("the generated role", func() {
		It("A48: agrees with the markers and the permission contract without unrelated writes or wildcards", func() {
			role := accessReadRole()

			// The published role is exactly what the agent markers generate.
			// controller-gen merges rules that share a group and verbs, so
			// the agreement is compared per resource: every group/resource
			// pair carries the same verb set in the role and in the markers.
			expand := func(rules []accessRule) map[string]string {
				expanded := map[string]string{}
				for _, rule := range rules {
					verbs := slices.Clone(rule.verbs)
					sort.Strings(verbs)
					for _, resource := range rule.resources {
						expanded[rule.group+"/"+resource] = strings.Join(verbs, ",")
					}
				}
				return expanded
			}
			Expect(expand(accessRoleRules(role))).To(Equal(expand(accessMarkerRules())),
				"the generated role and the agent markers must agree")

			for _, rule := range role.Rules {
				for _, verb := range rule.Verbs {
					Expect(verb).NotTo(Equal("*"), "no wildcard verb appears")
				}
				for _, resource := range rule.Resources {
					Expect(resource).NotTo(Equal("*"), "no wildcard resource appears")
					Expect(resource).NotTo(ContainSubstring("virtualmachine"),
						"no KubeVirt VMI rule appears")
				}
				Expect(strings.Join(rule.APIGroups, ",")).NotTo(ContainSubstring("kubevirt"),
					"no KubeVirt group appears")
				Expect(rule.Verbs).NotTo(ContainElement("delete"),
					"the agent never deletes workloads, claims, volumes, attachments, or requests")
			}

			find := func(group, resource string) *rbacv1.PolicyRule {
				for i := range role.Rules {
					rule := &role.Rules[i]
					if strings.Contains(strings.Join(rule.APIGroups, ","), group) &&
						slices.Contains(rule.Resources, resource) {
						return rule
					}
				}
				return nil
			}

			Expect(find("storage-based-remediation.medik8s.io",
				"storagebasedremediations").Verbs).
				To(ConsistOf("get", "list", "watch", "update", "patch"))
			Expect(find("storage-based-remediation.medik8s.io",
				"storagebasedremediations/status").Verbs).
				To(ConsistOf("get", "update", "patch"))
			Expect(find("storage-based-remediation.medik8s.io",
				"storagebasedremediationconfigs").Verbs).
				To(ConsistOf("get", "list", "watch"),
					"the agent reads configurations but never writes them")
			Expect(find("", "nodes").Verbs).
				To(ConsistOf("get", "list", "watch", "update", "patch"))
			Expect(find("", "nodes/status").Verbs).To(ConsistOf("get", "patch", "update"))
			Expect(find("", "pods").Verbs).To(ConsistOf("get", "list"),
				"the workload reads stay read-only")
			Expect(find("", "persistentvolumeclaims").Verbs).To(ConsistOf("get", "list"))
			Expect(find("", "persistentvolumes").Verbs).To(ConsistOf("get", "list"))
			Expect(find("storage.k8s.io", "volumeattachments").Verbs).To(ConsistOf("get", "list"))
			Expect(find("apps", "daemonsets").Verbs).To(ConsistOf("get", "list"))
			Expect(find("", "events").Verbs).To(ConsistOf("create", "patch"))
		})

		It("A49: grants the plural finalizers resource for the conditional patch that removes the SBR finalizer", func() {
			role := accessReadRole()
			var finalizers *rbacv1.PolicyRule
			for i := range role.Rules {
				if slices.Contains(role.Rules[i].Resources, "storagebasedremediations/finalizers") {
					finalizers = &role.Rules[i]
				}
			}
			Expect(finalizers).NotTo(BeNil(),
				"the role names the plural remediation finalizers resource")
			Expect(finalizers.Resources).To(ConsistOf("storagebasedremediations/finalizers"),
				"the rule names no singular or configuration resource")
			Expect(finalizers.Verbs).To(ContainElement("patch"),
				"the selected finalizer operation is the patch")

			// The live grant: an identity bound to the generated role
			// completes a conditional CR metadata finalizer patch, and the
			// authorization answers the plural finalizers resource without
			// any finalizers endpoint call.
			scope := startReleaseScope()
			const agentUser = "sbr-agent-access-test"
			accessGrant(scope, agentUser)
			namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: releaseName("access-ns")}}
			Expect(scope.admin.Create(scope.ctx, namespace)).To(Succeed())
			request := &medik8sv1alpha1.StorageBasedRemediation{
				ObjectMeta: metav1.ObjectMeta{Name: "access-request", Namespace: namespace.Name},
			}
			Expect(scope.admin.Create(scope.ctx, request)).To(Succeed())

			impersonated, err := client.New(accessImpersonated(scope, agentUser),
				client.Options{Scheme: scope.admin.Scheme()})
			Expect(err).NotTo(HaveOccurred())
			live := &medik8sv1alpha1.StorageBasedRemediation{}
			Expect(impersonated.Get(scope.ctx, client.ObjectKeyFromObject(request), live)).To(Succeed())
			patch := client.MergeFromWithOptions(live.DeepCopy(), client.MergeFromWithOptimisticLock{})
			live.Finalizers = append(live.Finalizers, SBRRemediationFinalizer)
			Expect(impersonated.Patch(scope.ctx, live, patch)).To(Succeed(),
				"the conditional finalizer patch proceeds under the generated role")
			stored := &medik8sv1alpha1.StorageBasedRemediation{}
			Expect(scope.admin.Get(scope.ctx, client.ObjectKeyFromObject(request), stored)).To(Succeed())
			Expect(stored.Finalizers).To(ContainElement(SBRRemediationFinalizer))

			impersonatedClientset, err := kubernetes.NewForConfig(accessImpersonated(scope, agentUser))
			Expect(err).NotTo(HaveOccurred())
			decide := func(group, verb, resource, subresource string) bool {
				review, err := impersonatedClientset.AuthorizationV1().SelfSubjectAccessReviews().
					Create(context.Background(), &authorizationv1.SelfSubjectAccessReview{
						Spec: authorizationv1.SelfSubjectAccessReviewSpec{
							ResourceAttributes: &authorizationv1.ResourceAttributes{
								Group:       group,
								Verb:        verb,
								Resource:    resource,
								Subresource: subresource,
							},
						},
					}, metav1.CreateOptions{})
				Expect(err).NotTo(HaveOccurred())
				return review.Status.Allowed
			}
			Expect(decide("storage-based-remediation.medik8s.io", "patch",
				"storagebasedremediations", "finalizers")).To(BeTrue(),
				"the plural finalizers resource is authorized for the patch")
			Expect(decide("storage-based-remediation.medik8s.io", "patch",
				"storagebasedremediations", "")).To(BeTrue())
			Expect(decide("storage-based-remediation.medik8s.io", "update",
				"storagebasedremediationconfigs", "")).To(BeFalse(),
				"the agent cannot write configurations")
			Expect(decide("", "delete", "pods", "")).To(BeFalse(),
				"the agent cannot delete workloads")
		})
	})

	It("A51: runs the peer informers under the generated role and keeps processing cross-namespace events after a broken watch stream", func() {
		scope := startReleaseScope()
		const agentUser = "sbr-agent-access-informers"
		accessGrant(scope, agentUser)

		// The stream breaker closes the ESTABLISHED watched response stream
		// of one exact resource - the cluster-wide remediation-request watch
		// of the informer. The watch request itself succeeds first, the
		// informer owns the response stream, and an independent timer then
		// closes that stream, interrupting whatever the informer was doing.
		// The reflector must re-list and re-establish the same watch.
		breaker := newAccessWatchBreaker("/storagebasedremediations")
		impersonated := accessImpersonated(scope, agentUser)
		wrapped := rest.CopyConfig(impersonated)
		wrapped.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
			return breaker.transport(rt)
		}
		scope.startManagerWithConfig(wrapped, false)

		// The caches synchronized, the request watch is established, and the
		// breaker then actually closed that established stream.
		Eventually(breaker.closedEstablishedStream, 30*time.Second, 100*time.Millisecond).
			Should(BeTrue(), "the independent timer closed the established watched HTTP stream")

		// The reflector reconnects: a subsequent watch request for the SAME
		// resource passes through the transport, and it counts as a
		// reconnection only because the earlier stream's closure was already
		// recorded.
		Eventually(breaker.reconnectsAfterClosure, 30*time.Second, 100*time.Millisecond).
			Should(BeNumerically(">=", 1),
				"the informer re-established the interrupted watch of the same resource")

		// The later relevant object change flows through the resumed watch:
		// the request and its Node live outside the configuration namespace,
		// and the claim happens only because the re-established watch
		// delivered the creation events.
		node := scope.releaseNode(releaseName("node"))
		request := &medik8sv1alpha1.StorageBasedRemediation{
			ObjectMeta: metav1.ObjectMeta{Name: node.Name, Namespace: scope.requestNS},
		}
		Expect(scope.admin.Create(scope.ctx, request)).To(Succeed())

		Eventually(func() bool {
			live := scope.releaseLiveRequest(request)
			accepted := live.GetCondition(medik8sv1alpha1.SBRRemediationConditionAccepted)
			return accepted != nil && scope.releaseLiveNode(node.Name).Spec.Unschedulable
		}, 30*time.Second, 300*time.Millisecond).Should(BeTrue(),
			"the resumed request watch processes the later cross-namespace events")
		Expect(scope.releaseRecord(node.Name).CordonOwnerUID).
			To(Equal(scope.releaseLiveRequest(request).UID),
				"the claim ran through the watched state of the bound request")
	})
})

// accessWatchBreaker interrupts one established watched response stream of
// the resource whose API path ends with resourcePath. The closure runs on an
// independent timer that closes the response body directly, so a consumer
// blocked in Read is interrupted rather than ignored; the breaker records the
// actual closure, and it counts a watch request as a reconnection only when
// it arrives for the same resource after that recorded closure.
type accessWatchBreaker struct {
	path       string
	mu         sync.Mutex
	armed      bool
	closed     bool
	reconnects int
}

func newAccessWatchBreaker(resourcePath string) *accessWatchBreaker {
	return &accessWatchBreaker{path: resourcePath, armed: true}
}

// closedEstablishedStream reports the recorded actual closure of the wrapped
// stream, not the wrapper's installation.
func (b *accessWatchBreaker) closedEstablishedStream() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

// reconnectsAfterClosure counts the watch requests for the chosen resource
// that arrived after the earlier stream's recorded closure.
func (b *accessWatchBreaker) reconnectsAfterClosure() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reconnects
}

func (b *accessWatchBreaker) recordClosure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
}

func (b *accessWatchBreaker) transport(rt http.RoundTripper) http.RoundTripper {
	return establishedStreamBreaker{base: rt, breaker: b}
}

// establishedStreamBreaker passes every request through. Once, it wraps the
// established watched response of the chosen resource so an independent
// timer closes its body mid-stream; every later watch request for the same
// resource counts as a reconnection only after that closure.
type establishedStreamBreaker struct {
	base    http.RoundTripper
	breaker *accessWatchBreaker
}

func (t establishedStreamBreaker) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.base.RoundTrip(request)
	if err != nil || response == nil {
		return response, err
	}
	isWatch := request.Method == http.MethodGet &&
		strings.Contains(request.URL.RawQuery, "watch=true") &&
		strings.HasSuffix(request.URL.Path, t.breaker.path)
	if !isWatch {
		return response, err
	}
	t.breaker.mu.Lock()
	wrap := t.breaker.armed
	// A watch counts as a reconnection only when the earlier stream's
	// closure was already recorded: a request that raced in before the
	// closure was not caused by the interruption.
	if !wrap && t.breaker.closed {
		t.breaker.reconnects++
	}
	if wrap {
		t.breaker.armed = false
	}
	t.breaker.mu.Unlock()
	if !wrap {
		return response, err
	}
	// The timer callback runs independently of any Read blocked on the
	// stream: it closes the body, which interrupts the consumer.
	inner := response.Body
	record := t.breaker.recordClosure
	time.AfterFunc(500*time.Millisecond, func() {
		_ = inner.Close()
		record()
	})
	return response, err
}
