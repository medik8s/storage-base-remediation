package blockpernode

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/medik8s/common/pkg/annotations"
	"github.com/medik8s/common/pkg/boundary"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
	"github.com/medik8s/storage-based-remediation/v5/internal/noderestrictions"
)

type fakeArmingClearer struct{ cleared bool }

func (f *fakeArmingClearer) ClearArmingState(context.Context) error {
	f.cleared = true
	return nil
}

// failingArmingKeeper fails the first clear and records the retries. Its
// ClearArmingStateFor mirrors the journal's contract: it removes the recorded
// decision only while it still matches the expected one.
type failingArmingKeeper struct {
	armed      *bootunit.ArmingState
	readErr    error
	failClears int
	cleared    bool
}

func (f *failingArmingKeeper) ReadArmingState(context.Context) (*bootunit.ArmingState, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	return f.armed, nil
}

func (f *failingArmingKeeper) ClearArmingState(ctx context.Context) error {
	_, err := f.clear(ctx, nil)
	return err
}

func (f *failingArmingKeeper) ClearArmingStateFor(ctx context.Context, expect *bootunit.ArmingState) (bool, error) {
	return f.clear(ctx, expect)
}

func (f *failingArmingKeeper) clear(_ context.Context, expect *bootunit.ArmingState) (bool, error) {
	if f.failClears == 0 {
		if expect != nil {
			if f.armed == nil || f.armed.IncidentID != expect.IncidentID ||
				f.armed.BeforeBootID != expect.BeforeBootID || f.armed.Phase != expect.Phase {
				return false, nil
			}
		}
		f.cleared = true
		f.armed = nil
		return true, nil
	}
	f.failClears--
	return false, errors.New("journal busy")
}

func rejoinTestTrust(t *testing.T) *boundary.Trust {
	t.Helper()
	trust, err := boundary.NewTrust("sbr")
	if err != nil {
		t.Fatal(err)
	}
	return trust
}

func rejoinTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

const (
	rejoinTestPriorBoot   = "boot-0"
	rejoinTestCurrentBoot = "boot-1"
	rejoinTestIncNew      = "inc-new"
	rejoinTestIncA        = "inc-a"
)

func rejoinTestNode() *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "worker-0", UID: "node-uid",
			Annotations: map[string]string{bootunit.RejoinCordonAnnotation: "owned"},
		},
		Spec: corev1.NodeSpec{Unschedulable: true},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: bootunit.RejoinConditionType, Status: corev1.ConditionTrue},
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		}},
	}
}

func TestRejoinReleaserReleasesKeyedCordon(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	c := fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&corev1.Node{}).WithObjects(node).Build()
	// A prior-boot record for this Node: the release reads it before the
	// Node writes and clears exactly it through the conditional clear.
	journal := &failingArmingKeeper{armed: &bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, NodeUID: string(node.UID),
		IncidentID: rejoinTestIncA, BeforeBootID: rejoinTestPriorBoot,
	}}
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		Log:            logr.Discard(),
	}
	released, err := releaser.Release(context.Background())
	if err != nil || !released {
		t.Fatalf("release = %v, %v", released, err)
	}
	live := &corev1.Node{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: node.Name}, live); err != nil {
		t.Fatal(err)
	}
	if live.Spec.Unschedulable {
		t.Fatal("node still cordoned")
	}
	if _, ok := live.Annotations[bootunit.RejoinCordonAnnotation]; ok {
		t.Fatal("cordon ownership annotation was not removed")
	}
	if ConditionTypeExists(live, bootunit.RejoinConditionType) {
		t.Fatal("SBRRejoinPending condition was not removed")
	}
	if !journal.cleared {
		t.Fatal("arming state was not cleared")
	}
}

func TestRejoinReleaserGuards(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*corev1.Node) []client.Object
		health func() (time.Duration, bool)
	}{
		{
			name: "not cordoned",
			mutate: func(n *corev1.Node) []client.Object {
				n.Spec.Unschedulable = false
				return nil
			},
			health: healthyFor(10 * time.Minute),
		},
		{
			name: "no ownership key",
			mutate: func(n *corev1.Node) []client.Object {
				delete(n.Annotations, bootunit.RejoinCordonAnnotation)
				return nil
			},
			health: healthyFor(10 * time.Minute),
		},
		{
			name: "foreign node uid",
			mutate: func(n *corev1.Node) []client.Object {
				n.UID = "other-uid"
				return nil
			},
			health: healthyFor(10 * time.Minute),
		},
		{
			name: "out of service taint",
			mutate: func(n *corev1.Node) []client.Object {
				n.Spec.Taints = []corev1.Taint{{Key: outOfServiceTaint}}
				return nil
			},
			health: healthyFor(10 * time.Minute),
		},
		{
			name: "claimed by CR",
			mutate: func(n *corev1.Node) []client.Object {
				return []client.Object{&v1alpha1.StorageBasedRemediation{
					ObjectMeta: metav1.ObjectMeta{Name: n.Name, Namespace: "sbr"},
				}}
			},
			health: healthyFor(10 * time.Minute),
		},
		{
			name:   "storage not healthy long enough",
			mutate: func(*corev1.Node) []client.Object { return nil },
			health: healthyFor(time.Minute),
		},
		{
			name:   "storage health unknown",
			mutate: func(*corev1.Node) []client.Object { return nil },
			health: func() (time.Duration, bool) { return 0, false },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := rejoinTestNode()
			objects := append([]client.Object{node}, tc.mutate(node)...)
			c := fake.NewClientBuilder().WithScheme(rejoinTestScheme(t)).
				WithStatusSubresource(&corev1.Node{}).WithObjects(objects...).Build()
			releaser := &RejoinReleaser{
				Trust:  rejoinTestTrust(t),
				Client: c, NodeName: node.Name, NodeUID: "node-uid", Journal: &fakeArmingClearer{},
				RecoveryPeriod: 5 * time.Minute, HealthyFor: tc.health, Log: logr.Discard(),
			}
			released, err := releaser.Release(context.Background())
			if err != nil || released {
				t.Fatalf("release = %v, %v; want no release", released, err)
			}
		})
	}
}

func healthyFor(d time.Duration) func() (time.Duration, bool) {
	return func() (time.Duration, bool) { return d, true }
}

func ConditionTypeExists(node *corev1.Node, conditionType string) bool {
	for _, condition := range node.Status.Conditions {
		if string(condition.Type) == conditionType {
			return true
		}
	}
	return false
}

// A remediation CR owning the cordon (the noderestrictions owner record)
// postpones the release, and so does an owner record that cannot be decoded:
// unknown ownership never releases (design: the release postpones while a
// cordon owner is present).
func TestRejoinReleaserPostponesOnCordonOwnerRecord(t *testing.T) {
	scheme := rejoinTestScheme(t)
	for _, tc := range []struct {
		name  string
		value string
	}{
		{name: "owned cordon", value: `{"cordonOwnerUID":"11111111-1111-4111-8111-111111111111"}`},
		{name: "malformed owner record", value: "not-json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := rejoinTestNode()
			node.Annotations[noderestrictions.AnnotationKey] = tc.value
			c := fake.NewClientBuilder().WithScheme(scheme).
				WithStatusSubresource(&corev1.Node{}).WithObjects(node).Build()
			journal := &fakeArmingClearer{}
			releaser := &RejoinReleaser{
				Trust:  rejoinTestTrust(t),
				Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
				RecoveryPeriod: 5 * time.Minute,
				HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
				Log:            logr.Discard(),
			}

			released, err := releaser.Release(context.Background())

			if err != nil || released {
				t.Fatalf("release = %v, %v; want no release while a CR owns the cordon", released, err)
			}
			live := &corev1.Node{}
			if err := c.Get(context.Background(), client.ObjectKey{Name: node.Name}, live); err != nil {
				t.Fatal(err)
			}
			if !live.Spec.Unschedulable {
				t.Fatal("the boot unit cordon was released under a CR-owned restriction")
			}
			if journal.cleared {
				t.Fatal("the arming state was cleared despite the owned cordon")
			}
		})
	}
}

// An empty owner record (all restrictions released) does not hold the rejoin.
func TestRejoinReleaserIgnoresEmptyOwnerRecord(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	node.Annotations[noderestrictions.AnnotationKey] = `{}`
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).WithObjects(node).Build()
	journal := &fakeArmingClearer{}
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		Log:            logr.Discard(),
	}

	released, err := releaser.Release(context.Background())

	if err != nil || !released {
		t.Fatalf("release = %v, %v; an empty owner record must not hold the rejoin", released, err)
	}
}

// An unverified Node binding postpones the release: a same-named replacement
// Node must never be uncordoned on identity borrowed from the name.
func TestRejoinReleaserPostponesOnUnknownIdentity(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).WithObjects(node).Build()
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: "", Journal: &fakeArmingClearer{},
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		Log:            logr.Discard(),
	}

	released, err := releaser.Release(context.Background())

	if err != nil || released {
		t.Fatalf("release = %v, %v; want postponement on unknown identity", released, err)
	}
	if !node.Spec.Unschedulable {
		t.Fatal("the keyed cordon was released without a verified Node UID")
	}
}

// A remediation CR that appears after the first claim check but before the
// spec write must stop the release: the design requires a fresh check before
// each write, and CR creation does not change the Node resource version.
func TestRejoinReleaserStopsWhenACRAppearsBeforeTheWrite(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).WithObjects(node).Build()
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: &fakeArmingClearer{},
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		Log:            logr.Discard(),
	}
	// Intercept the path after the status write: the CR appears while the
	// condition removal is in flight.
	releaser.beforeFinalWrite = func(ctx context.Context) {
		if releaser.injected {
			return
		}
		releaser.injected = true
		cr := &v1alpha1.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: node.Name}}
		if err := c.Create(ctx, cr); err != nil {
			t.Fatal(err)
		}
	}

	released, err := releaser.Release(context.Background())

	if err != nil || released {
		t.Fatalf("release = %v, %v; the fresh claim check must stop the release", released, err)
	}
	live := &corev1.Node{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: node.Name}, live); err != nil {
		t.Fatal(err)
	}
	if !live.Spec.Unschedulable {
		t.Fatal("the keyed cordon was removed although a remediation CR names the Node")
	}
}

// A failed arming cleanup is retried on the next cycle even though the Node
// is already schedulable; completion is reported only after the cleanup
// succeeds, and only the decision recorded for this Node is cleared.
func TestRejoinReleaserRetriesArmingCleanupAfterCordonRelease(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).
		WithObjects(func() *corev1.Node {
			n := rejoinTestNode()
			n.Spec.Unschedulable = false
			n.Annotations = map[string]string{}
			return n
		}()).
		Build()
	journal := &failingArmingKeeper{armed: &bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, NodeUID: string(node.UID), IncidentID: "inc-1",
	}, failClears: 1}
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		Log:            logr.Discard(),
	}

	// First cycle: the Node is already schedulable (cordon released in an
	// earlier cycle) and the cleanup fails - the release stays unfinished.
	released, err := releaser.Release(context.Background())
	if err != nil || released {
		t.Fatalf("release = %v, %v; a failed cleanup must not report a finished release", released, err)
	}
	if journal.cleared {
		t.Fatal("the keeper must not report success on the failed clear")
	}
	// Second cycle: the cleanup retries and completes; only now does the
	// release finish.
	released, err = releaser.Release(context.Background())
	if err != nil || !released {
		t.Fatalf("release = %v, %v; the retried cleanup must complete the release", released, err)
	}
	if !journal.cleared {
		t.Fatal("the retried cleanup did not clear the arming state")
	}
}

// The arming cleanup never clears a decision recorded in the boot that is
// still running: that is a pending reset owned by the reboot manager, never
// a stale rejoin record.
func TestRejoinReleaserCleanupLeavesCurrentBootDecision(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).
		WithObjects(func() *corev1.Node {
			n := rejoinTestNode()
			n.Spec.Unschedulable = false
			n.Annotations = map[string]string{}
			return n
		}()).
		Build()
	journal := &failingArmingKeeper{armed: &bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, NodeUID: string(node.UID),
		IncidentID: "inc-pending", BeforeBootID: testRebootBootID,
	}}
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		BootID:         func() string { return testRebootBootID },
		Log:            logr.Discard(),
	}

	released, err := releaser.Release(context.Background())

	if err != nil || released {
		t.Fatalf("release = %v, %v; a current-boot decision must postpone the cleanup", released, err)
	}
	if journal.cleared || journal.armed == nil {
		t.Fatal("the cleanup cleared a pending reset's decision")
	}
}

// A cordoned Node with a same-boot armed record postpones the release: the
// protected reset is in flight and the cordon must survive the reboot.
func TestRejoinReleaserPostponesWhileResetPending(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).WithObjects(node).Build()
	journal := &failingArmingKeeper{armed: &bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, NodeUID: string(node.UID),
		IncidentID: "inc-pending", BeforeBootID: testRebootBootID,
	}}
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		BootID:         func() string { return testRebootBootID },
		Log:            logr.Discard(),
	}

	released, err := releaser.Release(context.Background())

	if err != nil || released {
		t.Fatalf("release = %v, %v; an in-flight reset must postpone the release", released, err)
	}
	live := &corev1.Node{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: node.Name}, live); err != nil {
		t.Fatal(err)
	}
	if !live.Spec.Unschedulable {
		t.Fatal("the keyed cordon was removed although a reset is pending in this boot")
	}
	if journal.cleared {
		t.Fatal("the pending reset's decision was cleared")
	}
}

// The clear at the end of a release removes only the decision the release
// read: a newer incident recorded meanwhile keeps its record, and the
// conditional clear fails to match, so the release still completes.
func TestRejoinReleaserClearsOnlyItsOwnIncident(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).WithObjects(node).Build()
	journal := &failingArmingKeeper{armed: &bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, NodeUID: string(node.UID),
		IncidentID: "inc-old", BeforeBootID: rejoinTestPriorBoot,
	}}
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		BootID:         func() string { return testRebootBootID },
		Log:            logr.Discard(),
	}
	// A newer incident replaces the recorded decision after the release read
	// it but before the clear: the conditional clear must not remove it.
	releaser.beforeFinalWrite = func(context.Context) {
		journal.armed = &bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, NodeUID: string(node.UID),
			IncidentID: rejoinTestIncNew, BeforeBootID: testRebootBootID,
		}
	}

	released, err := releaser.Release(context.Background())

	if err != nil || !released {
		t.Fatalf("release = %v, %v; a replaced decision must still finish the release", released, err)
	}
	if journal.armed == nil || journal.armed.IncidentID != rejoinTestIncNew {
		t.Fatalf("journal = %+v; the newer incident must keep its record", journal.armed)
	}
	if journal.cleared {
		t.Fatal("the newer incident's decision was removed")
	}
}

// An unreadable arming state postpones the whole release: proceeding blind
// would end in a clear that cannot show WHAT it clears, and the next cycle
// re-reads.
func TestRejoinReleaserPostponesWhenArmingReadFails(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).WithObjects(node).Build()
	journal := &failingArmingKeeper{
		armed: &bootunit.ArmingState{
			Version: 1, Phase: bootunit.PhaseArmed, NodeUID: string(node.UID),
			IncidentID: rejoinTestIncA, BeforeBootID: rejoinTestPriorBoot,
		},
		readErr: errors.New("journal unreadable"),
	}
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		Log:            logr.Discard(),
	}

	released, err := releaser.Release(context.Background())
	if err != nil || released {
		t.Fatalf("release = %v, %v; an unreadable decision must postpone the release", released, err)
	}
	live := &corev1.Node{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: node.Name}, live); err != nil {
		t.Fatal(err)
	}
	if !live.Spec.Unschedulable {
		t.Fatal("the release proceeded although the arming state could not be read")
	}
	if journal.cleared {
		t.Fatal("a release without a read decision cleared journal state")
	}
	// The read heals: the next cycle releases and clears its OWN record.
	journal.readErr = nil
	released, err = releaser.Release(context.Background())
	if err != nil || !released {
		t.Fatalf("release = %v, %v; the healed read must complete the release", released, err)
	}
	if !journal.cleared {
		t.Fatal("the healed release did not clear its own record")
	}
}

// A release that read NO decision clears nothing at all: a record appearing
// after the read belongs to a newer incident and must survive the release's
// unconditional-free cleanup.
func TestRejoinReleaserClearsNothingUnread(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).WithObjects(node).Build()
	journal := &failingArmingKeeper{}
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		Log:            logr.Discard(),
	}
	// A decision appears after the release read nothing: the newer incident
	// keeps its record through the release's cleanup.
	releaser.beforeFinalWrite = func(context.Context) {
		if journal.armed == nil {
			journal.armed = &bootunit.ArmingState{
				Version: 1, Phase: bootunit.PhaseArmed, NodeUID: string(node.UID),
				IncidentID: rejoinTestIncNew, BeforeBootID: rejoinTestCurrentBoot,
			}
		}
	}

	released, err := releaser.Release(context.Background())

	if err != nil || !released {
		t.Fatalf("release = %v, %v; an empty read must still finish the release", released, err)
	}
	if journal.cleared || journal.armed == nil || journal.armed.IncidentID != rejoinTestIncNew {
		t.Fatalf("journal = %+v cleared=%t; the unread record must survive", journal.armed, journal.cleared)
	}
}

// A remediation request that targets the node through the node-name
// annotation with a generated name must also hold the release: the request
// name alone proves nothing, so the claim check must resolve the target the
// same way the controller does.
func TestRejoinReleaserHoldsForAnnotationTargetedRequest(t *testing.T) {
	scheme := rejoinTestScheme(t)
	node := rejoinTestNode()
	// A generated request name with the node-name annotation targeting this
	// node and no status UID yet - exactly the fresh-request shape.
	request := &v1alpha1.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
		Name: "sbrr-7f3a-generated", Namespace: "openshift-workload-availability-eu",
		Annotations: map[string]string{annotations.NodeNameAnnotation: node.Name},
	}}
	c := fake.NewClientBuilder().WithScheme(scheme).
		WithStatusSubresource(&corev1.Node{}).WithObjects(node, request).Build()
	journal := &failingArmingKeeper{armed: &bootunit.ArmingState{
		Version: 1, Phase: bootunit.PhaseArmed, NodeUID: string(node.UID),
		IncidentID: rejoinTestIncA, BeforeBootID: rejoinTestPriorBoot,
	}}
	releaser := &RejoinReleaser{
		Trust:  rejoinTestTrust(t),
		Client: c, NodeName: node.Name, NodeUID: string(node.UID), Journal: journal,
		RecoveryPeriod: 5 * time.Minute,
		HealthyFor:     func() (time.Duration, bool) { return 10 * time.Minute, true },
		Log:            logr.Discard(),
	}

	released, err := releaser.Release(context.Background())

	if err != nil || released {
		t.Fatalf("release = %v, %v; an annotation-targeted request must hold the release", released, err)
	}
	if journal.cleared {
		t.Fatal("the release cleaned up while a request targeted the node")
	}
	// The annotation is absent: the request targets nothing, the release
	// proceeds (name does not match the node either).
	if err := c.Delete(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	request.Annotations = nil
	request.ResourceVersion = ""
	if err := c.Create(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	released, err = releaser.Release(context.Background())
	if err != nil || !released {
		t.Fatalf("release = %v, %v; an unrelated request must not hold the release", released, err)
	}
}
