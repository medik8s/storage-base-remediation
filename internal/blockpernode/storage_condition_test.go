package blockpernode

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/medik8s/storage-based-remediation/v5/internal/sbdprotocol"
)

// A storage-state write is required when the status or the reason changes,
// but not when only the message (the error text) differs: error strings vary
// between failures and must not trigger per-interval Node writes.
func TestSameStorageStateRequiresWriteOnReasonButNotMessage(t *testing.T) {
	storageNode := func(status corev1.ConditionStatus, reason, message string) *corev1.Node {
		return &corev1.Node{Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{
			Type: corev1.NodeConditionType(StorageCondition), Status: status, Reason: reason, Message: message,
		}}}}
	}
	if !SameStorageState(storageNode(corev1.ConditionTrue, "ProbeIOFailed", "error one"),
		storageNode(corev1.ConditionTrue, "ProbeIOFailed", "error two")) {
		t.Fatal("message-only change must not require a write")
	}
	if SameStorageState(storageNode(corev1.ConditionTrue, "ProbeIOFailed", "error one"),
		storageNode(corev1.ConditionTrue, "ProbeNotAttached", "error one")) {
		t.Fatal("reason change must require a write")
	}
	if SameStorageState(storageNode(corev1.ConditionTrue, "ProbeIOFailed", "error one"),
		storageNode(corev1.ConditionFalse, "ProbeIOFailed", "error one")) {
		t.Fatal("status change must require a write")
	}
	if !SameStorageState(storageNode(corev1.ConditionTrue, "ProbeIOFailed", "error one"),
		storageNode(corev1.ConditionTrue, "ProbeIOFailed", "error one")) {
		t.Fatal("identical storage states must not require a write")
	}
}

func TestConditionalStoragePatchWithAPIServer(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS is required for real API checks")
	}
	environment := &envtest.Environment{}
	config, err := environment.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := environment.Stop(); err != nil {
			t.Error(err)
		}
	}()
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "patch-target", Annotations: map[string]string{"example.test/unrelated": "keep"}}}
	if err := c.Create(ctx, node); err != nil {
		t.Fatal(err)
	}
	node.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue, LastTransitionTime: metav1.Now(), Reason: "KubeletReady", Message: "ready"}}
	if err := c.Status().Update(ctx, node); err != nil {
		t.Fatal(err)
	}
	stale := node.DeepCopy()
	if err := PatchCondition(ctx, c, node, corev1.ConditionTrue, "HeartbeatTimeout", "target failed", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := PatchCondition(ctx, c, stale, corev1.ConditionFalse, "Recovered", "stale recovery", time.Now()); !apierrors.IsConflict(err) {
		t.Fatalf("stale version error %v", err)
	}
	current := &corev1.Node{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
		t.Fatal(err)
	}
	if current.Annotations["example.test/unrelated"] != "keep" || len(current.Status.Conditions) != 2 {
		t.Fatalf("unrelated fields changed: %+v", current)
	}
	version := current.ResourceVersion
	transition := Condition(current).LastTransitionTime
	// Same status, reason and message: the request is a no-op. (A new
	// message alone is filtered by the writer-level SameStorageState dedup;
	// patchStorageState itself writes whatever it is told.)
	if err := PatchCondition(ctx, c, current, corev1.ConditionTrue,
		"HeartbeatTimeout", "target failed", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
		t.Fatal(err)
	}
	if current.ResourceVersion != version || !Condition(current).LastTransitionTime.Equal(&transition) {
		t.Fatal("same-status same-reason request changed the Node")
	}
	// Same status with a new reason - for example a watcher-preempted
	// condition refreshed by the local agent: the reason and message land,
	// the last transition time is preserved.
	if err := PatchCondition(ctx, c, current, corev1.ConditionTrue,
		"StorageHeartbeatExpired", "watcher evidence", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
		t.Fatal(err)
	}
	refreshed := Condition(current)
	if refreshed.Reason != "StorageHeartbeatExpired" || refreshed.Message != "watcher evidence" {
		t.Fatalf("same-status reason refresh did not land: %+v", refreshed)
	}
	if !refreshed.LastTransitionTime.Equal(&transition) {
		t.Fatal("same-status reason refresh moved LastTransitionTime")
	}
	// Republishing the identical condition does not write again.
	version = current.ResourceVersion
	if err := PatchCondition(ctx, c, current, corev1.ConditionTrue,
		"StorageHeartbeatExpired", "watcher evidence", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
		t.Fatal(err)
	}
	if current.ResourceVersion != version {
		t.Fatal("identical republish wrote the Node again")
	}
	if err := PatchCondition(ctx, c, current, corev1.ConditionFalse, "Recovered", "fresh recovery", time.Now()); err != nil {
		t.Fatal(err)
	}
	otherWriter, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	for _, reasons := range [][2]string{{"HeartbeatTimeout", "StorageProbeRecovered"}, {"StorageProbeFailed", "Recovered"}} {
		if err := c.Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
			t.Fatal(err)
		}
		for index := range current.Status.Conditions {
			if current.Status.Conditions[index].Type == corev1.NodeConditionType(StorageCondition) {
				current.Status.Conditions[index].Status = corev1.ConditionUnknown
			}
		}
		if err := c.Status().Update(ctx, current); err != nil {
			t.Fatal(err)
		}
		first, second := current.DeepCopy(), current.DeepCopy()
		start := make(chan struct{})
		results := make(chan error, 2)
		go func() {
			<-start
			results <- PatchCondition(ctx, c, first, corev1.ConditionTrue, reasons[0], "failure evidence", time.Now())
		}()
		go func() {
			<-start
			results <- PatchCondition(ctx, otherWriter, second, corev1.ConditionFalse, reasons[1], "recovery evidence", time.Now())
		}()
		close(start)
		accepted, conflicts := 0, 0
		for range 2 {
			switch result := <-results; {
			case result == nil:
				accepted++
			case apierrors.IsConflict(result):
				conflicts++
			default:
				t.Fatalf("competing writer failed: %v", result)
			}
		}
		if accepted != 1 || conflicts != 1 {
			t.Fatalf("competing writes accepted=%d conflicts=%d", accepted, conflicts)
		}
		if err := c.Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
			t.Fatal(err)
		}
		if current.Annotations["example.test/unrelated"] != "keep" || len(current.Status.Conditions) != 2 {
			t.Fatal("competing writers changed unrelated fields")
		}
		for _, condition := range current.Status.Conditions {
			if condition.Type == corev1.NodeReady && (condition.Status != corev1.ConditionTrue || condition.Reason != "KubeletReady" || condition.Message != "ready") {
				t.Fatal("competing writers changed the Ready condition")
			}
		}
	}
	if err := c.Get(ctx, client.ObjectKeyFromObject(node), current); err != nil {
		t.Fatal(err)
	}
	for i := range current.Status.Conditions {
		if current.Status.Conditions[i].Type == corev1.NodeConditionType(StorageCondition) {
			current.Status.Conditions[i].Status = corev1.ConditionTrue
			current.Status.Conditions[i].Reason = "StorageProbeFailed"
		}
	}
	if err := c.Status().Update(ctx, current); err != nil {
		t.Fatal(err)
	}
	producer := sbdprotocol.Producer{BootID: uuid.New(), Incarnation: uuid.New()}
	observation := ` {"revision":"agent-failure-45","unhealthy":true,"sequence":45} `
	current.Annotations[AgentObservationAnnotation] = observation
	raw, _ := json.Marshal(StorageOrder{FailureRevision: "agent-failure-45", FailureProducer: producer, FailureSequence: 45})
	current.Annotations[StorageOrderAnnotation] = string(raw)
	if err := c.Update(ctx, current); err != nil {
		t.Fatal(err)
	}
	stream, err := c.Watch(ctx, &corev1.NodeList{}, &client.ListOptions{Raw: &metav1.ListOptions{ResourceVersion: current.ResourceVersion, FieldSelector: "metadata.name=" + node.Name}})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Stop()
	assertAtomic := func(status corev1.ConditionStatus, reason string, expectedProducer sbdprotocol.Producer, sequence uint64) *corev1.Node {
		t.Helper()
		select {
		case event := <-stream.ResultChan():
			changed, ok := event.Object.(*corev1.Node)
			if !ok {
				t.Fatalf("unexpected Watch object: %+v", event)
			}
			order, valid := CurrentOrder(changed)
			condition := Condition(changed)
			if !valid || condition == nil || condition.Status != status || condition.Reason != reason || AgentObservation(changed) != observation {
				t.Fatalf("condition and order differ in Watch event: order=%+v condition=%+v agent=%q", order, condition, AgentObservation(changed))
			}
			if status == corev1.ConditionTrue {
				if order.FailureProducer != expectedProducer || order.FailureSequence != sequence || order.FailureRevision == "" {
					t.Fatalf("failure record=%+v", order)
				}
			} else if order.CompletedProducer != expectedProducer || order.CompletedSequence != sequence {
				t.Fatalf("completion record=%+v", order)
			}
			return changed
		case <-time.After(5 * time.Second):
			t.Fatal("atomic update did not reach Node Watch")
		}
		return nil
	}
	if err := PatchWatcherObservation(ctx, c, current.DeepCopy(), corev1.ConditionFalse, "Recovered", time.Now(), producer, 41); err == nil {
		t.Fatal("recovery below failure 45 was accepted")
	}
	patchTime := time.Unix(12345, 0)
	if err := PatchWatcherObservation(ctx, c, current.DeepCopy(), corev1.ConditionFalse, "Recovered", patchTime, producer, 100); err != nil {
		t.Fatal(err)
	}
	current = assertAtomic(corev1.ConditionFalse, "Recovered", producer, 100)
	if !Condition(current).LastTransitionTime.Time.Equal(patchTime) {
		t.Fatal("watcher changed the decision time")
	}
	stale = current.DeepCopy()
	if err := PatchWatcherObservation(ctx, c, current.DeepCopy(), corev1.ConditionTrue, "HeartbeatTimeout", time.Now(), producer, 101); err != nil {
		t.Fatal(err)
	}
	current = assertAtomic(corev1.ConditionTrue, "HeartbeatTimeout", producer, 101)
	if err := PatchWatcherObservation(ctx, c, stale, corev1.ConditionFalse, "Recovered", time.Now(), producer, 102); !apierrors.IsConflict(err) {
		t.Fatalf("stale watcher error=%v", err)
	}
	originalCondition := *Condition(current)
	originalOrder, _ := CurrentOrder(current)
	replacement := producer
	replacement.Incarnation = uuid.New()
	if err := PatchWatcherObservation(ctx, c, current.DeepCopy(), corev1.ConditionTrue, "ProbeReadTimeout", time.Now(), replacement, 1); err != nil {
		t.Fatal(err)
	}
	current = assertAtomic(corev1.ConditionTrue, "ProbeReadTimeout", replacement, 1)
	order, _ := CurrentOrder(current)
	// The same-status report from the replacement producer refreshes the
	// condition reason and message, preserves the transition time, replaces
	// the failure entry, and leaves the completion untouched.
	if order.FailureRevision == originalOrder.FailureRevision ||
		!Condition(current).LastTransitionTime.Equal(&originalCondition.LastTransitionTime) ||
		order.CompletedProducer != producer || order.CompletedSequence != 100 {
		t.Fatalf("same-status replacement report misapplied: order=%+v condition=%+v", order, Condition(current))
	}
	if err := PatchWatcherObservation(ctx, c, current.DeepCopy(), corev1.ConditionFalse, "Recovered", time.Now(), replacement, 2); err != nil {
		t.Fatal(err)
	}
	current = assertAtomic(corev1.ConditionFalse, "Recovered", replacement, 2)
	if current.Annotations["example.test/unrelated"] != "keep" || len(current.Status.Conditions) != 2 {
		t.Fatal("watcher changed unrelated fields")
	}
	wrongUID := current.DeepCopy()
	wrongUID.UID = "replacement-node"
	if err := PatchWatcherObservation(ctx, c, wrongUID, corev1.ConditionTrue, "ProbeReadTimeout", time.Now(), replacement, 3); err == nil {
		t.Fatal("replacement Node UID accepted")
	}
	current.Annotations[StorageOrderAnnotation] = "invalid JSON"
	counted := &statusPatchCounter{Client: c}
	if err := PatchWatcherObservation(ctx, counted, current, corev1.ConditionTrue, "HeartbeatTimeout", time.Now(), replacement, 3); err == nil || counted.patches != 0 {
		t.Fatalf("malformed ordering caused PATCH: error=%v count=%d", err, counted.patches)
	}
	t.Run("competing agent kubelet watcher and metadata writes", func(t *testing.T) { testWatcherCompetingNodeWriters(t, c) })

}

type statusPatchCounter struct {
	client.Client
	gets    int
	patches int
}

func (c *statusPatchCounter) Get(
	ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption,
) error {
	c.gets++
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *statusPatchCounter) Status() client.SubResourceWriter {
	return &countedStorageStatus{SubResourceWriter: c.Client.Status(), counter: c}
}

type countedStorageStatus struct {
	client.SubResourceWriter
	counter *statusPatchCounter
}

func (s *countedStorageStatus) Patch(ctx context.Context, node client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	s.counter.patches++
	return s.SubResourceWriter.Patch(ctx, node, patch, opts...)
}

// PatchCondition preserves other Node fields and rejects a changed resource version.
func PatchCondition(ctx context.Context, c client.Client, node *corev1.Node, status corev1.ConditionStatus, reason, message string, now time.Time) error {
	return patchStorageState(ctx, c, node, status, reason, message, now, nil)
}

func testWatcherCompetingNodeWriters(t *testing.T, c client.WithWatch) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a := sbdprotocol.Producer{BootID: uuid.New(), Incarnation: uuid.New()}
	b := sbdprotocol.Producer{BootID: uuid.New(), Incarnation: uuid.New()}
	recoveryProducer := sbdprotocol.Producer{BootID: uuid.New(), Incarnation: uuid.New()}
	originalAgent := ` {"revision":"agent-45","unhealthy":true,"sequence":45} `
	originalOrder := StorageOrder{FailureRevision: "agent-45", FailureProducer: a, FailureSequence: 45, CompletedProducer: a, CompletedSequence: 40}
	raw, _ := json.Marshal(originalOrder)
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "competing-storage-writers", Labels: map[string]string{"example.test/unrelated": "keep"}, Annotations: map[string]string{AgentObservationAnnotation: originalAgent, StorageOrderAnnotation: string(raw), "example.test/unrelated": "keep"}}, Spec: corev1.NodeSpec{Unschedulable: true, Taints: []corev1.Taint{{Key: "example.test/unrelated", Effect: corev1.TaintEffectNoSchedule}}}}
	if err := c.Create(ctx, node); err != nil {
		t.Fatal(err)
	}
	node.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue, Reason: "KubeletReady", Message: "ready"}, {Type: corev1.NodeConditionType(StorageCondition), Status: corev1.ConditionTrue, Reason: "StorageProbeFailed", Message: "retain this complete condition", LastHeartbeatTime: metav1.NewTime(time.Unix(1234, 0)), LastTransitionTime: metav1.NewTime(time.Unix(1200, 0))}}
	if err := c.Status().Update(ctx, node); err != nil {
		t.Fatal(err)
	}
	initial := node.DeepCopy()
	stream, err := c.Watch(ctx, &corev1.NodeList{}, &client.ListOptions{Raw: &metav1.ListOptions{ResourceVersion: node.ResourceVersion, FieldSelector: "metadata.name=" + node.Name}})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Stop()
	changedAgent := ` {"revision":"agent-46","unhealthy":true,"sequence":46} `
	changedOrder := originalOrder
	changedOrder.FailureRevision, changedOrder.FailureSequence = "agent-46", 46
	changedRaw, _ := json.Marshal(changedOrder)
	metadata := func(annotations map[string]string) map[string]any {
		fields := map[string]any{"uid": node.UID, "resourceVersion": node.ResourceVersion}
		if annotations != nil {
			fields["annotations"] = annotations
		}
		return fields
	}
	agentPatch, _ := json.Marshal(map[string]any{"metadata": metadata(map[string]string{AgentObservationAnnotation: changedAgent, StorageOrderAnnotation: string(changedRaw)}), "status": map[string]any{"conditions": []corev1.NodeCondition{*Condition(node)}}})
	kubeletPatch, _ := json.Marshal(map[string]any{"metadata": metadata(nil), "status": map[string]any{"conditions": []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Reason: "KubeletNotReady", Message: "new kubelet report"}}}})
	unrelatedPatch, _ := json.Marshal(map[string]any{"metadata": metadata(map[string]string{"example.test/race": "keep-race-value"})})
	type result struct {
		name string
		err  error
	}
	results := make(chan result, 4)
	start := make(chan struct{})
	writes := map[string]func() error{
		"watcher": func() error {
			return PatchWatcherObservation(ctx, c, node.DeepCopy(), corev1.ConditionTrue, "HeartbeatTimeout", time.Now(), b, 1)
		},
		"agent": func() error {
			return c.Status().Patch(ctx, node.DeepCopy(), client.RawPatch(types.StrategicMergePatchType, agentPatch))
		},
		"kubelet": func() error {
			return c.Status().Patch(ctx, node.DeepCopy(), client.RawPatch(types.StrategicMergePatchType, kubeletPatch))
		},
		"metadata": func() error {
			return c.Patch(ctx, node.DeepCopy(), client.RawPatch(types.StrategicMergePatchType, unrelatedPatch))
		},
	}
	for name, write := range writes {
		go func() { <-start; results <- result{name: name, err: write()} }()
	}
	close(start)
	winner := ""
	for range 4 {
		result := <-results
		if result.err == nil {
			if winner != "" {
				t.Fatalf("both %s and %s accepted one resource version", winner, result.name)
			}
			winner = result.name
		} else if !apierrors.IsConflict(result.err) {
			t.Fatalf("%s write failed: %v", result.name, result.err)
		}
	}
	if winner == "" {
		t.Fatal("no competing write succeeded")
	}
	nextEvent := func() *corev1.Node {
		t.Helper()
		select {
		case event := <-stream.ResultChan():
			current, ok := event.Object.(*corev1.Node)
			if !ok {
				t.Fatalf("unexpected Watch object: %+v", event)
			}
			return current
		case <-ctx.Done():
			t.Fatal("accepted write did not reach Node Watch")
		}
		return nil
	}
	current := nextEvent()
	expectedAgent := originalAgent
	if winner == "agent" {
		expectedAgent = changedAgent
	}
	// The condition expectation is winner-conditional: every writer that
	// does not touch the storage condition must leave it untouched, but
	// the WINNING watcher write legitimately refreshes the same-status
	// condition's reason and message while preserving the timestamps -
	// exactly the same-status rule the outer test verifies. A blanket
	// equality against the initial condition fails whenever the watcher
	// wins the resourceVersion race, which is scheduler-dependent (rare
	// locally, common on loaded CI runners) and is the intermittent
	// failure documented in issue #224.
	expectedCondition := Condition(initial).DeepCopy()
	if winner == "watcher" {
		expectedCondition.Reason = "HeartbeatTimeout"
		expectedCondition.Message = "Storage probe for target " + node.Name + ": HeartbeatTimeout"
	}
	if AgentObservation(current) != expectedAgent || !reflect.DeepEqual(Condition(current), expectedCondition) {
		t.Fatalf("%s changed the agent annotation or complete storage condition", winner)
	}
	order, valid := CurrentOrder(current)
	if !valid {
		t.Fatal("accepted write has invalid ordering")
	}
	if winner == "watcher" {
		if order.FailureProducer != b || order.FailureSequence != 1 || order.FailureRevision == "" || order.CompletedProducer != a || order.CompletedSequence != 40 {
			t.Fatalf("watcher event lacks atomic failure evidence: %+v", order)
		}
	} else if winner == "agent" {
		if order != changedOrder {
			t.Fatalf("agent event lacks matching ordering: %+v", order)
		}
	} else if order != originalOrder {
		t.Fatal("unrelated write changed ordering")
	}
	if current.Annotations["example.test/unrelated"] != "keep" || !reflect.DeepEqual(current.Labels, initial.Labels) || !reflect.DeepEqual(current.Spec, initial.Spec) {
		t.Fatal("competing writer changed unrelated Node fields")
	}
	if winner == "metadata" && current.Annotations["example.test/race"] != "keep-race-value" {
		t.Fatal("metadata update did not persist")
	}
	var ready corev1.NodeCondition
	for _, condition := range current.Status.Conditions {
		if condition.Type == corev1.NodeReady {
			ready = condition
		}
	}
	if winner == "kubelet" {
		if ready.Status != corev1.ConditionFalse || ready.Reason != "KubeletNotReady" {
			t.Fatal("kubelet update did not persist")
		}
	} else if !reflect.DeepEqual(ready, initial.Status.Conditions[0]) {
		t.Fatal("another writer changed the Ready condition")
	}
	beforeRecovery := current.DeepCopy()
	if err := PatchWatcherObservation(ctx, c, current.DeepCopy(), corev1.ConditionFalse, "Recovered", time.Now(), recoveryProducer, 3); err != nil {
		t.Fatal(err)
	}
	current = nextEvent()
	order, valid = CurrentOrder(current)
	if !valid || order.CompletedProducer != recoveryProducer || order.CompletedSequence != 3 || Condition(current).Status != corev1.ConditionFalse || AgentObservation(current) != expectedAgent {
		t.Fatalf("recovery event lacks preserved agent data and completion: %+v", order)
	}
	for _, condition := range current.Status.Conditions {
		if condition.Type == corev1.NodeReady && !reflect.DeepEqual(condition, ready) {
			t.Fatal("watcher recovery changed the kubelet condition")
		}
	}
	if !reflect.DeepEqual(current.Spec, beforeRecovery.Spec) || !reflect.DeepEqual(current.Labels, beforeRecovery.Labels) || current.Annotations["example.test/unrelated"] != "keep" || current.Annotations["example.test/race"] != beforeRecovery.Annotations["example.test/race"] {
		t.Fatal("watcher recovery changed unrelated Node data")
	}
}
