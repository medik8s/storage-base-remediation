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

package noderestrictions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
)

// operation is one of the three methods of the Writer: Writer.Cordon,
// Writer.AddOutOfServiceTaint, or Writer.Release.
type operation func(w Writer, ctx context.Context, nodeName string, nodeUID, crUID types.UID, check Eligible) error

// operations names the three methods of the Writer.
var operations = map[string]operation{
	"Cordon":               Writer.Cordon,
	"AddOutOfServiceTaint": Writer.AddOutOfServiceTaint,
	"Release":              Writer.Release,
}

// countingCheck returns a check that allows every attempt, and the pointer to
// its call count.
func countingCheck() (Eligible, *int) {
	calls := 0
	return func(context.Context, *corev1.Node, Record) error {
		calls++
		return nil
	}, &calls
}

// The fake below never applies a patch. It shows the call pattern of the
// Writer only; what the Writer actually saves is tested against a real API
// server in writer_envtest_test.go.

const fakeNodeName = "fake-node"

// patchCall is one Patch that the fake received.
type patchCall struct {
	patchType types.PatchType
	body      []byte
}

// fakeNodeClient is a NodeClient that holds one Node and records its calls.
type fakeNodeClient struct {
	mu      sync.Mutex
	node    *corev1.Node
	gets    int
	patches []patchCall

	// getHook and patchHook, when set, replace the result of the call. They
	// receive the number of the call, starting at one.
	getHook   func(ctx context.Context, call int) (*corev1.Node, error)
	patchHook func(ctx context.Context, call int) (*corev1.Node, error)
}

// newFakeNodeClient returns a client whose Node carries testNodeUID and the
// given record annotation. An empty annotation means none at all.
func newFakeNodeClient(resourceVersion, annotation string) *fakeNodeClient {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
		Name:            fakeNodeName,
		UID:             testNodeUID,
		ResourceVersion: resourceVersion,
	}}
	if annotation != "" {
		node.Annotations = map[string]string{AnnotationKey: annotation}
	}
	return &fakeNodeClient{node: node}
}

func (f *fakeNodeClient) Get(ctx context.Context, name string, _ metav1.GetOptions) (*corev1.Node, error) {
	f.mu.Lock()
	f.gets++
	call, node, hook := f.gets, f.node, f.getHook
	f.mu.Unlock()

	if hook != nil {
		return hook(ctx, call)
	}
	if node == nil || node.Name != name {
		return nil, apierrors.NewNotFound(corev1.Resource("nodes"), name)
	}
	return node.DeepCopy(), nil
}

func (f *fakeNodeClient) Patch(ctx context.Context, name string, pt types.PatchType, data []byte,
	_ metav1.PatchOptions, _ ...string) (*corev1.Node, error) {
	f.mu.Lock()
	f.patches = append(f.patches, patchCall{patchType: pt, body: append([]byte(nil), data...)})
	call, node, hook := len(f.patches), f.node, f.patchHook
	f.mu.Unlock()

	if hook != nil {
		return hook(ctx, call)
	}
	if node == nil || node.Name != name {
		return nil, apierrors.NewNotFound(corev1.Resource("nodes"), name)
	}
	return node.DeepCopy(), nil
}

func (f *fakeNodeClient) getCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets
}

func (f *fakeNodeClient) patchCalls() []patchCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]patchCall(nil), f.patches...)
}

// conflictError is the error that a Patch of a stale resourceVersion gives.
func conflictError() error {
	return apierrors.NewConflict(corev1.Resource("nodes"), fakeNodeName, errors.New("the object has been modified"))
}

// patchBody is the part of a patch that the tests below read.
type patchBody struct {
	Metadata struct {
		ResourceVersion string            `json:"resourceVersion"`
		Labels          map[string]string `json:"labels"`
		Annotations     map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		Unschedulable bool           `json:"unschedulable"`
		Taints        []corev1.Taint `json:"taints"`
	} `json:"spec"`
}

// onlyPatch returns the one patch that the fake must have received.
func onlyPatch(t *testing.T, fake *fakeNodeClient) patchBody {
	t.Helper()
	patches := fake.patchCalls()
	if len(patches) != 1 {
		t.Fatalf("got %d patches, want 1", len(patches))
	}
	if patches[0].patchType != types.StrategicMergePatchType {
		t.Errorf("patch type = %q, want %q", patches[0].patchType, types.StrategicMergePatchType)
	}
	var body patchBody
	if err := json.Unmarshal(patches[0].body, &body); err != nil {
		t.Fatalf("patch body is not JSON: %v\n%s", err, patches[0].body)
	}
	return body
}

// A restriction and its owner travel in one write, and the write names the
// resourceVersion that was read. A nil check allows the operation.
func TestPatchCarriesResourceVersionAndOwner(t *testing.T) {
	tests := []struct {
		name              string
		operation         operation
		wantRecord        Record
		wantUnschedulable bool
		wantTaints        []corev1.Taint
	}{
		{
			name:              "Cordon",
			operation:         Writer.Cordon,
			wantRecord:        Record{CordonOwnerUID: crA},
			wantUnschedulable: true,
		},
		{
			name:       "AddOutOfServiceTaint",
			operation:  Writer.AddOutOfServiceTaint,
			wantRecord: Record{OOSOwnerUID: crA},
			wantTaints: []corev1.Taint{outOfServiceTaint},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeNodeClient("7", "")
			writer := Writer{Nodes: fake, Retry: Retry{Attempts: 3}}

			if err := tt.operation(writer, context.Background(), fakeNodeName, testNodeUID, crA, nil); err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}

			body := onlyPatch(t, fake)
			if body.Metadata.ResourceVersion != "7" {
				t.Errorf("metadata.resourceVersion = %q, want \"7\"", body.Metadata.ResourceVersion)
			}
			if got, want := body.Metadata.Annotations[AnnotationKey], mustEncode(t, &tt.wantRecord); got != want {
				t.Errorf("the annotation = %q, want %s", got, want)
			}
			if got := body.Spec.Unschedulable; got != tt.wantUnschedulable {
				t.Errorf("spec.unschedulable = %v, want %v", got, tt.wantUnschedulable)
			}
			if got := body.Spec.Taints; !sameTaints(got, tt.wantTaints) {
				t.Errorf("spec.taints = %v, want %v", got, tt.wantTaints)
			}
		})
	}
}

// The check gets a copy of the Node: what it changes there reaches neither the
// decision of the operation nor the write.
func TestCheckGetsCopyOfNode(t *testing.T) {
	fake := newFakeNodeClient("7", "")
	writer := Writer{Nodes: fake, Retry: Retry{Attempts: 3}}

	check := func(_ context.Context, node *corev1.Node, _ Record) error {
		// On this Node, Cordon would find a cordon that it did not add.
		node.Spec.Unschedulable = true
		node.Labels = map[string]string{"changed-by": "check"}
		return nil
	}
	if err := writer.Cordon(context.Background(), fakeNodeName, testNodeUID, crA, check); err != nil {
		t.Fatalf("Cordon: %v", err)
	}

	body := onlyPatch(t, fake)
	wantOwner := mustEncode(t, &Record{CordonOwnerUID: crA})
	if got := body.Metadata.Annotations[AnnotationKey]; !body.Spec.Unschedulable || got != wantOwner {
		t.Errorf("the patch has unschedulable %v and the annotation %q, want the cordon with the owner %s",
			body.Spec.Unschedulable, got, wantOwner)
	}
	if len(body.Metadata.Labels) != 0 {
		t.Errorf("the patch has the labels %v, want none", body.Metadata.Labels)
	}
}

func TestRetriesOnlyConflicts(t *testing.T) {
	tests := []struct {
		name     string
		apiError func() error
		isWanted func(error) bool
		want     int
	}{
		{
			name:     "a conflict is read and written again",
			apiError: conflictError,
			isWanted: apierrors.IsConflict,
			want:     3,
		},
		{
			name:     "another API error ends the operation",
			apiError: func() error { return apierrors.NewInternalError(errors.New("boom")) },
			isWanted: apierrors.IsInternalError,
			want:     1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeNodeClient("7", "")
			fake.patchHook = func(context.Context, int) (*corev1.Node, error) { return nil, tt.apiError() }
			writer := Writer{Nodes: fake, Retry: Retry{Attempts: 3}}
			check, calls := countingCheck()

			err := writer.Cordon(context.Background(), fakeNodeName, testNodeUID, crA, check)
			if !tt.isWanted(err) {
				t.Fatalf("Cordon = %v, want the API error to survive", err)
			}
			// The check runs again after every read.
			if fake.getCount() != tt.want || *calls != tt.want {
				t.Errorf("got %d Gets and %d check calls, want %d of each", fake.getCount(), *calls, tt.want)
			}
			if got := len(fake.patchCalls()); got != tt.want {
				t.Errorf("got %d patches, want %d", got, tt.want)
			}
		})
	}
}

func TestAttemptsBelowOneMeansOne(t *testing.T) {
	for _, attempts := range []int{0, -1} {
		t.Run(fmt.Sprintf("attempts %d", attempts), func(t *testing.T) {
			fake := newFakeNodeClient("7", "")
			fake.patchHook = func(context.Context, int) (*corev1.Node, error) { return nil, conflictError() }
			writer := Writer{Nodes: fake, Retry: Retry{Attempts: attempts}}
			check, calls := countingCheck()

			err := writer.Cordon(context.Background(), fakeNodeName, testNodeUID, crA, check)
			if !apierrors.IsConflict(err) {
				t.Fatalf("Cordon = %v, want a conflict", err)
			}
			if fake.getCount() != 1 || *calls != 1 {
				t.Errorf("got %d Gets and %d check calls, want 1 of each", fake.getCount(), *calls)
			}
		})
	}
}

func TestWaitsDelayBetweenAttempts(t *testing.T) {
	fake := newFakeNodeClient("7", "")
	fake.patchHook = func(context.Context, int) (*corev1.Node, error) { return nil, conflictError() }
	writer := Writer{Nodes: fake, Retry: Retry{Attempts: 3, Delay: 50 * time.Millisecond}}

	start := time.Now()
	if err := writer.Cordon(context.Background(), fakeNodeName, testNodeUID, crA, nil); !apierrors.IsConflict(err) {
		t.Fatalf("Cordon = %v, want a conflict", err)
	}
	// Three attempts wait twice.
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Errorf("Cordon took %v, want at least 100ms of delay", elapsed)
	}
}

func TestStopsWhenContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := newFakeNodeClient("7", "")
	fake.patchHook = func(_ context.Context, call int) (*corev1.Node, error) {
		if call == 1 {
			cancel()
		}
		return nil, conflictError()
	}
	writer := Writer{Nodes: fake, Retry: Retry{Attempts: 3, Delay: 10 * time.Second}}

	start := time.Now()
	err := writer.Cordon(ctx, fakeNodeName, testNodeUID, crA, nil)
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Cordon = %v, want it to wrap context.Canceled", err)
	}
	if elapsed > 5*time.Second {
		t.Errorf("Cordon waited %v after the context ended", elapsed)
	}
}

func TestCallTimeout(t *testing.T) {
	fake := newFakeNodeClient("7", "")
	fake.getHook = func(ctx context.Context, _ int) (*corev1.Node, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	writer := Writer{Nodes: fake, Retry: Retry{Attempts: 1, CallTimeout: 50 * time.Millisecond}}
	check, calls := countingCheck()

	err := writer.Cordon(context.Background(), fakeNodeName, testNodeUID, crA, check)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Cordon = %v, want it to wrap context.DeadlineExceeded", err)
	}
	if *calls != 0 {
		t.Errorf("the check ran %d times, want 0", *calls)
	}
	if got := len(fake.patchCalls()); got != 0 {
		t.Errorf("got %d patches, want none", got)
	}
}

// Without the UID of the Node or of the CR, no operation reads the Node. An
// empty CR UID, in particular, never reaches a restriction that has no owner.
func TestOperationsNeedBothUIDs(t *testing.T) {
	tests := []struct {
		name    string
		nodeUID types.UID
		crUID   types.UID
		want    error
	}{
		{name: "no Node UID", nodeUID: "", crUID: crA, want: errNoNodeUID},
		{name: "no CR UID", nodeUID: testNodeUID, crUID: "", want: errNoRequestUID},
	}
	for _, tt := range tests {
		for name, run := range operations {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				// An administrator cordoned and tainted this Node.
				fake := newFakeNodeClient("7", "")
				fake.node.Spec.Unschedulable = true
				fake.node.Spec.Taints = []corev1.Taint{outOfServiceTaint}
				writer := Writer{Nodes: fake, Retry: Retry{Attempts: 3}}
				check, calls := countingCheck()

				err := run(writer, context.Background(), fakeNodeName, tt.nodeUID, tt.crUID, check)
				if !errors.Is(err, tt.want) {
					t.Fatalf("%s = %v, want %v", name, err, tt.want)
				}
				if fake.getCount() != 0 || *calls != 0 || len(fake.patchCalls()) != 0 {
					t.Errorf("got %d Gets, %d check calls, and %d patches, want none",
						fake.getCount(), *calls, len(fake.patchCalls()))
				}
			})
		}
	}
}

func TestNoPatchWhenNothingToWrite(t *testing.T) {
	allow := func(context.Context, *corev1.Node, Record) error { return nil }
	cordonedAndTainted := func(node *corev1.Node) {
		node.Spec.Unschedulable = true
		node.Spec.Taints = []corev1.Taint{outOfServiceTaint}
	}

	tests := []struct {
		name       string
		annotation string
		prepare    func(*corev1.Node)
		nodeUID    types.UID
		operation  operation
		check      Eligible
		want       error
		wantChecks int
	}{
		{
			name:       "the record cannot be read",
			annotation: "not json",
			nodeUID:    testNodeUID,
			operation:  Writer.Cordon,
			check:      allow,
			want:       ErrInvalid,
		},
		{
			name:       "the record has a member that this build does not know",
			annotation: `{"cordonOwnerUID":"` + string(crA) + `","holders":[]}`,
			nodeUID:    testNodeUID,
			operation:  Writer.Release,
			check:      allow,
			want:       ErrInvalid,
		},
		{
			name:       "the record names two owners of the cordon",
			annotation: `{"cordonOwnerUID":"` + string(crA) + `","cordonOwnerUID":"` + string(crB) + `"}`,
			prepare:    cordonedAndTainted,
			nodeUID:    testNodeUID,
			operation:  Writer.Release,
			check:      allow,
			want:       ErrInvalid,
		},
		{
			name:       "the Node has another UID",
			annotation: ownsBoth,
			prepare:    cordonedAndTainted,
			nodeUID:    "node-0",
			operation:  Writer.Release,
			check:      allow,
			want:       ErrNodeReplaced,
		},
		{
			name:       "the Node is already unschedulable",
			prepare:    cordonedAndTainted,
			nodeUID:    testNodeUID,
			operation:  Writer.Cordon,
			check:      allow,
			wantChecks: 1,
		},
		{
			name:       "the Node already has the exact taint",
			prepare:    cordonedAndTainted,
			nodeUID:    testNodeUID,
			operation:  Writer.AddOutOfServiceTaint,
			check:      allow,
			wantChecks: 1,
		},
		{
			name:       "the Node has the taint with another value",
			prepare:    func(node *corev1.Node) { node.Spec.Taints = []corev1.Taint{otherValueTaint} },
			nodeUID:    testNodeUID,
			operation:  Writer.AddOutOfServiceTaint,
			check:      allow,
			want:       ErrTaintConflict,
			wantChecks: 1,
		},
		{
			name:       "the CR owns nothing to release",
			annotation: `{"cordonOwnerUID":"` + string(crB) + `","oosOwnerUID":"` + string(crB) + `"}`,
			prepare:    cordonedAndTainted,
			nodeUID:    testNodeUID,
			operation:  Writer.Release,
			check:      allow,
			wantChecks: 1,
		},
		{
			name:       "the restrictions have no owner",
			prepare:    cordonedAndTainted,
			nodeUID:    testNodeUID,
			operation:  Writer.Release,
			check:      allow,
			wantChecks: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeNodeClient("7", tt.annotation)
			if tt.prepare != nil {
				tt.prepare(fake.node)
			}
			writer := Writer{Nodes: fake, Retry: Retry{Attempts: 3}}
			calls := 0
			check := func(ctx context.Context, node *corev1.Node, record Record) error {
				calls++
				return tt.check(ctx, node, record)
			}

			err := tt.operation(writer, context.Background(), fakeNodeName, tt.nodeUID, crA, check)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got the error %v, want %v", err, tt.want)
			}
			if calls != tt.wantChecks {
				t.Errorf("the check ran %d times, want %d", calls, tt.wantChecks)
			}
			if got := len(fake.patchCalls()); got != 0 {
				t.Errorf("got %d patches, want none: %s", got, fake.patchCalls()[0].body)
			}
		})
	}
}

// ReleaseOrphaned beside a keyed cordon writes only the bookkeeping: the
// record's owner leaves in one write that never changes spec.unschedulable
// and never names the boot key. The strategic-merge patch above proves it by
// naming only the fields that differ.
func TestReleaseOrphanedWritesOnlyTheBookkeeping(t *testing.T) {
	fake := newFakeNodeClient("7", mustEncode(t, &Record{CordonOwnerUID: crA}))
	fake.node.Spec.Unschedulable = true
	fake.node.Annotations[bootunit.RejoinCordonAnnotation] = "incident-1"
	writer := Writer{Nodes: fake, Retry: Retry{Attempts: 3}}

	if err := writer.ReleaseOrphaned(context.Background(), fakeNodeName, testNodeUID, crA, nil); err != nil {
		t.Fatalf("ReleaseOrphaned: %v", err)
	}

	patches := fake.patchCalls()
	if len(patches) != 1 {
		t.Fatalf("got %d patches, want 1", len(patches))
	}
	if bytes.Contains(patches[0].body, []byte(`"unschedulable":false`)) {
		t.Errorf("the patch uncordons a keyed cordon: %s", patches[0].body)
	}
	if bytes.Contains(patches[0].body, []byte(bootunit.RejoinCordonAnnotation)) {
		t.Errorf("the patch names the boot key, which stays as it is: %s", patches[0].body)
	}
	var body struct {
		Metadata struct {
			Annotations map[string]*string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(patches[0].body, &body); err != nil {
		t.Fatalf("patch body is not JSON: %v\n%s", err, patches[0].body)
	}
	// The record is empty now, so the one write removes its annotation.
	if value, found := body.Metadata.Annotations[AnnotationKey]; !found || value != nil {
		t.Errorf("the patch leaves the annotation = %v for an empty record: %s", value, patches[0].body)
	}
}

// An error from the check ends the operation before the change. It comes back
// as it is, with nothing wrapped around it.
func TestCheckErrorEndsOperation(t *testing.T) {
	errCheck := errors.New("the request can no longer act")

	for name, run := range operations {
		t.Run(name, func(t *testing.T) {
			// Each operation has something to write here: the Node is
			// schedulable and has no taint, and the record still names CR A
			// as the owner of a cordon.
			fake := newFakeNodeClient("7", mustEncode(t, &Record{CordonOwnerUID: crA}))
			writer := Writer{Nodes: fake, Retry: Retry{Attempts: 3}}
			calls := 0
			check := func(context.Context, *corev1.Node, Record) error {
				calls++
				return errCheck
			}

			err := run(writer, context.Background(), fakeNodeName, testNodeUID, crA, check)
			// The contract is the same error value, so errors.Is is too weak.
			if err != errCheck {
				t.Errorf("%s = %v, want exactly the error of the check", name, err)
			}
			if calls != 1 {
				t.Errorf("the check ran %d times, want 1", calls)
			}
			if got := len(fake.patchCalls()); got != 0 {
				t.Errorf("got %d patches, want none: %s", got, fake.patchCalls()[0].body)
			}
		})
	}
}
