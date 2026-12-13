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
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
)

// The tests below write records through a real API server, so they cover what
// the Writer saves: the conditional write, the retry after a competing write,
// and the record that the next reader finds.

var (
	envClientset *kubernetes.Clientset
	envStartErr  = errors.New("the test environment did not start")

	envNodeSerial atomic.Int64
)

// envRetry is the retry of the writer under test, unless a test needs another.
var envRetry = Retry{Attempts: 3, Delay: 10 * time.Millisecond, CallTimeout: 5 * time.Second}

func TestMain(m *testing.M) {
	environment := &envtest.Environment{}
	if dir := firstEnvTestBinaryDir(); dir != "" {
		environment.BinaryAssetsDirectory = dir
	}

	started := false
	if cfg, err := environment.Start(); err != nil {
		envStartErr = err
	} else {
		started = true
		envClientset, envStartErr = kubernetes.NewForConfig(cfg)
	}

	code := m.Run()

	if started {
		if err := environment.Stop(); err != nil {
			fmt.Fprintf(os.Stderr, "stop the test environment: %v\n", err)
		}
	}
	os.Exit(code)
}

// firstEnvTestBinaryDir returns the first directory under bin/k8s, so that the
// tests also run from an IDE, as internal/controller/suite_test.go does. An
// empty result leaves the binaries to KUBEBUILDER_ASSETS.
func firstEnvTestBinaryDir() string {
	basePath := filepath.Join("..", "..", "bin", "k8s")
	entries, err := os.ReadDir(basePath)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return filepath.Join(basePath, entry.Name())
		}
	}
	return ""
}

// envNodes returns the Node client of the test environment, or skips the test
// when the environment is not available.
func envNodes(t *testing.T) typedcorev1.NodeInterface {
	t.Helper()
	if envStartErr != nil || envClientset == nil {
		t.Skipf("envtest is not available: %v", envStartErr)
	}
	return envClientset.CoreV1().Nodes()
}

// newEnvNode creates a Node with a name of its own and deletes it afterwards.
// prepare, when set, fills the Node before it is created.
func newEnvNode(t *testing.T, nodes typedcorev1.NodeInterface, prepare func(*corev1.Node)) *corev1.Node {
	t.Helper()
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
		Name: fmt.Sprintf("sbr-record-%d", envNodeSerial.Add(1)),
	}}
	if prepare != nil {
		prepare(node)
	}
	created, err := nodes.Create(context.Background(), node, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create Node: %v", err)
	}
	t.Cleanup(func() {
		err := nodes.Delete(context.Background(), created.Name, metav1.DeleteOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			t.Errorf("delete Node %s: %v", created.Name, err)
		}
	})
	return created
}

func readNode(t *testing.T, nodes typedcorev1.NodeInterface, name string) *corev1.Node {
	t.Helper()
	node, err := nodes.Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get Node: %v", err)
	}
	return node
}

// competingUpdate changes the Node with a plain read and update, as another
// client does between the read and the write of the Writer.
func competingUpdate(t *testing.T, nodes typedcorev1.NodeInterface, name string, edit func(*corev1.Node)) {
	t.Helper()
	node := readNode(t, nodes, name)
	edit(node)
	if _, err := nodes.Update(context.Background(), node, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("the competing writer failed: %v", err)
	}
}

// owned gives the Node the record annotation, as an earlier SBR write left it.
func owned(t *testing.T, node *corev1.Node, record Record) {
	t.Helper()
	if node.Annotations == nil {
		node.Annotations = map[string]string{}
	}
	node.Annotations[AnnotationKey] = mustEncode(t, &record)
}

const (
	otherAnnotation = "example.com/other"
	otherLabel      = "example.com/role"
	keptValue       = "keep"
)

// withOthers gives the Node an annotation, a label, and a taint that SBR does
// not own.
func withOthers(node *corev1.Node) {
	if node.Annotations == nil {
		node.Annotations = map[string]string{}
	}
	if node.Labels == nil {
		node.Labels = map[string]string{}
	}
	node.Annotations[otherAnnotation] = keptValue
	node.Labels[otherLabel] = keptValue
	node.Spec.Taints = append(node.Spec.Taints, otherTaint)
}

// nodeState is what a test expects to find on the API server.
type nodeState struct {
	record        Record
	unschedulable bool
	taints        []corev1.Taint
}

// checkNode reads the Node from the API server and compares it with want. An
// empty record means that the Node must carry no annotation.
func checkNode(t *testing.T, nodes typedcorev1.NodeInterface, name string, want nodeState) *corev1.Node {
	t.Helper()
	node := readNode(t, nodes, name)

	value, found := node.Annotations[AnnotationKey]
	switch {
	case want.record.empty() && found:
		t.Errorf("the annotation = %s, want none", value)
	case !want.record.empty() && value != mustEncode(t, &want.record):
		t.Errorf("the annotation = %q, want %s", value, mustEncode(t, &want.record))
	}
	if got := node.Spec.Unschedulable; got != want.unschedulable {
		t.Errorf("unschedulable = %v, want %v", got, want.unschedulable)
	}
	// The API server gives every new Node the not-ready taint. It is not part
	// of what a test expects.
	got := slices.DeleteFunc(slices.Clone(node.Spec.Taints), func(taint corev1.Taint) bool {
		return taint.Key == corev1.TaintNodeNotReady
	})
	if !sameTaints(got, want.taints) {
		t.Errorf("taints = %v, want %v", got, want.taints)
	}
	return node
}

// checkOthers checks that what withOthers added is still on the Node. The
// taint is checked by checkNode.
func checkOthers(t *testing.T, node *corev1.Node) {
	t.Helper()
	if got := node.Annotations[otherAnnotation]; got != keptValue {
		t.Errorf("the unrelated annotation = %q, want %q", got, keptValue)
	}
	if got := node.Labels[otherLabel]; got != keptValue {
		t.Errorf("the label = %q, want %q", got, keptValue)
	}
}

// checkNotWritten checks that the Node still has the resourceVersion that it
// had before the operation, so the operation wrote nothing.
func checkNotWritten(t *testing.T, saved, before *corev1.Node) {
	t.Helper()
	if saved.ResourceVersion != before.ResourceVersion {
		t.Errorf("resourceVersion = %q, want it to stay %q", saved.ResourceVersion, before.ResourceVersion)
	}
}

// onFirstCall returns a check that allows every attempt, runs compete during
// its first call, and counts its calls. The check runs between the read and
// the write of the Writer, so what compete writes makes the first write
// conflict.
func onFirstCall(compete func()) (Eligible, *int) {
	calls := 0
	return func(context.Context, *corev1.Node, Record) error {
		calls++
		if calls == 1 {
			compete()
		}
		return nil
	}, &calls
}

func TestEnvAddedRestrictionsStoreTheirOwner(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, withOthers)
	writer := Writer{Nodes: nodes, Retry: envRetry}
	ctx := context.Background()

	if err := writer.Cordon(ctx, node.Name, node.UID, crA, nil); err != nil {
		t.Fatalf("Cordon: %v", err)
	}
	saved := checkNode(t, nodes, node.Name, nodeState{
		record:        Record{CordonOwnerUID: crA},
		unschedulable: true,
		taints:        []corev1.Taint{otherTaint},
	})
	checkOthers(t, saved)

	if err := writer.AddOutOfServiceTaint(ctx, node.Name, node.UID, crA, nil); err != nil {
		t.Fatalf("AddOutOfServiceTaint: %v", err)
	}
	saved = checkNode(t, nodes, node.Name, nodeState{
		record:        Record{CordonOwnerUID: crA, OOSOwnerUID: crA},
		unschedulable: true,
		taints:        []corev1.Taint{otherTaint, outOfServiceTaint},
	})
	checkOthers(t, saved)
	if got := saved.Annotations[AnnotationKey]; got != ownsBoth {
		t.Errorf("the annotation = %s, want the value of the design %s", got, ownsBoth)
	}
}

// A restriction that exists before SBR acts is confirmed by the read alone:
// nothing is written, and the CR owns nothing.
func TestEnvExistingRestrictionsGainNoOwner(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, func(n *corev1.Node) {
		n.Spec.Unschedulable = true
		n.Spec.Taints = []corev1.Taint{outOfServiceTaint}
	})
	writer := Writer{Nodes: nodes, Retry: envRetry}
	ctx := context.Background()

	if err := writer.Cordon(ctx, node.Name, node.UID, crA, nil); err != nil {
		t.Fatalf("Cordon: %v", err)
	}
	if err := writer.AddOutOfServiceTaint(ctx, node.Name, node.UID, crA, nil); err != nil {
		t.Fatalf("AddOutOfServiceTaint: %v", err)
	}

	saved := checkNode(t, nodes, node.Name, nodeState{
		unschedulable: true,
		taints:        []corev1.Taint{outOfServiceTaint},
	})
	checkNotWritten(t, saved, node)
}

// A restriction that somebody removed while its CR is active is added again,
// and the CR stays its owner.
func TestEnvRemovedRestrictionsAreRestored(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, func(n *corev1.Node) {
		owned(t, n, Record{CordonOwnerUID: crA, OOSOwnerUID: crA})
	})
	writer := Writer{Nodes: nodes, Retry: envRetry}
	ctx := context.Background()

	if err := writer.Cordon(ctx, node.Name, node.UID, crA, nil); err != nil {
		t.Fatalf("Cordon: %v", err)
	}
	if err := writer.AddOutOfServiceTaint(ctx, node.Name, node.UID, crA, nil); err != nil {
		t.Fatalf("AddOutOfServiceTaint: %v", err)
	}

	checkNode(t, nodes, node.Name, nodeState{
		record:        Record{CordonOwnerUID: crA, OOSOwnerUID: crA},
		unschedulable: true,
		taints:        []corev1.Taint{outOfServiceTaint},
	})
}

func TestEnvTaintConflictLeavesNode(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, func(n *corev1.Node) {
		n.Spec.Taints = []corev1.Taint{otherValueTaint}
	})
	writer := Writer{Nodes: nodes, Retry: envRetry}

	err := writer.AddOutOfServiceTaint(context.Background(), node.Name, node.UID, crA, nil)
	if !errors.Is(err, ErrTaintConflict) {
		t.Fatalf("AddOutOfServiceTaint = %v, want ErrTaintConflict", err)
	}
	saved := checkNode(t, nodes, node.Name, nodeState{taints: []corev1.Taint{otherValueTaint}})
	checkNotWritten(t, saved, node)
}

// A taint with the key of the OutOfService taint and another effect is
// another taint: the exact taint is added next to it, and the CR owns only
// the one that SBR added.
func TestEnvTaintWithAnotherEffectIsAnotherTaint(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, func(n *corev1.Node) {
		n.Spec.Taints = []corev1.Taint{otherEffectTaint}
	})
	writer := Writer{Nodes: nodes, Retry: envRetry}
	ctx := context.Background()

	if err := writer.AddOutOfServiceTaint(ctx, node.Name, node.UID, crA, nil); err != nil {
		t.Fatalf("AddOutOfServiceTaint: %v", err)
	}
	checkNode(t, nodes, node.Name, nodeState{
		record: Record{OOSOwnerUID: crA},
		taints: []corev1.Taint{otherEffectTaint, outOfServiceTaint},
	})

	if err := writer.Release(ctx, node.Name, node.UID, crA, nil); err != nil {
		t.Fatalf("Release: %v", err)
	}
	checkNode(t, nodes, node.Name, nodeState{taints: []corev1.Taint{otherEffectTaint}})
}

// Every case releases crA. A case without a write must leave the
// resourceVersion as it was: the read alone confirms that crA owns nothing.
func TestEnvReleaseRemovesOnlyOwnedRestrictions(t *testing.T) {
	nodes := envNodes(t)
	tests := []struct {
		name      string
		before    nodeState
		others    bool
		want      nodeState
		wantWrite bool
	}{
		{
			name: "the CR owns both restrictions",
			before: nodeState{
				record:        Record{CordonOwnerUID: crA, OOSOwnerUID: crA},
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			},
			others:    true,
			want:      nodeState{taints: []corev1.Taint{otherTaint}},
			wantWrite: true,
		},
		{
			// The record is the only annotation of this Node.
			name: "a cordon without an owner stays",
			before: nodeState{
				record:        Record{OOSOwnerUID: crA},
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			},
			want:      nodeState{unschedulable: true},
			wantWrite: true,
		},
		{
			name: "a taint without an owner stays",
			before: nodeState{
				record:        Record{CordonOwnerUID: crA},
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			},
			want:      nodeState{taints: []corev1.Taint{outOfServiceTaint}},
			wantWrite: true,
		},
		{
			name: "the taint of another CR stays with its owner",
			before: nodeState{
				record:        Record{CordonOwnerUID: crA, OOSOwnerUID: crB},
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			},
			want: nodeState{
				record: Record{OOSOwnerUID: crB},
				taints: []corev1.Taint{outOfServiceTaint},
			},
			wantWrite: true,
		},
		{
			name: "the cordon of another CR stays with its owner",
			before: nodeState{
				record:        Record{CordonOwnerUID: crB, OOSOwnerUID: crA},
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			},
			want: nodeState{
				record:        Record{CordonOwnerUID: crB},
				unschedulable: true,
			},
			wantWrite: true,
		},
		{
			name: "a taint that changed since stays, without its owner",
			before: nodeState{
				record: Record{OOSOwnerUID: crA},
				taints: []corev1.Taint{otherValueTaint},
			},
			want:      nodeState{taints: []corev1.Taint{otherValueTaint}},
			wantWrite: true,
		},
		{
			name: "a late release does not remove what another CR owns",
			before: nodeState{
				record:        Record{CordonOwnerUID: crB, OOSOwnerUID: crB},
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			},
			want: nodeState{
				record:        Record{CordonOwnerUID: crB, OOSOwnerUID: crB},
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			},
		},
		{
			name: "restrictions without a record are not SBR's",
			before: nodeState{
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			},
			want: nodeState{
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			},
		},
		{
			name: "a Node without restrictions",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := newEnvNode(t, nodes, func(n *corev1.Node) {
				n.Spec.Unschedulable = tt.before.unschedulable
				if tt.others {
					withOthers(n)
				}
				n.Spec.Taints = append(n.Spec.Taints, tt.before.taints...)
				if !tt.before.record.empty() {
					owned(t, n, tt.before.record)
				}
			})
			writer := Writer{Nodes: nodes, Retry: envRetry}

			if err := writer.Release(context.Background(), node.Name, node.UID, crA, nil); err != nil {
				t.Fatalf("Release: %v", err)
			}

			saved := checkNode(t, nodes, node.Name, tt.want)
			if tt.others {
				checkOthers(t, saved)
			}
			if wrote := saved.ResourceVersion != node.ResourceVersion; wrote != tt.wantWrite {
				t.Errorf("the Node was written: %v, want %v", wrote, tt.wantWrite)
			}
		})
	}
}

// Every case releases crA through ReleaseOrphaned, the release of a Node
// whose owner CR disappeared. A keyed cordon of the boot unit is not that
// CR's to remove: the release clears the CR-owned bookkeeping while the boot
// key keeps its cordon exactly as it is, value included. Without the key,
// the release uncordons exactly as Release does.
func TestEnvReleaseOrphanedPreservesTheKeyedCordon(t *testing.T) {
	nodes := envNodes(t)
	tests := []struct {
		name      string
		before    nodeState
		keyed     bool
		keyValue  string
		want      nodeState
		wantKeyed bool
		wantWrite bool
	}{
		{
			name: "the CR owns the cordon beside the boot key",
			before: nodeState{
				record:        Record{CordonOwnerUID: crA},
				unschedulable: true,
			},
			keyed:     true,
			keyValue:  "incident-1",
			want:      nodeState{unschedulable: true},
			wantKeyed: true,
			wantWrite: true,
		},
		{
			name: "without the boot key the cordon is released as usual",
			before: nodeState{
				record:        Record{CordonOwnerUID: crA},
				unschedulable: true,
			},
			wantWrite: true,
		},
		{
			name: "a boot key with the empty value still keeps the cordon",
			before: nodeState{
				record:        Record{CordonOwnerUID: crA},
				unschedulable: true,
			},
			keyed:     true,
			want:      nodeState{unschedulable: true},
			wantKeyed: true,
			wantWrite: true,
		},
		{
			name: "the exact taint is released beside the boot key",
			before: nodeState{
				record:        Record{OOSOwnerUID: crA},
				unschedulable: true,
				taints:        []corev1.Taint{otherTaint, outOfServiceTaint},
			},
			keyed:    true,
			keyValue: "incident-1",
			want: nodeState{
				unschedulable: true,
				taints:        []corev1.Taint{otherTaint},
			},
			wantKeyed: true,
			wantWrite: true,
		},
		{
			name: "the cordon of another CR keeps its owner and the boot key",
			before: nodeState{
				record:        Record{CordonOwnerUID: crB},
				unschedulable: true,
			},
			keyed:    true,
			keyValue: "incident-1",
			want: nodeState{
				record:        Record{CordonOwnerUID: crB},
				unschedulable: true,
			},
			wantKeyed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node := newEnvNode(t, nodes, func(n *corev1.Node) {
				n.Spec.Unschedulable = tt.before.unschedulable
				n.Spec.Taints = append(n.Spec.Taints, tt.before.taints...)
				if !tt.before.record.empty() {
					owned(t, n, tt.before.record)
				}
				if tt.keyed {
					if n.Annotations == nil {
						n.Annotations = map[string]string{}
					}
					n.Annotations[bootunit.RejoinCordonAnnotation] = tt.keyValue
				}
			})
			writer := Writer{Nodes: nodes, Retry: envRetry}

			if err := writer.ReleaseOrphaned(context.Background(), node.Name, node.UID, crA, nil); err != nil {
				t.Fatalf("ReleaseOrphaned: %v", err)
			}

			saved := checkNode(t, nodes, node.Name, tt.want)
			gotKey, keyed := saved.Annotations[bootunit.RejoinCordonAnnotation]
			if keyed != tt.wantKeyed || keyed && gotKey != tt.keyValue {
				t.Errorf("the boot key = %q, present %v; want it as it was: %q, present %v",
					gotKey, keyed, tt.keyValue, tt.wantKeyed)
			}
			if wrote := saved.ResourceVersion != node.ResourceVersion; wrote != tt.wantWrite {
				t.Errorf("the Node was written: %v, want %v", wrote, tt.wantWrite)
			}
		})
	}
}

// The check sees the Node and the record that the operation just read.
func TestEnvCheckSeesLiveNodeAndRecord(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, func(n *corev1.Node) {
		withOthers(n)
		n.Spec.Unschedulable = true
		owned(t, n, Record{CordonOwnerUID: crB})
	})
	writer := Writer{Nodes: nodes, Retry: envRetry}

	var seenNode *corev1.Node
	var seenRecord Record
	check := func(_ context.Context, live *corev1.Node, record Record) error {
		seenNode, seenRecord = live, record
		return nil
	}
	if err := writer.AddOutOfServiceTaint(context.Background(), node.Name, node.UID, crA, check); err != nil {
		t.Fatalf("AddOutOfServiceTaint: %v", err)
	}

	if seenNode == nil {
		t.Fatal("the check did not run")
	}
	if seenNode.UID != node.UID || seenNode.ResourceVersion != node.ResourceVersion {
		t.Errorf("the check saw the Node %q at resourceVersion %q, want %q at %q",
			seenNode.UID, seenNode.ResourceVersion, node.UID, node.ResourceVersion)
	}
	if !seenNode.Spec.Unschedulable || seenNode.Annotations[otherAnnotation] != keptValue {
		t.Errorf("the check saw a Node without the cordon or the annotation that it has: %+v", seenNode.Spec)
	}
	if want := (Record{CordonOwnerUID: crB}); seenRecord != want {
		t.Errorf("the check saw the record %+v, want %+v", seenRecord, want)
	}
}

// The check gets a copy of the Node. What it changes there is not saved, and
// the operation still decides from the Node that it read.
func TestEnvCheckCannotChangeNode(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, nil)
	writer := Writer{Nodes: nodes, Retry: envRetry}

	check := func(_ context.Context, live *corev1.Node, _ Record) error {
		// On this Node, Cordon would find a cordon that it did not add.
		live.Spec.Unschedulable = true
		live.Labels = map[string]string{"changed-by": "check"}
		live.Spec.Taints = append(live.Spec.Taints, otherTaint)
		return nil
	}
	if err := writer.Cordon(context.Background(), node.Name, node.UID, crA, check); err != nil {
		t.Fatalf("Cordon: %v", err)
	}

	saved := checkNode(t, nodes, node.Name, nodeState{
		record:        Record{CordonOwnerUID: crA},
		unschedulable: true,
	})
	if len(saved.Labels) != 0 {
		t.Errorf("the Node has the labels %v, want none", saved.Labels)
	}
}

// An error from the check ends each operation with that error, and the Node
// stays as it is. Without the check, each operation would write here: the
// Node is schedulable and has no taint, and the record still names CR A as
// the owner of a cordon.
func TestEnvCheckErrorLeavesNode(t *testing.T) {
	nodes := envNodes(t)
	errCheck := errors.New("the request can no longer act")
	check := func(context.Context, *corev1.Node, Record) error { return errCheck }

	for name, run := range operations {
		t.Run(name, func(t *testing.T) {
			node := newEnvNode(t, nodes, func(n *corev1.Node) {
				owned(t, n, Record{CordonOwnerUID: crA})
			})
			writer := Writer{Nodes: nodes, Retry: envRetry}

			if err := run(writer, context.Background(), node.Name, node.UID, crA, check); !errors.Is(err, errCheck) {
				t.Fatalf("%s = %v, want the error of the check", name, err)
			}
			saved := checkNode(t, nodes, node.Name, nodeState{record: Record{CordonOwnerUID: crA}})
			checkNotWritten(t, saved, node)
		})
	}
}

// An annotation that holds a record without owners names nobody. Every
// operation that leaves the record empty removes it, even when it changes no
// restriction.
func TestEnvEmptyRecordIsRemoved(t *testing.T) {
	nodes := envNodes(t)
	for name, run := range operations {
		t.Run(name, func(t *testing.T) {
			// An administrator cordoned and tainted this Node, so no
			// operation adds a restriction or an owner here.
			node := newEnvNode(t, nodes, func(n *corev1.Node) {
				n.Annotations = map[string]string{AnnotationKey: "{}"}
				n.Spec.Unschedulable = true
				n.Spec.Taints = []corev1.Taint{outOfServiceTaint}
			})
			writer := Writer{Nodes: nodes, Retry: envRetry}

			if err := run(writer, context.Background(), node.Name, node.UID, crA, nil); err != nil {
				t.Fatalf("%s: %v", name, err)
			}

			checkNode(t, nodes, node.Name, nodeState{
				unschedulable: true,
				taints:        []corev1.Taint{outOfServiceTaint},
			})
		})
	}
}

// An annotation that cannot be read stays as it is, and so do the
// restrictions: no owner is guessed, for a release or for a new restriction.
// The check does not run, because there is no record to give it.
func TestEnvUnreadableRecordsStay(t *testing.T) {
	nodes := envNodes(t)
	annotations := map[string]string{
		"not a record":                 "not json",
		"null":                         "null",
		"an unknown member":            `{"cordonOwnerUID":"` + string(crA) + `","holders":[]}`,
		"an owner that is not a UID":   `{"cordonOwnerUID":"` + string(crA) + `","oosOwnerUID":7}`,
		"a member name that repeats":   `{"oosOwnerUID":"` + string(crA) + `","oosOwnerUID":"` + string(crB) + `"}`,
		"a record of the older design": `{"schemaVersion":1,"nodeUID":"node-1","coordinationRevision":3}`,
	}
	for name, annotation := range annotations {
		for operationName, run := range operations {
			t.Run(name+"/"+operationName, func(t *testing.T) {
				node := newEnvNode(t, nodes, func(n *corev1.Node) {
					n.Annotations = map[string]string{AnnotationKey: annotation}
				})
				writer := Writer{Nodes: nodes, Retry: envRetry}
				check, calls := countingCheck()

				err := run(writer, context.Background(), node.Name, node.UID, crA, check)
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("%s = %v, want ErrInvalid", operationName, err)
				}
				if *calls != 0 {
					t.Errorf("the check ran %d times, want 0", *calls)
				}

				saved := readNode(t, nodes, node.Name)
				if got := saved.Annotations[AnnotationKey]; got != annotation {
					t.Errorf("the annotation changed:\n got %s\nwant %s", got, annotation)
				}
				checkNotWritten(t, saved, node)
			})
		}
	}
}

// A Node that was deleted and created again has the name and another UID.
// The request of the first Node changes nothing in it, whatever its record
// says.
func TestEnvReplacedNodeStays(t *testing.T) {
	nodes := envNodes(t)
	ctx := context.Background()
	original := newEnvNode(t, nodes, nil)
	if err := nodes.Delete(ctx, original.Name, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete the original Node: %v", err)
	}

	replacement := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: original.Name},
		Spec:       corev1.NodeSpec{Taints: []corev1.Taint{outOfServiceTaint}},
	}
	owned(t, replacement, Record{OOSOwnerUID: crA})
	replacement, err := nodes.Create(ctx, replacement, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create the replacement Node: %v", err)
	}
	if replacement.UID == original.UID {
		t.Fatalf("the replacement Node has the UID of the original, %q", original.UID)
	}
	writer := Writer{Nodes: nodes, Retry: envRetry}

	// With the UID of this Node, Cordon would add a cordon here and Release
	// would remove the taint.
	for name, run := range operations {
		t.Run(name, func(t *testing.T) {
			check, calls := countingCheck()
			if err := run(writer, ctx, original.Name, original.UID, crA, check); !errors.Is(err, ErrNodeReplaced) {
				t.Fatalf("%s = %v, want ErrNodeReplaced", name, err)
			}
			if *calls != 0 {
				t.Errorf("the check ran %d times, want 0", *calls)
			}
			saved := checkNode(t, nodes, original.Name, nodeState{
				record: Record{OOSOwnerUID: crA},
				taints: []corev1.Taint{outOfServiceTaint},
			})
			checkNotWritten(t, saved, replacement)
		})
	}
}

func TestEnvNodeNotFound(t *testing.T) {
	nodes := envNodes(t)
	writer := Writer{Nodes: nodes, Retry: envRetry}

	for name, run := range operations {
		t.Run(name, func(t *testing.T) {
			check, calls := countingCheck()
			err := run(writer, context.Background(), "sbr-record-no-such-node", testNodeUID, crA, check)
			if !apierrors.IsNotFound(err) {
				t.Fatalf("%s = %v, want a NotFound error", name, err)
			}
			if *calls != 0 {
				t.Errorf("the check ran %d times, want 0", *calls)
			}
		})
	}
}

// Another client writes between the read and the write of the Writer: a peer
// that taints for crB, and somebody who adds an annotation, a label, and a
// taint. The Writer reads again, and its second write keeps all of that.
func TestEnvRetryKeepsCompetingWrite(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, nil)
	writer := Writer{Nodes: nodes, Retry: envRetry}

	calls := 0
	var ownerSeen types.UID
	check := func(_ context.Context, _ *corev1.Node, record Record) error {
		calls++
		if calls == 1 {
			competingUpdate(t, nodes, node.Name, func(live *corev1.Node) {
				withOthers(live)
				live.Spec.Taints = append(live.Spec.Taints, outOfServiceTaint)
				owned(t, live, Record{OOSOwnerUID: crB})
			})
		} else {
			ownerSeen = record.OOSOwnerUID
		}
		return nil
	}

	if err := writer.Cordon(context.Background(), node.Name, node.UID, crA, check); err != nil {
		t.Fatalf("Cordon: %v", err)
	}
	if calls != 2 {
		t.Errorf("the check ran %d times, want 2", calls)
	}
	if ownerSeen != crB {
		t.Errorf("the second check saw the taint owner %q, want %q", ownerSeen, crB)
	}
	saved := checkNode(t, nodes, node.Name, nodeState{
		record:        Record{CordonOwnerUID: crA, OOSOwnerUID: crB},
		unschedulable: true,
		taints:        []corev1.Taint{otherTaint, outOfServiceTaint},
	})
	checkOthers(t, saved)
}

// Cordon reads a schedulable Node. Before its write, an administrator cordons
// the Node. The decision is taken again on the new read: the cordon exists, so
// the CR does not own it.
func TestEnvRetryDoesNotReapplyStaleDecision(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, nil)
	writer := Writer{Nodes: nodes, Retry: envRetry}

	check, calls := onFirstCall(func() {
		competingUpdate(t, nodes, node.Name, func(live *corev1.Node) { live.Spec.Unschedulable = true })
	})
	if err := writer.Cordon(context.Background(), node.Name, node.UID, crA, check); err != nil {
		t.Fatalf("Cordon: %v", err)
	}
	if *calls != 2 {
		t.Errorf("the check ran %d times, want 2", *calls)
	}
	checkNode(t, nodes, node.Name, nodeState{unschedulable: true})
}

// The check allows the first attempt. After the conflict it runs again on the
// new read, and this time the request can no longer act: nothing is written
// for it.
func TestEnvRetryChecksAgain(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, nil)
	writer := Writer{Nodes: nodes, Retry: envRetry}

	errCheck := errors.New("the request can no longer act")
	calls := 0
	check := func(_ context.Context, live *corev1.Node, _ Record) error {
		calls++
		if calls == 1 {
			competingUpdate(t, nodes, node.Name, withOthers)
			return nil
		}
		// The second call gets the Node that the competing writer left.
		if live.Annotations[otherAnnotation] != keptValue {
			t.Errorf("the second check saw the annotations %v, want the competing write", live.Annotations)
		}
		return errCheck
	}

	if err := writer.Cordon(context.Background(), node.Name, node.UID, crA, check); !errors.Is(err, errCheck) {
		t.Fatalf("Cordon = %v, want the error of the check", err)
	}
	if calls != 2 {
		t.Errorf("the check ran %d times, want 2", calls)
	}
	saved := checkNode(t, nodes, node.Name, nodeState{taints: []corev1.Taint{otherTaint}})
	checkOthers(t, saved)
}

func TestEnvGivesUpAfterAttempts(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, nil)
	writer := Writer{Nodes: nodes, Retry: Retry{Attempts: 2, Delay: 10 * time.Millisecond, CallTimeout: 5 * time.Second}}

	calls := 0
	check := func(context.Context, *corev1.Node, Record) error {
		calls++
		competingUpdate(t, nodes, node.Name, func(live *corev1.Node) {
			live.Labels = map[string]string{"competing": fmt.Sprintf("%d", calls)}
		})
		return nil
	}

	if err := writer.Cordon(context.Background(), node.Name, node.UID, crA, check); !apierrors.IsConflict(err) {
		t.Fatalf("Cordon = %v, want a conflict", err)
	}
	if calls != 2 {
		t.Errorf("the check ran %d times, want 2", calls)
	}
	checkNode(t, nodes, node.Name, nodeState{})
}

// runConcurrently starts the calls together and returns their results.
func runConcurrently(calls ...func() error) []error {
	results := make([]error, len(calls))
	begin := make(chan struct{})
	var group sync.WaitGroup
	for i, call := range calls {
		group.Add(1)
		go func() {
			defer group.Done()
			<-begin
			results[i] = call()
		}()
	}
	close(begin)
	group.Wait()
	return results
}

// Two writers cordon the same schedulable Node for two CRs. Both find the
// Node cordoned in the end, and exactly one of them added the cordon.
func TestEnvConcurrentCordonsOneOwner(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, nil)
	writer := Writer{Nodes: nodes, Retry: Retry{Attempts: 5, Delay: 10 * time.Millisecond, CallTimeout: 5 * time.Second}}
	ctx := context.Background()

	results := runConcurrently(
		func() error { return writer.Cordon(ctx, node.Name, node.UID, crA, nil) },
		func() error { return writer.Cordon(ctx, node.Name, node.UID, crB, nil) },
	)
	for i, err := range results {
		if err != nil {
			t.Errorf("Cordon of writer %d = %v, want nil", i, err)
		}
	}

	saved := readNode(t, nodes, node.Name)
	if !saved.Spec.Unschedulable {
		t.Error("the Node is not unschedulable")
	}
	record, err := Decode(saved.Annotations[AnnotationKey])
	if err != nil {
		t.Fatalf("Decode the saved record: %v", err)
	}
	if owner := record.CordonOwnerUID; (owner != crA && owner != crB) || record.OOSOwnerUID != "" {
		t.Errorf("the record = %+v, want the cordon owned by one of the two CRs and nothing else", *record)
	}
}

// One writer releases the cordon of crA while another adds the taint for
// crB. Whatever the order, neither write undoes the other.
func TestEnvConcurrentWritersKeepTheOtherOwner(t *testing.T) {
	nodes := envNodes(t)
	node := newEnvNode(t, nodes, func(n *corev1.Node) {
		n.Spec.Unschedulable = true
		owned(t, n, Record{CordonOwnerUID: crA})
		withOthers(n)
	})
	writer := Writer{Nodes: nodes, Retry: Retry{Attempts: 5, Delay: 10 * time.Millisecond, CallTimeout: 5 * time.Second}}
	ctx := context.Background()

	results := runConcurrently(
		func() error { return writer.Release(ctx, node.Name, node.UID, crA, nil) },
		func() error { return writer.AddOutOfServiceTaint(ctx, node.Name, node.UID, crB, nil) },
	)
	for i, err := range results {
		if err != nil {
			t.Errorf("the operation of writer %d = %v, want nil", i, err)
		}
	}

	saved := checkNode(t, nodes, node.Name, nodeState{
		record: Record{OOSOwnerUID: crB},
		taints: []corev1.Taint{otherTaint, outOfServiceTaint},
	})
	checkOthers(t, saved)
}
