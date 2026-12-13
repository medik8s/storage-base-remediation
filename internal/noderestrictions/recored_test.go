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
	"errors"
	"reflect"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/medik8s/storage-based-remediation/v5/internal/bootunit"
)

const (
	testNodeUID types.UID = "node-1"

	// crA and crB are the UIDs of two remediation CRs for the same Node.
	crA types.UID = "11111111-1111-4111-8111-111111111111"
	crB types.UID = "22222222-2222-4222-8222-222222222222"

	// ownsBoth is the example of the design: CR A caused SBR to add both
	// restrictions.
	ownsBoth = `{"cordonOwnerUID":"11111111-1111-4111-8111-111111111111",` +
		`"oosOwnerUID":"11111111-1111-4111-8111-111111111111"}`
)

var (
	// otherTaint is a taint that SBR does not own and must always keep.
	otherTaint = corev1.Taint{Key: "example.com/maintenance", Value: "planned", Effect: corev1.TaintEffectNoSchedule}

	// otherValueTaint has the key and the effect of the OutOfService taint,
	// and another value.
	otherValueTaint = corev1.Taint{
		Key: outOfServiceTaint.Key, Value: "maintenance", Effect: outOfServiceTaint.Effect,
	}

	// otherEffectTaint has the key and the value of the OutOfService taint,
	// and another effect. Kubernetes takes it as another taint.
	otherEffectTaint = corev1.Taint{
		Key: outOfServiceTaint.Key, Value: outOfServiceTaint.Value, Effect: corev1.TaintEffectNoSchedule,
	}
)

// nodeWith returns a Node with the given cordon and taints.
func nodeWith(unschedulable bool, taints ...corev1.Taint) *corev1.Node {
	return &corev1.Node{Spec: corev1.NodeSpec{Unschedulable: unschedulable, Taints: taints}}
}

func mustEncode(t *testing.T, record *Record) string {
	t.Helper()
	value, err := record.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return value
}

// sameTaints compares two taint lists and takes a nil list and an empty one
// as equal.
func sameTaints(got, want []corev1.Taint) bool {
	return len(got) == len(want) && (len(got) == 0 || reflect.DeepEqual(got, want))
}

func TestEncode(t *testing.T) {
	tests := []struct {
		name   string
		record Record
		want   string
	}{
		{name: "both owners", record: Record{CordonOwnerUID: crA, OOSOwnerUID: crA}, want: ownsBoth},
		{name: "cordon owner only", record: Record{CordonOwnerUID: crA}, want: `{"cordonOwnerUID":"` + string(crA) + `"}`},
		{name: "taint owner only", record: Record{OOSOwnerUID: crB}, want: `{"oosOwnerUID":"` + string(crB) + `"}`},
		// A Node with this record carries no annotation at all. The value is
		// still an object that this build can read.
		{name: "no owner", record: Record{}, want: `{}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mustEncode(t, &tt.record)
			if got != tt.want {
				t.Errorf("Encode = %s, want %s", got, tt.want)
			}
			again, err := Decode(got)
			if err != nil {
				t.Fatalf("Decode rejects what Encode wrote: %v", err)
			}
			if *again != tt.record {
				t.Errorf("Decode = %+v, want %+v", *again, tt.record)
			}
		})
	}
}

func TestDecode(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  Record
	}{
		{name: "the example of the design", value: ownsBoth, want: Record{CordonOwnerUID: crA, OOSOwnerUID: crA}},
		{
			name:  "two CRs and white space",
			value: ` { "oosOwnerUID" : "` + string(crB) + `" , "cordonOwnerUID" : "` + string(crA) + `" } `,
			want:  Record{CordonOwnerUID: crA, OOSOwnerUID: crB},
		},
		{name: "no owner", value: `{}`, want: Record{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record, err := Decode(tt.value)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if *record != tt.want {
				t.Errorf("Decode = %+v, want %+v", *record, tt.want)
			}
		})
	}
}

// A value that this build cannot read in full is never read in part: no owner
// is taken from it.
func TestDecodeRejects(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"empty value", ``},
		{"not JSON", `cordonOwnerUID=` + string(crA)},
		{"null", `null`},
		{"an array", `[]`},
		{"a string", `"` + string(crA) + `"`},
		{"two objects", `{} {}`},
		{"unknown member", `{"cordonOwnerUID":"` + string(crA) + `","holders":[]}`},
		{"member name in another case", `{"CordonOwnerUID":"` + string(crA) + `"}`},
		{"owner is a number", `{"cordonOwnerUID":7}`},
		{"owner is null", `{"oosOwnerUID":null}`},
		{"owner is empty", `{"oosOwnerUID":""}`},
		{"owner is an object", `{"cordonOwnerUID":{"uid":"` + string(crA) + `"}}`},
		{
			"a member name repeats with another owner",
			`{"cordonOwnerUID":"` + string(crA) + `","cordonOwnerUID":"` + string(crB) + `"}`,
		},
		{
			"a member name repeats with the same owner",
			`{"oosOwnerUID":"` + string(crA) + `","oosOwnerUID":"` + string(crA) + `"}`,
		},
		{
			"a member name repeats with a value this build rejects",
			`{"cordonOwnerUID":"` + string(crA) + `","cordonOwnerUID":""}`,
		},
		{"record of the earlier design", `{"schemaVersion":1,"nodeUID":"node-1","coordinationRevision":3}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if record, err := Decode(tt.value); !errors.Is(err, ErrInvalid) || record != nil {
				t.Errorf("Decode = %v, %v; want nil, ErrInvalid", record, err)
			}
		})
	}
}

func TestEmpty(t *testing.T) {
	tests := []struct {
		name   string
		record Record
		want   bool
	}{
		{name: "no owner", record: Record{}, want: true},
		{name: "cordon owner", record: Record{CordonOwnerUID: crA}},
		{name: "taint owner", record: Record{OOSOwnerUID: crA}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.record.empty(); got != tt.want {
				t.Errorf("Empty() = %v, want %v", got, tt.want)
			}
		})
	}
}

// ownershipCase is one call of Cordon, AddOutOfServiceTaint, or Release for
// crA, and the Node and the record that the call must leave.
type ownershipCase struct {
	name string

	record Record
	node   *corev1.Node

	wantRecord        Record
	wantUnschedulable bool
	wantTaints        []corev1.Taint
	wantErr           error
}

func runOwnershipCases(
	t *testing.T, tests []ownershipCase, call func(*Record, *corev1.Node, types.UID) error,
) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record := tt.record
			if err := call(&record, tt.node, crA); !errors.Is(err, tt.wantErr) {
				t.Fatalf("got error %v, want %v", err, tt.wantErr)
			}
			if record != tt.wantRecord {
				t.Errorf("record = %+v, want %+v", record, tt.wantRecord)
			}
			if got := tt.node.Spec.Unschedulable; got != tt.wantUnschedulable {
				t.Errorf("unschedulable = %v, want %v", got, tt.wantUnschedulable)
			}
			if got := tt.node.Spec.Taints; !sameTaints(got, tt.wantTaints) {
				t.Errorf("taints = %v, want %v", got, tt.wantTaints)
			}
		})
	}
}

func TestCordon(t *testing.T) {
	runOwnershipCases(t, []ownershipCase{
		{
			name:              "SBR adds the cordon and the CR owns it",
			node:              nodeWith(false, otherTaint),
			wantRecord:        Record{CordonOwnerUID: crA},
			wantUnschedulable: true,
			wantTaints:        []corev1.Taint{otherTaint},
		},
		{
			name:              "a cordon that already exists gains no owner",
			node:              nodeWith(true),
			wantUnschedulable: true,
		},
		{
			name:              "the cordon of another CR keeps its owner",
			record:            Record{CordonOwnerUID: crB},
			node:              nodeWith(true),
			wantRecord:        Record{CordonOwnerUID: crB},
			wantUnschedulable: true,
		},
		{
			name:              "the CR already owns the cordon",
			record:            Record{CordonOwnerUID: crA},
			node:              nodeWith(true),
			wantRecord:        Record{CordonOwnerUID: crA},
			wantUnschedulable: true,
		},
		{
			name:              "a removed cordon is restored",
			record:            Record{CordonOwnerUID: crA, OOSOwnerUID: crA},
			node:              nodeWith(false, outOfServiceTaint),
			wantRecord:        Record{CordonOwnerUID: crA, OOSOwnerUID: crA},
			wantUnschedulable: true,
			wantTaints:        []corev1.Taint{outOfServiceTaint},
		},
		{
			// The cordon that CR B owned is gone. The new one is of CR A.
			name:              "the owner of a removed cordon is replaced",
			record:            Record{CordonOwnerUID: crB, OOSOwnerUID: crB},
			node:              nodeWith(false, outOfServiceTaint),
			wantRecord:        Record{CordonOwnerUID: crA, OOSOwnerUID: crB},
			wantUnschedulable: true,
			wantTaints:        []corev1.Taint{outOfServiceTaint},
		},
	}, (*Record).cordon)
}

func TestAddOutOfServiceTaint(t *testing.T) {
	runOwnershipCases(t, []ownershipCase{
		{
			name:              "SBR adds the taint and the CR owns it",
			record:            Record{CordonOwnerUID: crB},
			node:              nodeWith(true, otherTaint),
			wantRecord:        Record{CordonOwnerUID: crB, OOSOwnerUID: crA},
			wantUnschedulable: true,
			wantTaints:        []corev1.Taint{otherTaint, outOfServiceTaint},
		},
		{
			name:       "an exact taint that already exists gains no owner",
			node:       nodeWith(false, outOfServiceTaint),
			wantTaints: []corev1.Taint{outOfServiceTaint},
		},
		{
			name:       "the taint of another CR keeps its owner",
			record:     Record{OOSOwnerUID: crB},
			node:       nodeWith(false, outOfServiceTaint),
			wantRecord: Record{OOSOwnerUID: crB},
			wantTaints: []corev1.Taint{outOfServiceTaint},
		},
		{
			name:       "the CR already owns the taint",
			record:     Record{OOSOwnerUID: crA},
			node:       nodeWith(false, outOfServiceTaint),
			wantRecord: Record{OOSOwnerUID: crA},
			wantTaints: []corev1.Taint{outOfServiceTaint},
		},
		{
			name:       "a removed taint is restored",
			record:     Record{OOSOwnerUID: crA},
			node:       nodeWith(false),
			wantRecord: Record{OOSOwnerUID: crA},
			wantTaints: []corev1.Taint{outOfServiceTaint},
		},
		{
			name:       "a taint with another value stays and is reported",
			node:       nodeWith(false, otherValueTaint),
			wantTaints: []corev1.Taint{otherValueTaint},
			wantErr:    ErrTaintConflict,
		},
		{
			name:       "a taint with another effect is another taint",
			node:       nodeWith(false, otherEffectTaint),
			wantRecord: Record{OOSOwnerUID: crA},
			wantTaints: []corev1.Taint{otherEffectTaint, outOfServiceTaint},
		},
	}, (*Record).addOutOfServiceTaint)
}

func TestRelease(t *testing.T) {
	runOwnershipCases(t, []ownershipCase{
		{
			name:       "the CR owns both restrictions",
			record:     Record{CordonOwnerUID: crA, OOSOwnerUID: crA},
			node:       nodeWith(true, otherTaint, outOfServiceTaint),
			wantTaints: []corev1.Taint{otherTaint},
		},
		{
			// The example of the design: an administrator cordoned the Node
			// before CR A, and SBR added only the taint.
			name:              "a cordon without an owner stays",
			record:            Record{OOSOwnerUID: crA},
			node:              nodeWith(true, outOfServiceTaint),
			wantUnschedulable: true,
		},
		{
			name:       "a taint without an owner stays",
			record:     Record{CordonOwnerUID: crA},
			node:       nodeWith(true, outOfServiceTaint),
			wantTaints: []corev1.Taint{outOfServiceTaint},
		},
		{
			name:              "the CR owns nothing",
			node:              nodeWith(true, outOfServiceTaint),
			wantUnschedulable: true,
			wantTaints:        []corev1.Taint{outOfServiceTaint},
		},
		{
			name:              "a late release does not remove what another CR owns",
			record:            Record{CordonOwnerUID: crB, OOSOwnerUID: crB},
			node:              nodeWith(true, outOfServiceTaint),
			wantRecord:        Record{CordonOwnerUID: crB, OOSOwnerUID: crB},
			wantUnschedulable: true,
			wantTaints:        []corev1.Taint{outOfServiceTaint},
		},
		{
			name:       "the taint of another CR stays with its owner",
			record:     Record{CordonOwnerUID: crA, OOSOwnerUID: crB},
			node:       nodeWith(true, outOfServiceTaint),
			wantRecord: Record{OOSOwnerUID: crB},
			wantTaints: []corev1.Taint{outOfServiceTaint},
		},
		{
			name:              "the cordon of another CR stays with its owner",
			record:            Record{CordonOwnerUID: crB, OOSOwnerUID: crA},
			node:              nodeWith(true, outOfServiceTaint),
			wantRecord:        Record{CordonOwnerUID: crB},
			wantUnschedulable: true,
		},
		{
			name:       "a taint that changed since stays, without its owner",
			record:     Record{OOSOwnerUID: crA},
			node:       nodeWith(false, otherValueTaint),
			wantTaints: []corev1.Taint{otherValueTaint},
		},
		{
			name:   "the owned restrictions are already gone",
			record: Record{CordonOwnerUID: crA, OOSOwnerUID: crA},
			node:   nodeWith(false),
		},
	}, (*Record).release)
}

// Every case releases crA through releasePreservingKeyedCordon. A keyed
// cordon is the rejoin protocol's, whatever CR bookkeeping says, so the
// release clears the owner entry but never the cordon the key explains. The
// release must leave the boot key exactly as the case seeded it, value
// included: an empty value still counts as present.
func TestReleasePreservingKeyedCordon(t *testing.T) {
	tests := []struct {
		name string

		record   Record
		node     *corev1.Node
		keyed    bool
		keyValue string

		wantRecord        Record
		wantUnschedulable bool
		wantTaints        []corev1.Taint
	}{
		{
			name:              "the CR owns the cordon beside the boot key",
			record:            Record{CordonOwnerUID: crA},
			node:              nodeWith(true),
			keyed:             true,
			keyValue:          "incident-1",
			wantTaints:        []corev1.Taint{},
			wantUnschedulable: true,
		},
		{
			name:       "without the boot key the cordon is released as usual",
			record:     Record{CordonOwnerUID: crA},
			node:       nodeWith(true),
			wantTaints: []corev1.Taint{},
		},
		{
			name:              "a boot key with the empty value still keeps the cordon",
			record:            Record{CordonOwnerUID: crA},
			node:              nodeWith(true),
			keyed:             true,
			wantTaints:        []corev1.Taint{},
			wantUnschedulable: true,
		},
		{
			name:              "the exact taint is released beside the boot key",
			record:            Record{CordonOwnerUID: crA, OOSOwnerUID: crA},
			node:              nodeWith(true, otherTaint, outOfServiceTaint),
			keyed:             true,
			keyValue:          "incident-1",
			wantTaints:        []corev1.Taint{otherTaint},
			wantUnschedulable: true,
		},
		{
			name:              "the cordon of another CR keeps its owner and the boot key",
			record:            Record{CordonOwnerUID: crB},
			node:              nodeWith(true),
			keyed:             true,
			keyValue:          "incident-1",
			wantRecord:        Record{CordonOwnerUID: crB},
			wantTaints:        []corev1.Taint{},
			wantUnschedulable: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.keyed {
				if tt.node.Annotations == nil {
					tt.node.Annotations = map[string]string{}
				}
				tt.node.Annotations[bootunit.RejoinCordonAnnotation] = tt.keyValue
			}
			record := tt.record
			if err := releasePreservingKeyedCordon(&record, tt.node, crA); err != nil {
				t.Fatalf("releasePreservingKeyedCordon: %v", err)
			}
			if record != tt.wantRecord {
				t.Errorf("record = %+v, want %+v", record, tt.wantRecord)
			}
			if got := tt.node.Spec.Unschedulable; got != tt.wantUnschedulable {
				t.Errorf("unschedulable = %v, want %v", got, tt.wantUnschedulable)
			}
			if got := tt.node.Spec.Taints; !sameTaints(got, tt.wantTaints) {
				t.Errorf("taints = %v, want %v", got, tt.wantTaints)
			}
			gotKey, keyed := tt.node.Annotations[bootunit.RejoinCordonAnnotation]
			if keyed != tt.keyed || keyed && gotKey != tt.keyValue {
				t.Errorf("boot key = %q, present %v; want it as it was seeded: %q, present %v",
					gotKey, keyed, tt.keyValue, tt.keyed)
			}
		})
	}
}
