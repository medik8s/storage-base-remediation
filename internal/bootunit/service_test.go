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

package bootunit

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/nodeidentity"
)

// stubNodeClient simulates the node identity client's snapshot preconditions.
// It serves a live Node whose resourceVersion it tracks, and it fails a call
// whose supplied resourceVersion is stale with ErrConflict - after applying a
// test's hook - or whose live UID differs from the recorded identity with
// ErrNodeNameMismatch, the way the real client and the API server do.
// Accepted writes mutate the live Node, bump its resourceVersion, and are
// recorded with the resourceVersion each supplied.
type stubNodeClient struct {
	// Scripted results by call number: the i-th cordon write returns
	// cordonErrs[i], and once a script is exhausted the always value
	// answers. The announce writes and the gate reads follow condErrs and
	// getErrs the same way. A nil error means success.
	cordonErrs   []error
	cordonAlways error
	condErrs     []error
	condAlways   error
	getErrs      []error
	getAlways    error

	// storeCordonDespiteError turns a scripted non-nil cordon error into
	// a stored write whose response was lost: the stub applies the patch
	// to the live Node and bumps the resourceVersion, then returns the
	// error without a response - the transport-style failure the
	// production client can report after the API stored the patch. The
	// stub's own precondition failures (UID, resourceVersion) stay
	// genuine rejections and store nothing.
	storeCordonDespiteError bool

	record func(context.Context)

	// onNthGet and onNthCordon run a mutation just before that numbered
	// call is served, so a test can make another writer touch the Node at
	// an exact point of the loop - between two calls of this process, or
	// in the middle of one.
	onNthGet    map[int]func()
	onNthCordon map[int]func()

	// live is the Node every gate read serves and every accepted write
	// applies to. rv is the live resourceVersion; accepted writes bump it.
	live nodeidentity.Node
	rv   int

	// expectedUID, when not empty, is the recorded identity every call is
	// preconditioned on: a live Node with another UID fails every call.
	expectedUID string

	cordonCalls int
	cordonAnnos []map[string]string
	cordonRVs   []string
	condCalls   int
	condRVs     []string
	getCalls    int
	getRVs      []string
}

func (c *stubNodeClient) rvString() string {
	return fmt.Sprint(c.rv)
}

func (c *stubNodeClient) snapshot() *nodeidentity.Node {
	served := c.live
	served.Metadata.ResourceVersion = c.rvString()
	return &served
}

func (c *stubNodeClient) GetOwnNode(ctx context.Context) (*nodeidentity.Node, error) {
	c.getCalls++
	if hook, found := c.onNthGet[c.getCalls]; found {
		delete(c.onNthGet, c.getCalls)
		hook()
	}
	if c.record != nil {
		c.record(ctx)
	}
	var err error
	if c.getCalls <= len(c.getErrs) {
		err = c.getErrs[c.getCalls-1]
	} else {
		err = c.getAlways
	}
	if err == nil && c.expectedUID != "" && c.live.Metadata.UID != c.expectedUID {
		err = nodeidentity.ErrNodeNameMismatch
	}
	if err != nil {
		return nil, err
	}
	c.getRVs = append(c.getRVs, c.rvString())
	return c.snapshot(), nil
}

func (c *stubNodeClient) PatchUnschedulableWithAnnotationsAtVersion(ctx context.Context, unschedulable bool, rv string, annotations map[string]string) (*nodeidentity.Node, error) {
	c.cordonCalls++
	c.cordonAnnos = append(c.cordonAnnos, annotations)
	c.cordonRVs = append(c.cordonRVs, rv)
	if hook, found := c.onNthCordon[c.cordonCalls]; found {
		delete(c.onNthCordon, c.cordonCalls)
		hook()
	}
	if c.record != nil {
		c.record(ctx)
	}
	// A scripted entry, when non-nil, is the failure the write returns -
	// and in the store-despite-error mode, the lost response of a patch
	// the API stored. A nil entry means success; its write then falls to
	// the stub's own preconditions below, and those failures stay genuine
	// rejections that store nothing.
	var scriptedErr error
	if c.cordonCalls <= len(c.cordonErrs) {
		scriptedErr = c.cordonErrs[c.cordonCalls-1]
	} else {
		scriptedErr = c.cordonAlways
	}
	err := scriptedErr
	if err == nil && c.expectedUID != "" && c.live.Metadata.UID != c.expectedUID {
		err = nodeidentity.ErrNodeNameMismatch
	}
	if err == nil && rv != c.rvString() {
		// The snapshot precondition the API server enforces: a write
		// derived from an older revision conflicts and nothing changes.
		err = nodeidentity.ErrConflict
	}
	if err != nil {
		if scriptedErr != nil && c.storeCordonDespiteError {
			// The API stored this patch and the transport lost the
			// response: the stored Node and its bumped resourceVersion
			// outlive the error the caller saw.
			c.storeCordon(unschedulable, annotations)
		}
		return nil, err
	}
	c.storeCordon(unschedulable, annotations)
	return c.snapshot(), nil
}

// storeCordon applies an accepted cordon write to the live Node and bumps
// the resourceVersion.
func (c *stubNodeClient) storeCordon(unschedulable bool, annotations map[string]string) {
	c.live.Spec.Unschedulable = unschedulable
	if len(annotations) > 0 {
		if c.live.Metadata.Annotations == nil {
			c.live.Metadata.Annotations = map[string]string{}
		}
		for key, value := range annotations {
			c.live.Metadata.Annotations[key] = value
		}
	}
	c.rv++
}

func (c *stubNodeClient) PatchOwnNodeConditionAtVersion(ctx context.Context, rv string, cond nodeidentity.Condition) (*nodeidentity.Node, error) {
	c.condCalls++
	c.condRVs = append(c.condRVs, rv)
	if c.record != nil {
		c.record(ctx)
	}
	var err error
	if c.condCalls <= len(c.condErrs) {
		err = c.condErrs[c.condCalls-1]
	} else {
		err = c.condAlways
	}
	if err == nil && c.expectedUID != "" && c.live.Metadata.UID != c.expectedUID {
		err = nodeidentity.ErrNodeNameMismatch
	}
	if err == nil && rv != c.rvString() {
		err = nodeidentity.ErrConflict
	}
	if err != nil {
		return nil, err
	}
	replaced := false
	for i := range c.live.Status.Conditions {
		if c.live.Status.Conditions[i].Type == cond.Type {
			c.live.Status.Conditions[i] = cond
			replaced = true
		}
	}
	if !replaced {
		c.live.Status.Conditions = append(c.live.Status.Conditions, cond)
	}
	c.rv++
	return c.snapshot(), nil
}

// release simulates the release protocol - a peer at CR cleanup, or the
// local rejoin release - removing the keyed cordon this stub carries, as
// another writer between two calls of this process.
func (c *stubNodeClient) release() {
	c.live.Spec.Unschedulable = false
	delete(c.live.Metadata.Annotations, RejoinCordonAnnotation)
	c.rv++
}

// touch simulates an unrelated writer that changes the Node without
// touching the keyed cordon: the resourceVersion bumps, so writes derived
// from the older revision conflict.
func (c *stubNodeClient) touch() {
	c.rv++
}

// shrinkRetryDelay makes the retry tests fast; the semantics under test are
// the call counts, not the delays.
func shrinkRetryDelay(t *testing.T) {
	t.Helper()
	orig := cordonRetryDelay
	cordonRetryDelay = 0
	t.Cleanup(func() { cordonRetryDelay = orig })
}

// The normal first attempt: an unlocked, uncordoned Node with no key. The
// gate read observes it, the cordon write carries the gate read's
// resourceVersion, and the announcement carries the revision the cordon
// write returned - the stub serves "0" first and bumps once per accepted
// write, so the whole sequence is pinned.
func TestCordonAndAnnounceSucceedsWhenBothWritesLand(t *testing.T) {
	client := &stubNodeClient{}
	svc := NewService(client)

	if err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1"); err != nil {
		t.Fatalf("CordonAndAnnounce: %v", err)
	}
	if client.cordonCalls != 1 || client.condCalls != 1 {
		t.Errorf("cordon calls = %d, condition calls = %d; want 1 and 1", client.cordonCalls, client.condCalls)
	}
	if len(client.getRVs) != 1 || client.getRVs[0] != "0" {
		t.Errorf("gate reads = %v, want one read at the first revision", client.getRVs)
	}
	if len(client.cordonRVs) != 1 || client.cordonRVs[0] != "0" {
		t.Errorf("the cordon carried resourceVersion %v, want the gate read's 0", client.cordonRVs)
	}
	if len(client.condRVs) != 1 || client.condRVs[0] != "1" {
		t.Errorf("the announcement carried resourceVersion %v, want the cordon write's returned 1", client.condRVs)
	}
	if !client.live.Spec.Unschedulable {
		t.Error("the cordon did not land")
	}
}

// The cordon and its ownership key are ONE write: every cordon call carries
// the rejoin-cordon annotation, with the arming incident as its value. The
// key is present even when the incident ID is empty — presence carries
// ownership — and it survives the retry loop's re-applied cordons.
func TestCordonAndAnnounceRecordsTheOwnershipKey(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		condErrs: []error{fmt.Errorf("announce: %w", nodeidentity.ErrAPIServer)},
	}
	svc := NewService(client)

	if err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-9"); err != nil {
		t.Fatalf("CordonAndAnnounce: %v", err)
	}
	if len(client.cordonAnnos) != 2 {
		t.Fatalf("cordon calls = %d, want 2", len(client.cordonAnnos))
	}
	for i, annos := range client.cordonAnnos {
		if got := annos[RejoinCordonAnnotation]; got != "incident-9" {
			t.Errorf("cordon call %d: %s = %q, want incident-9", i, RejoinCordonAnnotation, got)
		}
	}

	// A weaker evidence tier arms without an incident ID: the key must still
	// be recorded, with an empty value.
	client = &stubNodeClient{}
	svc = NewService(client)
	if err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "unclean shutdown"}, ""); err != nil {
		t.Fatalf("CordonAndAnnounce without an incident ID: %v", err)
	}
	got, ok := client.cordonAnnos[0][RejoinCordonAnnotation]
	if !ok {
		t.Fatalf("cordon without an incident ID: %s not recorded; presence carries ownership", RejoinCordonAnnotation)
	}
	if got != "" {
		t.Errorf("%s = %q, want the empty value", RejoinCordonAnnotation, got)
	}
}

// A cordon whose announcement failed to publish is retried together with it:
// the cordon patch is idempotent, and the release protocol matches on the
// condition, so success is only reported once both have landed.
func TestCordonAndAnnounceRetriesUntilTheConditionLands(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		condErrs: []error{fmt.Errorf("announce: %w", nodeidentity.ErrAPIServer)},
	}
	svc := NewService(client)

	if err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1"); err != nil {
		t.Fatalf("CordonAndAnnounce: %v", err)
	}
	if client.cordonCalls != 2 || client.condCalls != 2 {
		t.Errorf("cordon calls = %d, condition calls = %d; want 2 and 2 (the cordon re-applied while the condition caught up)",
			client.cordonCalls, client.condCalls)
	}
}

// A replaced Node fails the UID precondition on every call, identically;
// retrying it only delays kubelet for a cordon that can never land. With a
// real client the failure surfaces at the gate read (see below); this
// scripted case still pins the write path's permanence.
func TestCordonAndAnnounceStopsOnReplacedNode(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		cordonAlways: fmt.Errorf("cordon: %w", nodeidentity.ErrNodeNameMismatch),
	}
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if err == nil {
		t.Fatal("want an error for a replaced Node")
	}
	if !errors.Is(err, nodeidentity.ErrNodeNameMismatch) {
		t.Errorf("error %v should wrap ErrNodeNameMismatch", err)
	}
	if client.cordonCalls != 1 {
		t.Errorf("a permanent failure was retried: %d cordon calls, want 1", client.cordonCalls)
	}
}

// The stub enforces the recorded identity on every call the way the real
// client does, and the per-attempt gate read reaches the API server first:
// a replaced Node surfaces there, before any write of this process runs.
func TestCordonAndAnnounceStopsOnReplacedNodeAtTheGate(t *testing.T) {
	client := &stubNodeClient{expectedUID: "recorded-uid"}
	client.live.Metadata.UID = "replacement-uid"
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if !errors.Is(err, nodeidentity.ErrNodeNameMismatch) {
		t.Fatalf("want ErrNodeNameMismatch, got %v", err)
	}
	if client.cordonCalls != 0 {
		t.Errorf("a replaced Node was written: %d cordon calls, want 0", client.cordonCalls)
	}
}

// A malformed recorded identity cannot be repaired by anything this unit
// does; only the agent's next start-up rewrites the descriptor.
func TestCordonAndAnnounceStopsOnInvalidIdentity(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		condAlways: fmt.Errorf("announce: %w", nodeidentity.ErrInvalidConfig),
	}
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if err == nil {
		t.Fatal("want an error for an invalid identity")
	}
	if !errors.Is(err, nodeidentity.ErrInvalidConfig) {
		t.Errorf("error %v should wrap ErrInvalidConfig", err)
	}
	if client.condCalls != 1 {
		t.Errorf("a permanent failure was retried: %d condition calls, want 1", client.condCalls)
	}
}

// Transient failures — the API still down while the cluster recovers — use
// the whole bounded budget and report the last error. Every attempt reads
// the Node and, when the cordon write fails, confirms from the live Node
// whether the key stands: a gate read and a confirm read precede and follow
// every failed cordon write.
func TestCordonAndAnnounceRetriesTransientFailures(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		cordonAlways: fmt.Errorf("cordon: %w", nodeidentity.ErrAPIServer),
	}
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if err == nil {
		t.Fatal("want an error when every attempt fails")
	}
	if !errors.Is(err, nodeidentity.ErrAPIServer) {
		t.Errorf("the last error %v should wrap ErrAPIServer", err)
	}
	if client.cordonCalls != CordonRetryAttempts || client.getCalls != 2*CordonRetryAttempts {
		t.Errorf("cordon calls = %d, gate and confirm reads = %d; want the full budget of %d writes and %d reads",
			client.cordonCalls, client.getCalls, CordonRetryAttempts, 2*CordonRetryAttempts)
	}
}

// TestCordonAndAnnounceBoundsEachCall pins the per-call deadline. Without it a
// single hung request spends the whole CordonTotalBudget, so the attempt that
// would publish the announcement never happens and the cordon lands with no
// explanation — the release protocol then has nothing to match. The gate
// read is an API call like the two writes, so it is bounded too.
func TestCordonAndAnnounceBoundsEachCall(t *testing.T) {
	start := time.Now()
	var deadlines []time.Time
	client := &stubNodeClient{
		record: func(ctx context.Context) {
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Error("an API call received a context without a deadline")
				return
			}
			deadlines = append(deadlines, deadline)
		},
	}
	svc := NewService(client)

	// A caller budget far longer than one call, so the bound under test can
	// only come from the per-call timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 10*APITimeout)
	defer cancel()
	if err := svc.CordonAndAnnounce(ctx, ArmingDecision{Armed: true, Reason: "test"}, "incident-1"); err != nil {
		t.Fatalf("CordonAndAnnounce: %v", err)
	}
	if len(deadlines) != 3 {
		t.Fatalf("recorded %d call deadlines, want 3 (gate read, cordon and announce)", len(deadlines))
	}

	// Generous slack: the assertion is "bounded by APITimeout", not "exactly
	// APITimeout", so a slow CI machine does not produce a false failure.
	limit := start.Add(APITimeout + 5*time.Second)
	for i, deadline := range deadlines {
		if deadline.After(limit) {
			t.Errorf("call %d deadline %v is later than %v; a hung call would spend the whole budget",
				i, deadline, limit)
		}
	}
}

// TestCordonAndAnnounceDoesNotClaimAForeignCordon pins the ownership
// boundary: a node already cordoned without SBR's key belongs to whoever
// cordoned it (an administrator drained it before the reboot). The unit must
// not stamp its key on their cordon — the release protocol would then
// uncordon it — and must not announce either: both writes are skipped and
// the caller is told, once, without retrying.
func TestCordonAndAnnounceDoesNotClaimAForeignCordon(t *testing.T) {
	client := &stubNodeClient{}
	client.live.Spec.Unschedulable = true
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if !errors.Is(err, ErrForeignCordon) {
		t.Fatalf("want ErrForeignCordon, got %v", err)
	}
	if client.cordonCalls != 0 || client.condCalls != 0 {
		t.Fatalf("foreign cordon was touched: %d cordon calls, %d condition calls", client.cordonCalls, client.condCalls)
	}
}

// The foreign-cordon check runs on every attempt, not only the first: the
// administrator's cordon may arrive while the unit is already retrying. The
// branch that fires is also the companion negative evidence for a genuinely
// rejected write: the first cordon below was refused and stored nothing, so
// ErrForeignCordon - a branch only a not-landed cordon permits - proves the
// failed write recorded no landed cordon. Had it recorded one, the loop
// would stop with ErrCordonReleased instead of refusing the foreign cordon.
func TestCordonAndAnnounceSeesAForeignCordonOnALaterAttempt(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		cordonErrs: []error{fmt.Errorf("cordon: %w", nodeidentity.ErrAPIServer)},
	}
	// Call 1 is the first attempt's gate read, call 2 the confirm read the
	// failed write triggers, call 3 the second attempt's gate read: the
	// foreign cordon is up when that gate observes the Node.
	client.onNthGet = map[int]func(){3: func() {
		client.live.Spec.Unschedulable = true
	}}
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if !errors.Is(err, ErrForeignCordon) {
		t.Fatalf("want ErrForeignCordon on the second attempt, got %v", err)
	}
	if client.cordonCalls != 1 || client.condCalls != 0 {
		t.Fatalf("writes after the foreign cordon appeared: %d cordon calls, %d condition calls",
			client.cordonCalls, client.condCalls)
	}
	if _, keyed := client.live.Metadata.Annotations[RejoinCordonAnnotation]; keyed {
		t.Error("the unit stamped its key on the foreign cordon")
	}
}

// A cordon that already carries SBR's ownership key is our own retry state:
// the cordon is re-applied idempotently and the announcement proceeds.
func TestCordonAndAnnounceRetriesOwnCordon(t *testing.T) {
	client := &stubNodeClient{}
	client.live.Spec.Unschedulable = true
	client.live.Metadata.Annotations = map[string]string{RejoinCordonAnnotation: "incident-1"}
	svc := NewService(client)

	if err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1"); err != nil {
		t.Fatalf("CordonAndAnnounce over our own cordon: %v", err)
	}
	if client.cordonCalls != 1 || client.condCalls != 1 {
		t.Fatalf("cordon calls = %d, condition calls = %d; want 1 and 1", client.cordonCalls, client.condCalls)
	}
}

// A failed gate read fails the attempt: no write may run on state this
// process did not read. The next attempt reads again and proceeds.
func TestCordonAndAnnounceRetriesWhenTheGateReadFails(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		getErrs: []error{fmt.Errorf("api unreachable")},
	}
	svc := NewService(client)

	if err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1"); err != nil {
		t.Fatalf("CordonAndAnnounce: %v", err)
	}
	if client.getCalls != 2 {
		t.Errorf("gate reads = %d, want 2", client.getCalls)
	}
	if client.cordonCalls != 1 || client.condCalls != 1 {
		t.Fatalf("a write ran without its gate read: %d cordon calls, %d condition calls",
			client.cordonCalls, client.condCalls)
	}
}

// The core release race: the cordon landed, the announcement failed, and the
// release protocol - a peer at CR cleanup, or the local rejoin release -
// removed the keyed cordon before the next gate read. The loop must stop
// there: a further cordon or condition write would re-impose what the
// release decided against, with no CR left to release it.
func TestCordonAndAnnounceStopsWhenTheReleaseRemovesTheKeyedCordon(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		condErrs: []error{fmt.Errorf("announce: %w", nodeidentity.ErrAPIServer)},
	}
	client.onNthGet = map[int]func(){2: client.release}
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if !errors.Is(err, ErrCordonReleased) {
		t.Fatalf("want ErrCordonReleased, got %v", err)
	}
	if client.cordonCalls != 1 || client.condCalls != 1 {
		t.Fatalf("the stopped loop wrote more: %d cordon calls, %d condition calls",
			client.cordonCalls, client.condCalls)
	}
	if client.live.Spec.Unschedulable {
		t.Error("the keyed cordon was restored after the release removed it")
	}
	if _, keyed := client.live.Metadata.Annotations[RejoinCordonAnnotation]; keyed {
		t.Error("the release's removal of the key was undone")
	}
}

// The release can also land between a gate read and the cordon write it
// gated: the write carries the gate read's resourceVersion, so it conflicts
// instead of restoring the cordon. The next gate read observes the release's
// result and stops the loop.
func TestCordonAndAnnounceConflictsAWriteTheReleaseSupercedes(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		condErrs: []error{fmt.Errorf("announce: %w", nodeidentity.ErrAPIServer)},
	}
	client.onNthCordon = map[int]func(){2: client.release}
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if !errors.Is(err, ErrCordonReleased) {
		t.Fatalf("want ErrCordonReleased, got %v", err)
	}
	// The conflicted write counts; the loop stops on the next gate read
	// before any further write.
	if client.cordonCalls != 2 || client.condCalls != 1 {
		t.Fatalf("writes after the conflict and the stop: %d cordon calls, %d condition calls",
			client.cordonCalls, client.condCalls)
	}
	if client.live.Spec.Unschedulable {
		t.Error("the release's uncordon was undone by a retry")
	}
	if _, keyed := client.live.Metadata.Annotations[RejoinCordonAnnotation]; keyed {
		t.Error("the release's removal of the key was undone by a retry")
	}
}

// A conflict alone is not a release: an unrelated writer that bumps the
// resourceVersion without touching the keyed cordon conflicts the cordon
// write once, and the next attempt re-reads and succeeds. The retry behavior
// the budget exists for is preserved - and the genuinely rejected write
// stores nothing, so the confirm read after it observes no key and records
// no landed cordon.
func TestCordonAndAnnounceRetriesAfterAnUnrelatedConflict(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{}
	client.onNthCordon = map[int]func(){1: client.touch}
	svc := NewService(client)

	if err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1"); err != nil {
		t.Fatalf("CordonAndAnnounce: %v", err)
	}
	if client.cordonCalls != 2 || client.condCalls != 1 {
		t.Fatalf("the conflict was retried once: %d cordon calls, %d condition calls",
			client.cordonCalls, client.condCalls)
	}
	// Gate reads and confirm reads share the read counter: gate, confirm,
	// gate. Every cordon write carried the resourceVersion of the gate
	// read of its own attempt, and the retry landed on the re-read
	// revision.
	if len(client.cordonRVs) != 2 || client.cordonRVs[0] == client.cordonRVs[1] ||
		client.cordonRVs[1] != client.getRVs[len(client.getRVs)-1] {
		t.Errorf("cordon revisions = %v, reads = %v; the retry must re-read and carry the new revision",
			client.cordonRVs, client.getRVs)
	}
	if !client.live.Spec.Unschedulable {
		t.Error("the retried cordon never landed")
	}
}

// The reviewer's lost-response sequence: the API stores the cordon and its
// key, the client loses the response, and the release protocol - a peer at
// CR cleanup - then removes the keyed hold while the unit is still retrying.
// The confirm read after the failed write observes the stored key, so the
// next gate read sees landed-plus-absent and stops the loop: the cordon,
// the key, and the condition are never re-imposed.
func TestCordonAndAnnounceStopsAfterALostCordonResponseAndARelease(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		// The write is stored and its response is lost, as the production
		// client can experience after the API applied the patch.
		cordonErrs:              []error{fmt.Errorf("cordon: %w", nodeidentity.ErrAPIServer)},
		storeCordonDespiteError: true,
	}
	// Call 1 is the first attempt's gate read, call 2 the confirm read the
	// lost response triggers - it observes the stored key - and call 3 the
	// second attempt's gate read, which the release has preceded.
	client.onNthGet = map[int]func(){3: client.release}
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if !errors.Is(err, ErrCordonReleased) {
		t.Fatalf("want ErrCordonReleased, got %v", err)
	}
	// One cordon write - stored despite its lost response - no condition
	// write before the stop, and no write after it.
	if client.cordonCalls != 1 || client.condCalls != 0 {
		t.Fatalf("writes after the stop: %d cordon calls, %d condition calls",
			client.cordonCalls, client.condCalls)
	}
	if client.getCalls != 3 {
		t.Errorf("reads = %d, want 3 (gate, confirm, gate)", client.getCalls)
	}
	if client.live.Spec.Unschedulable {
		t.Error("the released cordon was restored after its lost response")
	}
	if _, keyed := client.live.Metadata.Annotations[RejoinCordonAnnotation]; keyed {
		t.Error("the release's removal of the key was undone")
	}
}

// The companion negative case the reviewer warned about: a first write the
// API genuinely rejected stores nothing, so the confirm read finds no key
// and records no landed cordon. The second gate read sees a clean,
// uncordoned, unkeyed Node - the exact shape that stopped the lost-response
// case above - and the loop keeps its legitimate first-attempt behavior:
// it cordons and announces instead of stopping.
func TestCordonAndAnnounceKeepsFirstAttemptBehaviorAfterARejectedWrite(t *testing.T) {
	shrinkRetryDelay(t)
	client := &stubNodeClient{
		cordonErrs: []error{fmt.Errorf("cordon: %w", nodeidentity.ErrAPIServer)},
	}
	svc := NewService(client)

	err := svc.CordonAndAnnounce(context.Background(), ArmingDecision{Armed: true, Reason: "test"}, "incident-1")
	if err != nil {
		t.Fatalf("CordonAndAnnounce: %v", err)
	}
	// ErrCordonReleased here would mean the rejected write had recorded a
	// landed cordon; a nil result proves the loop retried as a first
	// attempt.
	if client.cordonCalls != 2 || client.condCalls != 1 {
		t.Fatalf("cordon calls = %d, condition calls = %d; want 2 and 1 (the first write refused, the retried one landed)",
			client.cordonCalls, client.condCalls)
	}
	if !client.live.Spec.Unschedulable {
		t.Error("the retried cordon never landed")
	}
	if got := client.live.Metadata.Annotations[RejoinCordonAnnotation]; got != "incident-1" {
		t.Errorf("%s = %q, want incident-1", RejoinCordonAnnotation, got)
	}
}
