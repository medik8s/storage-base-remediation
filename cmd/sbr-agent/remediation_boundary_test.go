package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/medik8s/common/pkg/boundary"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
)

func boundaryDecisionAgent(t *testing.T, podNamespace, requestNamespace string) *SBRAgent {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	var objects []client.Object
	if requestNamespace != "" {
		objects = append(objects, &v1alpha1.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{
			Name: "worker-boundary", Namespace: requestNamespace,
		}})
	}
	trust, err := boundary.NewTrust("sbr-operator-system")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	return &SBRAgent{
		ctx: ctx, cancel: cancel, trust: trust, nodeName: "worker-boundary", nodeID: 1,
		controllerNamespace: podNamespace,
		k8sClient:           fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build(),
		watchdog:            mocks.NewMockWatchdog("/dev/watchdog"), recorder: record.NewFakeRecorder(100),
		recorderObject: &corev1.Node{}, heartbeatInterval: time.Millisecond,
		heartbeatDevice: mocks.NewMockBlockDevice("/heartbeat", 1024*1024),
	}
}

func TestTrustedRemediationDecisionMatrix(t *testing.T) {
	for _, tc := range []struct {
		pod, request string
		present      bool
	}{
		{"openshift-workload-availability-eu", "sbr-operator-system", true},
		{"sbr-operator-system", "openshift-workload-availability-eu", true},
		{"sbr-operator-system", "sbr-tenant", false},
		{"sbr-operator-system", "", false},
	} {
		t.Run(tc.pod+"/"+tc.request, func(t *testing.T) {
			agent := boundaryDecisionAgent(t, tc.pod, tc.request)
			present, err := agent.remediationExistsForThisNode()
			if err != nil || present != tc.present {
				t.Fatalf("request present=%v, err=%v, want %v", present, err, tc.present)
			}
			agent.heartbeatFailureCount = MaxConsecutiveFailures
			if fence, _ := agent.shouldTriggerSelfFence(); fence != tc.present {
				t.Fatalf("self-fence=%v, want %v", fence, tc.present)
			}
			agent.handleWatchdogTickSBRUnhealthy()
			if fed := agent.watchdog.(*mocks.MockWatchdog).GetPetCount() > 0; fed == tc.present {
				t.Fatalf("watchdog fed=%v, request present=%v", fed, tc.present)
			}
			agent.heartbeatFailureCount = 0
			runBoundaryHeartbeatRecovery(agent)
			if agent.isSBRHealthy() == tc.present {
				t.Fatalf("healthy=%v, request present=%v", agent.isSBRHealthy(), tc.present)
			}
		})
	}
}

func runBoundaryHeartbeatRecovery(agent *SBRAgent) {
	ctx, cancel := context.WithCancel(agent.ctx)
	defer cancel()
	agent.ctx = ctx
	agent.heartbeatDevice = &boundaryRecoveryDevice{BlockDeviceInterface: agent.heartbeatDevice, cancel: cancel}
	agent.heartbeatLoop()
}

type boundaryRecoveryDevice struct {
	mocks.BlockDeviceInterface
	cancel context.CancelFunc
	writes int
}

func (d *boundaryRecoveryDevice) WriteAt(data []byte, offset int64) (int, error) {
	d.writes++
	if d.writes > 1 {
		d.cancel()
		return 0, context.Canceled
	}
	return d.BlockDeviceInterface.WriteAt(data, offset)
}

func TestRemediationSearchPagesAndErrors(t *testing.T) {
	for _, failLater := range []bool{false, true} {
		t.Run(map[bool]string{false: "trusted request on later page", true: "later page failed"}[failLater], func(t *testing.T) {
			agent := boundaryDecisionAgent(t, "sbr-operator-system", "")
			pageError := errors.New("page failed")
			var firstDeadline time.Time
			calls := 0
			agent.k8sClient = interceptor.NewClient(agent.k8sClient.(client.WithWatch), interceptor.Funcs{
				List: func(ctx context.Context, _ client.WithWatch, obj client.ObjectList, opts ...client.ListOption) error {
					calls++
					deadline, ok := ctx.Deadline()
					if !ok {
						t.Fatal("missing search deadline")
					}
					if calls == 1 {
						firstDeadline = deadline
					} else if !deadline.Equal(firstDeadline) {
						t.Fatal("page changed the search deadline")
					}
					options := (&client.ListOptions{}).ApplyOptions(opts)
					if options.Namespace != "" || options.Limit == 0 {
						t.Fatalf("search must page across all namespaces: %+v", options)
					}
					list := obj.(*v1alpha1.StorageBasedRemediationList)
					if calls == 1 {
						list.Items = []v1alpha1.StorageBasedRemediation{{ObjectMeta: metav1.ObjectMeta{
							Name: agent.nodeName, Namespace: "sbr-tenant",
						}}}
						list.Continue = "next"
						return nil
					}
					if options.Continue != "next" {
						t.Fatalf("missing continuation token: %q", options.Continue)
					}
					if failLater {
						return pageError
					}
					list.Items = []v1alpha1.StorageBasedRemediation{{ObjectMeta: metav1.ObjectMeta{
						Name: agent.nodeName, Namespace: "openshift-workload-availability-eu",
					}}}
					return nil
				},
			})
			present, err := agent.remediationExistsForThisNode()
			if calls != 2 || present == failLater || (failLater && !errors.Is(err, pageError)) || (!failLater && err != nil) {
				t.Fatalf("calls=%d, present=%v, err=%v", calls, present, err)
			}
		})
	}
	t.Run("one timeout bounds every page", func(t *testing.T) {
		agent := boundaryDecisionAgent(t, "sbr-operator-system", "")
		calls := 0
		var deadline time.Time
		agent.k8sClient = interceptor.NewClient(agent.k8sClient.(client.WithWatch), interceptor.Funcs{
			List: func(ctx context.Context, _ client.WithWatch, obj client.ObjectList, _ ...client.ListOption) error {
				calls++
				d, _ := ctx.Deadline()
				if calls == 1 {
					deadline = d
					obj.(*v1alpha1.StorageBasedRemediationList).Continue = "next"
					return nil
				}
				if !d.Equal(deadline) {
					t.Fatal("later page received a new deadline")
				}
				<-ctx.Done()
				return ctx.Err()
			},
		})
		start := time.Now()
		present, err := agent.remediationExistsForThisNode()
		if present || !errors.Is(err, context.DeadlineExceeded) || calls != 2 {
			t.Fatalf("calls=%d, present=%v, err=%v", calls, present, err)
		}
		if elapsed := time.Since(start); elapsed < RemediationCheckTimeout || elapsed > RemediationCheckTimeout+time.Second {
			t.Fatalf("search exceeded its complete-operation timeout: %s", elapsed)
		}
	})
}

func TestRemediationSearchFailureDecisions(t *testing.T) {
	agent := boundaryDecisionAgent(t, "sbr-operator-system", "")
	apiError := errors.New("API unavailable")
	agent.k8sClient = interceptor.NewClient(agent.k8sClient.(client.WithWatch), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return apiError
		},
	})
	agent.heartbeatFailureCount = MaxConsecutiveFailures
	if fence, _ := agent.shouldTriggerSelfFence(); !fence {
		t.Fatal("API failure must retain the existing self-fence decision")
	}
	agent.handleWatchdogTickSBRUnhealthy()
	if agent.watchdog.(*mocks.MockWatchdog).GetPetCount() != 0 {
		t.Fatal("API failure must not feed the unhealthy watchdog")
	}
	agent.heartbeatFailureCount = 0
	runBoundaryHeartbeatRecovery(agent)
	if !agent.isSBRHealthy() {
		t.Fatal("API failure must preserve the existing heartbeat recovery decision")
	}
	agent.trust = nil
	if present, err := agent.remediationExistsForThisNode(); present || err == nil {
		t.Fatal("missing trust must fail closed")
	}
}
