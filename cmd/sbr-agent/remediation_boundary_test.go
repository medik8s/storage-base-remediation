package main

import (
	"context"
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
	"github.com/medik8s/storage-based-remediation/v5/internal/mocks"
)

func TestSharedBoundaryDecisions(t *testing.T) {
	for _, tc := range []struct {
		pod, request string
		present      bool
	}{
		{"openshift-workload-availability-eu", "sbr-operator-system", true},
		{"sbr-operator-system", "openshift-workload-availability-eu", true},
		{"sbr-operator-system", "tenant", false},
	} {
		t.Run(tc.pod+"/"+tc.request, func(t *testing.T) {
			s := heartbeatStallAgent(t, false)
			s.trust = testAgentTrustFor("sbr-operator-system")
			s.controllerNamespace = tc.pod
			s.sbrFailureCount = MaxConsecutiveFailures
			s.sbrHealthy = false
			request := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: s.nodeName, Namespace: tc.request}}
			if err := s.k8sClient.Create(s.ctx, request); err != nil {
				t.Fatal(err)
			}
			if found, err := s.remediationExistsForThisNode(); err != nil || found != tc.present {
				t.Fatalf("lookup = %v, %v", found, err)
			}
			if fence, reason := s.shouldTriggerSelfFence(); fence != tc.present {
				t.Fatalf("self fence = %v: %s", fence, reason)
			}
			wd := mocks.NewMockWatchdog("/dev/test-watchdog")
			s.watchdog = wd
			for _, spent := range []bool{false, true} {
				before := wd.GetPetCount()
				s.handleWatchdogTickSBRUnhealthy(spent)
				if got := wd.GetPetCount() > before; got == tc.present {
					t.Fatalf("watchdog feeding = %v with spent=%v", got, spent)
				}
			}
			s.heartbeatDevice = mocks.NewMockBlockDevice("/tmp/boundary-heartbeat", 1024*1024)
			s.nodeID = 1
			s.heartbeatInterval = 10 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			s.ctx = ctx
			done := make(chan struct{})
			go func() { defer close(done); s.heartbeatLoop() }()
			time.Sleep(100 * time.Millisecond)
			healthy := s.isSBRHealthy()
			cancel()
			<-done
			if healthy == tc.present {
				t.Fatalf("heartbeat recovery healthy=%v with request present=%v", healthy, tc.present)
			}
		})
	}
}

func TestSharedBoundaryPagedSearch(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := api.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, failLate := range []bool{false, true} {
		t.Run(map[bool]string{false: "trusted late page", true: "failed late page"}[failLate], func(t *testing.T) {
			calls := 0
			var deadline time.Time
			injected := errors.New("late page failed")
			c := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
				List: func(ctx context.Context, _ client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					options := (&client.ListOptions{}).ApplyOptions(opts)
					if options.Namespace != "" {
						t.Fatal("search restricted the namespace")
					}
					d, ok := ctx.Deadline()
					if !ok || time.Until(d) > RemediationCheckTimeout {
						t.Fatal("search did not bound its deadline")
					}
					if calls > 0 && d != deadline {
						t.Fatal("search reset its deadline")
					}
					deadline = d
					page := list.(*api.StorageBasedRemediationList)
					calls++
					if calls == 1 {
						page.Items = []api.StorageBasedRemediation{{ObjectMeta: metav1.ObjectMeta{Name: "worker", Namespace: "tenant"}}}
						page.Continue = "next"
						return nil
					}
					if options.Continue != "next" {
						t.Fatal("search lost its continuation token")
					}
					if failLate {
						return injected
					}
					page.Items = []api.StorageBasedRemediation{{ObjectMeta: metav1.ObjectMeta{Name: "worker", Namespace: "openshift-workload-availability-eu"}}}
					return nil
				},
			}).Build()
			s := &SBRAgent{ctx: context.Background(), trust: testAgentTrust(), nodeName: "worker", k8sClient: c}
			found, err := s.remediationExistsForThisNode()
			if failLate && (found || !errors.Is(err, injected)) {
				t.Fatalf("incomplete search returned %v, %v", found, err)
			}
			if !failLate && (!found || err != nil) {
				t.Fatalf("complete search returned %v, %v", found, err)
			}
		})
	}
}

func TestSharedBoundarySearchTimeoutAndMissingTrust(t *testing.T) {
	s := &SBRAgent{ctx: context.Background()}
	if found, err := s.remediationExistsForThisNode(); found || err == nil {
		t.Fatal("missing trust became request absence")
	}
	c := fake.NewClientBuilder().WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, _ client.WithWatch, _ client.ObjectList, _ ...client.ListOption) error {
			<-ctx.Done()
			return ctx.Err()
		},
	}).Build()
	s.trust, s.k8sClient = testAgentTrust(), c
	started := time.Now()
	if found, err := s.remediationExistsForThisNode(); found || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout returned %v, %v", found, err)
	}
	if time.Since(started) > RemediationCheckTimeout+time.Second {
		t.Fatal("search exceeded its deadline")
	}
}

func TestSharedBoundaryAPIErrorsKeepCallerDecisions(t *testing.T) {
	s := heartbeatStallAgent(t, false)
	s.sbrFailureCount = MaxConsecutiveFailures
	s.k8sClient = failingClient{}
	if fence, _ := s.shouldTriggerSelfFence(); !fence {
		t.Fatal("API failure cancelled self fencing")
	}
	for _, spent := range []bool{false, true} {
		wd := mocks.NewMockWatchdog("/dev/test-watchdog")
		s.watchdog = wd
		s.handleWatchdogTickSBRUnhealthy(spent)
		if got := wd.GetPetCount() > 0; got != spent {
			t.Fatalf("API error feeding=%v, spent=%v", got, spent)
		}
	}
	s.heartbeatDevice = mocks.NewMockBlockDevice("/tmp/boundary-api-error-heartbeat", 1024*1024)
	s.nodeID = 1
	s.heartbeatInterval = 10 * time.Millisecond
	s.sbrHealthy = false
	heartbeatCtx, cancel := context.WithCancel(context.Background())
	s.ctx = heartbeatCtx
	done := make(chan struct{})
	go func() { defer close(done); s.heartbeatLoop() }()
	time.Sleep(100 * time.Millisecond)
	healthy := s.isSBRHealthy()
	cancel()
	<-done
	if !healthy {
		t.Fatal("heartbeat recovery changed its API-error behavior")
	}
}
