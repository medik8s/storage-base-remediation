package main

import (
	"context"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	api "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

func TestSharedRejoinBoundary(t *testing.T) {
	for _, namespace := range []string{"default", "openshift-workload-availability-eu", "tenant"} {
		for _, uidClaim := range []bool{false, true} {
			request := &api.StorageBasedRemediation{ObjectMeta: metav1.ObjectMeta{Name: "worker-1", Namespace: namespace}}
			if uidClaim {
				request.Name = "other-name"
				request.Status.NodeUID = "uid-1"
			}
			s, _ := newReleaseTestAgent(t, 2*time.Minute, request)
			claimed, err := s.remediationClaimsThisNode(context.Background(), "uid-1")
			if err != nil || claimed != (namespace != "tenant") {
				t.Fatalf("namespace=%s UID claim=%v: %v, %v", namespace, uidClaim, claimed, err)
			}
		}
	}
	s, _ := newReleaseTestAgent(t, 2*time.Minute)
	s.trust = nil
	if claimed, err := s.remediationClaimsThisNode(context.Background(), "uid-1"); claimed || err == nil {
		t.Fatal("missing trust became an empty claim set")
	}
	s.trust, s.k8sClient = testAgentTrust(), failingClient{}
	if claimed, err := s.remediationClaimsThisNode(context.Background(), "uid-1"); claimed || err == nil {
		t.Fatal("list failure became an empty claim set")
	}
}
