package utils

import (
	"os"
	"testing"

	"github.com/medik8s/common/pkg/boundary"
)

func TestDeploymentTrust(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "tenant")
	for _, value := range []string{"", "   ", "INVALID", "has/slash"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(boundary.DefaultOperatorNamespaceEnv, value)
			if _, err := NewBoundaryTrustFromEnv(); err == nil {
				t.Fatal("invalid deployment identity permitted trust")
			}
		})
	}
	t.Setenv(boundary.DefaultOperatorNamespaceEnv, "temporary")
	if err := os.Unsetenv(boundary.DefaultOperatorNamespaceEnv); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBoundaryTrustFromEnv(); err == nil {
		t.Fatal("missing deployment identity permitted trust")
	}
	t.Setenv(boundary.DefaultOperatorNamespaceEnv, "sbr-operator-system")
	trust, err := NewBoundaryTrustFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	for namespace, want := range map[string]bool{
		"sbr-operator-system":                 true,
		"openshift-workload-availability":     true,
		"openshift-workload-availability-eu":  true,
		"openshift-workload-availabilityevil": false,
		"tenant":                              false,
	} {
		if got := trust.IsTrusted(namespace); got != want {
			t.Errorf("IsTrusted(%q) = %v, want %v", namespace, got, want)
		}
	}
}
