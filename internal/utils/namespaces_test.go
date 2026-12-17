package utils

import (
	"os"
	"testing"
)

func TestBoundaryTrustFromEnv(t *testing.T) {
	for _, value := range []string{"", " \t\n", "INVALID_NAMESPACE", "sbr-operator-system"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("DEPLOYMENT_NAMESPACE", value)
			t.Setenv("POD_NAMESPACE", "sbr-tenant")
			trust, err := NewBoundaryTrustFromEnv()
			if value != "sbr-operator-system" {
				if err == nil || trust != nil {
					t.Fatal("invalid deployment identity must fail closed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for namespace, want := range map[string]bool{
				"sbr-operator-system":                 true,
				"openshift-workload-availability":     true,
				"openshift-workload-availability-eu":  true,
				"openshift-workload-availabilityevil": false,
				"sbr-tenant":                          false,
			} {
				if got := trust.IsTrusted(namespace); got != want {
					t.Errorf("IsTrusted(%q) = %v, want %v", namespace, got, want)
				}
			}
		})
	}
	t.Run("unset deployment identity", func(t *testing.T) {
		t.Setenv("DEPLOYMENT_NAMESPACE", "")
		t.Setenv("POD_NAMESPACE", "sbr-tenant")
		if err := os.Unsetenv("DEPLOYMENT_NAMESPACE"); err != nil {
			t.Fatal(err)
		}
		if _, err := GetDeploymentNamespace(); err == nil {
			t.Fatal("POD_NAMESPACE must not supply deployment identity")
		}
		if trust, err := NewBoundaryTrustFromEnv(); err == nil || trust != nil {
			t.Fatal("missing deployment identity must fail closed")
		}
	})
}
