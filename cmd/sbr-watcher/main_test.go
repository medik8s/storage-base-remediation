package main

import (
	"strings"
	"testing"
)

func TestWatcherRequiresDeploymentTrustBeforeRuntime(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "tenant")
	t.Setenv("SBR_WATCHER_TARGETS", "not valid JSON")
	for _, value := range []string{"", "   ", "INVALID"} {
		t.Setenv("DEPLOYMENT_NAMESPACE", value)
		err := run()
		if err == nil || !strings.Contains(err.Error(), "deployment trust") {
			t.Fatalf("watcher did not stop before runtime work for %q: %v", value, err)
		}
	}
}
