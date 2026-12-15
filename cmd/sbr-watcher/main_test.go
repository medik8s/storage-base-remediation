package main

import (
	"os"
	"strings"
	"testing"
)

func TestWatcherRequiresDeploymentTrustBeforeRuntime(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "tenant")
	t.Setenv("SBR_WATCHER_TARGETS", "not valid JSON")
	t.Setenv("DEPLOYMENT_NAMESPACE", "temporary")
	if err := os.Unsetenv("DEPLOYMENT_NAMESPACE"); err != nil {
		t.Fatal(err)
	}
	if err := run(); err == nil || !strings.Contains(err.Error(), "deployment trust") {
		t.Fatalf("missing identity did not stop before runtime work: %v", err)
	}
	for _, value := range []string{"", "   ", "INVALID"} {
		t.Setenv("DEPLOYMENT_NAMESPACE", value)
		err := run()
		if err == nil || !strings.Contains(err.Error(), "deployment trust") {
			t.Fatalf("watcher did not stop before runtime work for %q: %v", value, err)
		}
	}
}
