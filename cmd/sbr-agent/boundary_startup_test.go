package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestAgentBoundaryBeforeInit(t *testing.T) {
	if os.Getenv("SBR_TEST_BOUNDARY_STARTUP") == "1" {
		*initMode = true
		*sbrDevice = "/must-not-open"
		main()
		return
	}
	for _, value := range []string{"", "   ", "INVALID"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAgentBoundaryBeforeInit$")
		cmd.Env = []string{"SBR_TEST_BOUNDARY_STARTUP=1", "POD_NAMESPACE=tenant", "DEPLOYMENT_NAMESPACE=" + value}
		output, err := cmd.CombinedOutput()
		if err == nil || strings.Contains(string(output), "cannot stat") || !strings.Contains(string(output), "namespace boundary") {
			t.Fatalf("identity %q did not stop before device access: %v, %s", value, err, output)
		}
	}
}
