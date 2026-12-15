package main

import "github.com/medik8s/common/pkg/boundary"

func testAgentTrust() *boundary.Trust {
	return testAgentTrustFor("default")
}

func testAgentTrustFor(namespace string) *boundary.Trust {
	trust, _ := boundary.NewTrust(namespace)
	return trust
}
