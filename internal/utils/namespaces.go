package utils

import "github.com/medik8s/common/pkg/boundary"

func GetDeploymentNamespace() (string, error) {
	return boundary.ResolveOperatorNamespace(boundary.DefaultOperatorNamespaceEnv)
}

func NewBoundaryTrustFromEnv() (*boundary.Trust, error) {
	ns, err := GetDeploymentNamespace()
	if err != nil {
		return nil, err
	}
	return boundary.NewTrust(ns)
}
