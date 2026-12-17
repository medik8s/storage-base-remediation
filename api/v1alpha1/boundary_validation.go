package v1alpha1

import (
	"fmt"

	"github.com/medik8s/common/pkg/boundary"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

func validateBoundary(trust *boundary.Trust, obj, old client.Object) error {
	if trust == nil {
		return fmt.Errorf("admission validation requires boundary trust")
	}
	return trust.ValidateAdmission(obj, old)
}
