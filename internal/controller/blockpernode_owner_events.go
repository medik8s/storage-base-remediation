/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"

	medik8sv1alpha1 "github.com/medik8s/storage-based-remediation/v5/api/v1alpha1"
)

// Best-effort reporting of the current-episode assumption. After a confirmed
// assumed write replaced an unreadable ownership record, the reconciler
// attempts one Event through its existing asynchronous recorder. The
// successful replacement makes the record readable, so an unchanged
// subsequent reconciliation finds a readable record and generates no new
// assumption Event. Delivery is optional: a failed Event write never changes
// an episode result, and the Event never claims verified ownership or
// established fencing.

// ReasonRemediationOwnerAssumed reports that an episode write proceeded
// under the current-episode assumption. The name is provisional until
// RHWA-2081 defines the final reporting names.
const ReasonRemediationOwnerAssumed = "RemediationOwnerAssumed"

// reportAssumedOwnership attempts one Event on the request's reference when
// the episode write confirmed that it replaced an unreadable ownership
// record. The report goes through the reconciler's Event recorder, not the
// cleanup reporter: a deleting request must be able to report its own
// assumption. A nil recorder or a failed delivery changes nothing.
func (r *SBRRemediationReconciler) reportAssumedOwnership(
	remediation *medik8sv1alpha1.StorageBasedRemediation, nodeName, operation string, assumed bool,
) {
	if !assumed || r.Recorder == nil {
		return
	}
	message := fmt.Sprintf(
		"SBR treated the unreadable ownership record on Node %s as a leftover of a previous episode "+
			"and replaced it with this request's record during %s. The ownership was assumed, not verified. "+
			"This does not prove fencing.", nodeName, operation)
	r.Recorder.Event(remediation, corev1.EventTypeNormal, ReasonRemediationOwnerAssumed, message)
}
