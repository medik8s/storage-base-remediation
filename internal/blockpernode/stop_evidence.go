package blockpernode

import "k8s.io/apimachinery/pkg/types"

// StopEvidencePrefix starts the Node annotation in which a stopping local agent
// reports its stop. The Pod UID completes the key, so one Pod never overwrites
// the report of another.
const StopEvidencePrefix = "agent-stop.sbr.medik8s.io/"

// Values of StopEvidence.Watchdog. An empty value means the device may still be armed.
const (
	WatchdogDisarmedMarker = "Disarmed"
	WatchdogNotArmedMarker = "NotArmed"
	RebootCommittedMarker  = "RebootCommitted"
)

// StopEvidence is the JSON value of the annotation.
type StopEvidence struct {
	Watchdog           string `json:"watchdog"`
	BootDelaysDisabled bool   `json:"bootDelaysDisabled"`
}

// StopEvidenceAnnotation returns the annotation key of the agent Pod.
func StopEvidenceAnnotation(podUID types.UID) string { return StopEvidencePrefix + string(podUID) }
