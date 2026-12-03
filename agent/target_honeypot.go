package agent

// TargetHoneypotSignal is intentionally limited to fixed classifier labels.
// Target responses and other raw evidence stay out of the control plane.
type TargetHoneypotSignal struct {
	TaskID     int64
	IntentID   int64
	AssetID    int64
	Signal     string
	Confidence string
}

// AutomaticTargetHoneypotAvoidanceApplies keeps automatic containment limited
// to clear classifier results. Lower-confidence signals remain reviewable
// reports so normal target defenses cannot stop a task by themselves.
func AutomaticTargetHoneypotAvoidanceApplies(confidence string) bool {
	return confidence == "high"
}

// TargetHoneypotReporter accepts only fixed target-side classifications. The
// control plane stops a clear target locally, while uncertain signals are only
// reported for review; the Worker cannot expand scope, confirm isolation, or
// resume work.
type TargetHoneypotReporter func(TargetHoneypotSignal) error
