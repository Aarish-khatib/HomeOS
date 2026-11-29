package jobs

type State string

const (
	Queued              State = "queued"
	Validating          State = "validating"
	Preparing           State = "preparing"
	Running             State = "running"
	HealthChecking      State = "health-checking"
	Succeeded           State = "succeeded"
	Failed              State = "failed"
	RollingBack         State = "rolling-back"
	RolledBack          State = "rolled-back"
	Cancelled           State = "cancelled"
	NeedsReconciliation State = "needs-reconciliation"
)

var transitions = map[State]map[State]bool{
	Queued:              {Validating: true, Cancelled: true},
	Validating:          {Preparing: true, Failed: true, Cancelled: true, NeedsReconciliation: true},
	Preparing:           {Running: true, Failed: true, Cancelled: true, NeedsReconciliation: true},
	Running:             {HealthChecking: true, Succeeded: true, Failed: true, RollingBack: true, NeedsReconciliation: true},
	HealthChecking:      {Succeeded: true, Failed: true, RollingBack: true, NeedsReconciliation: true},
	Failed:              {RollingBack: true, NeedsReconciliation: true},
	RollingBack:         {RolledBack: true, NeedsReconciliation: true},
	Succeeded:           {},
	RolledBack:          {},
	Cancelled:           {},
	NeedsReconciliation: {},
}

func CanTransition(current, next State) bool {
	return transitions[current][next]
}
