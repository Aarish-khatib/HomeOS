package api

import (
	"context"
	"errors"
	"regexp"
	"time"

	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

const assistantMinecraftPlacementHistoryLimit = 3

var assistantMinecraftPlacementRecordIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

type assistantMinecraftPlacementProgressRepository interface {
	minecraftPlacementReader
	ListMinecraftPlacementJobs(context.Context, string, string, int) ([]store.MinecraftPlacementJob, error)
}

type assistantMinecraftPlacementTransitionSummary struct {
	Action    string `json:"action"`
	State     string `json:"state"`
	Revision  uint64 `json:"revision"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
}

type assistantMinecraftPlacementProgressSummary struct {
	RecordState        string                                         `json:"recordState"`
	ActiveLocation     string                                         `json:"activeLocation,omitempty"`
	PendingLocation    string                                         `json:"pendingLocation,omitempty"`
	Phase              string                                         `json:"phase,omitempty"`
	RuntimeState       string                                         `json:"runtimeState,omitempty"`
	TargetProfileReady bool                                           `json:"targetProfileReady"`
	Revision           uint64                                         `json:"revision,omitempty"`
	HistoryState       string                                         `json:"historyState"`
	RecentTransitions  []assistantMinecraftPlacementTransitionSummary `json:"recentTransitions"`
}

func (s *Server) assistantMinecraftPlacementProgress(ctx context.Context, ownerSubject string) (any, error) {
	result := assistantMinecraftPlacementProgressSummary{
		RecordState: "unavailable", HistoryState: "unavailable",
		RecentTransitions: []assistantMinecraftPlacementTransitionSummary{},
	}
	readCtx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()

	profiles, err := s.readMinecraftServerProfiles(readCtx)
	if err != nil || readCtx.Err() != nil {
		return result, nil
	}
	profileID, activeCount := "", 0
	for _, profile := range profiles {
		if profile.Active {
			profileID = profile.ProfileID
			activeCount++
		}
	}
	if activeCount != 1 {
		return result, nil
	}
	// DecodeMinecraftServerProfiles already validates each record; repeat the
	// selected ID check at this boundary before using it as a store key.
	if !hearthside.ValidateMinecraftServerProfileID(profileID) {
		return result, nil
	}
	repository, ok := s.repo.(assistantMinecraftPlacementProgressRepository)
	if !ok || repository == nil {
		return result, nil
	}

	placement, err := repository.GetMinecraftPlacement(readCtx, ownerSubject, profileID)
	if readCtx.Err() != nil {
		return result, nil
	}
	if errors.Is(err, store.ErrMinecraftPlacementNotFound) {
		result.RecordState = "not-initialized"
		result.HistoryState = "not-available"
		return result, nil
	}
	if err != nil || minecraftremote.ValidatePlacement(placement) != nil || placement.ProfileID != profileID {
		return result, nil
	}
	result.RecordState = "verified"
	result.ActiveLocation = string(placement.ActiveLocation)
	result.PendingLocation = string(placement.PendingLocation)
	result.Phase = string(placement.Phase)
	result.RuntimeState = string(placement.RuntimeState)
	// HomeOS persists TargetProfileID only after verifying the ready receipt.
	// Expose the readiness fact without disclosing the target-local ID. This is
	// durable receipt evidence, not a live remote health check or start permit.
	result.TargetProfileReady = placement.TargetProfileID != ""
	result.Revision = placement.Revision

	jobs, err := repository.ListMinecraftPlacementJobs(readCtx, ownerSubject, profileID, assistantMinecraftPlacementHistoryLimit)
	if err != nil || readCtx.Err() != nil || len(jobs) > assistantMinecraftPlacementHistoryLimit {
		return result, nil
	}
	summaries := make([]assistantMinecraftPlacementTransitionSummary, 0, len(jobs))
	for _, job := range jobs {
		if !validAssistantMinecraftPlacementJob(job, placement) {
			return result, nil
		}
		summaries = append(summaries, assistantMinecraftPlacementTransitionSummary{
			Action: job.Action, State: job.State, Revision: job.ResultingRevision,
			CreatedAt: job.CreatedAt.UTC().Format(time.RFC3339Nano),
			UpdatedAt: job.UpdatedAt.UTC().Format(time.RFC3339Nano),
		})
	}
	result.HistoryState = "verified"
	result.RecentTransitions = summaries
	return result, nil
}

func validAssistantMinecraftPlacementJob(job store.MinecraftPlacementJob, current minecraftremote.Placement) bool {
	if !assistantMinecraftPlacementRecordIDPattern.MatchString(job.ID) || job.ProfileID != current.ProfileID ||
		!assistantMinecraftPlacementActionAllowed(job.Action) || !assistantMinecraftPlacementStateAllowed(job.State) ||
		job.ResultingRevision == 0 || job.ResultingRevision > current.Revision || job.ResultPlacement.Revision != job.ResultingRevision ||
		job.CreatedAt.IsZero() || job.UpdatedAt.IsZero() || job.UpdatedAt.Before(job.CreatedAt) ||
		minecraftremote.ValidatePlacement(job.ResultPlacement) != nil || job.ResultPlacement.OwnerID != current.OwnerID ||
		job.ResultPlacement.ProfileID != current.ProfileID {
		return false
	}
	return true
}

func assistantMinecraftPlacementActionAllowed(action string) bool {
	switch action {
	case "create-initial",
		string(minecraftremote.ActionBeginOffload), string(minecraftremote.ActionSourceStopped), string(minecraftremote.ActionBackupVerified),
		string(minecraftremote.ActionTargetStaged), string(minecraftremote.ActionAuthorizeTargetStart), string(minecraftremote.ActionTargetStartDispatched),
		string(minecraftremote.ActionTargetStarted), string(minecraftremote.ActionBeginReturn), string(minecraftremote.ActionBeginRemoteStop),
		string(minecraftremote.ActionRemoteStopped), string(minecraftremote.ActionBeginRemoteStart), string(minecraftremote.ActionTargetStopped),
		string(minecraftremote.ActionLocalStaged), string(minecraftremote.ActionAuthorizeLocalStart), string(minecraftremote.ActionLocalStartDispatched),
		string(minecraftremote.ActionLocalStarted), string(minecraftremote.ActionAbortBeforeStart), string(minecraftremote.ActionMarkUncertain),
		string(minecraftremote.ActionReconcileTargetStopped), string(minecraftremote.ActionReconcileTargetRunning),
		string(minecraftremote.ActionReconcileLocalStopped), string(minecraftremote.ActionReconcileLocalRunning):
		return true
	default:
		return false
	}
}

func assistantMinecraftPlacementStateAllowed(state string) bool {
	switch state {
	case "active", "uncertain", "succeeded", "aborted", "reconciled":
		return true
	default:
		return false
	}
}
