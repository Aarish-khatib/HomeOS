package api

import (
	"time"

	"homeos/internal/store"
)

const (
	assistantNotificationSummaryLimit = 20
	assistantNotificationQueryLimit   = assistantNotificationSummaryLimit + 1
)

type assistantNotificationSummary struct {
	Sampled         int            `json:"sampled"`
	HasMore         bool           `json:"hasMore"`
	Unread          int            `json:"unread"`
	EventTypeCounts map[string]int `json:"eventTypeCounts"`
	LatestCreatedAt string         `json:"latestCreatedAt,omitempty"`
}

var assistantNotificationEventTypes = [...]string{
	"app-job-failed",
	"worker-job-failed",
	"minecraft-client-job-failed",
	"minecraft-client-job-reconciliation",
	"catalog-install-plan-attention",
	"other",
}

func summarizeNotificationItems(items []store.Notification) assistantNotificationSummary {
	hasMore := len(items) > assistantNotificationSummaryLimit
	if len(items) > assistantNotificationSummaryLimit {
		items = items[:assistantNotificationSummaryLimit]
	}
	counts := make(map[string]int, len(assistantNotificationEventTypes))
	for _, eventType := range assistantNotificationEventTypes {
		counts[eventType] = 0
	}
	summary := assistantNotificationSummary{
		Sampled:         len(items),
		HasMore:         hasMore,
		EventTypeCounts: counts,
	}
	var latest time.Time
	for _, item := range items {
		if item.ReadAt == nil {
			summary.Unread++
		}
		switch item.Type {
		case "app-job-failed", "worker-job-failed", "minecraft-client-job-failed", "minecraft-client-job-reconciliation", "catalog-install-plan-attention":
			counts[item.Type]++
		default:
			counts["other"]++
		}
		if item.CreatedAt.After(latest) {
			latest = item.CreatedAt
		}
	}
	if !latest.IsZero() {
		summary.LatestCreatedAt = latest.UTC().Format(time.RFC3339Nano)
	}
	return summary
}
