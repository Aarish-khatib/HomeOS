package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"homeos/internal/store"
)

func TestAssistantNotificationSummaryProjectsOnlyBoundedAggregates(t *testing.T) {
	now := time.Date(2026, time.November, 26, 10, 20, 30, 123456789, time.FixedZone("test", 5*60*60+30*60))
	readAt := now.Add(time.Minute)
	items := []store.Notification{
		{ID: strings.Repeat("a", 32), Type: "app-job-failed", SourceID: strings.Repeat("1", 32), CreatedAt: now, UserSubject: "private-user-subject"},
		{ID: strings.Repeat("b", 32), Type: "worker-job-failed", SourceID: strings.Repeat("2", 32), CreatedAt: now.Add(-time.Minute), ReadAt: &readAt, UserSubject: "private-user-subject"},
		{ID: strings.Repeat("c", 32), Type: "secret-future-event", SourceID: strings.Repeat("3", 32), CreatedAt: now.Add(-2 * time.Minute), UserSubject: "private-user-subject"},
	}

	got := summarizeNotificationItems(items)
	if got.Sampled != 3 || got.HasMore || got.Unread != 2 {
		t.Fatalf("unexpected sample summary: %+v", got)
	}
	if got.EventTypeCounts["app-job-failed"] != 1 || got.EventTypeCounts["worker-job-failed"] != 1 || got.EventTypeCounts["other"] != 1 {
		t.Fatalf("unexpected event counts: %+v", got.EventTypeCounts)
	}
	for _, eventType := range []string{"minecraft-client-job-failed", "minecraft-client-job-reconciliation", "catalog-install-plan-attention"} {
		if got.EventTypeCounts[eventType] != 0 {
			t.Fatalf("expected zero count for %q; got %+v", eventType, got.EventTypeCounts)
		}
	}
	if got.LatestCreatedAt != now.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("unexpected newest timestamp: got %q want %q", got.LatestCreatedAt, now.UTC().Format(time.RFC3339Nano))
	}

	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(encoded)
	for _, forbidden := range []string{
		strings.Repeat("a", 32), strings.Repeat("1", 32), strings.Repeat("b", 32),
		"private-user-subject", "secret-future-event", "readAt", "sourceId", `"id"`,
	} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("summary leaked %q: %s", forbidden, serialized)
		}
	}
}

func TestAssistantNotificationSummaryCapsSampleAtTwenty(t *testing.T) {
	base := time.Date(2026, time.November, 26, 0, 0, 0, 0, time.UTC)
	items := make([]store.Notification, 21)
	for i := range items {
		items[i] = store.Notification{
			Type:      "app-job-failed",
			CreatedAt: base.Add(-time.Duration(i) * time.Minute),
		}
	}

	got := summarizeNotificationItems(items)
	if got.Sampled != 20 || !got.HasMore || got.EventTypeCounts["app-job-failed"] != 20 {
		t.Fatalf("expected bounded 20-item sample with more=true; got %+v", got)
	}
	if got.LatestCreatedAt != base.Format(time.RFC3339Nano) {
		t.Fatalf("extra sentinel row changed newest timestamp: got %q", got.LatestCreatedAt)
	}
}

func TestAssistantNotificationSummaryEmptyInboxHasFixedZeroCounts(t *testing.T) {
	got := summarizeNotificationItems(nil)
	if got.Sampled != 0 || got.HasMore || got.Unread != 0 || got.LatestCreatedAt != "" {
		t.Fatalf("unexpected empty summary: %+v", got)
	}
	if len(got.EventTypeCounts) != 6 {
		t.Fatalf("expected five known types and other, got %+v", got.EventTypeCounts)
	}
	for eventType, count := range got.EventTypeCounts {
		if count != 0 {
			t.Fatalf("expected zero event count for %q; got %+v", eventType, got.EventTypeCounts)
		}
	}
}
