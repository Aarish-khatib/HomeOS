package api

import (
	"context"
	"errors"
	"math"
	"net/http"
	"sort"
	"time"

	"homeos/internal/authz"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

const (
	capacityForecastWindow     = 7 * 24 * time.Hour
	capacityForecastPageSize   = store.ResourceSampleMaxQueryRows
	capacityForecastMaxSamples = 12_000
	capacityForecastStaleAfter = 5 * time.Minute
	capacityForecastMinSamples = 12
	capacityForecastMinSpan    = 24 * time.Hour
	capacityForecastMinBuckets = 6
	capacityForecastTarget     = 0.90
	capacityForecastMaxDays    = 3650.0
)

type hostCapacityForecast struct {
	Model                  string     `json:"model"`
	Status                 string     `json:"status"`
	ObservedAt             *time.Time `json:"observedAt"`
	HistoryFrom            *time.Time `json:"historyFrom"`
	HistoryTo              *time.Time `json:"historyTo"`
	SampleCount            int        `json:"sampleCount"`
	BucketCount            int        `json:"bucketCount"`
	RootTotalBytes         *uint64    `json:"rootTotalBytes"`
	RootUsedBytes          *uint64    `json:"rootUsedBytes"`
	RootAvailableBytes     *uint64    `json:"rootAvailableBytes"`
	RootUsedPercent        *float64   `json:"rootUsedPercent"`
	DailyGrowthBytes       *float64   `json:"dailyGrowthBytes"`
	DaysUntil90PercentFull *float64   `json:"daysUntil90Percent"`
}

type capacityObservation struct {
	at        time.Time
	total     uint64
	available uint64
	used      float64
}

type capacityHour struct {
	at     time.Time
	median float64
}

func (s *Server) getSystemCapacityForecast(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "", authz.Admin, false); !ok {
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	now := time.Now().UTC()
	samples, err := s.recentSystemResourceSamples(r.Context(), now)
	if err != nil {
		writeError(w, 503, "capacity_forecast_unavailable", "Capacity history is temporarily unavailable")
		return
	}
	forecast, err := forecastHostCapacity(samples, now)
	if err != nil {
		writeError(w, 503, "capacity_forecast_unavailable", "Capacity history is temporarily unavailable")
		return
	}
	writeJSON(w, 200, forecast)
}

func (s *Server) recentSystemResourceSamples(ctx context.Context, now time.Time) ([]store.ResourceSample, error) {
	from := now.Add(-capacityForecastWindow)
	samples := make([]store.ResourceSample, 0, capacityForecastMaxSamples)
	var before *time.Time
	for len(samples) < capacityForecastMaxSamples {
		limit := min(capacityForecastPageSize, capacityForecastMaxSamples-len(samples))
		page, hasMore, err := s.repo.ListResourceSamples(ctx, "system", "", from, now, before, limit)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			break
		}
		samples = append(samples, page...)
		if !hasMore || !page[0].ObservedAt.After(from) {
			break
		}
		cursor := page[0].ObservedAt
		before = &cursor
	}
	return samples, nil
}

func forecastHostCapacity(samples []store.ResourceSample, now time.Time) (hostCapacityForecast, error) {
	result := hostCapacityForecast{Model: "hourly-median-linear", Status: "insufficient-history"}
	if len(samples) == 0 {
		return result, nil
	}
	observations := make([]capacityObservation, 0, len(samples))
	for _, sample := range samples {
		if sample.Scope != "system" || sample.AppID != "" || sample.ObservedAt.IsZero() || sample.ObservedAt.After(now.Add(30*time.Second)) {
			return result, errors.New("stored host resource sample metadata is invalid")
		}
		resources, err := compose.ParseHostResources(sample.Payload)
		if err != nil || !resources.ObservedAt.Equal(sample.ObservedAt) {
			return result, errors.New("stored host resource sample is invalid")
		}
		observations = append(observations, capacityObservation{
			at: sample.ObservedAt.UTC(), total: resources.RootTotal,
			available: resources.RootFree,
			used:      float64(resources.RootTotal - resources.RootFree),
		})
	}
	sort.Slice(observations, func(i, j int) bool { return observations[i].at.Before(observations[j].at) })
	latest := observations[len(observations)-1]
	result.ObservedAt = timePointer(latest.at)
	result.RootTotalBytes = uint64Pointer(latest.total)
	result.RootAvailableBytes = uint64Pointer(latest.available)
	used := latest.total - latest.available
	result.RootUsedBytes = uint64Pointer(used)
	usedPercent := float64(used) / float64(latest.total) * 100
	result.RootUsedPercent = floatPointer(usedPercent)

	// A changed filesystem size starts a new series. Older samples must not
	// make a resize look like sudden usage growth or free-space loss.
	start := 0
	for index := len(observations) - 2; index >= 0; index-- {
		if observations[index].total != latest.total {
			start = index + 1
			break
		}
	}
	observations = observations[start:]
	if len(observations) == 0 {
		return result, nil
	}
	result.SampleCount = len(observations)
	firstAt := observations[0].at
	lastAt := observations[len(observations)-1].at
	result.HistoryFrom = timePointer(firstAt)
	result.HistoryTo = timePointer(lastAt)
	buckets := bucketCapacityHours(observations)
	result.BucketCount = len(buckets)

	if now.Sub(latest.at) > capacityForecastStaleAfter {
		result.Status = "stale"
		return result, nil
	}
	if usedPercent >= capacityForecastTarget*100 {
		result.Status = "already-at-threshold"
		result.DaysUntil90PercentFull = floatPointer(0)
		return result, nil
	}

	if len(observations) < capacityForecastMinSamples || lastAt.Sub(firstAt) < capacityForecastMinSpan || len(buckets) < capacityForecastMinBuckets {
		return result, nil
	}
	dailyGrowth := linearDailyGrowth(buckets)
	if math.IsNaN(dailyGrowth) || math.IsInf(dailyGrowth, 0) {
		return result, errors.New("capacity trend is not finite")
	}
	result.DailyGrowthBytes = floatPointer(dailyGrowth)
	if dailyGrowth <= 0 {
		result.Status = "flat-or-shrinking"
		return result, nil
	}
	remaining := capacityForecastTarget*float64(latest.total) - float64(used)
	days := remaining / dailyGrowth
	if days > capacityForecastMaxDays || math.IsNaN(days) || math.IsInf(days, 0) {
		result.Status = "beyond-horizon"
		return result, nil
	}
	result.Status = "available"
	result.DaysUntil90PercentFull = floatPointer(days)
	return result, nil
}

func bucketCapacityHours(observations []capacityObservation) []capacityHour {
	grouped := make(map[time.Time][]float64)
	for _, observation := range observations {
		bucket := observation.at.UTC().Truncate(time.Hour)
		grouped[bucket] = append(grouped[bucket], observation.used)
	}
	keys := make([]time.Time, 0, len(grouped))
	for at := range grouped {
		keys = append(keys, at)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Before(keys[j]) })
	buckets := make([]capacityHour, 0, len(keys))
	for _, at := range keys {
		values := grouped[at]
		sort.Float64s(values)
		middle := len(values) / 2
		median := values[middle]
		if len(values)%2 == 0 {
			median = (values[middle-1] + values[middle]) / 2
		}
		buckets = append(buckets, capacityHour{at: at, median: median})
	}
	return buckets
}

func linearDailyGrowth(buckets []capacityHour) float64 {
	if len(buckets) < 2 {
		return 0
	}
	first := buckets[0].at
	meanX, meanY := 0.0, 0.0
	for _, bucket := range buckets {
		meanX += bucket.at.Sub(first).Hours()
		meanY += bucket.median
	}
	meanX /= float64(len(buckets))
	meanY /= float64(len(buckets))
	numerator, denominator := 0.0, 0.0
	for _, bucket := range buckets {
		x := bucket.at.Sub(first).Hours() - meanX
		y := bucket.median - meanY
		numerator += x * y
		denominator += x * x
	}
	if denominator == 0 {
		return 0
	}
	return numerator / denominator * 24
}

func timePointer(value time.Time) *time.Time { return &value }
func uint64Pointer(value uint64) *uint64     { return &value }
func floatPointer(value float64) *float64    { return &value }
