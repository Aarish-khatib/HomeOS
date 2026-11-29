package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

func TestForecastHostCapacityStatusesAndTrend(t *testing.T) {
	now := time.Date(2026, time.November, 20, 12, 0, 0, 0, time.UTC)
	t.Run("positive linear growth", func(t *testing.T) {
		forecast, err := forecastHostCapacity(capacitySamples(now, 31, 1_000_000, func(index int) uint64 { return 500_000 + uint64(index*1_000) }), now)
		if err != nil {
			t.Fatal(err)
		}
		if forecast.Status != "available" || forecast.SampleCount != 31 || forecast.BucketCount != 31 || forecast.DailyGrowthBytes == nil || *forecast.DailyGrowthBytes < 23_999 || *forecast.DailyGrowthBytes > 24_001 || forecast.DaysUntil90PercentFull == nil {
			t.Fatalf("capacity estimate = %#v", forecast)
		}
	})

	t.Run("flat and shrinking", func(t *testing.T) {
		for _, test := range []struct {
			name string
			used func(int) uint64
		}{
			{name: "flat", used: func(int) uint64 { return 500_000 }},
			{name: "shrinking", used: func(index int) uint64 { return 500_000 - uint64(index*100) }},
		} {
			t.Run(test.name, func(t *testing.T) {
				forecast, err := forecastHostCapacity(capacitySamples(now, 31, 1_000_000, test.used), now)
				if err != nil {
					t.Fatal(err)
				}
				if forecast.Status != "flat-or-shrinking" || forecast.DaysUntil90PercentFull != nil || forecast.DailyGrowthBytes == nil || *forecast.DailyGrowthBytes > 0.01 {
					t.Fatalf("capacity estimate = %#v", forecast)
				}
			})
		}
	})

	t.Run("already at threshold", func(t *testing.T) {
		forecast, err := forecastHostCapacity(capacitySamples(now, 31, 1_000_000, func(int) uint64 { return 900_000 }), now)
		if err != nil {
			t.Fatal(err)
		}
		if forecast.Status != "already-at-threshold" || forecast.DaysUntil90PercentFull == nil || *forecast.DaysUntil90PercentFull != 0 {
			t.Fatalf("capacity estimate = %#v", forecast)
		}
	})

	t.Run("already at threshold with short history", func(t *testing.T) {
		forecast, err := forecastHostCapacity(capacitySamples(now, 1, 1_000_000, func(int) uint64 { return 900_000 }), now)
		if err != nil {
			t.Fatal(err)
		}
		if forecast.Status != "already-at-threshold" || forecast.SampleCount != 1 || forecast.BucketCount != 1 || forecast.HistoryFrom == nil || forecast.HistoryTo == nil || forecast.DaysUntil90PercentFull == nil || *forecast.DaysUntil90PercentFull != 0 {
			t.Fatalf("short history threshold estimate = %#v", forecast)
		}
	})

	t.Run("beyond horizon", func(t *testing.T) {
		forecast, err := forecastHostCapacity(capacitySamples(now, 31, 1_000_000, func(index int) uint64 { return 500_000 + uint64(index) }), now)
		if err != nil {
			t.Fatal(err)
		}
		if forecast.Status != "beyond-horizon" || forecast.DailyGrowthBytes == nil || forecast.DaysUntil90PercentFull != nil {
			t.Fatalf("capacity estimate = %#v", forecast)
		}
	})
}

func TestForecastHostCapacityRejectsInsufficientStaleAndCorruptHistory(t *testing.T) {
	now := time.Date(2026, time.November, 20, 12, 0, 0, 0, time.UTC)
	full := capacitySamples(now, 31, 1_000_000, func(index int) uint64 { return 500_000 + uint64(index*1_000) })

	short, err := forecastHostCapacity(full[len(full)-8:], now)
	if err != nil || short.Status != "insufficient-history" || short.DailyGrowthBytes != nil {
		t.Fatalf("short history = %#v, %v", short, err)
	}

	staleSamples := capacitySamples(now.Add(-10*time.Minute), 31, 1_000_000, func(index int) uint64 { return 500_000 + uint64(index*1_000) })
	stale, err := forecastHostCapacity(staleSamples, now)
	if err != nil || stale.Status != "stale" || stale.RootUsedBytes == nil || stale.DailyGrowthBytes != nil {
		t.Fatalf("stale history = %#v, %v", stale, err)
	}

	corrupt := append([]store.ResourceSample(nil), full...)
	corrupt[3].Payload = json.RawMessage(`{"rootTotalBytes":-1}`)
	if _, err := forecastHostCapacity(corrupt, now); err == nil {
		t.Fatal("corrupt stored resource sample was accepted")
	}
}

func TestForecastHostCapacityResetsAtFilesystemResizeAndUsesHourlyMedian(t *testing.T) {
	now := time.Date(2026, time.November, 20, 12, 0, 0, 0, time.UTC)
	samples := make([]store.ResourceSample, 0, 61)
	for index := 0; index <= 60; index++ {
		total := uint64(1_000_000)
		if index >= 31 {
			total = 2_000_000
		}
		used := uint64(450_000 + index*1_000)
		samples = append(samples, hostCapacitySample(now.Add(time.Duration(index-60)*time.Hour), total, used))
	}
	forecast, err := forecastHostCapacity(samples, now)
	if err != nil {
		t.Fatal(err)
	}
	if forecast.Status != "available" || forecast.SampleCount != 30 || forecast.HistoryFrom == nil || !forecast.HistoryFrom.Equal(now.Add(-29*time.Hour)) {
		t.Fatalf("resized capacity history was not isolated: %#v", forecast)
	}

	bucket := now.Truncate(time.Hour)
	hours := bucketCapacityHours([]capacityObservation{
		{at: bucket.Add(5 * time.Minute), used: 100},
		{at: bucket.Add(15 * time.Minute), used: 100},
		{at: bucket.Add(25 * time.Minute), used: 900_000},
	})
	if len(hours) != 1 || hours[0].median != 100 {
		t.Fatalf("hour median did not resist a spike: %#v", hours)
	}
}

func TestSystemCapacityForecastRequiresAdminAndReturnsBoundedEstimate(t *testing.T) {
	viewer, viewerRepository, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerRepository.Close()
	denied := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(denied, signedAPIRequest(t, viewerCodec, viewerKey, http.MethodGet,
		"/api/v1/system/capacity-forecast", nil, false, "nonce-capacity-forecast-viewer-001"))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("viewer capacity forecast status = %d %s", denied.Code, denied.Body.String())
	}

	admin, adminRepository, adminKey, adminCodec := newTestServer(t, "admin")
	defer adminRepository.Close()
	now := time.Now().UTC()
	for index := 0; index <= 30; index++ {
		at := now.Add(time.Duration(index-30) * time.Hour)
		if err := adminRepository.RecordResourceSample(context.Background(), hostCapacitySample(at, 1_000_000, uint64(500_000+index*1_000))); err != nil {
			t.Fatal(err)
		}
	}
	response := httptest.NewRecorder()
	admin.Handler().ServeHTTP(response, signedAPIRequest(t, adminCodec, adminKey, http.MethodGet,
		"/api/v1/system/capacity-forecast", nil, false, "nonce-capacity-forecast-admin-0001"))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("admin capacity forecast response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var forecast hostCapacityForecast
	if err := json.Unmarshal(response.Body.Bytes(), &forecast); err != nil {
		t.Fatal(err)
	}
	if forecast.Status != "available" || forecast.Model != "hourly-median-linear" || forecast.SampleCount != 31 || forecast.DaysUntil90PercentFull == nil {
		t.Fatalf("admin capacity forecast = %#v", forecast)
	}
}

func TestSystemCapacityForecastReturnsTypedEmptyHistory(t *testing.T) {
	admin, repository, key, codec := newTestServer(t, "admin")
	defer repository.Close()
	response := httptest.NewRecorder()
	admin.Handler().ServeHTTP(response, signedAPIRequest(t, codec, key, http.MethodGet,
		"/api/v1/system/capacity-forecast", nil, false, "nonce-capacity-forecast-empty-0001"))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("empty capacity forecast response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var forecast hostCapacityForecast
	if err := json.Unmarshal(response.Body.Bytes(), &forecast); err != nil {
		t.Fatal(err)
	}
	if forecast.Status != "insufficient-history" || forecast.Model != "hourly-median-linear" || forecast.SampleCount != 0 || forecast.ObservedAt != nil || forecast.RootTotalBytes != nil || forecast.DailyGrowthBytes != nil {
		t.Fatalf("empty capacity forecast = %#v", forecast)
	}
}

type capacityQueryRepository struct {
	Repository
	queries int
}

func (r *capacityQueryRepository) ListResourceSamples(ctx context.Context, scope, appID string, from, to time.Time, before *time.Time, limit int) ([]store.ResourceSample, bool, error) {
	r.queries++
	return r.Repository.ListResourceSamples(ctx, scope, appID, from, to, before, limit)
}

func TestSystemCapacityForecastDenialDoesNotQueryHistory(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "viewer")
	defer repository.Close()
	queryRepository := &capacityQueryRepository{Repository: repository}
	server.repo = queryRepository
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodGet,
		"/api/v1/system/capacity-forecast", nil, false, "nonce-capacity-forecast-no-query-001"))
	if response.Code != http.StatusForbidden || queryRepository.queries != 0 {
		t.Fatalf("denied forecast response = %d %s; repository queries=%d", response.Code, response.Body.String(), queryRepository.queries)
	}
}

func capacitySamples(now time.Time, count int, total uint64, used func(int) uint64) []store.ResourceSample {
	samples := make([]store.ResourceSample, 0, count)
	for index := 0; index < count; index++ {
		at := now.Add(time.Duration(index-count+1) * time.Hour)
		samples = append(samples, hostCapacitySample(at, total, used(index)))
	}
	return samples
}

func hostCapacitySample(at time.Time, total, used uint64) store.ResourceSample {
	data, _ := json.Marshal(compose.HostResources{
		ObservedAt: at.UTC(), LoadAverage1: 0.25, LoadAverage5: 0.2, LoadAverage15: 0.15,
		MemoryTotal: 4 << 30, MemoryFree: 2 << 30, RootTotal: total, RootFree: total - used,
	})
	return store.ResourceSample{Scope: "system", ObservedAt: at.UTC(), Payload: data}
}

func TestCapacityForecastModelAndStatusNamesRemainFixed(t *testing.T) {
	forecast, err := forecastHostCapacity(nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(forecast)
	if err != nil {
		t.Fatal(err)
	}
	if forecast.Model != "hourly-median-linear" || forecast.Status != "insufficient-history" || strings.Contains(string(encoded), "path") || fmt.Sprint(forecast.SampleCount) != "0" {
		t.Fatalf("empty forecast response = %s", encoded)
	}
}
