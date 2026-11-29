package workeragent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkerMayAcceptJobSharedBoundaries(t *testing.T) {
	base := workerResourceSnapshot{cpuPressureFraction: 0.699, availableMemoryKiB: minimumAvailableMemoryKiB}
	if !workerMayAcceptJob(base, defaultAdmissionPolicy()) {
		t.Fatal("admitted boundary fixture was rejected")
	}
	tests := []struct {
		name string
		edit func(*workerResourceSnapshot)
		want bool
	}{
		{"cpu threshold is exclusive", func(s *workerResourceSnapshot) { s.cpuPressureFraction = 0.70 }, false},
		{"minimum memory is inclusive", func(s *workerResourceSnapshot) {}, true},
		{"memory below threshold", func(s *workerResourceSnapshot) { s.availableMemoryKiB-- }, false},
		{"low discharging battery", func(s *workerResourceSnapshot) { value := 29; s.batteryPercent = &value; s.batteryDischarging = true }, false},
		{"minimum discharging battery is inclusive", func(s *workerResourceSnapshot) { value := 30; s.batteryPercent = &value; s.batteryDischarging = true }, true},
		{"low charging battery is allowed", func(s *workerResourceSnapshot) { value := 5; s.batteryPercent = &value }, true},
		{"invalid CPU pressure", func(s *workerResourceSnapshot) { s.cpuPressureFraction = math.NaN() }, false},
		{"hot device", func(s *workerResourceSnapshot) { value := 80.0; s.maximumTemperatureC = &value }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := base
			tc.edit(&got)
			if accepted := workerMayAcceptJob(got, defaultAdmissionPolicy()); accepted != tc.want {
				t.Fatalf("workerMayAcceptJob() = %v, want %v", accepted, tc.want)
			}
		})
	}
}

func TestAdmissionDenialSendsNoCoordinatorRequests(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	processAvailableJobsWithAdmission(context.Background(), config{Coordinator: server.URL, WorkerID: "paused-node"}, key,
		server.Client(), time.Now, func() bool { return false })
	if requests.Load() != 0 {
		t.Fatalf("paused worker sent %d coordinator requests", requests.Load())
	}
}
