package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

func TestSamplerSamplesHostAndOnlyRunningApps(t *testing.T) {
	ctx := context.Background()
	running := monitorTestApp(t, "running-app", "running")
	stopped := monitorTestApp(t, "stopped-app", "stopped")
	repo := &memoryRepository{apps: []store.App{running, stopped}}
	host := &memoryHost{observedAt: time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)}
	sampler := &Sampler{Repository: repo, Host: host, Now: func() time.Time { return time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC) }}
	if err := sampler.sampleHost(ctx); err != nil {
		t.Fatalf("sampleHost: %v", err)
	}
	if err := sampler.sampleApps(ctx); err != nil {
		t.Fatalf("sampleApps: %v", err)
	}
	if got := host.hostCalls.Load(); got != 1 {
		t.Fatalf("host calls = %d, want 1", got)
	}
	if got := host.appCalls.Load(); got != 1 {
		t.Fatalf("app stats calls = %d, want only the running app", got)
	}
	samples := repo.snapshot()
	if len(samples) != 2 {
		t.Fatalf("stored samples = %#v, want host and one running app", samples)
	}
	if samples[0].Scope != "system" || samples[1].Scope != "app" || samples[1].AppID != "running-app" {
		t.Fatalf("stored sample identities = %#v", samples)
	}
	var sampledHost compose.HostResources
	if err := json.Unmarshal(samples[0].Payload, &sampledHost); err != nil || sampledHost.RootInodesTotal != 1000 || sampledHost.RootInodesAvailable != 700 {
		t.Fatalf("stored host inode snapshot = %#v, err=%v", sampledHost, err)
	}
}

func TestSamplerRejectsMalformedHelperOutputAndKeepsGoing(t *testing.T) {
	repo := &memoryRepository{}
	host := &memoryHost{hostOutput: []byte(`{"observedAt":"not-a-time"}`), appOutput: []byte(`not-json`)}
	sampler := &Sampler{Repository: repo, Host: host}
	if err := sampler.sampleHost(context.Background()); err == nil {
		t.Fatal("sampleHost accepted malformed helper output")
	}
	if err := sampler.sampleApp(context.Background(), monitorTestApp(t, "running-app", "running")); err == nil {
		t.Fatal("sampleApp accepted malformed helper output")
	}
	if got := len(repo.snapshot()); got != 0 {
		t.Fatalf("stored samples after malformed output = %d, want 0", got)
	}
}

func TestSamplerSkipsSamplesWhenHelperOrStoreFails(t *testing.T) {
	repo := &memoryRepository{err: errors.New("write failed")}
	host := &memoryHost{hostErr: errors.New("helper unavailable")}
	sampler := &Sampler{Repository: repo, Host: host}
	if err := sampler.sampleHost(context.Background()); err == nil {
		t.Fatal("sampleHost hid a helper failure")
	}
	host.hostErr = nil
	if err := sampler.sampleHost(context.Background()); err == nil {
		t.Fatal("sampleHost hid a repository failure")
	}
	if err := sampler.sampleApps(context.Background()); err == nil {
		t.Fatal("sampleApps hid a repository list failure")
	}
	if got := len(repo.snapshot()); got != 0 {
		t.Fatalf("stored samples after failures = %d, want 0", got)
	}
}

func TestSamplerRunKeepsHostCadenceIndependentAndStopsOnCancellation(t *testing.T) {
	repo := &memoryRepository{apps: []store.App{monitorTestApp(t, "running-app", "running")}}
	host := &memoryHost{}
	sampler := &Sampler{Repository: repo, Host: host, HostInterval: 10 * time.Millisecond, AppInterval: 25 * time.Millisecond, CallTimeout: time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		sampler.Run(ctx, nil)
		close(done)
	}()
	deadline := time.After(time.Second)
	for host.hostCalls.Load() < 3 || host.appCalls.Load() < 1 {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("sampler cadence was not observed: host=%d app=%d", host.hostCalls.Load(), host.appCalls.Load())
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sampler did not stop after cancellation")
	}
	repo.mu.Lock()
	pruneCount := repo.prunes
	repo.mu.Unlock()
	if pruneCount == 0 {
		t.Fatal("sampler did not run retention pruning")
	}
}

type memoryRepository struct {
	mu      sync.Mutex
	apps    []store.App
	samples []store.ResourceSample
	prunes  int
	err     error
}

func (r *memoryRepository) ListApps(context.Context) ([]store.App, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]store.App(nil), r.apps...), r.err
}

func (r *memoryRepository) RecordResourceSample(_ context.Context, sample store.ResourceSample) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.samples = append(r.samples, sample)
	return nil
}

func (r *memoryRepository) PruneResourceSamples(context.Context, time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prunes++
	return r.err
}

func (r *memoryRepository) snapshot() []store.ResourceSample {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]store.ResourceSample(nil), r.samples...)
}

type memoryHost struct {
	hostOutput []byte
	appOutput  []byte
	hostErr    error
	appErr     error
	observedAt time.Time
	hostCalls  atomic.Int64
	appCalls   atomic.Int64
}

func (h *memoryHost) Call(ctx context.Context, operation hostrpc.Operation, app *manifest.Manifest, requestID string) (hostrpc.Response, error) {
	if _, ok := ctx.Deadline(); !ok {
		return hostrpc.Response{}, errors.New("sampler call has no deadline")
	}
	if requestID == "" {
		return hostrpc.Response{}, errors.New("sampler call has no request ID")
	}
	switch operation {
	case hostrpc.ReadHostResources:
		h.hostCalls.Add(1)
		if h.hostErr != nil {
			return hostrpc.Response{}, h.hostErr
		}
		output := h.hostOutput
		if output == nil {
			observedAt := h.observedAt
			if observedAt.IsZero() {
				observedAt = time.Now().UTC()
			}
			output = []byte(fmt.Sprintf(`{"observedAt":%q,"loadAverage1m":0.5,"loadAverage5m":0.4,"loadAverage15m":0.3,"memoryTotalBytes":4096,"memoryAvailableBytes":2048,"rootTotalBytes":8192,"rootAvailableBytes":4096,"rootInodesTotal":1000,"rootInodesAvailable":700}`, observedAt.Format(time.RFC3339Nano)))
		}
		return hostrpc.Response{OK: true, Output: output}, nil
	case hostrpc.ReadAppStats:
		h.appCalls.Add(1)
		if app == nil {
			return hostrpc.Response{}, errors.New("app manifest is absent")
		}
		if h.appErr != nil {
			return hostrpc.Response{}, h.appErr
		}
		output := h.appOutput
		if output == nil {
			output = []byte(`[{"ContainerID":"container-1","Name":"running-app-web","CPUPerc":"1.25%","MemUsage":"20MiB / 1GiB","MemPerc":"2%","NetIO":"10kB / 20kB","BlockIO":"0B / 5kB","PIDs":"2"}]`)
		}
		return hostrpc.Response{OK: true, Output: output}, nil
	default:
		return hostrpc.Response{}, fmt.Errorf("unexpected operation: %s", operation)
	}
}

func monitorTestApp(t *testing.T, appID, state string) store.App {
	t.Helper()
	raw := []byte(`{"schemaVersion":1,"appId":"` + appID + `","publisher":"test","source":"https://example.invalid/` + appID + `","version":"1.0.0","license":"MIT","architectures":["amd64"],"services":[{"name":"web","image":"ghcr.io/example/demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","resources":{"idleMemoryMiB":8,"expectedMemoryMiB":16,"maxMemoryMiB":64,"expectedDiskMiB":1,"maxDiskMiB":10,"cpuCores":1}}],"resources":{"idleMemoryMiB":8,"expectedMemoryMiB":16,"maxMemoryMiB":64,"expectedDiskMiB":1,"maxDiskMiB":10,"cpuCores":1},"updatePolicy":"manual","removalPolicy":"keep-data"}`)
	parsed, err := manifest.Parse(raw)
	if err != nil {
		t.Fatalf("parse monitor test manifest: %v", err)
	}
	digest, err := parsed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return store.App{ID: appID, State: state, Digest: digest, Manifest: json.RawMessage(raw)}
}
