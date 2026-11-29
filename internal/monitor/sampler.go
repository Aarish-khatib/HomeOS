package monitor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
)

const (
	DefaultHostInterval  = time.Minute
	DefaultAppInterval   = 5 * time.Minute
	DefaultPruneInterval = time.Hour
	DefaultCallTimeout   = 5 * time.Second
	MaxConcurrentApps    = 4
	MaxMonitoredApps     = 256
)

type Repository interface {
	ListApps(context.Context) ([]store.App, error)
	RecordResourceSample(context.Context, store.ResourceSample) error
	PruneResourceSamples(context.Context, time.Time) error
}

type HostCaller interface {
	Call(context.Context, hostrpc.Operation, *manifest.Manifest, string) (hostrpc.Response, error)
}

type Sampler struct {
	Repository   Repository
	Host         HostCaller
	Now          func() time.Time
	HostInterval time.Duration
	AppInterval  time.Duration
	CallTimeout  time.Duration
}

type appStatsSample struct {
	AppID      string                   `json:"appId"`
	ObservedAt time.Time                `json:"observedAt"`
	Containers []compose.ContainerStats `json:"containers"`
}

func (s *Sampler) Run(ctx context.Context, report func(error)) {
	if s == nil || s.Repository == nil || s.Host == nil {
		if report != nil {
			report(errors.New("resource sampler dependencies are unavailable"))
		}
		return
	}
	var workers sync.WaitGroup
	workers.Add(3)
	go func() {
		defer workers.Done()
		sampleLoop(ctx, intervalOr(s.HostInterval, DefaultHostInterval), true, s.sampleHost, report)
	}()
	go func() {
		defer workers.Done()
		sampleLoop(ctx, intervalOr(s.AppInterval, DefaultAppInterval), false, s.sampleApps, report)
	}()
	go func() {
		defer workers.Done()
		sampleLoop(ctx, DefaultPruneInterval, true, func(ctx context.Context) error {
			return s.Repository.PruneResourceSamples(ctx, s.now().Add(-store.ResourceSampleRetention))
		}, report)
	}()
	<-ctx.Done()
	workers.Wait()
}

func sampleLoop(ctx context.Context, interval time.Duration, immediate bool, sample func(context.Context) error, report func(error)) {
	if immediate {
		if err := sample(ctx); err != nil && report != nil {
			report(err)
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := sample(ctx); err != nil && report != nil {
				report(err)
			}
		}
	}
}

func (s *Sampler) sampleHost(ctx context.Context) error {
	callContext, cancel := context.WithTimeout(ctx, intervalOr(s.CallTimeout, DefaultCallTimeout))
	defer cancel()
	requestID, err := newRequestID()
	if err != nil {
		return err
	}
	response, err := s.Host.Call(callContext, hostrpc.ReadHostResources, nil, requestID)
	if err != nil {
		return fmt.Errorf("read host resources: %w", err)
	}
	resources, err := compose.ParseHostResources(response.Output)
	if err != nil {
		return fmt.Errorf("parse host resource snapshot: %w", err)
	}
	now := s.now()
	if resources.ObservedAt.After(now.Add(30*time.Second)) || now.Sub(resources.ObservedAt) > 5*time.Minute {
		return errors.New("host resource snapshot timestamp is outside the accepted window")
	}
	payload, err := json.Marshal(resources)
	if err != nil {
		return fmt.Errorf("encode host resource sample: %w", err)
	}
	if err := s.Repository.RecordResourceSample(ctx, store.ResourceSample{Scope: "system", ObservedAt: resources.ObservedAt, Payload: payload}); err != nil {
		return fmt.Errorf("store host resource sample: %w", err)
	}
	return nil
}

func (s *Sampler) sampleApps(ctx context.Context) error {
	apps, err := s.Repository.ListApps(ctx)
	if err != nil {
		return fmt.Errorf("list apps for resource sampling: %w", err)
	}
	running := make([]store.App, 0, len(apps))
	for _, app := range apps {
		if app.State == "running" {
			running = append(running, app)
		}
	}
	if len(running) > MaxMonitoredApps {
		return fmt.Errorf("running app count exceeds resource sampler limit (%d)", MaxMonitoredApps)
	}
	if len(running) == 0 {
		return nil
	}
	workerCount := min(MaxConcurrentApps, len(running))
	appJobs := make(chan store.App)
	var workers sync.WaitGroup
	var errorMu sync.Mutex
	var sampleErrors []error
	for range workerCount {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for app := range appJobs {
				if err := s.sampleApp(ctx, app); err != nil {
					errorMu.Lock()
					sampleErrors = append(sampleErrors, fmt.Errorf("sample app %s: %w", app.ID, err))
					errorMu.Unlock()
				}
			}
		}()
	}
	for _, app := range running {
		select {
		case <-ctx.Done():
			close(appJobs)
			workers.Wait()
			return errors.Join(append(sampleErrors, ctx.Err())...)
		case appJobs <- app:
		}
	}
	close(appJobs)
	workers.Wait()
	if len(sampleErrors) > 0 {
		return errors.Join(sampleErrors...)
	}
	return nil
}

func (s *Sampler) sampleApp(ctx context.Context, app store.App) error {
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != app.ID {
		return errors.New("stored app manifest is invalid")
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		return errors.New("stored app digest does not match its manifest")
	}
	callContext, cancel := context.WithTimeout(ctx, intervalOr(s.CallTimeout, DefaultCallTimeout))
	defer cancel()
	requestID, err := newRequestID()
	if err != nil {
		return err
	}
	response, err := s.Host.Call(callContext, hostrpc.ReadAppStats, &appManifest, requestID)
	if err != nil {
		return fmt.Errorf("read Compose stats: %w", err)
	}
	stats, err := compose.ParseStats(response.Output)
	if err != nil {
		return fmt.Errorf("parse Compose stats: %w", err)
	}
	sample := appStatsSample{AppID: app.ID, ObservedAt: s.now(), Containers: stats}
	payload, err := json.Marshal(sample)
	if err != nil {
		return fmt.Errorf("encode app resource sample: %w", err)
	}
	if len(payload) > store.ResourceSampleMaxPayloadBytes {
		return errors.New("app resource sample exceeds storage limit")
	}
	if err := s.Repository.RecordResourceSample(ctx, store.ResourceSample{Scope: "app", AppID: app.ID, ObservedAt: sample.ObservedAt, Payload: payload}); err != nil {
		return fmt.Errorf("store app resource sample: %w", err)
	}
	return nil
}

func (s *Sampler) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func intervalOr(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

func newRequestID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", fmt.Errorf("generate resource sample request ID: %w", err)
	}
	return hex.EncodeToString(bytes[:]), nil
}
