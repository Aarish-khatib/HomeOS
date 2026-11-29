package runnerclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	minecraftremote "homeos/internal/minecraft/remote"
)

func TestControlClientSignsHeartbeatAndUsesBoundedNoJobDelay(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	publicKey, privateKey, identity := controlTestIdentity(t, "https://unused.invalid")
	defer clear(privateKey)
	var heartbeatCalls atomic.Int32
	var claimCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/minecraft/runner/runner-test/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		heartbeatCalls.Add(1)
		body, err := io.ReadAll(io.LimitReader(r.Body, maxControlBodyBytes+1))
		if err != nil || len(body) == 0 || len(body) > maxControlBodyBytes || verifySignedTestRequest(r, body, publicKey, now) != nil ||
			r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
			http.Error(w, "signed heartbeat rejected", http.StatusForbidden)
			return
		}
		var heartbeat RunnerHeartbeat
		if err := json.Unmarshal(body, &heartbeat); err != nil || heartbeat.RunnerVersion != "1.2.3" ||
			heartbeat.Platform != "linux-arm64" || heartbeat.ProfileID != "paper-main" ||
			!reflect.DeepEqual(heartbeat.Capabilities, []string{"preflight", "status"}) {
			http.Error(w, "heartbeat fields rejected", http.StatusBadRequest)
			return
		}
		writeControlTestJSON(w, http.StatusOK, `{"acceptedAt":"`+now.Format(time.RFC3339)+`","runnerState":"active","nextPollSeconds":30}`)
	})
	mux.HandleFunc("POST /api/v1/minecraft/runner/runner-test/jobs/claim", func(w http.ResponseWriter, r *http.Request) {
		claimCalls.Add(1)
		body, err := io.ReadAll(io.LimitReader(r.Body, maxControlBodyBytes+1))
		if err != nil || verifySignedTestRequest(r, body, publicKey, now) != nil || string(body) != `{"protocolVersion":1}` ||
			r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.Error(w, "signed claim rejected", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusNoContent)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	identity.Origin = server.URL
	client := newTestControlClient(t, identity, privateKey, server, now)
	defer client.Close()

	heartbeat := RunnerHeartbeat{RunnerVersion: "1.2.3", HearthsideVersion: "4.5.6", Platform: "linux-arm64",
		Capabilities: []string{"preflight", "status"}, ProfileID: "paper-main", RuntimeState: "stopped",
		HealthState: "ready", WorkloadEpoch: 7, ObservedAt: now}
	receipt, err := client.Heartbeat(context.Background(), heartbeat)
	if err != nil || !receipt.AcceptedAt.Equal(now) || receipt.RunnerState != "active" || receipt.NextPollSeconds != 30 {
		t.Fatalf("Heartbeat() = %#v, %v", receipt, err)
	}
	job, retry, found, err := client.Claim(context.Background())
	if err != nil || found || retry != 5*time.Second || job.JobID != "" {
		t.Fatalf("Claim() = %#v, %s, %t, %v", job, retry, found, err)
	}
	if heartbeatCalls.Load() != 1 || claimCalls.Load() != 1 {
		t.Fatalf("request counts heartbeat=%d claim=%d", heartbeatCalls.Load(), claimCalls.Load())
	}
	if transport, ok := client.client.Transport.(*http.Transport); !ok || transport.Proxy != nil {
		t.Fatal("runner control client must not read proxy settings from the environment")
	}
}

func TestControlClientClaimsReportsProgressThenCompletesStatusJob(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	publicKey, privateKey, identity := controlTestIdentity(t, "https://unused.invalid")
	defer clear(privateKey)
	created := now.Add(-24 * time.Hour)
	claimed := RemoteJob{JobID: strings.Repeat("a", 32), RunnerID: "runner-test", ProfileID: "paper-main", Kind: "status",
		State: "leased", Phase: "claimed", AttemptCount: 1, LeaseID: strings.Repeat("b", 32),
		LeaseExpiresAt: now.Add(90 * time.Second), CreatedAt: created, UpdatedAt: now}
	progressed := claimed
	progressed.State, progressed.Phase, progressed.Progress, progressed.UpdatedAt = "running", "checking", 25, now.Add(3*time.Second)
	progressed.LeaseExpiresAt = progressed.UpdatedAt.Add(90 * time.Second)
	finishedAt := now.Add(5 * time.Second)
	observedAt := now.In(time.FixedZone("client-zone", 5*60*60+30*60))
	statusResult := RemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unready", WorkloadEpoch: 7,
		ProfileID: claimed.ProfileID, ObservedAt: observedAt}
	completed := progressed
	completed.State, completed.Phase, completed.Progress = "succeeded", "completed", 100
	completed.LeaseID, completed.LeaseExpiresAt, completed.FinishedAt = "", time.Time{}, &finishedAt
	completed.UpdatedAt, completed.Result = finishedAt, statusResult
	var claimCalls atomic.Int32
	var progressCalls atomic.Int32
	var resultCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/minecraft/runner/runner-test/jobs/claim", func(w http.ResponseWriter, r *http.Request) {
		claimCalls.Add(1)
		if !validSignedControlTestBody(r, publicKey, now, `{"protocolVersion":1}`) {
			http.Error(w, "claim rejected", http.StatusForbidden)
			return
		}
		writeControlTestJSON(w, http.StatusOK, marshalControlTestJSON(t, claimed))
	})
	mux.HandleFunc("POST /api/v1/minecraft/runner/runner-test/jobs/"+claimed.JobID+"/progress", func(w http.ResponseWriter, r *http.Request) {
		progressCalls.Add(1)
		body := readControlTestBody(t, r)
		if verifySignedTestRequest(r, body, publicKey, now) != nil {
			http.Error(w, "progress signature rejected", http.StatusForbidden)
			return
		}
		var input struct {
			LeaseID  string `json:"leaseId"`
			Phase    string `json:"phase"`
			Progress int    `json:"progress"`
		}
		if json.Unmarshal(body, &input) != nil || input.LeaseID != claimed.LeaseID || input.Phase != "checking" || input.Progress != 25 {
			http.Error(w, "progress fields rejected", http.StatusBadRequest)
			return
		}
		writeControlTestJSON(w, http.StatusOK, marshalControlTestJSON(t, progressed))
	})
	mux.HandleFunc("POST /api/v1/minecraft/runner/runner-test/jobs/"+claimed.JobID+"/result", func(w http.ResponseWriter, r *http.Request) {
		resultCalls.Add(1)
		body := readControlTestBody(t, r)
		if verifySignedTestRequest(r, body, publicKey, now) != nil {
			http.Error(w, "result signature rejected", http.StatusForbidden)
			return
		}
		var input struct {
			LeaseID string `json:"leaseId"`
			State   string `json:"state"`
			RemoteJobResult
		}
		if json.Unmarshal(body, &input) != nil || input.LeaseID != claimed.LeaseID || input.State != "succeeded" ||
			!sameRemoteJobResult(input.RemoteJobResult, statusResult) {
			http.Error(w, "result fields rejected", http.StatusBadRequest)
			return
		}
		writeControlTestJSON(w, http.StatusOK, marshalControlTestJSON(t, completed))
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	identity.Origin = server.URL
	client := newTestControlClient(t, identity, privateKey, server, now.Add(110*time.Second))
	defer client.Close()
	job, _, found, err := client.Claim(context.Background())
	if err != nil || !found {
		t.Fatalf("Claim() found=%t err=%v", found, err)
	}
	progress, err := client.ReportProgress(context.Background(), job, 25)
	if err != nil || progress.State != "running" || progress.Progress != 25 {
		t.Fatalf("ReportProgress() = %#v, %v", progress, err)
	}
	result, err := client.ReportResult(context.Background(), progress, "succeeded", statusResult)
	if err != nil || result.State != "succeeded" || !sameRemoteJobResult(result.Result, statusResult) {
		t.Fatalf("ReportResult() = %#v, %v", result, err)
	}
	if claimCalls.Load() != 1 || progressCalls.Load() != 1 || resultCalls.Load() != 1 {
		t.Fatalf("request counts claim=%d progress=%d result=%d", claimCalls.Load(), progressCalls.Load(), resultCalls.Load())
	}
}

func TestControlClientAcceptsOnlyExactPlacementBoundReconciliationStatus(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, _, identity := controlTestIdentity(t, "https://unused.invalid")
	defer identity.Clear()
	placementPublicKey, placementPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(placementPrivateKey)
	identity.placementSigningPublicKey = append(ed25519.PublicKey(nil), placementPublicKey...)
	identity.placementSigningKeyID = minecraftremote.Ed25519KeyID(placementPublicKey)
	client, err := NewControlClient(identity, ControlOptions{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewControlClient(): %v", err)
	}
	defer client.Close()

	claimed := RemoteJob{JobID: strings.Repeat("a", 32), RunnerID: identity.RunnerID, ProfileID: "paper-main", Kind: "status",
		State: "leased", Phase: "claimed", AttemptCount: 1, LeaseID: strings.Repeat("b", 32),
		LeaseExpiresAt: now.Add(90 * time.Second), CreatedAt: now.Add(-time.Minute), UpdatedAt: now,
		PlacementRevision: 14, WorkloadEpoch: 9, PlacementJobID: strings.Repeat("c", 32),
		PlacementJobKind: minecraftremote.JobRemoteStop, PlacementPhase: minecraftremote.PhaseUncertain}
	if !client.validClaimedJob(claimed) {
		t.Fatalf("exact uncertain remote-stop status claim was rejected: %#v", claimed)
	}
	mutations := []struct {
		name   string
		mutate func(*RemoteJob)
	}{
		{name: "missing revision", mutate: func(job *RemoteJob) { job.PlacementRevision = 0 }},
		{name: "missing epoch", mutate: func(job *RemoteJob) { job.WorkloadEpoch = 0 }},
		{name: "revision overflow", mutate: func(job *RemoteJob) { job.PlacementRevision = uint64(math.MaxInt64) + 1 }},
		{name: "epoch overflow", mutate: func(job *RemoteJob) { job.WorkloadEpoch = uint64(math.MaxInt64) + 1 }},
		{name: "malformed workflow", mutate: func(job *RemoteJob) { job.PlacementJobID = "../workflow" }},
		{name: "wrong workflow kind", mutate: func(job *RemoteJob) { job.PlacementJobKind = minecraftremote.JobReturn }},
		{name: "wrong workflow phase", mutate: func(job *RemoteJob) { job.PlacementPhase = minecraftremote.PhaseStoppingTarget }},
		{name: "different configured runner", mutate: func(job *RemoteJob) { job.RunnerID = "runner-other" }},
		{name: "backup marker", mutate: func(job *RemoteJob) { job.BackupID = strings.Repeat("d", 32) }},
		{name: "start permit marker", mutate: func(job *RemoteJob) { job.Permit = &minecraftremote.StartPermit{} }},
		{name: "stop permit marker", mutate: func(job *RemoteJob) { job.StopPermit = &minecraftremote.RemoteStopPermit{} }},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			mutated := claimed
			test.mutate(&mutated)
			if client.validClaimedJob(mutated) {
				t.Fatalf("invalid reconciliation marker was accepted: %#v", mutated)
			}
		})
	}
	ordinary := claimed
	ordinary.PlacementRevision, ordinary.WorkloadEpoch = 0, 0
	ordinary.PlacementJobID, ordinary.PlacementJobKind, ordinary.PlacementPhase = "", "", ""
	if !client.validClaimedJob(ordinary) {
		t.Fatal("ordinary unmarked status job no longer passes the diagnostic claim validator")
	}
}

func TestControlClientUsesOnlyDedicatedFlatRemoteStopResult(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	publicKey, privateKey, identity := controlTestIdentity(t, "https://unused.invalid")
	defer clear(privateKey)
	placementPublicKey, placementPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(placementPrivateKey)
	identity.placementSigningPublicKey = append(ed25519.PublicKey(nil), placementPublicKey...)
	identity.placementSigningKeyID = minecraftremote.Ed25519KeyID(placementPublicKey)
	permit, err := minecraftremote.NewRemoteStopPermit("11111111111111111111111111111111", identity.RunnerID, "paper-main",
		strings.Repeat("e", 32), 9, now, now.Add(90*time.Second), strings.Repeat("f", 32), placementPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	permitSignature, err := minecraftremote.SignRemoteStopPermit(permit, placementPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	created := now.Add(-time.Minute)
	claimed := RemoteJob{JobID: strings.Repeat("a", 32), RunnerID: identity.RunnerID, ProfileID: permit.ProfileID, Kind: "stop",
		State: "leased", Phase: "claimed", AttemptCount: 1, LeaseID: strings.Repeat("b", 32), LeaseExpiresAt: now.Add(90 * time.Second),
		PlacementRevision: 7, WorkloadEpoch: permit.Epoch, PlacementJobID: permit.JobID, PlacementJobKind: minecraftremote.JobRemoteStop,
		PlacementPhase: minecraftremote.PhaseStoppingTarget, StopPermit: &permit, StopPermitSignature: permitSignature,
		CreatedAt: created, UpdatedAt: now}
	progressed := claimed
	progressed.State, progressed.Phase, progressed.Progress, progressed.UpdatedAt = "running", "stopping", 25, now.Add(time.Second)
	progressed.LeaseExpiresAt = progressed.UpdatedAt.Add(90 * time.Second)
	updatedAt := now.Add(3 * time.Second)
	finishedAt := updatedAt
	response := MinecraftRemoteStopResponse{Replayed: false}
	response.Placement.ProfileID, response.Placement.ActiveLocation = permit.ProfileID, "remote"
	response.Placement.TargetID, response.Placement.RuntimeState, response.Placement.Phase = identity.RunnerID, "stopped", "idle"
	response.Placement.Epoch, response.Placement.Revision = permit.Epoch, claimed.PlacementRevision+1
	response.Job.JobID, response.Job.RunnerID, response.Job.ProfileID = claimed.JobID, identity.RunnerID, permit.ProfileID
	response.Job.Kind, response.Job.State, response.Job.Phase, response.Job.Progress = "stop", "succeeded", "completed", 100
	response.Job.PlacementJobID, response.Job.PlacementJobKind = permit.JobID, string(minecraftremote.JobRemoteStop)
	response.Job.PlacementPhase, response.Job.PlacementRevision = string(minecraftremote.PhaseStoppingTarget), claimed.PlacementRevision
	response.Job.WorkloadEpoch, response.Job.CreatedAt, response.Job.UpdatedAt = permit.Epoch, created, updatedAt
	response.Job.FinishedAt = &finishedAt
	var resultCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/minecraft/runner/runner-test/jobs/"+claimed.JobID+"/stop-result", func(w http.ResponseWriter, r *http.Request) {
		resultCalls.Add(1)
		body := readControlTestBody(t, r)
		if verifySignedTestRequest(r, body, publicKey, now) != nil {
			http.Error(w, "stop result signature rejected", http.StatusForbidden)
			return
		}
		var input map[string]json.RawMessage
		if json.Unmarshal(body, &input) != nil || len(input) != 5 || string(input["leaseId"]) != `"`+claimed.LeaseID+`"` ||
			string(input["code"]) != `"stopped"` || string(input["runtimeState"]) != `"stopped"` ||
			string(input["profileId"]) != `"paper-main"` || string(input["workloadEpoch"]) != `9` {
			http.Error(w, "stop result body is not the strict flat contract", http.StatusBadRequest)
			return
		}
		writeControlTestJSON(w, http.StatusOK, marshalControlTestJSON(t, response))
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	identity.Origin = server.URL
	client := newTestControlClient(t, identity, privateKey, server, now.Add(time.Second))
	defer client.Close()
	if _, err := client.ReportStopResult(context.Background(), progressed, RemoteStopResult{Code: "stopped", RuntimeState: "stopped",
		ProfileID: "paper-main", WorkloadEpoch: permit.Epoch}); err != nil {
		t.Fatalf("ReportStopResult() = %v", err)
	}
	if _, err := client.ReportResult(context.Background(), progressed, "succeeded", RemoteJobResult{Code: "ok"}); err == nil {
		t.Fatal("generic result route accepted a remote-stop result")
	}
	if resultCalls.Load() != 1 {
		t.Fatalf("remote-stop route calls=%d; generic result should not reach the network", resultCalls.Load())
	}
}

func TestRunnerResultShapesMatchReadOnlyStatusAndPreflightContracts(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	statusJob := RemoteJob{ProfileID: "paper-main", Kind: "status"}
	status := RemoteJobResult{Code: "ok", RuntimeState: "running", HealthState: "ready", WorkloadEpoch: 4,
		ProfileID: "paper-main", ObservedAt: now}
	if !validRemoteJobResult(statusJob, "succeeded", status) {
		t.Fatal("valid status result was rejected")
	}
	for _, mutate := range []func(*RemoteJobResult){
		func(value *RemoteJobResult) { value.WorkloadEpoch = 0 },
		func(value *RemoteJobResult) { value.ProfileID = "other-profile" },
		func(value *RemoteJobResult) { value.Platform = "linux-arm64" },
		func(value *RemoteJobResult) { value.ObservedAt = time.Time{} },
		func(value *RemoteJobResult) { value.HealthState = "unknown-value" },
	} {
		invalid := status
		mutate(&invalid)
		if validRemoteJobResult(statusJob, "succeeded", invalid) {
			t.Fatalf("invalid status result was accepted: %#v", invalid)
		}
	}
	preflightJob := RemoteJob{ProfileID: "paper-main", Kind: "preflight"}
	preflight := RemoteJobResult{Code: "ok", ProfileID: "paper-main", ObservedAt: now, Platform: "linux-amd64",
		SupportedJavaMajor: 21, AvailableMemoryMiB: 4096, AvailableDiskBytes: 10 << 30, HearthsideVersion: "1.2.3"}
	if !validRemoteJobResult(preflightJob, "succeeded", preflight) {
		t.Fatal("valid preflight result was rejected")
	}
	for _, mutate := range []func(*RemoteJobResult){
		func(value *RemoteJobResult) { value.SupportedJavaMajor = 19 },
		func(value *RemoteJobResult) { value.AvailableMemoryMiB = 0 },
		func(value *RemoteJobResult) { value.AvailableDiskBytes = 0 },
		func(value *RemoteJobResult) { value.RuntimeState = "stopped" },
		func(value *RemoteJobResult) { value.HearthsideVersion = "../../bad" },
	} {
		invalid := preflight
		mutate(&invalid)
		if validRemoteJobResult(preflightJob, "succeeded", invalid) {
			t.Fatalf("invalid preflight result was accepted: %#v", invalid)
		}
	}
	if validRemoteJobResult(statusJob, "failed", RemoteJobResult{Code: "unavailable", RuntimeState: "running"}) {
		t.Fatal("failed result accepted extra runtime metadata")
	}
}

func TestReconciliationStatusResultRequiresItsExactPlacementTuple(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	job := RemoteJob{RunnerID: "runner-test", ProfileID: "paper-main", Kind: "status", PlacementRevision: 14,
		WorkloadEpoch: 9, PlacementJobID: strings.Repeat("c", 32), PlacementJobKind: minecraftremote.JobRemoteStop,
		PlacementPhase: minecraftremote.PhaseUncertain}
	for _, state := range []struct{ runtime, health string }{
		{runtime: "running", health: "ready"},
		{runtime: "running", health: "unready"},
		{runtime: "stopped", health: "unready"},
		{runtime: "stopped", health: "unknown"},
		{runtime: "unknown", health: "unknown"},
	} {
		result := RemoteJobResult{Code: "ok", RuntimeState: state.runtime, HealthState: state.health,
			WorkloadEpoch: job.WorkloadEpoch, ProfileID: job.ProfileID, ObservedAt: now}
		if !validRemoteJobResult(job, "succeeded", result) {
			t.Fatalf("valid bound status observation was rejected: %#v", result)
		}
	}
	for _, test := range []struct {
		name   string
		mutate func(*RemoteJobResult)
	}{
		{name: "wrong profile", mutate: func(result *RemoteJobResult) { result.ProfileID = "other-world" }},
		{name: "wrong epoch", mutate: func(result *RemoteJobResult) { result.WorkloadEpoch++ }},
		{name: "missing timestamp", mutate: func(result *RemoteJobResult) { result.ObservedAt = time.Time{} }},
		{name: "stopped ready contradiction", mutate: func(result *RemoteJobResult) { result.RuntimeState, result.HealthState = "stopped", "ready" }},
		{name: "arbitrary platform field", mutate: func(result *RemoteJobResult) { result.Platform = "linux-amd64" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := RemoteJobResult{Code: "ok", RuntimeState: "stopped", HealthState: "unready",
				WorkloadEpoch: job.WorkloadEpoch, ProfileID: job.ProfileID, ObservedAt: now}
			test.mutate(&result)
			if validRemoteJobResult(job, "succeeded", result) {
				t.Fatalf("invalid bound observation was accepted: %#v", result)
			}
		})
	}
	failed := unavailableReconciliationStatusResult(job)
	if !validRemoteJobResult(job, "failed", failed) {
		t.Fatalf("typed unavailable result was rejected: %#v", failed)
	}
	failedMutations := []func(*RemoteJobResult){
		func(result *RemoteJobResult) { result.Code = "preflight_failed" },
		func(result *RemoteJobResult) { result.ProfileID = "" },
		func(result *RemoteJobResult) { result.WorkloadEpoch = 0 },
		func(result *RemoteJobResult) { result.HealthState = "" },
		func(result *RemoteJobResult) { result.ObservedAt = now },
	}
	for _, mutate := range failedMutations {
		invalid := failed
		mutate(&invalid)
		if validRemoteJobResult(job, "failed", invalid) {
			t.Fatalf("malformed unavailable result was accepted: %#v", invalid)
		}
	}
}

func TestControlClientRejectsBadTransportResponsesAndDoesNotFollowRedirects(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	publicKey, privateKey, identity := controlTestIdentity(t, "https://unused.invalid")
	defer clear(privateKey)
	validJob := RemoteJob{JobID: strings.Repeat("a", 32), RunnerID: "runner-test", ProfileID: "paper-main", Kind: "status",
		State: "leased", Phase: "claimed", AttemptCount: 1, LeaseID: strings.Repeat("b", 32),
		LeaseExpiresAt: now.Add(90 * time.Second), CreatedAt: now.Add(-24 * time.Hour), UpdatedAt: now}
	validResponse := marshalControlTestJSON(t, validJob)
	for _, test := range []struct {
		name   string
		status int
		body   string
		cache  bool
	}{
		{name: "wrong status", status: http.StatusServiceUnavailable, body: validResponse, cache: true},
		{name: "malformed JSON", status: http.StatusOK, body: `{"jobId":`, cache: true},
		{name: "duplicate field", status: http.StatusOK, body: `{"jobId":"a","jobId":"b"}`, cache: true},
		{name: "unknown field", status: http.StatusOK, body: strings.TrimSuffix(validResponse, "}") + `,"extra":"value"}`, cache: true},
		{name: "oversized body", status: http.StatusOK, body: strings.Repeat("x", maxControlBodyBytes+1), cache: true},
		{name: "missing cache policy", status: http.StatusOK, body: validResponse},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.cache {
					w.Header().Set("Cache-Control", "private, no-store")
				}
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			defer server.Close()
			identity.Origin = server.URL
			client := newTestControlClient(t, identity, privateKey, server, now)
			defer client.Close()
			if _, _, found, err := client.Claim(context.Background()); err == nil || found {
				t.Fatalf("Claim() accepted an invalid response: found=%t err=%v", found, err)
			}
		})
	}

	var targetCalls atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalls.Add(1)
		writeControlTestJSON(w, http.StatusNoContent, "")
	}))
	defer target.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validSignedControlTestBody(r, publicKey, now, `{"protocolVersion":1}`) {
			http.Error(w, "signature rejected", http.StatusForbidden)
			return
		}
		http.Redirect(w, r, target.URL+"/api/v1/minecraft/runner/runner-test/jobs/claim", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	identity.Origin = redirect.URL
	client := newTestControlClient(t, identity, privateKey, redirect, now)
	defer client.Close()
	if _, _, found, err := client.Claim(context.Background()); err == nil || found || targetCalls.Load() != 0 {
		t.Fatalf("redirect was followed or accepted: found=%t err=%v targetCalls=%d", found, err, targetCalls.Load())
	}
}

func TestControlClientRejectsInsecureOriginsAndHonorsCancellation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	publicKey, privateKey, identity := controlTestIdentity(t, "http://homeos.example")
	defer clear(privateKey)
	identity.signingPublicKey = publicKey
	identity.signingPrivateKey = privateKey
	if _, err := NewControlClient(identity, ControlOptions{Now: func() time.Time { return now }}); err == nil {
		t.Fatal("runner control accepted a non-HTTPS origin")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(500 * time.Millisecond):
		}
	}))
	defer server.Close()
	identity.Origin = server.URL
	client := newTestControlClient(t, identity, privateKey, server, now)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, _, _, err := client.Claim(ctx); err == nil || !errors.Is(err, ErrControlUnavailable) || time.Since(started) > time.Second {
		t.Fatalf("Claim() cancellation error=%v elapsed=%s", err, time.Since(started))
	}
	client.Close()
	client.mu.Lock()
	closed, keyCleared, ageIdentityCleared := client.closed, len(client.key) == 0, client.identity.ageIdentity == ""
	client.mu.Unlock()
	if !closed || !keyCleared || !ageIdentityCleared {
		t.Fatal("Close did not clear sensitive runner identity material")
	}
	if _, _, _, err := client.Claim(context.Background()); !errors.Is(err, ErrControlUnavailable) {
		t.Fatalf("Claim() after Close error=%v", err)
	}
}

func controlTestIdentity(t *testing.T, origin string) (ed25519.PublicKey, ed25519.PrivateKey, Identity) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := Identity{Origin: origin, RunnerID: "runner-test", Status: "paired",
		signingPublicKey: append(ed25519.PublicKey(nil), publicKey...), signingPrivateKey: append(ed25519.PrivateKey(nil), privateKey...),
		ageIdentity: "AGE-SECRET-KEY-TEST"}
	return publicKey, privateKey, identity
}

func newTestControlClient(t *testing.T, identity Identity, privateKey ed25519.PrivateKey, server *httptest.Server, now time.Time) *ControlClient {
	t.Helper()
	identity.signingPrivateKey = append(ed25519.PrivateKey(nil), privateKey...)
	client, err := NewControlClient(identity, ControlOptions{TrustedRoots: tlsRoots(t, server), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewControlClient(): %v", err)
	}
	return client
}

func readControlTestBody(t *testing.T, r *http.Request) []byte {
	t.Helper()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxControlBodyBytes+1))
	if err != nil || len(body) == 0 || len(body) > maxControlBodyBytes {
		t.Fatalf("invalid control request body length=%d err=%v", len(body), err)
	}
	return body
}

func validSignedControlTestBody(r *http.Request, publicKey ed25519.PublicKey, now time.Time, expectedBody string) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxControlBodyBytes+1))
	return err == nil && string(body) == expectedBody && len(body) <= maxControlBodyBytes &&
		r.URL.RawQuery == "" && !r.URL.ForceQuery && verifySignedTestRequest(r, body, publicKey, now) == nil
}

func writeControlTestJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if body != "" {
		_, _ = io.WriteString(w, body)
	}
}

func marshalControlTestJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
