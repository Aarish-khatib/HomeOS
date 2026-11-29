package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"homeos/internal/minecraft/profile"
)

func TestMinecraftClientJobCreateClaimCompleteAndOwnerRead(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	input := newMinecraftClientJobInput(now)
	job := newMinecraftClientJob(owner, worker.ID, input, "launch-request-key-001")
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-job-create-req-0001", "minecraft.client.job.create"))
	if err != nil || created.State != "queued" || created.Input == nil {
		t.Fatalf("create = %#v, %v", created, err)
	}
	if _, err := db.GetMinecraftClientJob(ctx, "another-owner", created.ID); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("foreign status error = %v", err)
	}
	// A lost HTTP response can safely replay the same idempotency key.
	job.ID = strings.Repeat("b", 32)
	replayed, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-job-create-req-0002", "minecraft.client.job.create"))
	if err != nil || replayed.ID != created.ID {
		t.Fatalf("idempotent replay = %#v, %v", replayed, err)
	}
	changedInput := input
	changedInput.AccountID = "987654321"
	job = newMinecraftClientJob(owner, worker.ID, changedInput, created.RequestKey)
	if _, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-job-create-req-0003", "minecraft.client.job.create")); !errors.Is(err, ErrWorkerJobConflict) {
		t.Fatalf("changed replay error = %v", err)
	}
	leaseHash := strings.Repeat("c", 64)
	claimed, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-claim-request-00001", leaseHash, now)
	if err != nil || !ok || claimed.ID != created.ID || claimed.Attempt != 1 || claimed.LeaseTokenHash != leaseHash || len(claimed.Input) == 0 {
		t.Fatalf("claim = %#v, %v, %v", claimed, ok, err)
	}
	result, _ := json.Marshal(minecraftClientJobResult{Status: "started", InstanceID: input.InstanceID, SessionMode: input.SessionMode, StartedAt: now.Format(time.RFC3339Nano)})
	event := minecraftClientJobAudit(owner, created.ID, "minecraft-complete-request-0001", "minecraft.client.job.complete")
	event.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, event.RequestID, leaseHash, result, now.Add(time.Second), event); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.State != "succeeded" || len(got.Input) != 0 || len(got.Result) == 0 || got.LeaseTokenHash != "" || got.OwnerSubject != "" {
		t.Fatalf("owner status = %#v, %v", got, err)
	}
	var audits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.client.job.create'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("create audit count=%d err=%v", audits, err)
	}
}

func TestMinecraftClientJobStrictInputResultAndAuditAtomicity(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	input := newMinecraftClientJobInput(now)
	job := newMinecraftClientJob(owner, worker.ID, input, "strict-input-key-001")
	job.Input = append(job.Input[:len(job.Input)-1], []byte(`,"unexpected":true}`)...)
	if _, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-job-create-req-0004", "minecraft.client.job.create")); err == nil {
		t.Fatal("unknown input property was accepted")
	}
	job = newMinecraftClientJob(owner, worker.ID, input, "strict-input-key-002")
	if _, err := db.CreateMinecraftClientJob(ctx, job, AuditEvent{RequestID: "bad-audit", ActorSubject: owner, DeviceID: "owner-device",
		Action: "wrong.action", Target: job.ID, Result: "success"}); err == nil {
		t.Fatal("invalid create audit was accepted")
	}
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-job-create-req-0005", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	leaseHash := strings.Repeat("d", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-claim-request-00002", leaseHash, now); err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	badResult := []byte(`{"status":"started","instanceId":"` + input.InstanceID + `","sessionMode":"online","startedAt":"` + now.Format(time.RFC3339Nano) + `","extra":1}`)
	event := minecraftClientJobAudit(owner, created.ID, "minecraft-complete-request-0002", "minecraft.client.job.complete")
	event.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, event.RequestID, leaseHash, badResult, now.Add(time.Second), event); !errors.Is(err, ErrWorkerJobConflict) {
		t.Fatalf("unknown result property error = %v", err)
	}
	var state string
	if err := db.db.QueryRowContext(ctx, `SELECT state FROM minecraft_client_jobs WHERE job_id=?`, created.ID).Scan(&state); err != nil || state != "leased" {
		t.Fatalf("failed completion changed state to %q, err=%v", state, err)
	}
	var completeAudits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.client.job.complete'`).Scan(&completeAudits); err != nil || completeAudits != 0 {
		t.Fatalf("failed completion audit count=%d err=%v", completeAudits, err)
	}
}

func TestMinecraftClientJobCreateRollsBackWhenAuditFails(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_minecraft_client_job_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.client.job.create' BEGIN SELECT RAISE(FAIL,'injected audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	job := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(time.Now().UTC().Truncate(time.Second)), "audit-rollback-key-001")
	if _, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-job-create-req-0008", "minecraft.client.job.create")); err == nil {
		t.Fatal("job was created without its audit row")
	}
	var count int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM minecraft_client_jobs WHERE job_id=?`, job.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("job survived failed audit: count=%d err=%v", count, err)
	}
}

func TestMinecraftClientJobRequiresCapabilityAndRevocationCancelsQueue(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(now), "capability-check-key-01")
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_workers SET capabilities_json='["cpu.word-count"]' WHERE worker_id=?`, worker.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-job-create-req-0009", "minecraft.client.job.create")); !errors.Is(err, ErrWorkerJobIncompatible) {
		t.Fatalf("incompatible worker error = %v", err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE homeos_workers SET capabilities_json='["minecraft.client"]' WHERE worker_id=?`, worker.ID); err != nil {
		t.Fatal(err)
	}
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-job-create-req-0010", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetWorkerState(ctx, owner, worker.ID, "revoked", AuditEvent{RequestID: "minecraft-worker-revoke-0001", ActorSubject: owner,
		DeviceID: "owner-device", Action: "worker.revoke", Target: worker.ID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.State != "cancelled" {
		t.Fatalf("revoked queued job = %#v, %v", got, err)
	}
}

func TestMinecraftClientJobExpiredLeaseAndQueuedCancellation(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(now), "lease-expiry-key-001")
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-job-create-req-0006", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= MaxWorkerJobAttempts; attempt++ {
		claimTime := now.Add(time.Duration(attempt-1) * 3 * time.Minute)
		_, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-claim-expiry-request-000"+string(rune('0'+attempt)), strings.Repeat(string(rune('a'+attempt)), 64), claimTime)
		if err != nil || !ok {
			t.Fatalf("claim attempt %d = %v, %v", attempt, ok, err)
		}
	}
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-claim-expiry-request-0004", strings.Repeat("e", 64), now.Add(9*time.Minute)); err != nil || ok {
		t.Fatalf("post-expiry poll = %v, %v", ok, err)
	}
	got, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.State != "needs-reconciliation" {
		t.Fatalf("expired launch = %#v, %v", got, err)
	}
	var result minecraftClientJobResult
	if err := json.Unmarshal(got.Result, &result); err != nil || result.Status != "needs-reconciliation" || result.ErrorCode != "outcome_uncertain" {
		t.Fatalf("expired result = %#v, %v", result, err)
	}

	queued := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(now), "queued-cancel-key-001")
	queued.ID = strings.Repeat("e", 32)
	created, err = db.CreateMinecraftClientJob(ctx, queued, minecraftClientJobAudit(owner, queued.ID, "minecraft-job-create-req-0007", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	if state, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, created.ID, minecraftClientJobAudit(owner, created.ID, "minecraft-cancel-request-00001", "minecraft.client.job.cancel")); err != nil || state != "cancelled" {
		t.Fatal(err)
	}
	got, err = db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.State != "cancelled" {
		t.Fatalf("cancelled job = %#v, %v", got, err)
	}
	if state, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, created.ID,
		minecraftClientJobAudit(owner, created.ID, "minecraft-cancel-request-retry", "minecraft.client.job.cancel")); err != nil || state != "cancelled" {
		t.Fatalf("repeat queued cancellation = %q, %v", state, err)
	}
	var cancelAudits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.client.job.cancel' AND target=?`, created.ID).Scan(&cancelAudits); err != nil || cancelAudits != 2 {
		t.Fatalf("repeat cancellation audit count=%d err=%v", cancelAudits, err)
	}
	rollback := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(now), "cancel-audit-rollback-key")
	rollback.ID = strings.Repeat("6", 32)
	rollback, err = db.CreateMinecraftClientJob(ctx, rollback, minecraftClientJobAudit(owner, rollback.ID, "cancel-audit-rollback-create", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_minecraft_cancel_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='minecraft.client.job.cancel' BEGIN SELECT RAISE(FAIL,'injected cancellation audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, rollback.ID,
		minecraftClientJobAudit(owner, rollback.ID, "cancel-audit-rollback-request", "minecraft.client.job.cancel")); err == nil {
		t.Fatal("queued cancellation succeeded without its audit")
	}
	var rollbackState string
	if err := db.db.QueryRowContext(ctx, `SELECT state FROM minecraft_client_jobs WHERE job_id=?`, rollback.ID).Scan(&rollbackState); err != nil || rollbackState != "queued" {
		t.Fatalf("failed-audit cancellation state=%q err=%v", rollbackState, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_minecraft_cancel_audit`); err != nil {
		t.Fatal(err)
	}
}

func TestMinecraftClientInstallJobStrictSchemaAndCompletion(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	input := newMinecraftClientInstallInput(now)
	job := newMinecraftClientInstallJob(owner, worker.ID, input, "install-profile-key-001")
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-install-create-0001", "minecraft.client.job.create"))
	if err != nil || created.Type != MinecraftClientInstallProfile {
		t.Fatalf("install create = %#v, %v", created, err)
	}
	badInput := append(append([]byte(nil), job.Input[:len(job.Input)-1]...), []byte(`,"accountId":"123456789"}`)...)
	badJob := job
	badJob.ID = strings.Repeat("b", 32)
	badJob.RequestKey = "install-profile-key-002"
	badJob.Input = badInput
	if _, err := db.CreateMinecraftClientJob(ctx, badJob, minecraftClientJobAudit(owner, badJob.ID, "minecraft-install-create-0002", "minecraft.client.job.create")); err == nil {
		t.Fatal("install accepted launch-only account field")
	}
	badJob = job
	badJob.Type = "minecraft.client.arbitrary"
	badJob.ID = strings.Repeat("c", 32)
	badJob.RequestKey = "install-profile-key-003"
	if _, err := db.CreateMinecraftClientJob(ctx, badJob, minecraftClientJobAudit(owner, badJob.ID, "minecraft-install-create-0003", "minecraft.client.job.create")); err == nil {
		t.Fatal("unsupported operation was accepted")
	}
	leaseHash := strings.Repeat("f", 64)
	claimed, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-install-claim-00001", leaseHash, now)
	if err != nil || !ok || claimed.Type != MinecraftClientInstallProfile || claimed.ID != created.ID || claimed.LeaseStartedAt == nil {
		t.Fatalf("install claim = %#v, %v, %v", claimed, ok, err)
	}
	result := minecraftClientJobResult{Status: "installed", InstanceID: input.InstanceID, GameVersion: input.Instance.GameVersion,
		Loader: minecraftClientLoaderResult(input.Instance.Loader), CompletedAt: now.Format(time.RFC3339Nano)}
	resultJSON, _ := json.Marshal(result)
	event := minecraftClientJobAudit(owner, created.ID, "minecraft-install-complete-0001", "minecraft.client.job.complete")
	event.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, event.RequestID, leaseHash, resultJSON, now.Add(time.Second), event); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.State != "succeeded" || got.Result == nil || got.LeaseStartedAt != nil {
		t.Fatalf("install completion = %#v, %v", got, err)
	}
	var completed minecraftClientJobResult
	if err := json.Unmarshal(got.Result, &completed); err != nil || completed.Status != "installed" || completed.Loader != "vanilla" {
		t.Fatalf("install result = %#v, %v", completed, err)
	}
	wrong := minecraftClientJobResult{Status: "installed", InstanceID: input.InstanceID, GameVersion: "different", Loader: "vanilla", CompletedAt: now.Format(time.RFC3339Nano)}
	wrongJSON, _ := json.Marshal(wrong)
	if _, _, err := validateMinecraftClientInstallResult(wrongJSON, input); err == nil {
		t.Fatal("install result for another game version was accepted")
	}
	if _, _, err := validateMinecraftClientInstallResult([]byte(`{"status":"needs-reconciliation","instanceId":"`+input.InstanceID+`","errorCode":"install_timeout"}`), input); err == nil {
		t.Fatal("needs-reconciliation accepted a non-uncertain error code")
	}
	if _, _, err := validateMinecraftClientInstallResult([]byte(`{"status":"failed","instanceId":"`+input.InstanceID+`","errorCode":"install_timeout"}`), input); err != nil {
		t.Fatalf("closed install failure code was rejected: %v", err)
	}
}

func TestMinecraftJavaProvisionJobStrictSchemaProgressAndCompletion(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	input := newMinecraftClientJavaProvisionInput(now)
	raw, _ := json.Marshal(input)
	job := MinecraftClientJob{ID: strings.Repeat("d", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: "java-provision-key-0001", Type: MinecraftClientProvisionJava, Input: raw}
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "java-provision-create-001", "minecraft.client.job.create"))
	if err != nil || created.Type != MinecraftClientProvisionJava {
		t.Fatalf("Java provisioning create = %#v, %v", created, err)
	}
	badSystem := input
	badSystem.Instance.Java = profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}
	badSystem.Instance.Paths.Runtime = "runtime"
	badRaw, _ := json.Marshal(badSystem)
	badJob := job
	badJob.ID, badJob.RequestKey, badJob.Input = strings.Repeat("e", 32), "java-provision-system-001", badRaw
	if _, err := db.CreateMinecraftClientJob(ctx, badJob, minecraftClientJobAudit(owner, badJob.ID, "java-provision-bad-system", "minecraft.client.job.create")); err == nil {
		t.Fatal("Java provisioning accepted a system Java profile")
	}

	leaseHash := strings.Repeat("a", 64)
	claimed, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "java-provision-claim-001", leaseHash, now)
	if err != nil || !ok || claimed.ID != job.ID || claimed.Type != MinecraftClientProvisionJava {
		t.Fatalf("Java provisioning claim = %#v, %v, %v", claimed, ok, err)
	}
	progress := MinecraftClientJobProgress{Phase: "downloading", CompletedBytes: ptrInt64(8), TotalBytes: ptrInt64(16)}
	if err := db.UpdateMinecraftClientJobProgress(ctx, worker.ID, job.ID, "java-provision-progress-001", leaseHash, progress, now.Add(time.Second)); err != nil {
		t.Fatalf("Java provisioning progress rejected: %v", err)
	}
	result := minecraftClientJavaProvisionResult{Status: "provisioned", InstanceID: input.InstanceID,
		JavaMajorVersion: input.Instance.Java.MajorVersion, CompletedAt: now.Add(2 * time.Second).Format(time.RFC3339Nano)}
	resultJSON, _ := json.Marshal(result)
	event := minecraftClientJobAudit(owner, job.ID, "java-provision-complete-001", "minecraft.client.job.complete")
	event.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, job.ID, event.RequestID, leaseHash, resultJSON, now.Add(2*time.Second), event); err != nil {
		t.Fatalf("Java provisioning completion rejected: %v", err)
	}
	stored, err := db.GetMinecraftClientJob(ctx, owner, job.ID)
	if err != nil || stored.State != "succeeded" || stored.Progress == nil || stored.Progress.Phase != "downloading" {
		t.Fatalf("completed Java job/progress = %#v, %v", stored, err)
	}
	if _, _, err := validateMinecraftClientJavaProvisionResult([]byte(`{"status":"provisioned","instanceId":"`+input.InstanceID+`","javaMajorVersion":17,"completedAt":"`+result.CompletedAt+`"}`), input); err == nil {
		t.Fatal("Java provisioning accepted a mismatched runtime version")
	}
	if _, _, err := validateMinecraftClientJavaProvisionResult([]byte(`{"status":"provisioned","instanceId":"`+input.InstanceID+`","javaMajorVersion":21,"completedAt":"`+result.CompletedAt+`","runtimePath":"/tmp/java"}`), input); err == nil {
		t.Fatal("Java provisioning accepted a path-bearing result")
	}
}

func TestMinecraftClientInstallExpiryIsOperationSpecific(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	input := newMinecraftClientInstallInput(now)
	job := newMinecraftClientInstallJob(owner, worker.ID, input, "install-expiry-key-001")
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-install-expire-create", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= MaxWorkerJobAttempts; attempt++ {
		claimAt := now.Add(time.Duration(attempt-1) * 3 * time.Minute)
		requestID := fmt.Sprintf("minecraft-install-expire-claim-%02d", attempt)
		if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, requestID, strings.Repeat(string(rune('c'+attempt)), 64), claimAt); err != nil || !ok {
			t.Fatalf("install claim attempt %d = %v, %v", attempt, ok, err)
		}
	}
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-install-expire-claim-04", strings.Repeat("f", 64), now.Add(9*time.Minute)); err != nil || ok {
		t.Fatalf("install post-expiry claim = %v, %v", ok, err)
	}
	got, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.State != "needs-reconciliation" || got.LeaseStartedAt != nil || got.LeaseExpiresAt != nil {
		t.Fatalf("expired install = %#v, %v", got, err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(got.Result, &fields); err != nil || !hasExactJSONKeys(fields, "status", "instanceId", "errorCode") ||
		string(fields["errorCode"]) != `"outcome_uncertain"` {
		t.Fatalf("expired install result fields=%v err=%v", fields, err)
	}
}

func TestMinecraftClientSessionControlBindsSuccessfulLaunchAndStrictResults(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	launchInput := newMinecraftClientJobInput(now)
	launchJob := newMinecraftClientJob(owner, worker.ID, launchInput, "session-control-launch-001")
	launchJob, err := db.CreateMinecraftClientJob(ctx, launchJob, minecraftClientJobAudit(owner, launchJob.ID, "minecraft-session-launch-create", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	lease := strings.Repeat("a", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-session-launch-claim", lease, now); err != nil || !ok {
		t.Fatalf("launch claim = %v, %v", ok, err)
	}
	launchResult, _ := json.Marshal(minecraftClientJobResult{Status: "started", InstanceID: launchInput.InstanceID,
		SessionMode: "online", StartedAt: now.Format(time.RFC3339Nano)})
	completeEvent := minecraftClientJobAudit(owner, launchJob.ID, "minecraft-session-launch-complete", "minecraft.client.job.complete")
	completeEvent.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, launchJob.ID, completeEvent.RequestID, lease, launchResult, now.Add(time.Second), completeEvent); err != nil {
		t.Fatal(err)
	}
	newID := strings.Repeat("d", 32)
	statusJob, err := db.CreateMinecraftClientSessionControlJob(ctx, owner, worker.ID, launchJob.ID, newID, "session-status-request-key-001",
		MinecraftClientStatusSession, minecraftClientJobAudit(owner, newID, "minecraft-session-status-create", "minecraft.client.job.create"))
	if err != nil || statusJob.Type != MinecraftClientStatusSession || statusJob.State != "queued" {
		t.Fatalf("status create = %#v err=%v", statusJob, err)
	}
	var copied minecraftClientSessionInput
	if err := decodeStrictJSON(statusJob.Input, &copied); err != nil || copied.TargetLaunchJobID != launchJob.ID ||
		copied.InstanceID != launchInput.InstanceID || !copied.ExpectedUpdatedAt.Equal(launchInput.ExpectedUpdatedAt) || copied.Instance != launchInput.Instance {
		t.Fatalf("copied session snapshot = %#v err=%v", copied, err)
	}
	unknownInput := append(append([]byte(nil), statusJob.Input[:len(statusJob.Input)-1]...), []byte(`,"pid":123}`)...)
	if _, _, err := validateMinecraftClientSessionInput(MinecraftClientStatusSession, unknownInput); err == nil {
		t.Fatal("session input accepted caller-supplied process identity")
	}
	replay, err := db.CreateMinecraftClientSessionControlJob(ctx, owner, worker.ID, launchJob.ID, strings.Repeat("e", 32),
		"session-status-request-key-001", MinecraftClientStatusSession,
		minecraftClientJobAudit(owner, strings.Repeat("e", 32), "minecraft-session-status-replay", "minecraft.client.job.create"))
	if err != nil || replay.ID != statusJob.ID {
		t.Fatalf("session idempotent replay = %#v err=%v", replay, err)
	}
	var createAudits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.client.job.create' AND target=?`, statusJob.ID).Scan(&createAudits); err != nil || createAudits != 1 {
		t.Fatalf("session create audit count=%d err=%v", createAudits, err)
	}
	if _, err := db.CreateMinecraftClientSessionControlJob(ctx, "foreign-owner", worker.ID, launchJob.ID, strings.Repeat("f", 32),
		"session-foreign-owner-key-001", MinecraftClientStopSession,
		minecraftClientJobAudit("foreign-owner", strings.Repeat("f", 32), "minecraft-session-foreign", "minecraft.client.job.create")); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("foreign owner error = %v", err)
	}
	if _, err := db.CreateMinecraftClientSessionControlJob(ctx, owner, "unpaired-worker", launchJob.ID, strings.Repeat("f", 32),
		"session-foreign-worker-key-001", MinecraftClientStopSession,
		minecraftClientJobAudit(owner, strings.Repeat("f", 32), "minecraft-session-foreign-worker", "minecraft.client.job.create")); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("foreign worker error = %v", err)
	}
	statusLease := strings.Repeat("b", 64)
	claimed, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-session-status-claim", statusLease, now.Add(2*time.Second))
	if err != nil || !ok || claimed.ID != statusJob.ID {
		t.Fatalf("status claim = %#v, %v, %v", claimed, ok, err)
	}
	statusResult, _ := json.Marshal(minecraftClientJobResult{TargetLaunchJobID: launchJob.ID, InstanceID: launchInput.InstanceID,
		Status: "running", ObservedAt: now.Format(time.RFC3339Nano)})
	statusComplete := minecraftClientJobAudit(owner, statusJob.ID, "minecraft-session-status-complete", "minecraft.client.job.complete")
	statusComplete.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, statusJob.ID, statusComplete.RequestID, statusLease, statusResult,
		now.Add(3*time.Second), statusComplete); err != nil {
		t.Fatal(err)
	}
	var completionAudits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.client.job.complete' AND target=?`, statusJob.ID).Scan(&completionAudits); err != nil || completionAudits != 1 {
		t.Fatalf("session completion audit count=%d err=%v", completionAudits, err)
	}
	invalidStatus := []byte(`{"targetLaunchJobId":"` + launchJob.ID + `","instanceId":"` + launchInput.InstanceID +
		`","status":"running","observedAt":"` + now.Format(time.RFC3339Nano) + `","pid":123}`)
	if _, _, err := validateMinecraftClientJobResultForType(MinecraftClientStatusSession, statusJob.Input, invalidStatus); err == nil {
		t.Fatal("session status result accepted PID field")
	}
	stopJob, err := db.CreateMinecraftClientSessionControlJob(ctx, owner, worker.ID, launchJob.ID, strings.Repeat("e", 32),
		"session-stop-request-key-001", MinecraftClientStopSession,
		minecraftClientJobAudit(owner, strings.Repeat("e", 32), "minecraft-session-stop-create", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, stopJob.ID,
		minecraftClientJobAudit(owner, stopJob.ID, "minecraft-session-stop-cancel", "minecraft.client.job.cancel")); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetMinecraftClientJob(ctx, owner, stopJob.ID)
	if err != nil || got.State != "cancelled" || got.Input != nil {
		t.Fatalf("cancelled stop job = %#v err=%v", got, err)
	}
}

func TestMinecraftClientSessionControlRejectsIncompleteOrForeignLaunch(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	queued := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(now), "uncompleted-launch-key-001")
	queued, err := db.CreateMinecraftClientJob(ctx, queued, minecraftClientJobAudit(owner, queued.ID, "minecraft-session-incomplete-create", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateMinecraftClientSessionControlJob(ctx, owner, worker.ID, queued.ID, strings.Repeat("d", 32),
		"session-incomplete-key-001", MinecraftClientStatusSession,
		minecraftClientJobAudit(owner, strings.Repeat("d", 32), "minecraft-session-incomplete", "minecraft.client.job.create")); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("uncompleted launch error = %v", err)
	}
}

func TestMinecraftClientSessionFailuresPersistOnlyAllowlistedOutcome(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	started := time.Now().UTC().Truncate(time.Second)
	launch := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(started), "session-failure-launch-key")
	launch, err := db.CreateMinecraftClientJob(ctx, launch, minecraftClientJobAudit(owner, launch.ID, "minecraft-session-failure-launch", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	lease := strings.Repeat("a", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-session-failure-launch-claim", lease, started); err != nil || !ok {
		t.Fatalf("launch claim=%v err=%v", ok, err)
	}
	launchResult, _ := json.Marshal(minecraftClientJobResult{Status: "started", InstanceID: strings.Repeat("1", 32), SessionMode: "online", StartedAt: started.Format(time.RFC3339Nano)})
	launchAudit := minecraftClientJobAudit(owner, launch.ID, "minecraft-session-failure-launch-done", "minecraft.client.job.complete")
	launchAudit.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, launch.ID, launchAudit.RequestID, lease, launchResult, started.Add(time.Second), launchAudit); err != nil {
		t.Fatal(err)
	}
	for index, status := range []string{"failed", "needs-reconciliation"} {
		jobID := strings.Repeat(string(rune('e'+index)), 32)
		jobType := MinecraftClientStatusSession
		if index == 1 {
			jobType = MinecraftClientStopSession
		}
		job, err := db.CreateMinecraftClientSessionControlJob(ctx, owner, worker.ID, launch.ID, jobID,
			fmt.Sprintf("session-failure-request-key-%02d", index), jobType,
			minecraftClientJobAudit(owner, jobID, fmt.Sprintf("minecraft-session-failure-create-%02d", index), "minecraft.client.job.create"))
		if err != nil {
			t.Fatal(err)
		}
		leaseHash := strings.Repeat(string(rune('b'+index)), 64)
		claimRequestID := fmt.Sprintf("minecraft-session-failure-claim-%02d", index)
		if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, claimRequestID, leaseHash, started.Add(2*time.Second+time.Duration(index)*time.Second)); err != nil || !ok {
			t.Fatalf("session claim %d=%v err=%v", index, ok, err)
		}
		input, _, _ := validateMinecraftClientSessionInput(jobType, job.Input)
		code := "profile_metadata_changed"
		if status == "needs-reconciliation" {
			code = "outcome_uncertain"
		}
		result, _ := json.Marshal(minecraftClientJobResult{Status: status, TargetLaunchJobID: launch.ID, InstanceID: input.InstanceID, ErrorCode: code})
		event := minecraftClientJobAudit(owner, jobID, fmt.Sprintf("minecraft-session-failure-complete-%02d", index), "minecraft.client.job.complete")
		event.DeviceID = worker.ID
		if err := db.CompleteMinecraftClientJob(ctx, worker.ID, jobID, event.RequestID, leaseHash, result, started.Add(3*time.Second+time.Duration(index)*time.Second), event); err != nil {
			t.Fatalf("session failure completion %d: %v", index, err)
		}
		stored, err := db.GetMinecraftClientJob(ctx, owner, jobID)
		wantState := status
		if status == "needs-reconciliation" {
			wantState = "needs-reconciliation"
		}
		if err != nil || stored.State != wantState || stored.ErrorCode != code {
			t.Fatalf("session failure %d = %#v err=%v", index, stored, err)
		}
	}
}

func TestMinecraftClientLeaseRenewalIsProofBoundAndCapped(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	started := time.Now().UTC().Truncate(time.Second)
	job := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(started), "lease-renew-key-001")
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-renew-create-0001", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	leaseHash := strings.Repeat("a", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-renew-claim-00001", leaseHash, started); err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	if _, _, err := db.ExtendMinecraftClientJobLease(ctx, worker.ID, created.ID, "minecraft-renew-bad-hash-0001", strings.Repeat("b", 64), started.Add(30*time.Second)); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("wrong lease token error = %v", err)
	}
	firstExpiry, cancelled, err := db.ExtendMinecraftClientJobLease(ctx, worker.ID, created.ID, "minecraft-renew-proof-00001", leaseHash, started.Add(time.Minute))
	if err != nil || cancelled || !firstExpiry.Equal(started.Add(3*time.Minute)) {
		t.Fatalf("first renewal expiry=%s err=%v", firstExpiry, err)
	}
	if _, _, err := db.ExtendMinecraftClientJobLease(ctx, worker.ID, created.ID, "minecraft-renew-proof-00001", leaseHash, started.Add(90*time.Second)); !errors.Is(err, ErrWorkerProofReplay) {
		t.Fatalf("replayed renewal error = %v", err)
	}
	for minute := 2; minute < 4*60; minute++ {
		now := started.Add(time.Duration(minute) * time.Minute)
		requestID := fmt.Sprintf("minecraft-renew-%03d-proof", minute)
		if _, _, err := db.ExtendMinecraftClientJobLease(ctx, worker.ID, created.ID, requestID, leaseHash, now); err != nil {
			t.Fatalf("renewal %d failed: %v", minute, err)
		}
	}
	deadline := started.Add(MinecraftClientJobMaxLeaseLifetime)
	last, cancelled, err := db.ExtendMinecraftClientJobLease(ctx, worker.ID, created.ID, "minecraft-renew-final-proof-001", leaseHash, deadline.Add(-time.Minute))
	if err != nil || cancelled || !last.Equal(deadline) {
		t.Fatalf("deadline renewal expiry=%s err=%v", last, err)
	}
	if _, _, err := db.ExtendMinecraftClientJobLease(ctx, worker.ID, created.ID, "minecraft-renew-after-deadline", leaseHash, deadline); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("renewal after deadline error = %v", err)
	}
	var storedExpiry, storedStarted string
	if err := db.db.QueryRowContext(ctx, `SELECT lease_expires_at,lease_started_at FROM minecraft_client_jobs WHERE job_id=?`, created.ID).Scan(&storedExpiry, &storedStarted); err != nil {
		t.Fatal(err)
	}
	parsedExpiry, _ := parseTimestamp(storedExpiry)
	parsedStarted, _ := parseTimestamp(storedStarted)
	if !parsedExpiry.Equal(deadline) || !parsedStarted.Equal(started) {
		t.Fatalf("stored lease expiry/start = %s/%s", parsedExpiry, parsedStarted)
	}
	var renewAudits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.client.job.lease-renew'`).Scan(&renewAudits); err != nil || renewAudits != 0 {
		t.Fatalf("lease renewal audit count=%d err=%v", renewAudits, err)
	}
}

func TestMinecraftClientInstallProgressIsLeaseBoundAndIndependent(t *testing.T) {
	zero := MinecraftClientJobProgress{Phase: "preparing", CompletedFiles: ptrInt64(0), TotalFiles: ptrInt64(0),
		CompletedBytes: ptrInt64(0), TotalBytes: ptrInt64(0)}
	zeroJSON, _ := json.Marshal(zero)
	if _, _, err := validateMinecraftClientJobProgress(zeroJSON); err != nil {
		t.Fatalf("zero-total progress was rejected: %v", err)
	}
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	started := time.Now().UTC().Truncate(time.Second)
	job := newMinecraftClientInstallJob(owner, worker.ID, newMinecraftClientInstallInput(started), "install-progress-key-001")
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "install-progress-create-0001", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	lease := strings.Repeat("e", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "install-progress-claim-00001", lease, started); err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	completedFiles, totalFiles := int64(3), int64(12)
	completedBytes, totalBytes := int64(1024), int64(8192)
	progress := MinecraftClientJobProgress{Phase: "downloading", CompletedFiles: &completedFiles, TotalFiles: &totalFiles,
		CompletedBytes: &completedBytes, TotalBytes: &totalBytes}
	firstAt := started.Add(2 * time.Second)
	if err := db.UpdateMinecraftClientJobProgress(ctx, worker.ID, created.ID, "install-progress-report-0001", lease, progress, firstAt); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.Progress == nil || got.ProgressUpdatedAt == nil || got.Progress.Phase != "downloading" ||
		got.Progress.CompletedFiles == nil || *got.Progress.CompletedFiles != completedFiles || !got.ProgressUpdatedAt.Equal(firstAt) {
		t.Fatalf("stored progress = %#v err=%v", got, err)
	}
	if err := db.UpdateMinecraftClientJobProgress(ctx, worker.ID, created.ID, "install-progress-report-fast", lease, progress, firstAt.Add(500*time.Millisecond)); !errors.Is(err, ErrWorkerJobProgressRateLimit) {
		t.Fatalf("rapid report error = %v", err)
	}
	if err := db.UpdateMinecraftClientJobProgress(ctx, worker.ID, created.ID, "install-progress-report-bad", lease,
		MinecraftClientJobProgress{Phase: "downloading", CompletedFiles: ptrInt64(13), TotalFiles: &totalFiles}, firstAt.Add(time.Second)); !errors.Is(err, ErrWorkerJobConflict) {
		t.Fatalf("invalid counters error = %v", err)
	}
	var updatedAt, progressUpdatedAt string
	if err := db.db.QueryRowContext(ctx, `SELECT updated_at,progress_updated_at FROM minecraft_client_jobs WHERE job_id=?`, created.ID).Scan(&updatedAt, &progressUpdatedAt); err != nil {
		t.Fatal(err)
	}
	if updatedAt != timestamp(started) || progressUpdatedAt != timestamp(firstAt) {
		t.Fatalf("job/progress timestamps = %s/%s", updatedAt, progressUpdatedAt)
	}
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, "install-progress-complete-001", lease,
		json.RawMessage(`{"status":"installed","instanceId":"`+strings.Repeat("1", 32)+`","gameVersion":"1.21.1","loader":"vanilla","completedAt":"2026-11-16T12:00:03Z"}`),
		firstAt.Add(2*time.Second), AuditEvent{RequestID: "install-progress-complete-001", ActorSubject: owner, DeviceID: worker.ID,
			Action: "minecraft.client.job.complete", Target: created.ID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	got, err = db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.State != "succeeded" || got.Progress == nil || got.Progress.Phase != "downloading" {
		t.Fatalf("terminal job progress = %#v err=%v", got, err)
	}
	if err := db.UpdateMinecraftClientJobProgress(ctx, worker.ID, created.ID, "install-progress-after-done", lease, progress, firstAt.Add(3*time.Second)); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("post-completion report error = %v", err)
	}
	launch := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(firstAt.Add(3*time.Second)), "launch-progress-forbidden-001")
	launch.ID = strings.Repeat("b", 32)
	launch, err = db.CreateMinecraftClientJob(ctx, launch, minecraftClientJobAudit(owner, launch.ID, "launch-progress-create-0001", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	launchLease := strings.Repeat("f", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "launch-progress-claim-00001", launchLease, firstAt.Add(4*time.Second)); err != nil || !ok {
		t.Fatalf("launch claim = %v, %v", ok, err)
	}
	if err := db.UpdateMinecraftClientJobProgress(ctx, worker.ID, launch.ID, "launch-progress-report-0001", launchLease, progress, firstAt.Add(5*time.Second)); !errors.Is(err, ErrWorkerJobUnavailable) {
		t.Fatalf("non-install progress error = %v", err)
	}
}

func ptrInt64(value int64) *int64 { return &value }

func TestMinecraftClientJobsMigrateV17RowsAndIndexes(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	job := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(now), "schema-migrate-job-key-01")
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-migrate-create-0001", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-migrate-claim-0001", strings.Repeat("b", 64), now); err != nil || !ok {
		t.Fatalf("claim before migration = %v, %v", ok, err)
	}
	var databasePath string
	if err := db.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(new(int), new(string), &databasePath); err != nil {
		t.Fatal(err)
	}
	_, err = db.db.ExecContext(ctx, `DROP INDEX minecraft_client_jobs_claim_idx;
		DROP INDEX minecraft_client_jobs_owner_idx;
		ALTER TABLE minecraft_client_jobs RENAME TO minecraft_client_jobs_v18;
		CREATE TABLE minecraft_client_jobs (
			job_id TEXT PRIMARY KEY, owner_subject TEXT NOT NULL REFERENCES household_users(subject), worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
			request_key TEXT NOT NULL, job_type TEXT NOT NULL CHECK(job_type='minecraft.client.launch-existing'),
			input_json TEXT NOT NULL CHECK(length(CAST(input_json AS BLOB)) BETWEEN 2 AND 65536),
			state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','needs-reconciliation','cancelled')),
			attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
			lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
			lease_expires_at TEXT NOT NULL DEFAULT '', result_json TEXT NOT NULL DEFAULT '', error_code TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
			UNIQUE(owner_subject,request_key),
			CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'') OR (state<>'leased' AND lease_token_hash='' AND lease_expires_at='')),
			CHECK((state IN ('succeeded','failed','needs-reconciliation') AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 2048) OR
				(state NOT IN ('succeeded','failed','needs-reconciliation') AND result_json=''))
		);
		INSERT INTO minecraft_client_jobs SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,result_json,error_code,created_at,updated_at FROM minecraft_client_jobs_v18;
		DROP TABLE minecraft_client_jobs_v18;
		CREATE INDEX minecraft_client_jobs_claim_idx ON minecraft_client_jobs(worker_id,state,created_at,job_id);
		CREATE INDEX minecraft_client_jobs_owner_idx ON minecraft_client_jobs(owner_subject,created_at DESC,job_id);
		DELETE FROM schema_migrations;
		INSERT INTO schema_migrations(version,applied_at) VALUES(17,'2026-11-16T00:00:00.000000000Z');`)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	stored, err := migrated.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || stored.State != "leased" || stored.CancelRequested || stored.LeaseStartedAt == nil || stored.LeaseExpiresAt == nil || !stored.LeaseStartedAt.Equal(stored.UpdatedAt) {
		t.Fatalf("migrated job = %#v, %v", stored, err)
	}
	var auditCount int
	if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.client.job.create' AND target=?`, created.ID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("migrated audit count=%d err=%v", auditCount, err)
	}
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("migrated schema version=%d err=%v", version, err)
	}
	for _, index := range []string{"minecraft_client_jobs_claim_idx", "minecraft_client_jobs_owner_idx"} {
		var count int
		if err := migrated.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, index).Scan(&count); err != nil || count != 1 {
			t.Fatalf("index %s count=%d err=%v", index, count, err)
		}
	}
}

func TestMinecraftClientJobsMigrateV18PreservesActiveLease(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	started := time.Now().UTC().Truncate(time.Second)
	job := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(started), "schema18-active-lease-key")
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-schema18-create", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-schema18-claim", strings.Repeat("c", 64), started); err != nil || !ok {
		t.Fatalf("claim before schema-18 migration = %v, %v", ok, err)
	}
	var databasePath string
	if err := db.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(new(int), new(string), &databasePath); err != nil {
		t.Fatal(err)
	}
	_, err = db.db.ExecContext(ctx, `DROP INDEX minecraft_client_jobs_claim_idx;
		DROP INDEX minecraft_client_jobs_owner_idx;
		ALTER TABLE minecraft_client_jobs RENAME TO minecraft_client_jobs_v19;
		CREATE TABLE minecraft_client_jobs (
			job_id TEXT PRIMARY KEY, owner_subject TEXT NOT NULL REFERENCES household_users(subject), worker_id TEXT NOT NULL REFERENCES homeos_workers(worker_id),
			request_key TEXT NOT NULL, job_type TEXT NOT NULL CHECK(job_type IN ('minecraft.client.launch-existing','minecraft.client.install-profile')),
			input_json TEXT NOT NULL CHECK(length(CAST(input_json AS BLOB)) BETWEEN 2 AND 65536),
			state TEXT NOT NULL CHECK(state IN ('queued','leased','succeeded','failed','needs-reconciliation','cancelled')),
			attempt INTEGER NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 3),
			lease_token_hash TEXT NOT NULL DEFAULT '' CHECK(lease_token_hash='' OR (length(lease_token_hash)=64 AND lease_token_hash NOT GLOB '*[^0-9a-f]*')),
			lease_expires_at TEXT NOT NULL DEFAULT '', lease_started_at TEXT NOT NULL DEFAULT '', result_json TEXT NOT NULL DEFAULT '', error_code TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(owner_subject,request_key),
			CHECK((state='leased' AND length(lease_token_hash)=64 AND lease_expires_at<>'' AND lease_started_at<>'') OR
				(state<>'leased' AND lease_token_hash='' AND lease_expires_at='' AND lease_started_at='')),
			CHECK((state IN ('succeeded','failed','needs-reconciliation') AND length(CAST(result_json AS BLOB)) BETWEEN 2 AND 2048) OR
				(state NOT IN ('succeeded','failed','needs-reconciliation') AND result_json=''))
		);
		INSERT INTO minecraft_client_jobs SELECT job_id,owner_subject,worker_id,request_key,job_type,input_json,state,attempt,lease_token_hash,lease_expires_at,lease_started_at,result_json,error_code,created_at,updated_at FROM minecraft_client_jobs_v19;
		DROP TABLE minecraft_client_jobs_v19;
		CREATE INDEX minecraft_client_jobs_claim_idx ON minecraft_client_jobs(worker_id,state,created_at,job_id);
		CREATE INDEX minecraft_client_jobs_owner_idx ON minecraft_client_jobs(owner_subject,created_at DESC,job_id);
		DELETE FROM schema_migrations;
		INSERT INTO schema_migrations(version,applied_at) VALUES(18,'2026-11-16T00:00:00.000000000Z');`)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	got, err := migrated.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.State != "leased" || got.Type != MinecraftClientLaunchExisting || got.LeaseStartedAt == nil || !got.LeaseStartedAt.Equal(started) {
		t.Fatalf("schema-18 migrated lease = %#v err=%v", got, err)
	}
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("schema-19 version=%d err=%v", version, err)
	}
}

func TestMinecraftClientJobsMigrateV20PreservesRowsAndProgress(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	started := time.Now().UTC().Truncate(time.Second)
	input := newMinecraftClientJavaProvisionInput(started)
	raw, _ := json.Marshal(input)
	provision := MinecraftClientJob{ID: strings.Repeat("f", 32), OwnerSubject: owner, WorkerID: worker.ID,
		RequestKey: "schema21-provision-preserve", Type: MinecraftClientProvisionJava, Input: raw}
	created, err := db.CreateMinecraftClientJob(ctx, provision, minecraftClientJobAudit(owner, provision.ID, "schema21-create-provision", "minecraft.client.job.create"))
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	leaseHash := strings.Repeat("b", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "schema21-claim-provision", leaseHash, started); err != nil || !ok {
		db.Close()
		t.Fatalf("provision lease before migration = %v, %v", ok, err)
	}
	progress := MinecraftClientJobProgress{Phase: "downloading", CompletedBytes: ptrInt64(4), TotalBytes: ptrInt64(8)}
	if err := db.UpdateMinecraftClientJobProgress(ctx, worker.ID, created.ID, "schema21-progress-provision", leaseHash, progress, started.Add(time.Second)); err != nil {
		db.Close()
		t.Fatal(err)
	}
	terminal := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(started), "schema21-terminal-preserve")
	terminal.ID = strings.Repeat("8", 32)
	terminalCreated, err := db.CreateMinecraftClientJob(ctx, terminal, minecraftClientJobAudit(owner, terminal.ID, "schema21-create-terminal", "minecraft.client.job.create"))
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	terminalResult, _ := json.Marshal(minecraftClientJobResult{Status: "started", InstanceID: strings.Repeat("1", 32),
		SessionMode: "online", StartedAt: started.Add(3 * time.Second).Format(time.RFC3339Nano)})
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_client_jobs SET state='succeeded',result_json=?,updated_at=? WHERE job_id=?`,
		string(terminalResult), timestamp(started.Add(3*time.Second)), terminal.ID); err != nil {
		db.Close()
		t.Fatalf("terminal migration fixture could not be prepared: %v", err)
	}
	queued := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(started), "schema21-launch-preserve")
	queued.ID = strings.Repeat("9", 32)
	queuedCreated, err := db.CreateMinecraftClientJob(ctx, queued, minecraftClientJobAudit(owner, queued.ID, "schema21-create-launch", "minecraft.client.job.create"))
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	var databasePath string
	if err := db.db.QueryRowContext(ctx, `PRAGMA database_list`).Scan(new(int), new(string), &databasePath); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `DELETE FROM schema_migrations; INSERT INTO schema_migrations(version,applied_at) VALUES(20,'2026-11-16T00:00:00.000000000Z')`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	migrated, err := Open(ctx, databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer migrated.Close()
	got, err := migrated.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || got.Type != MinecraftClientProvisionJava || got.State != "leased" || got.Progress == nil || got.Progress.Phase != "downloading" || got.ProgressUpdatedAt == nil || got.CancelRequested {
		t.Fatalf("v20 provision job was not preserved: %#v, %v", got, err)
	}
	gotQueued, err := migrated.GetMinecraftClientJob(ctx, owner, queuedCreated.ID)
	if err != nil || gotQueued.Type != MinecraftClientLaunchExisting || gotQueued.State != "queued" || gotQueued.CancelRequested {
		t.Fatalf("v20 queued job was not preserved: %#v, %v", gotQueued, err)
	}
	gotTerminal, err := migrated.GetMinecraftClientJob(ctx, owner, terminalCreated.ID)
	if err != nil || gotTerminal.State != "succeeded" || gotTerminal.Result == nil || gotTerminal.CancelRequested {
		t.Fatalf("v20 terminal job was not preserved: %#v, %v", gotTerminal, err)
	}
	var version int
	if err := migrated.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("v21 version=%d err=%v", version, err)
	}
}

func TestMinecraftClientLeasedInstallCancellationIsCooperative(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	started := time.Now().UTC().Truncate(time.Second)
	job := newMinecraftClientInstallJob(owner, worker.ID, newMinecraftClientInstallInput(started), "cancel-install-request-key")
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "cancel-install-create-request", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	leaseHash := strings.Repeat("c", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "cancel-install-claim-request", leaseHash, started); err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	var installInput minecraftClientInstallInput
	if err := json.Unmarshal(created.Input, &installInput); err != nil {
		t.Fatal(err)
	}
	result := json.RawMessage(`{"status":"cancelled","instanceId":"` + installInput.InstanceID + `"}`)
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, "cancel-install-premature-complete", leaseHash, result,
		started.Add(15*time.Second), AuditEvent{RequestID: "cancel-install-premature-complete", ActorSubject: owner, DeviceID: worker.ID,
			Action: "minecraft.client.job.complete", Target: created.ID, Result: "success"}); !errors.Is(err, ErrWorkerJobConflict) {
		t.Fatalf("cancelled result without owner request error = %v", err)
	}
	state, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, created.ID,
		minecraftClientJobAudit(owner, created.ID, "cancel-install-owner-request", "minecraft.client.job.cancel"))
	if err != nil || state != "cancel-requested" {
		t.Fatalf("cancel request state=%q err=%v", state, err)
	}
	if state, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, created.ID,
		minecraftClientJobAudit(owner, created.ID, "cancel-install-owner-retry", "minecraft.client.job.cancel")); err != nil || state != "cancel-requested" {
		t.Fatalf("repeat leased cancellation state=%q err=%v", state, err)
	}
	leased, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || leased.State != "leased" || !leased.CancelRequested || leased.LeaseExpiresAt == nil {
		t.Fatalf("job after request = %#v, %v", leased, err)
	}
	oldExpiry := *leased.LeaseExpiresAt
	renewedExpiry, cancelRequested, err := db.ExtendMinecraftClientJobLease(ctx, worker.ID, created.ID,
		"cancel-install-renew-proof", leaseHash, started.Add(30*time.Second))
	if err != nil || !cancelRequested || !renewedExpiry.Equal(oldExpiry) {
		t.Fatalf("cancellation renewal expiry=%s requested=%v err=%v", renewedExpiry, cancelRequested, err)
	}
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, "cancel-install-complete-proof", leaseHash, result,
		started.Add(time.Minute), AuditEvent{RequestID: "cancel-install-complete-proof", ActorSubject: owner, DeviceID: worker.ID,
			Action: "minecraft.client.job.complete", Target: created.ID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	completed, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || completed.State != "cancelled" || !completed.CancelRequested || completed.Result != nil {
		t.Fatalf("completed cancellation = %#v, %v", completed, err)
	}

	// A successful operation may finish before the desktop observes the request.
	// Preserve that success instead of rewriting it as a cancellation.
	racingJob := newMinecraftClientInstallJob(owner, worker.ID, newMinecraftClientInstallInput(started), "cancel-race-success-key")
	racingJob.ID = strings.Repeat("4", 32)
	racingCreated, err := db.CreateMinecraftClientJob(ctx, racingJob,
		minecraftClientJobAudit(owner, racingJob.ID, "cancel-race-success-create", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	racingLease := strings.Repeat("d", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "cancel-race-success-claim", racingLease, started.Add(2*time.Minute)); err != nil || !ok {
		t.Fatalf("race job claim = %v, %v", ok, err)
	}
	if state, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, racingCreated.ID,
		minecraftClientJobAudit(owner, racingCreated.ID, "cancel-race-success-request", "minecraft.client.job.cancel")); err != nil || state != "cancel-requested" {
		t.Fatalf("race cancel request = %q, %v", state, err)
	}
	var raceInput minecraftClientInstallInput
	if err := json.Unmarshal(racingCreated.Input, &raceInput); err != nil {
		t.Fatal(err)
	}
	successResult := json.RawMessage(`{"status":"installed","instanceId":"` + raceInput.InstanceID + `","gameVersion":"1.21.1","loader":"vanilla","completedAt":"2026-11-16T12:02:30Z"}`)
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, racingCreated.ID, "cancel-race-success-complete", racingLease, successResult,
		started.Add(3*time.Minute), AuditEvent{RequestID: "cancel-race-success-complete", ActorSubject: owner, DeviceID: worker.ID,
			Action: "minecraft.client.job.complete", Target: racingCreated.ID, Result: "success"}); err != nil {
		t.Fatal(err)
	}
	raceCompleted, err := db.GetMinecraftClientJob(ctx, owner, racingCreated.ID)
	if err != nil || raceCompleted.State != "succeeded" || !raceCompleted.CancelRequested {
		t.Fatalf("success that raced cancellation = %#v err=%v", raceCompleted, err)
	}
}

func TestMinecraftClientCancellationExpiryIsUncertainAndShortJobsReject(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	install := newMinecraftClientInstallJob(owner, worker.ID, newMinecraftClientInstallInput(now), "cancel-expiry-install-key")
	created, err := db.CreateMinecraftClientJob(ctx, install, minecraftClientJobAudit(owner, install.ID, "cancel-expiry-create-install", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	installLease := strings.Repeat("d", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "cancel-expiry-claim-install", installLease, now); err != nil || !ok {
		t.Fatalf("install claim=%v err=%v", ok, err)
	}
	if state, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, created.ID,
		minecraftClientJobAudit(owner, created.ID, "cancel-expiry-owner-request", "minecraft.client.job.cancel")); err != nil || state != "cancel-requested" {
		t.Fatalf("install cancellation state=%q err=%v", state, err)
	}
	beforeExpiry, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(beforeExpiry) != 0 {
		t.Fatalf("cancellation request created a premature notification: %#v, %v", beforeExpiry, err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_client_jobs SET lease_expires_at=? WHERE job_id=?`, timestamp(now.Add(-time.Second)), created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_expired_minecraft_notification BEFORE INSERT ON notifications
		WHEN NEW.event_type='minecraft-client-job-reconciliation' BEGIN SELECT RAISE(FAIL,'injected notification failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetMinecraftClientJob(ctx, owner, created.ID); err == nil {
		t.Fatal("expired job reconciliation succeeded without its notification")
	}
	var expiredState string
	if err := db.db.QueryRowContext(ctx, `SELECT state FROM minecraft_client_jobs WHERE job_id=?`, created.ID).Scan(&expiredState); err != nil || expiredState != "leased" {
		t.Fatalf("failed expiry notification changed job state to %q: %v", expiredState, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_expired_minecraft_notification`); err != nil {
		t.Fatal(err)
	}
	uncertain, err := db.GetMinecraftClientJob(ctx, owner, created.ID)
	if err != nil || uncertain.State != "needs-reconciliation" || uncertain.ErrorCode != "outcome_uncertain" || !uncertain.CancelRequested {
		t.Fatalf("expired cancellation = %#v err=%v", uncertain, err)
	}
	notifications, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(notifications) != 1 || notifications[0].Type != "minecraft-client-job-reconciliation" || notifications[0].SourceID != created.ID {
		t.Fatalf("expired cancellation notification = %#v err=%v", notifications, err)
	}

	short := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(now), "cancel-expiry-short-key")
	short.ID = strings.Repeat("7", 32)
	shortCreated, err := db.CreateMinecraftClientJob(ctx, short, minecraftClientJobAudit(owner, short.ID, "cancel-expiry-create-short", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "cancel-expiry-claim-short", strings.Repeat("e", 64), now.Add(time.Second)); err != nil || !ok {
		t.Fatalf("short job claim=%v err=%v", ok, err)
	}
	if _, err := db.CancelMinecraftClientJob(ctx, owner, worker.ID, shortCreated.ID,
		minecraftClientJobAudit(owner, shortCreated.ID, "cancel-expiry-short-request", "minecraft.client.job.cancel")); !errors.Is(err, ErrWorkerJobConflict) {
		t.Fatalf("leased short job cancellation error=%v", err)
	}
}

func TestMinecraftClientJobFailureAndUncertaintyCreatePrivateNotifications(t *testing.T) {
	for _, testCase := range []struct {
		name, status, errorCode, eventType string
		idChar                             string
	}{
		{name: "failed", status: "failed", errorCode: "launch_failed", eventType: "minecraft-client-job-failed", idChar: "b"},
		{name: "needs reconciliation", status: "needs-reconciliation", errorCode: "outcome_uncertain", eventType: "minecraft-client-job-reconciliation", idChar: "c"},
		{name: "success stays silent", status: "started", idChar: "d"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			ctx := context.Background()
			db, owner, worker := openMinecraftClientJobStore(t)
			defer db.Close()
			now := time.Now().UTC().Truncate(time.Second)
			input := newMinecraftClientJobInput(now)
			job := newMinecraftClientJob(owner, worker.ID, input, "minecraft-notify-"+testCase.idChar+"-request")
			job.ID = strings.Repeat(testCase.idChar, 32)
			created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-notify-create-"+testCase.idChar, "minecraft.client.job.create"))
			if err != nil {
				t.Fatal(err)
			}
			leaseHash := strings.Repeat(testCase.idChar, 64)
			if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-notify-claim-"+testCase.idChar, leaseHash, now); err != nil || !ok {
				t.Fatalf("claim=%v err=%v", ok, err)
			}
			result := minecraftClientJobResult{Status: testCase.status, InstanceID: input.InstanceID,
				SessionMode: input.SessionMode, ErrorCode: testCase.errorCode, StartedAt: ""}
			if testCase.status == "started" {
				result.StartedAt = now.Add(time.Second).Format(time.RFC3339Nano)
			}
			resultJSON, _ := json.Marshal(result)
			event := minecraftClientJobAudit(owner, created.ID, "minecraft-notify-complete-"+testCase.idChar, "minecraft.client.job.complete")
			event.DeviceID = worker.ID
			if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, event.RequestID, leaseHash, resultJSON, now.Add(2*time.Second), event); err != nil {
				t.Fatal(err)
			}
			items, err := db.ListNotifications(ctx, owner, "", 100)
			if err != nil {
				t.Fatal(err)
			}
			if testCase.eventType == "" {
				if len(items) != 0 {
					t.Fatalf("successful job created notifications: %#v", items)
				}
				return
			}
			if len(items) != 1 || items[0].Type != testCase.eventType || items[0].SourceID != created.ID || items[0].UserSubject != owner {
				t.Fatalf("job notification = %#v, expected type %q", items, testCase.eventType)
			}
			foreign, err := db.ListNotifications(ctx, "different-owner", "", 100)
			if err != nil || len(foreign) != 0 {
				t.Fatalf("foreign account read = %#v, %v", foreign, err)
			}
		})
	}
}

func TestMinecraftClientExhaustedLeaseCreatesReconciliationNotificationOnce(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	job := newMinecraftClientJob(owner, worker.ID, newMinecraftClientJobInput(now), "minecraft-final-expiry-request")
	job.ID = strings.Repeat("8", 32)
	if _, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-final-expiry-create", "minecraft.client.job.create")); err != nil {
		t.Fatal(err)
	}
	leaseHash := strings.Repeat("8", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-final-expiry-claim", leaseHash, now); err != nil || !ok {
		t.Fatalf("claim=%v err=%v", ok, err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE minecraft_client_jobs SET attempt=?,lease_expires_at=? WHERE job_id=?`,
		MaxWorkerJobAttempts, timestamp(now.Add(-time.Second)), job.ID); err != nil {
		t.Fatal(err)
	}
	uncertain, err := db.GetMinecraftClientJob(ctx, owner, job.ID)
	if err != nil || uncertain.State != "needs-reconciliation" || uncertain.ErrorCode != "outcome_uncertain" {
		t.Fatalf("exhausted lease = %#v err=%v", uncertain, err)
	}
	if _, err := db.GetMinecraftClientJob(ctx, owner, job.ID); err != nil {
		t.Fatal(err)
	}
	items, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(items) != 1 || items[0].Type != "minecraft-client-job-reconciliation" || items[0].SourceID != job.ID {
		t.Fatalf("exhausted lease notifications = %#v err=%v", items, err)
	}
}

func TestMinecraftClientFailureNotificationFailureRollsBackCompletion(t *testing.T) {
	ctx := context.Background()
	db, owner, worker := openMinecraftClientJobStore(t)
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	input := newMinecraftClientJobInput(now)
	job := newMinecraftClientJob(owner, worker.ID, input, "minecraft-notify-rollback-request")
	job.ID = strings.Repeat("e", 32)
	created, err := db.CreateMinecraftClientJob(ctx, job, minecraftClientJobAudit(owner, job.ID, "minecraft-notify-rollback-create", "minecraft.client.job.create"))
	if err != nil {
		t.Fatal(err)
	}
	leaseHash := strings.Repeat("e", 64)
	if _, ok, err := db.ClaimMinecraftClientJob(ctx, worker.ID, "minecraft-notify-rollback-claim", leaseHash, now); err != nil || !ok {
		t.Fatalf("claim=%v err=%v", ok, err)
	}
	if _, err := db.db.ExecContext(ctx, `CREATE TRIGGER fail_minecraft_job_notification BEFORE INSERT ON notifications
		WHEN NEW.event_type='minecraft-client-job-failed' BEGIN SELECT RAISE(FAIL,'injected notification failure'); END`); err != nil {
		t.Fatal(err)
	}
	resultJSON, _ := json.Marshal(minecraftClientJobResult{Status: "failed", InstanceID: input.InstanceID,
		SessionMode: input.SessionMode, ErrorCode: "launch_failed"})
	event := minecraftClientJobAudit(owner, created.ID, "minecraft-notify-rollback-complete", "minecraft.client.job.complete")
	event.DeviceID = worker.ID
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, event.RequestID, leaseHash, resultJSON, now.Add(time.Second), event); err == nil {
		t.Fatal("completion succeeded without its notification")
	}
	var state, storedLease string
	if err := db.db.QueryRowContext(ctx, `SELECT state,lease_token_hash FROM minecraft_client_jobs WHERE job_id=?`, created.ID).Scan(&state, &storedLease); err != nil || state != "leased" || storedLease != leaseHash {
		t.Fatalf("failed notification changed job/lease to %q/%q: %v", state, storedLease, err)
	}
	var audits int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action='minecraft.client.job.complete' AND target=?`, created.ID).Scan(&audits); err != nil || audits != 0 {
		t.Fatalf("failed notification left completion audits=%d err=%v", audits, err)
	}
	if _, err := db.db.ExecContext(ctx, `DROP TRIGGER fail_minecraft_job_notification`); err != nil {
		t.Fatal(err)
	}
	if err := db.CompleteMinecraftClientJob(ctx, worker.ID, created.ID, event.RequestID, leaseHash, resultJSON, now.Add(2*time.Second), event); err != nil {
		t.Fatalf("completion retry failed after removing injected error: %v", err)
	}
	items, err := db.ListNotifications(ctx, owner, "", 100)
	if err != nil || len(items) != 1 || items[0].Type != "minecraft-client-job-failed" {
		t.Fatalf("retry notification = %#v, %v", items, err)
	}
}

func openMinecraftClientJobStore(t *testing.T) (*Store, string, Worker) {
	t.Helper()
	db, owner, worker := openWorkerJobStore(t)
	if _, err := db.db.Exec(`UPDATE homeos_workers SET capabilities_json='["minecraft.client"]' WHERE worker_id=?`, worker.ID); err != nil {
		db.Close()
		t.Fatal(err)
	}
	worker.Capabilities = []string{"minecraft.client"}
	return db, owner, worker
}

func newMinecraftClientJob(owner, worker string, input minecraftClientJobInput, requestKey string) MinecraftClientJob {
	raw, _ := json.Marshal(input)
	return MinecraftClientJob{ID: strings.Repeat("a", 32), OwnerSubject: owner, WorkerID: worker, RequestKey: requestKey,
		Type: MinecraftClientLaunchExisting, Input: raw}
}

func newMinecraftClientJobInput(now time.Time) minecraftClientJobInput {
	java := profile.Java{MajorVersion: 21, Source: profile.RuntimeSystem}
	return minecraftClientJobInput{InstanceID: strings.Repeat("1", 32), AccountID: "123456789", SessionMode: "online", ExpectedUpdatedAt: now,
		Instance: profile.Instance{SchemaVersion: profile.SchemaVersion, ID: strings.Repeat("1", 32), Name: "Test instance", GameVersion: "1.21.1",
			Loader: profile.Loader{Kind: profile.LoaderVanilla}, Java: java, Memory: profile.Memory{MinimumMiB: 1024, MaximumMiB: 4096},
			Paths: profile.Paths{Game: "game", Worlds: "game/saves", Mods: "game/mods", Config: "game/config", ResourcePacks: "game/resourcepacks",
				ShaderPacks: "game/shaderpacks", Screenshots: "game/screenshots", Logs: "game/logs", Runtime: "runtime"}, CreatedAt: now.Add(-time.Hour), UpdatedAt: now}}
}

func newMinecraftClientInstallInput(now time.Time) minecraftClientInstallInput {
	launchInput := newMinecraftClientJobInput(now)
	return minecraftClientInstallInput{InstanceID: launchInput.InstanceID, ExpectedUpdatedAt: launchInput.ExpectedUpdatedAt, Instance: launchInput.Instance}
}

func newMinecraftClientJavaProvisionInput(now time.Time) minecraftClientInstallInput {
	input := newMinecraftClientInstallInput(now)
	input.Instance.Java = profile.Java{MajorVersion: 21, Source: profile.RuntimeManaged, HomePath: "runtime/java-21"}
	input.Instance.Paths.Runtime = "runtime/java-21"
	return input
}

func newMinecraftClientInstallJob(owner, worker string, input minecraftClientInstallInput, requestKey string) MinecraftClientJob {
	raw, _ := json.Marshal(input)
	return MinecraftClientJob{ID: strings.Repeat("a", 32), OwnerSubject: owner, WorkerID: worker, RequestKey: requestKey,
		Type: MinecraftClientInstallProfile, Input: raw}
}

func minecraftClientJobAudit(owner, target, requestID, action string) AuditEvent {
	return AuditEvent{RequestID: requestID, ActorSubject: owner, DeviceID: "owner-device", Action: action, Target: target, Result: "success"}
}
