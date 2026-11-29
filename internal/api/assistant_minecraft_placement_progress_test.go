package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/assistant"
	"homeos/internal/auth"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/store"
)

type assistantMinecraftPlacementProgressTestRepository struct {
	Repository
	placement    minecraftremote.Placement
	placementErr error
	jobs         []store.MinecraftPlacementJob
	jobsErr      error
	listLimit    int
	listCalls    int
}

func (r *assistantMinecraftPlacementProgressTestRepository) GetMinecraftPlacement(context.Context, string, string) (minecraftremote.Placement, error) {
	return r.placement, r.placementErr
}

func (r *assistantMinecraftPlacementProgressTestRepository) ListMinecraftPlacementJobs(_ context.Context, _, _ string, limit int) ([]store.MinecraftPlacementJob, error) {
	r.listCalls++
	r.listLimit = limit
	return r.jobs, r.jobsErr
}

func setupAssistantMinecraftPlacementProgressTest(t *testing.T, withReadGrant bool) (*Server, *store.Store, *auth.SessionCodec, ed25519.PrivateKey, *assistantMinecraftPlacementProgressTestRepository) {
	t.Helper()
	server, repository, privateKey, codec := newTestServer(t, "")
	if withReadGrant {
		if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", DeviceID: "device-1", AppID: "minecraft", Role: "viewer"}); err != nil {
			repository.Close()
			t.Fatal(err)
		}
	}
	placement := apiLocalPlacement(t, "paper-main", false)
	progressRepository := &assistantMinecraftPlacementProgressTestRepository{Repository: server.repo, placement: placement}
	server.repo = progressRepository
	server.host = &apiMinecraftControlHost{profileOutput: apiServerProfileOutput(t, "paper-main", "paper-main")}
	return server, repository, codec, privateKey, progressRepository
}

func invokeAssistantMinecraftPlacementProgress(t *testing.T, server *Server, codec *auth.SessionCodec, privateKey ed25519.PrivateKey, requestID string,
	callback func(context.Context, []assistant.Tool) (bool, error)) *httptest.ResponseRecorder {
	t.Helper()
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		usedTool, err := callback(ctx, tools)
		if err != nil {
			return assistant.Result{}, err
		}
		result := assistant.Result{Reply: "Minecraft placement was read."}
		if usedTool {
			result.ToolsUsed = []string{"get_minecraft_placement_progress"}
		}
		return result, nil
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn",
		[]byte(`{"prompt":"Check Minecraft placement progress"}`), true, requestID)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	return response
}

func TestAssistantMinecraftPlacementProgressIsBoundedAuditedAndRedacted(t *testing.T) {
	server, repository, codec, privateKey, progressRepository := setupAssistantMinecraftPlacementProgressTest(t, true)
	defer repository.Close()

	initial := progressRepository.placement
	begin, err := minecraftremote.AdvancePlacement(initial, minecraftremote.ActionBeginOffload, minecraftremote.PlacementEvidence{
		OwnerID: initial.OwnerID, ProfileID: initial.ProfileID, TargetID: "private-runner-east", JobID: strings.Repeat("b", 32),
		OwnerConfirmed: true, Epoch: initial.Epoch,
	})
	if err != nil {
		t.Fatal(err)
	}
	uncertain, err := minecraftremote.AdvancePlacement(begin, minecraftremote.ActionMarkUncertain, minecraftremote.PlacementEvidence{
		OwnerID: begin.OwnerID, ProfileID: begin.ProfileID, TargetID: begin.TargetID, JobID: begin.JobID, Epoch: begin.Epoch,
	})
	if err != nil {
		t.Fatal(err)
	}
	progressRepository.placement = uncertain
	baseTime := time.Date(2026, time.November, 28, 10, 0, 0, 0, time.UTC)
	progressRepository.jobs = []store.MinecraftPlacementJob{
		{ID: strings.Repeat("c", 32), ProfileID: initial.ProfileID, Action: string(minecraftremote.ActionMarkUncertain), State: "uncertain",
			WorkflowID: strings.Repeat("d", 32), PlacementJobID: strings.Repeat("e", 32), ResultingRevision: uncertain.Revision, ResultPlacement: uncertain,
			CreatedAt: baseTime.Add(2 * time.Minute), UpdatedAt: baseTime.Add(2 * time.Minute)},
		{ID: strings.Repeat("f", 32), ProfileID: initial.ProfileID, Action: string(minecraftremote.ActionBeginOffload), State: "active",
			WorkflowID: strings.Repeat("1", 32), PlacementJobID: strings.Repeat("2", 32), ResultingRevision: begin.Revision, ResultPlacement: begin,
			CreatedAt: baseTime.Add(time.Minute), UpdatedAt: baseTime.Add(time.Minute)},
		{ID: strings.Repeat("3", 32), ProfileID: initial.ProfileID, Action: "create-initial", State: "succeeded",
			WorkflowID: strings.Repeat("4", 32), PlacementJobID: strings.Repeat("5", 32), ResultingRevision: initial.Revision, ResultPlacement: initial,
			CreatedAt: baseTime, UpdatedAt: baseTime},
	}
	var encoded string
	response := invokeAssistantMinecraftPlacementProgress(t, server, codec, privateKey, "assistant-minecraft-progress-success-01",
		func(ctx context.Context, tools []assistant.Tool) (bool, error) {
			for _, tool := range tools {
				if tool.Name != "get_minecraft_placement_progress" {
					continue
				}
				value, err := tool.Run(ctx, json.RawMessage(`{}`))
				if err != nil {
					return false, err
				}
				data, err := json.Marshal(value)
				if err != nil {
					return false, err
				}
				encoded = string(data)
				return true, nil
			}
			return false, errors.New("placement progress tool was not offered")
		})
	if response.Code != http.StatusOK {
		t.Fatalf("assistant status=%d body=%s", response.Code, response.Body.String())
	}
	for _, expected := range []string{`"recordState":"verified"`, `"activeLocation":"local"`, `"phase":"uncertain"`,
		`"runtimeState":"unknown"`, `"revision":3`, `"historyState":"verified"`, `"action":"mark-uncertain"`,
		`"action":"begin-offload"`, `"action":"create-initial"`, `"state":"active"`, `"createdAt":"2026-11-28T10:02:00Z"`} {
		if !strings.Contains(encoded, expected) {
			t.Errorf("summary lacks %s: %s", expected, encoded)
		}
	}
	for _, secret := range []string{initial.OwnerID, "private-runner-east", strings.Repeat("b", 32), strings.Repeat("c", 32),
		strings.Repeat("d", 32), strings.Repeat("e", 32), "ownerId", "targetId", "jobId", "workflowId", "placementJobId", "backupId", "sha256", "path"} {
		if strings.Contains(encoded, secret) {
			t.Errorf("summary leaked sensitive field/value %q: %s", secret, encoded)
		}
	}
	if progressRepository.listLimit != assistantMinecraftPlacementHistoryLimit || progressRepository.listCalls != 1 {
		t.Fatalf("history query was not bounded to one three-row request: limit=%d calls=%d", progressRepository.listLimit, progressRepository.listCalls)
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	audited := false
	for _, event := range events {
		if event.Action == "assistant.tool.read" && event.Target == "minecraft-placement-progress" && event.Result == "success" {
			audited = true
		}
	}
	if !audited {
		t.Fatalf("assistant read was not recorded on the existing audit path: %#v", events)
	}
}

func TestAssistantMinecraftPlacementProgressDistinguishesCandidateFromReadyProfile(t *testing.T) {
	for _, test := range []struct {
		name               string
		targetProfileReady bool
	}{
		{name: "legacy installing-only candidate receipt", targetProfileReady: false},
		{name: "v3 ready-profile receipt", targetProfileReady: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, repository, codec, privateKey, progressRepository := setupAssistantMinecraftPlacementProgressTest(t, true)
			defer repository.Close()
			placement := assistantMinecraftTargetStagedPlacement(t, test.targetProfileReady)
			progressRepository.placement = placement

			var encoded string
			response := invokeAssistantMinecraftPlacementProgress(t, server, codec, privateKey,
				strings.Repeat("a", 31)+map[bool]string{false: "1", true: "2"}[test.targetProfileReady],
				func(ctx context.Context, tools []assistant.Tool) (bool, error) {
					for _, tool := range tools {
						if tool.Name != "get_minecraft_placement_progress" {
							continue
						}
						value, err := tool.Run(ctx, json.RawMessage(`{}`))
						if err != nil {
							return false, err
						}
						data, err := json.Marshal(value)
						if err != nil {
							return false, err
						}
						encoded = string(data)
						return true, nil
					}
					return false, errors.New("placement progress tool was not offered")
				})
			if response.Code != http.StatusOK {
				t.Fatalf("assistant status=%d body=%s", response.Code, response.Body.String())
			}
			var summary struct {
				RecordState        string `json:"recordState"`
				Phase              string `json:"phase"`
				TargetProfileReady *bool  `json:"targetProfileReady"`
			}
			if err := json.Unmarshal([]byte(encoded), &summary); err != nil {
				t.Fatalf("decode assistant placement summary: %v: %s", err, encoded)
			}
			if summary.RecordState != "verified" || summary.Phase != string(minecraftremote.PhaseTargetStaged) ||
				summary.TargetProfileReady == nil || *summary.TargetProfileReady != test.targetProfileReady {
				t.Fatalf("unexpected receipt-backed readiness summary: %#v; raw=%s", summary, encoded)
			}
			for _, secret := range []string{placement.OwnerID, placement.TargetID, placement.TargetProfileID, placement.JobID,
				placement.BackupID, placement.BackupSHA256, "targetProfileId", "targetId", "jobId", "backupId"} {
				if secret != "" && strings.Contains(encoded, secret) {
					t.Errorf("summary leaked private placement field/value %q: %s", secret, encoded)
				}
			}
		})
	}
}

func assistantMinecraftTargetStagedPlacement(t *testing.T, targetProfileReady bool) minecraftremote.Placement {
	t.Helper()
	placement := apiLocalPlacement(t, "paper-main", false)
	targetID, placementJobID := "private-runner-east", strings.Repeat("b", 32)
	var err error
	placement, err = minecraftremote.AdvancePlacement(placement, minecraftremote.ActionBeginOffload, minecraftremote.PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: targetID, JobID: placementJobID,
		OwnerConfirmed: true, Epoch: placement.Epoch,
	})
	if err != nil {
		t.Fatal(err)
	}
	placement, err = minecraftremote.AdvancePlacement(placement, minecraftremote.ActionSourceStopped, minecraftremote.PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: targetID, JobID: placementJobID,
		SourceStopped: true, LocalStopped: true, Epoch: placement.Epoch,
	})
	if err != nil {
		t.Fatal(err)
	}
	backupID, backupSHA256, backupBytes := strings.Repeat("c", 32), strings.Repeat("d", 64), uint64(4096)
	placement, err = minecraftremote.AdvancePlacement(placement, minecraftremote.ActionBackupVerified, minecraftremote.PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: targetID, JobID: placementJobID,
		BackupVerified: true, BackupID: backupID, BackupSHA256: backupSHA256, BackupBytes: backupBytes,
		Epoch: placement.Epoch,
	})
	if err != nil {
		t.Fatal(err)
	}
	evidence := minecraftremote.PlacementEvidence{
		OwnerID: placement.OwnerID, ProfileID: placement.ProfileID, TargetID: targetID, JobID: placementJobID,
		CandidateStaged: true, RemoteStopped: true, BackupID: backupID, BackupSHA256: backupSHA256,
		BackupBytes: backupBytes, Epoch: placement.Epoch,
	}
	if targetProfileReady {
		evidence.TargetReady = true
		evidence.TargetProfileID = "target-0123456789abcdef01234567"
	}
	placement, err = minecraftremote.AdvancePlacement(placement, minecraftremote.ActionTargetStaged, evidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := minecraftremote.ValidatePlacement(placement); err != nil {
		t.Fatalf("target-stage placement is invalid: %v", err)
	}
	return placement
}

func TestAssistantMinecraftPlacementProgressFailsClosedOnInvalidRecordOrHistory(t *testing.T) {
	for index, test := range []struct {
		name        string
		mutate      func(*assistantMinecraftPlacementProgressTestRepository)
		wantRecord  string
		wantHistory string
	}{
		{name: "invalid placement", mutate: func(r *assistantMinecraftPlacementProgressTestRepository) { r.placement.Phase = "untrusted-phase" }, wantRecord: "unavailable", wantHistory: "unavailable"},
		{name: "history error", mutate: func(r *assistantMinecraftPlacementProgressTestRepository) {
			r.jobsErr = errors.New("private raw database error")
		}, wantRecord: "verified", wantHistory: "unavailable"},
		{name: "invalid action", mutate: func(r *assistantMinecraftPlacementProgressTestRepository) {
			p := r.placement
			r.jobs = []store.MinecraftPlacementJob{{ID: strings.Repeat("a", 32), ProfileID: p.ProfileID, Action: "arbitrary-action", State: "succeeded",
				ResultingRevision: p.Revision, ResultPlacement: p, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}}
		}, wantRecord: "verified", wantHistory: "unavailable"},
		{name: "repository returns over limit", mutate: func(r *assistantMinecraftPlacementProgressTestRepository) {
			p := r.placement
			row := store.MinecraftPlacementJob{ID: strings.Repeat("a", 32), ProfileID: p.ProfileID, Action: "create-initial", State: "succeeded",
				ResultingRevision: p.Revision, ResultPlacement: p, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
			r.jobs = []store.MinecraftPlacementJob{row, row, row, row}
		}, wantRecord: "verified", wantHistory: "unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			server, repository, codec, privateKey, progressRepository := setupAssistantMinecraftPlacementProgressTest(t, true)
			defer repository.Close()
			test.mutate(progressRepository)
			var encoded string
			response := invokeAssistantMinecraftPlacementProgress(t, server, codec, privateKey, fmt.Sprintf("%032x", 100+index),
				func(ctx context.Context, tools []assistant.Tool) (bool, error) {
					for _, tool := range tools {
						if tool.Name != "get_minecraft_placement_progress" {
							continue
						}
						value, err := tool.Run(ctx, json.RawMessage(`{}`))
						if err != nil {
							return false, err
						}
						data, err := json.Marshal(value)
						if err == nil {
							encoded = string(data)
						}
						return true, err
					}
					return false, errors.New("placement progress tool was not offered")
				})
			if response.Code != http.StatusOK {
				t.Fatalf("assistant status=%d body=%s", response.Code, response.Body.String())
			}
			if !strings.Contains(encoded, fmt.Sprintf(`"recordState":"%s"`, test.wantRecord)) ||
				!strings.Contains(encoded, fmt.Sprintf(`"historyState":"%s"`, test.wantHistory)) {
				t.Fatalf("unexpected fail-closed result: %s", encoded)
			}
			if strings.Contains(encoded, "private raw database error") {
				t.Fatalf("raw repository error escaped: %s", encoded)
			}
		})
	}
}

func TestAssistantMinecraftPlacementProgressRequiresAndRechecksReadGrant(t *testing.T) {
	t.Run("tool is omitted without Minecraft read grant", func(t *testing.T) {
		server, repository, codec, privateKey, _ := setupAssistantMinecraftPlacementProgressTest(t, false)
		defer repository.Close()
		called := false
		response := invokeAssistantMinecraftPlacementProgress(t, server, codec, privateKey, "00000000000000000000000000000011",
			func(_ context.Context, tools []assistant.Tool) (bool, error) {
				for _, tool := range tools {
					called = called || tool.Name == "get_minecraft_placement_progress"
				}
				return false, nil
			})
		if response.Code != http.StatusOK || called {
			t.Fatalf("no-grant status=%d toolOffered=%v body=%s", response.Code, called, response.Body.String())
		}
	})

	t.Run("execution rechecks access after revocation", func(t *testing.T) {
		server, repository, codec, privateKey, progressRepository := setupAssistantMinecraftPlacementProgressTest(t, true)
		defer repository.Close()
		called := false
		response := invokeAssistantMinecraftPlacementProgress(t, server, codec, privateKey, "00000000000000000000000000000012",
			func(ctx context.Context, tools []assistant.Tool) (bool, error) {
				for _, tool := range tools {
					if tool.Name != "get_minecraft_placement_progress" {
						continue
					}
					called = true
					if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
						return false, err
					}
					if _, err := tool.Run(ctx, json.RawMessage(`{}`)); err == nil {
						return false, errors.New("revoked device read Minecraft placement progress")
					}
					return false, nil
				}
				return false, errors.New("placement progress tool was not offered")
			})
		if response.Code != http.StatusOK || !called || progressRepository.listCalls != 0 {
			t.Fatalf("revoked read status=%d toolOffered=%v historyReads=%d body=%s", response.Code, called, progressRepository.listCalls, response.Body.String())
		}
	})
}

func TestAssistantCloudMinecraftPlacementProgressUsesExistingReadScope(t *testing.T) {
	if !assistantExternalDataScopePattern.MatchString("minecraft") {
		t.Fatal("Minecraft cloud scope is not registered")
	}
	tools := []assistant.Tool{{Name: "minecraft_status"}, {Name: "get_minecraft_placement_progress"}, {Name: "control_minecraft_server"}}
	readScoped := filterAssistantCloudTools(tools, map[string]bool{"minecraft": true})
	if len(readScoped) != 2 || readScoped[0].Name != "minecraft_status" || readScoped[1].Name != "get_minecraft_placement_progress" {
		t.Fatalf("Minecraft read scope exposed the wrong tools: %#v", readScoped)
	}
	controlScoped := filterAssistantCloudTools(tools, map[string]bool{"minecraft-control": true})
	if len(controlScoped) != 1 || controlScoped[0].Name != "control_minecraft_server" {
		t.Fatalf("Minecraft control scope exposed placement history: %#v", controlScoped)
	}
}
