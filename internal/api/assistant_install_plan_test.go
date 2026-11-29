package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homeos/internal/assistant"
	"homeos/internal/store"
)

type assistantInstallPlanReadRepository struct {
	Repository
	plan     store.InstallPlan
	steps    []store.InstallPlanStep
	planErr  error
	stepsErr error
}

func (r assistantInstallPlanReadRepository) GetInstallPlan(context.Context, string) (store.InstallPlan, error) {
	return r.plan, r.planErr
}

func (r assistantInstallPlanReadRepository) ListInstallPlanSteps(context.Context, string) ([]store.InstallPlanStep, error) {
	return r.steps, r.stepsErr
}

func TestAssistantInstallPlanStatusRequiresAdminAndRechecksAuthorization(t *testing.T) {
	for _, role := range []string{"viewer", "operator"} {
		t.Run(role+" is not offered the tool", func(t *testing.T) {
			server, repository, privateKey, codec := newTestServer(t, role)
			defer repository.Close()
			offered := false
			server.assistant = apiAssistantFunc(func(_ context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				for _, tool := range tools {
					offered = offered || tool.Name == "get_install_plan_status"
				}
				return assistant.Result{Reply: "No install plan access."}, nil
			})
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Check install plan status"}`), true,
				"assistant-install-plan-denied-"+role)
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK || offered {
				t.Fatalf("install plan tool status=%d offered=%v body=%s", response.Code, offered, response.Body.String())
			}
		})
	}

	for _, role := range []string{"owner", "admin"} {
		t.Run(role+" receives minimized status and loses access after revocation", func(t *testing.T) {
			server, repository, privateKey, codec := newTestServer(t, role)
			defer repository.Close()
			const planID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			const appID = "private-app-name"
			const privateText = "private failure diagnostic must never be returned"
			updatedAt := time.Date(2026, time.November, 27, 12, 34, 56, 0, time.UTC)
			server.repo = assistantInstallPlanReadRepository{
				Repository: repository,
				plan: store.InstallPlan{ID: planID, RequestedBy: "private-requester", SourceID: "private-source", IndexDigest: "sha256:" + strings.Repeat("a", 64),
					PlanDigest: "sha256:" + strings.Repeat("b", 64), State: "needs-reconciliation", Error: privateText, UpdatedAt: updatedAt},
				steps: []store.InstallPlanStep{
					{PlanID: planID, Ordinal: 0, AppID: appID, Version: "4.2.0", PackageDigest: "sha256:" + strings.Repeat("c", 64), ManifestDigest: "sha256:" + strings.Repeat("d", 64), State: "running", Error: privateText},
					{PlanID: planID, Ordinal: 1, AppID: "another-private-app", Version: "1.0.0", PackageDigest: "sha256:" + strings.Repeat("e", 64), ManifestDigest: "sha256:" + strings.Repeat("f", 64), State: "needs-reconciliation", Error: privateText},
					{PlanID: planID, Ordinal: 2, AppID: "third-private-app", Version: "2.0.0", PackageDigest: "sha256:" + strings.Repeat("1", 64), ManifestDigest: "sha256:" + strings.Repeat("2", 64), State: "rolled-back", Error: privateText},
				},
			}

			toolResult := ""
			server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				var statusTool *assistant.Tool
				for index := range tools {
					if tools[index].Name == "get_install_plan_status" {
						statusTool = &tools[index]
						break
					}
				}
				if statusTool == nil {
					return assistant.Result{}, fmt.Errorf("%s role was not offered install plan status", role)
				}

				value, err := statusTool.Run(ctx, json.RawMessage(`{"planId":"`+planID+`"}`))
				if err != nil {
					return assistant.Result{}, err
				}
				encoded, err := json.Marshal(value)
				if err != nil {
					return assistant.Result{}, err
				}
				toolResult = string(encoded)
				var result map[string]any
				if err := json.Unmarshal(encoded, &result); err != nil {
					return assistant.Result{}, err
				}
				if len(result) != 4 || result["state"] != "needs-reconciliation" || result["stepCount"] != float64(3) {
					return assistant.Result{}, fmt.Errorf("unexpected minimized install plan summary: %s", toolResult)
				}
				counts, ok := result["stepStateCounts"].(map[string]any)
				if !ok || counts["running"] != float64(1) || counts["needs-reconciliation"] != float64(1) || counts["rolled-back"] != float64(1) || len(counts) != len(assistantInstallPlanStepStates) {
					return assistant.Result{}, fmt.Errorf("unexpected install plan step counts: %s", toolResult)
				}
				for _, forbidden := range []string{planID, appID, "another-private-app", "third-private-app", "private-requester", "private-source", "sha256:", privateText, "packageDigest", "manifestDigest", "requestedBy", "planId", "appId", "error"} {
					if strings.Contains(toolResult, forbidden) {
						return assistant.Result{}, fmt.Errorf("install plan summary exposed %q: %s", forbidden, toolResult)
					}
				}

				for _, invalid := range []json.RawMessage{
					json.RawMessage(`{"planId":"` + planID + `","extra":"ignored"}`),
					json.RawMessage(`{"planId":"not-an-id"}`),
					json.RawMessage(`{"planId":"` + planID + `"} {}`),
				} {
					if _, err := statusTool.Run(ctx, invalid); err == nil || strings.Contains(err.Error(), planID) {
						return assistant.Result{}, fmt.Errorf("invalid arguments were accepted or reflected: %v", err)
					}
				}

				if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
					return assistant.Result{}, err
				}
				if _, err := statusTool.Run(ctx, json.RawMessage(`{"planId":"`+planID+`"}`)); err == nil {
					return assistant.Result{}, errors.New("revoked administrator retained install plan status access")
				}
				return assistant.Result{Reply: "The bounded install plan status is available.", ToolsUsed: []string{"get_install_plan_status"}}, nil
			})
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Check install plan status"}`), true,
				"assistant-install-plan-admin-"+role)
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(toolResult, `"updatedAt":"2026-11-27T12:34:56Z"`) {
				t.Fatalf("install plan summary status=%d tool=%s body=%s", response.Code, toolResult, response.Body.String())
			}
		})
	}
}

func TestAssistantInstallPlanStatusFailsClosedOnStoreErrorsAndUnknownStates(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "admin")
	defer repository.Close()
	const planID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	validPlan := store.InstallPlan{ID: planID, State: "queued", UpdatedAt: time.Now().UTC()}

	for _, test := range []struct {
		name string
		repo assistantInstallPlanReadRepository
	}{
		{name: "plan store error", repo: assistantInstallPlanReadRepository{Repository: repository, plan: validPlan, planErr: errors.New("private repository diagnostic")}},
		{name: "step store error", repo: assistantInstallPlanReadRepository{Repository: repository, plan: validPlan, stepsErr: errors.New("private step diagnostic")}},
		{name: "unknown plan state", repo: assistantInstallPlanReadRepository{Repository: repository, plan: store.InstallPlan{ID: planID, State: "future-private-state", UpdatedAt: validPlan.UpdatedAt}}},
		{name: "unknown step state", repo: assistantInstallPlanReadRepository{Repository: repository, plan: validPlan, steps: []store.InstallPlanStep{{State: "future-private-step-state"}}}},
		{name: "missing steps", repo: assistantInstallPlanReadRepository{Repository: repository, plan: validPlan}},
		{name: "too many steps", repo: assistantInstallPlanReadRepository{Repository: repository, plan: validPlan, steps: make([]store.InstallPlanStep, store.MaxInstallPlanSteps+1)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server.repo = test.repo
			toolErr := ""
			server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				for _, tool := range tools {
					if tool.Name == "get_install_plan_status" {
						_, err := tool.Run(ctx, json.RawMessage(`{"planId":"`+planID+`"}`))
						if err == nil {
							return assistant.Result{}, errors.New("unsafe install plan status was returned")
						}
						toolErr = err.Error()
						return assistant.Result{Reply: "The plan summary is unavailable."}, nil
					}
				}
				return assistant.Result{}, errors.New("administrator was not offered install plan status")
			})
			request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Check install plan status"}`), true,
				"assistant-install-plan-failure-"+strings.ReplaceAll(test.name, " ", "-"))
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK || toolErr == "" || strings.Contains(toolErr, "private") || strings.Contains(toolErr, "future-private") {
				t.Fatalf("unsafe store result was not normalized: status=%d toolError=%q body=%s", response.Code, toolErr, response.Body.String())
			}
		})
	}
}

func TestAssistantInstallPlanCloudScopeIsDedicated(t *testing.T) {
	if !assistantExternalDataScopePattern.MatchString("catalog-plans") {
		t.Fatal("catalog-plans scope was not accepted")
	}
	tools := []assistant.Tool{{Name: "get_install_plan_status"}, {Name: "search_catalog"}}
	if got := filterAssistantCloudTools(tools, map[string]bool{}); len(got) != 0 {
		t.Fatalf("install plan details reached cloud without scope: %+v", got)
	}
	if got := filterAssistantCloudTools(tools, map[string]bool{"catalog": true}); len(got) != 1 || got[0].Name != "search_catalog" {
		t.Fatalf("catalog scope exposed install plan details: %+v", got)
	}
	if got := filterAssistantCloudTools(tools, map[string]bool{"catalog-plans": true}); len(got) != 1 || got[0].Name != "get_install_plan_status" {
		t.Fatalf("catalog-plans scope did not expose only plan status: %+v", got)
	}
	if got := assistantCloudAuditTarget(map[string]bool{"catalog-plans": true}); got != "configured-cloud-provider[catalog-plans]" {
		t.Fatalf("catalog plan consent was not named in audit target: %q", got)
	}
}
