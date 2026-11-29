package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"homeos/internal/assistant"
	"homeos/internal/homeassistant"
	"homeos/internal/store"
)

type fakeHomeAssistantReader struct {
	ids          []string
	controlIDs   []string
	state        homeassistant.State
	err          error
	controlErr   error
	calls        []string
	controlCalls []string
	controlHook  func()
}

func (r *fakeHomeAssistantReader) AllowedEntityIDs() []string { return append([]string(nil), r.ids...) }
func (r *fakeHomeAssistantReader) ReadState(_ context.Context, entityID string) (homeassistant.State, error) {
	r.calls = append(r.calls, entityID)
	for _, allowed := range r.ids {
		if allowed == entityID {
			return r.state, r.err
		}
	}
	return homeassistant.State{}, homeassistant.ErrUnavailable
}
func (r *fakeHomeAssistantReader) AllowedControlEntityIDs() []string {
	return append([]string(nil), r.controlIDs...)
}
func (r *fakeHomeAssistantReader) ControlEntity(_ context.Context, entityID, service string) error {
	r.controlCalls = append(r.controlCalls, entityID+":"+service)
	if r.controlHook != nil {
		r.controlHook()
	}
	for _, allowed := range r.controlIDs {
		if allowed == entityID {
			return r.controlErr
		}
	}
	return homeassistant.ErrUnavailable
}

type disableUserAfterSmartHomeIntentRepository struct {
	Repository
	store *store.Store
}

func (r *disableUserAfterSmartHomeIntentRepository) RecordAudit(ctx context.Context, event store.AuditEvent) (store.AuditEvent, error) {
	recorded, err := r.Repository.RecordAudit(ctx, event)
	if err == nil && event.Action == "smart_home.entity.control.request" && event.Result == "success" {
		err = r.store.PutUser(ctx, store.User{Subject: event.ActorSubject, DisplayName: "Test User", Disabled: true})
	}
	return recorded, err
}

func TestSmartHomeRoutesRequireScopedGrantAndAuditReads(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	reader := &fakeHomeAssistantReader{
		ids:   []string{"sensor.kitchen_temperature"},
		state: homeassistant.State{EntityID: "sensor.kitchen_temperature", State: "21.4", LastChanged: time.Date(2026, 11, 16, 3, 0, 0, 0, time.UTC), FriendlyName: "Kitchen temperature", UnitOfMeasurement: "°C"},
	}
	server.homeAssistant = reader

	denied := httptest.NewRecorder()
	server.Handler().ServeHTTP(denied, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/smart-home/entities", nil, false, "nonce-smart-home-denied-00001"))
	if denied.Code != http.StatusForbidden || len(reader.calls) != 0 {
		t.Fatalf("ungranted entity list status=%d calls=%v body=%s", denied.Code, reader.calls, denied.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "smart-home", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRecorder()
	server.Handler().ServeHTTP(list, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/smart-home/entities", nil, false, "nonce-smart-home-list-0000001"))
	if list.Code != http.StatusOK || !reflect.DeepEqual(mustDecodeEntityIDs(t, list), reader.ids) {
		t.Fatalf("entity list status=%d body=%s", list.Code, list.Body.String())
	}
	state := httptest.NewRecorder()
	server.Handler().ServeHTTP(state, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/smart-home/entities/sensor.kitchen_temperature", nil, false, "nonce-smart-home-state-000001"))
	if state.Code != http.StatusOK || !containsJSONField(state.Body.String(), "friendlyName", "Kitchen temperature") || len(reader.calls) != 1 {
		t.Fatalf("entity state status=%d calls=%v body=%s", state.Code, reader.calls, state.Body.String())
	}
	bad := httptest.NewRecorder()
	server.Handler().ServeHTTP(bad, signedAPIRequest(t, codec, privateKey, http.MethodGet, "/api/v1/modules/smart-home/entities/sensor.not_allowlisted", nil, false, "nonce-smart-home-other-000001"))
	if bad.Code != http.StatusBadGateway || len(reader.calls) != 2 {
		t.Fatalf("unconfigured entity status=%d calls=%v body=%s", bad.Code, reader.calls, bad.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	var listAudited, readAudited, failureAudited bool
	for _, event := range events {
		listAudited = listAudited || event.Action == "smart_home.entities.list" && event.Target == "home-assistant" && event.Result == "success"
		readAudited = readAudited || event.Action == "smart_home.entity.read" && event.Target == "sensor.kitchen_temperature" && event.Result == "success"
		failureAudited = failureAudited || event.Action == "smart_home.entity.read" && event.Target == "sensor.not_allowlisted" && event.Result == "failure"
	}
	if !listAudited || !readAudited || !failureAudited {
		t.Fatalf("smart-home audit list/read/failure = %v/%v/%v; events=%#v", listAudited, readAudited, failureAudited, events)
	}
}

func TestSmartHomeControlRequiresOperateGrantAndAuditsBeforeAction(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	controller := &fakeHomeAssistantReader{ids: []string{"light.living_room"}, controlIDs: []string{"light.living_room"}, state: homeassistant.State{EntityID: "light.living_room", State: "on"}}
	controller.controlHook = func() {
		events, err := repository.ListAudit(context.Background(), 20)
		if err != nil {
			t.Errorf("read audit before controller call: %v", err)
			return
		}
		for _, event := range events {
			if event.Action == "smart_home.entity.control.request" && event.Target == "light.living_room:turn_on" && event.Result == "success" {
				return
			}
		}
		t.Error("control request reached Home Assistant before its intent audit")
	}
	server.homeAssistant = controller
	path := "/api/v1/modules/smart-home/entities/light.living_room/actions"
	body := []byte(`{"service":"turn_on"}`)
	post := func(id string) *httptest.ResponseRecorder {
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, signedAPIRequest(t, codec, privateKey, http.MethodPost, path, body, true, id))
		return result
	}
	denied := post("smart-home-control-denied-0001")
	if denied.Code != http.StatusForbidden || len(controller.controlCalls) != 0 {
		t.Fatalf("control without Operate grant: status=%d calls=%v body=%s", denied.Code, controller.controlCalls, denied.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "smart-home", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	accepted := post("smart-home-control-allowed-0001")
	if accepted.Code != http.StatusOK || !containsJSONField(accepted.Body.String(), "state", "accepted") || !containsJSONField(accepted.Body.String(), "verification", "confirmed") ||
		!reflect.DeepEqual(controller.controlCalls, []string{"light.living_room:turn_on"}) || !reflect.DeepEqual(controller.calls, []string{"light.living_room"}) {
		t.Fatalf("control with Operate grant: status=%d calls=%v body=%s", accepted.Code, controller.controlCalls, accepted.Body.String())
	}
	deniedEntity := httptest.NewRecorder()
	server.Handler().ServeHTTP(deniedEntity, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/smart-home/entities/light.kitchen/actions", body, true, "smart-home-control-other-0001"))
	if deniedEntity.Code != http.StatusForbidden || !reflect.DeepEqual(controller.controlCalls, []string{"light.living_room:turn_on"}) {
		t.Fatalf("off-allowlist control: status=%d calls=%v body=%s", deniedEntity.Code, controller.controlCalls, deniedEntity.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	var intent, outcome, verification bool
	for _, event := range events {
		intent = intent || event.Action == "smart_home.entity.control.request" && event.Target == "light.living_room:turn_on" && event.Result == "success"
		outcome = outcome || event.Action == "smart_home.entity.control" && event.Target == "light.living_room:turn_on" && event.Result == "success"
		verification = verification || event.Action == "smart_home.entity.control.verify" && event.Target == "light.living_room:turn_on" && event.Result == "success"
	}
	if !intent || !outcome || !verification {
		t.Fatalf("control intent/outcome/verification audit missing: %v/%v/%v events=%#v", intent, outcome, verification, events)
	}
}

func TestSmartHomeControlDoesNotCallHomeAssistantWhenIntentAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "smart-home", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	controller := &fakeHomeAssistantReader{controlIDs: []string{"switch.plug"}}
	server.homeAssistant = controller
	server.repo = &assistantNthAuditFailureRepository{Repository: server.repo, failAt: 1}
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/modules/smart-home/entities/switch.plug/actions", []byte(`{"service":"turn_off"}`), true, "smart-home-control-audit-fail-01"))
	if result.Code != http.StatusServiceUnavailable || len(controller.controlCalls) != 0 {
		t.Fatalf("audit failure did not block control: status=%d calls=%v body=%s", result.Code, controller.controlCalls, result.Body.String())
	}
}

func TestDirectSmartHomeControlUsesOnlyOneAuthorizedReadback(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		readIDs    []string
		state      string
		readErr    error
		wantVerify string
		wantAudit  string
		wantRead   bool
	}{
		{name: "confirmed", readIDs: []string{"switch.plug"}, state: "on", wantVerify: "confirmed", wantAudit: "success", wantRead: true},
		{name: "mismatch", readIDs: []string{"switch.plug"}, state: "off", wantVerify: "mismatch", wantAudit: "failure", wantRead: true},
		{name: "not on read allowlist", wantVerify: "unavailable", wantAudit: "failure"},
		{name: "read failed", readIDs: []string{"switch.plug"}, readErr: homeassistant.ErrUnavailable, wantVerify: "unavailable", wantAudit: "failure", wantRead: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			server, repository, privateKey, codec := newTestServer(t, "operator")
			defer repository.Close()
			controller := &fakeHomeAssistantReader{ids: testCase.readIDs, controlIDs: []string{"switch.plug"},
				state: homeassistant.State{EntityID: "switch.plug", State: testCase.state}, err: testCase.readErr}
			server.homeAssistant = controller
			response := httptest.NewRecorder()
			path := "/api/v1/modules/smart-home/entities/switch.plug/actions"
			server.Handler().ServeHTTP(response, signedAPIRequest(t, codec, privateKey, http.MethodPost, path,
				[]byte(`{"service":"turn_on"}`), true, "direct-smart-home-readback-"+strings.ReplaceAll(testCase.name, " ", "-")))
			wantReads := []string(nil)
			if testCase.wantRead {
				wantReads = []string{"switch.plug"}
			}
			if response.Code != http.StatusOK || !containsJSONField(response.Body.String(), "verification", testCase.wantVerify) ||
				!reflect.DeepEqual(controller.controlCalls, []string{"switch.plug:turn_on"}) || !reflect.DeepEqual(controller.calls, wantReads) {
				t.Fatalf("direct result status=%d controls=%v reads=%v body=%s", response.Code, controller.controlCalls, controller.calls, response.Body.String())
			}
			events, err := repository.ListAudit(context.Background(), 20)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, event := range events {
				found = found || event.Action == "smart_home.entity.control.verify" && event.Target == "switch.plug:turn_on" && event.Result == testCase.wantAudit
			}
			if !found {
				t.Fatalf("direct state verification audit missing: %#v", events)
			}
		})
	}
}

func TestSmartHomeControlRechecksOperateGrantImmediatelyBeforeMutation(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "operator")
	defer repository.Close()
	controller := &fakeHomeAssistantReader{controlIDs: []string{"light.living_room"}}
	server.homeAssistant = controller
	server.repo = &disableUserAfterSmartHomeIntentRepository{Repository: server.repo, store: repository}
	result := httptest.NewRecorder()
	path := "/api/v1/modules/smart-home/entities/light.living_room/actions"
	server.Handler().ServeHTTP(result, signedAPIRequest(t, codec, privateKey, http.MethodPost, path,
		[]byte(`{"service":"turn_on"}`), true, "smart-home-control-recheck-0001"))
	if result.Code != http.StatusForbidden || len(controller.controlCalls) != 0 {
		t.Fatalf("revoked Operate grant reached Home Assistant: status=%d calls=%v body=%s", result.Code, controller.controlCalls, result.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	var intent, denied bool
	for _, event := range events {
		intent = intent || event.Action == "smart_home.entity.control.request" && event.Result == "success"
		denied = denied || event.Action == "access.denied" && event.Target == "smart-home" && event.Result == "denied"
	}
	if !intent || !denied {
		t.Fatalf("intent/revocation audit missing: intent=%v denied=%v events=%#v", intent, denied, events)
	}
}

func TestAssistantSmartHomeActionMatcherRequiresDirectNamedRequest(t *testing.T) {
	for _, prompt := range []string{
		"Please turn on light.living_room",
		"Can you please turn on light.living_room?",
		"Could you switch off living room?",
		"Enable light.living_room",
	} {
		service := "turn_on"
		if strings.Contains(prompt, "off") || strings.Contains(prompt, "switch off") {
			service = "turn_off"
		}
		if !directSmartHomeActionRequested(prompt, "light.living_room", service) {
			t.Errorf("direct request rejected: %q", prompt)
		}
	}
	for _, prompt := range []string{
		"Should I turn on light.living_room?",
		"What if I turn on light.living_room?",
		"Do not turn on light.living_room",
		"Tell me how to turn on light.living_room",
		"The phrase turn on light.living_room is an example",
		"Turn on light.living_room after midnight",
		"Turn on light.living_room and turn off switch.kitchen",
		"Please turn on light.kitchen",
		`"turn on light.living_room"`,
		"`turn on light.living_room`",
	} {
		if directSmartHomeActionRequested(prompt, "light.living_room", "turn_on") {
			t.Errorf("non-direct or mismatched request accepted: %q", prompt)
		}
	}
}

func TestAssistantReturnsTypedSmartHomeActionOnlyForDirectRequestAndOperateGrant(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	controller := &fakeHomeAssistantReader{controlIDs: []string{"light.living_room"}}
	server.homeAssistant = controller
	server.assistant = apiAssistantFunc(func(ctx context.Context, prompt string, tools []assistant.Tool) (assistant.Result, error) {
		var control *assistant.Tool
		for i := range tools {
			if tools[i].Name == "control_smart_home" {
				control = &tools[i]
			}
		}
		if control == nil {
			return assistant.Result{Reply: "I do not have permission to control that light.", ToolsUsed: []string{}}, nil
		}
		value, err := control.Run(ctx, json.RawMessage(`{"entityId":"light.living_room","service":"turn_on"}`))
		if err != nil {
			return assistant.Result{Reply: "I did not change the light.", ToolsUsed: []string{}}, nil
		}
		var result struct {
			EntityID     string `json:"entityId"`
			Service      string `json:"service"`
			State        string `json:"state"`
			Verification string `json:"verification"`
		}
		encoded, _ := json.Marshal(value)
		if err := json.Unmarshal(encoded, &result); err != nil {
			return assistant.Result{}, err
		}
		if prompt == "Should I turn on light.living_room?" {
			t.Fatal("question unexpectedly reached action result path")
		}
		return assistant.Result{Reply: "Home Assistant accepted the request.", ToolsUsed: []string{"control_smart_home"}, Actions: []assistant.Action{{Type: "smart_home_control", EntityID: result.EntityID, Service: result.Service, State: result.State, Verification: result.Verification}}}, nil
	})
	post := func(prompt, id string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"prompt": prompt})
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, id))
		return result
	}
	noGrant := post("Please turn on light.living_room", "assistant-smart-control-no-grant-01")
	if noGrant.Code != http.StatusOK || len(controller.controlCalls) != 0 || strings.Contains(noGrant.Body.String(), "smart_home_control") {
		t.Fatalf("assistant without Operate grant: status=%d calls=%v body=%s", noGrant.Code, controller.controlCalls, noGrant.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "smart-home", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	question := post("Should I turn on light.living_room?", "assistant-smart-control-question-01")
	if question.Code != http.StatusOK || len(controller.controlCalls) != 0 || strings.Contains(question.Body.String(), `"actions":[`) {
		t.Fatalf("assistant converted a question into a device action: status=%d calls=%v body=%s", question.Code, controller.controlCalls, question.Body.String())
	}
	accepted := post("Please turn on light.living_room", "assistant-smart-control-direct-01")
	if accepted.Code != http.StatusOK || !strings.Contains(accepted.Body.String(), `"type":"smart_home_control"`) || !strings.Contains(accepted.Body.String(), `"state":"accepted"`) || !strings.Contains(accepted.Body.String(), `"verification":"unavailable"`) ||
		!reflect.DeepEqual(controller.controlCalls, []string{"light.living_room:turn_on"}) || len(controller.calls) != 0 {
		t.Fatalf("direct assistant action: status=%d calls=%v body=%s", accepted.Code, controller.controlCalls, accepted.Body.String())
	}
}

func TestAssistantSmartHomeControlReportsMismatchWithoutRetryingMutation(t *testing.T) {
	for _, testCase := range []struct {
		name         string
		reported     string
		verification string
		readErr      error
	}{
		{name: "mismatch", reported: "off", verification: "mismatch"},
		{name: "confirmed", reported: "on", verification: "confirmed"},
		{name: "unavailable", reported: "on", verification: "unavailable", readErr: homeassistant.ErrUnavailable},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			server, repository, privateKey, codec := newTestServer(t, "")
			defer repository.Close()
			if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "smart-home", Role: "operator"}); err != nil {
				t.Fatal(err)
			}
			controller := &fakeHomeAssistantReader{ids: []string{"switch.plug"}, controlIDs: []string{"switch.plug"}, state: homeassistant.State{EntityID: "switch.plug", State: testCase.reported}, err: testCase.readErr}
			server.homeAssistant = controller
			server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
				for _, tool := range tools {
					if tool.Name != "control_smart_home" {
						continue
					}
					value, err := tool.Run(ctx, json.RawMessage(`{"entityId":"switch.plug","service":"turn_on"}`))
					if err != nil {
						return assistant.Result{}, err
					}
					encoded, _ := json.Marshal(value)
					var result struct {
						EntityID     string `json:"entityId"`
						Service      string `json:"service"`
						State        string `json:"state"`
						Verification string `json:"verification"`
					}
					if err := json.Unmarshal(encoded, &result); err != nil {
						return assistant.Result{}, err
					}
					return assistant.Result{Reply: "Home Assistant accepted the request.", ToolsUsed: []string{"control_smart_home"}, Actions: []assistant.Action{{Type: "smart_home_control", EntityID: result.EntityID, Service: result.Service, State: result.State, Verification: result.Verification}}}, nil
				}
				return assistant.Result{}, errors.New("control tool was not offered")
			})
			body := []byte(`{"prompt":"Please turn on switch.plug"}`)
			result := httptest.NewRecorder()
			server.Handler().ServeHTTP(result, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-smart-home-mismatch-01"))
			if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"verification":"`+testCase.verification+`"`) ||
				!reflect.DeepEqual(controller.controlCalls, []string{"switch.plug:turn_on"}) || !reflect.DeepEqual(controller.calls, []string{"switch.plug"}) {
				t.Fatalf("%s result status=%d controls=%v reads=%v body=%s", testCase.name, result.Code, controller.controlCalls, controller.calls, result.Body.String())
			}
			events, err := repository.ListAudit(context.Background(), 20)
			if err != nil {
				t.Fatal(err)
			}
			wantAuditResult := "failure"
			if testCase.verification == "confirmed" {
				wantAuditResult = "success"
			}
			foundAudit := false
			for _, event := range events {
				foundAudit = foundAudit || event.Action == "smart_home.assistant.control.verify" && event.Target == "switch.plug:turn_on" && event.Result == wantAuditResult
			}
			if !foundAudit {
				t.Fatalf("verification audit missing or incorrect: %#v", events)
			}
		})
	}
}

func TestAssistantSmartHomeControlWithholdsResultWhenVerificationAuditFails(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "smart-home", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	controller := &fakeHomeAssistantReader{ids: []string{"light.entry"}, controlIDs: []string{"light.entry"}, state: homeassistant.State{EntityID: "light.entry", State: "on"}}
	server.homeAssistant = controller
	server.repo = &assistantNthAuditFailureRepository{Repository: server.repo, failAt: 3}
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "control_smart_home" {
				continue
			}
			_, err := tool.Run(ctx, json.RawMessage(`{"entityId":"light.entry","service":"turn_on"}`))
			return assistant.Result{}, err
		}
		return assistant.Result{}, errors.New("control tool was not offered")
	})
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Please turn on light.entry"}`), true, "assistant-smart-home-audit-fail"))
	if result.Code != http.StatusBadGateway || strings.Contains(result.Body.String(), `"actions"`) || len(controller.controlCalls) != 1 || len(controller.calls) != 1 {
		t.Fatalf("verification audit failure status=%d controls=%v reads=%v body=%s", result.Code, controller.controlCalls, controller.calls, result.Body.String())
	}
}

func TestAssistantSmartHomeReadbackRechecksDeviceAfterControl(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "smart-home", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	controller := &fakeHomeAssistantReader{ids: []string{"light.entry"}, controlIDs: []string{"light.entry"}, state: homeassistant.State{EntityID: "light.entry", State: "on"}}
	controller.controlHook = func() {
		if err := repository.RevokeDevice(context.Background(), "device-1"); err != nil {
			t.Errorf("revoke device after control: %v", err)
		}
	}
	server.homeAssistant = controller
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "control_smart_home" {
				continue
			}
			value, err := tool.Run(ctx, json.RawMessage(`{"entityId":"light.entry","service":"turn_on"}`))
			if err != nil {
				return assistant.Result{}, err
			}
			encoded, _ := json.Marshal(value)
			var result struct {
				EntityID     string `json:"entityId"`
				Service      string `json:"service"`
				State        string `json:"state"`
				Verification string `json:"verification"`
			}
			if err := json.Unmarshal(encoded, &result); err != nil {
				return assistant.Result{}, err
			}
			return assistant.Result{Reply: "Home Assistant accepted the request; state verification is unavailable.", ToolsUsed: []string{"control_smart_home"}, Actions: []assistant.Action{{Type: "smart_home_control", EntityID: result.EntityID, Service: result.Service, State: result.State, Verification: result.Verification}}}, nil
		}
		return assistant.Result{}, errors.New("control tool was not offered")
	})
	request := signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", []byte(`{"prompt":"Please turn on light.entry"}`), true, "assistant-smart-home-read-revoked")
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, request)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), `"verification":"unavailable"`) || len(controller.controlCalls) != 1 || len(controller.calls) != 0 {
		t.Fatalf("revoked readback status=%d controls=%v reads=%v body=%s", result.Code, controller.controlCalls, controller.calls, result.Body.String())
	}
}

func TestAssistantSmartHomeControlRechecksRevokedDeviceBeforeMutation(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "smart-home", Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	controller := &fakeHomeAssistantReader{controlIDs: []string{"switch.plug"}}
	server.homeAssistant = controller
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		for _, tool := range tools {
			if tool.Name != "control_smart_home" {
				continue
			}
			if err := repository.RevokeDevice(ctx, "device-1"); err != nil {
				return assistant.Result{}, err
			}
			_, err := tool.Run(ctx, json.RawMessage(`{"entityId":"switch.plug","service":"turn_off"}`))
			if err == nil {
				return assistant.Result{}, errors.New("revoked device retained smart-home control")
			}
			return assistant.Result{Reply: "Device access was revoked before the action.", ToolsUsed: []string{}}, nil
		}
		return assistant.Result{}, errors.New("authorized control tool was not offered")
	})
	body := []byte(`{"prompt":"Please turn off switch.plug"}`)
	result := httptest.NewRecorder()
	server.Handler().ServeHTTP(result, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, "assistant-smart-control-revoke-01"))
	if result.Code != http.StatusOK || len(controller.controlCalls) != 0 || !strings.Contains(result.Body.String(), "revoked before") {
		t.Fatalf("revoked-device smart-home action: status=%d calls=%v body=%s", result.Code, controller.controlCalls, result.Body.String())
	}
}

func TestAssistantOffersHomeAssistantToolsOnlyWithSmartHomeGrant(t *testing.T) {
	server, repository, privateKey, codec := newTestServer(t, "")
	defer repository.Close()
	reader := &fakeHomeAssistantReader{ids: []string{"sensor.room_temperature"}, state: homeassistant.State{EntityID: "sensor.room_temperature", State: "20", LastChanged: time.Now().UTC()}}
	server.homeAssistant = reader
	var offered bool
	server.assistant = apiAssistantFunc(func(ctx context.Context, _ string, tools []assistant.Tool) (assistant.Result, error) {
		used := []string{}
		reply := "Home Assistant data is not available to this device."
		for _, tool := range tools {
			if tool.Name == "get_smart_home_entity" {
				offered = true
				value, err := tool.Run(ctx, json.RawMessage(`{"entityId":"sensor.room_temperature"}`))
				if err != nil || value == nil {
					return assistant.Result{}, errors.New("authorized Home Assistant tool failed")
				}
				used = append(used, tool.Name)
				reply = "Room temperature is 20 degrees."
			}
		}
		return assistant.Result{Reply: reply, ToolsUsed: used}, nil
	})
	post := func(id string) *httptest.ResponseRecorder {
		body := []byte(`{"prompt":"What is the room temperature?"}`)
		result := httptest.NewRecorder()
		server.Handler().ServeHTTP(result, signedAPIRequest(t, codec, privateKey, http.MethodPost, "/api/v1/assistant/turn", body, true, id))
		return result
	}
	denied := post("assistant-smart-home-denied-0001")
	if denied.Code != http.StatusOK || offered || len(reader.calls) != 0 {
		t.Fatalf("assistant without smart-home grant status=%d offered=%v calls=%v body=%s", denied.Code, offered, reader.calls, denied.Body.String())
	}
	if err := repository.AddRoleGrant(context.Background(), store.RoleGrant{UserSubject: "user-1", AppID: "smart-home", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	allowed := post("assistant-smart-home-allowed-001")
	if allowed.Code != http.StatusOK || !offered || len(reader.calls) != 1 {
		t.Fatalf("assistant with smart-home grant status=%d offered=%v calls=%v body=%s", allowed.Code, offered, reader.calls, allowed.Body.String())
	}
	events, err := repository.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		found = found || event.Action == "smart_home.assistant.entity.read" && event.Target == "sensor.room_temperature" && event.Result == "success"
	}
	if !found {
		t.Fatal("assistant Home Assistant read was not audited")
	}
}

func mustDecodeEntityIDs(t *testing.T, response *httptest.ResponseRecorder) []string {
	t.Helper()
	var body struct {
		EntityIDs []string `json:"entityIds"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.EntityIDs
}

func containsJSONField(raw, field, value string) bool {
	var body map[string]any
	if json.Unmarshal([]byte(raw), &body) != nil {
		return false
	}
	actual, _ := body[field].(string)
	return actual == value
}
