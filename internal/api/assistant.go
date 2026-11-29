package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"homeos/internal/assistant"
	"homeos/internal/atlas/evidence"
	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/minecraft/hearthside"
	minecraftremote "homeos/internal/minecraft/remote"
	"homeos/internal/runtime/compose"
	"homeos/internal/store"
	"homeos/internal/voice/wyoming"
)

var assistantAppIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
var assistantJobIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var assistantWorkerIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var assistantWorkerJobIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)

var assistantInstallPlanStates = map[string]bool{
	"queued": true, "validating": true, "staging": true, "starting": true,
	"health-checking": true, "succeeded": true, "rolling-back": true,
	"rolled-back": true, "needs-reconciliation": true, "failed": true, "cancelled": true,
}

var assistantInstallPlanStepStates = map[string]bool{
	"queued": true, "staging": true, "staged": true, "starting": true,
	"running": true, "failed": true, "compensating": true,
	"rolled-back": true, "needs-reconciliation": true,
}

type assistantTurnInput struct {
	Prompt              string   `json:"prompt"`
	Provider            string   `json:"provider,omitempty"`
	ExternalDataConsent bool     `json:"externalDataConsent,omitempty"`
	ExternalDataScopes  []string `json:"externalDataScopes,omitempty"`
}

func (s *Server) assistantTranscribe(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authenticate(w, r, true)
	if !ok {
		return
	}
	if s.speechTranscriber == nil {
		writeError(w, http.StatusServiceUnavailable, "speech_unavailable", "Local speech transcription is not configured")
		return
	}
	if strings.TrimSpace(r.Header.Get("Content-Type")) != "application/octet-stream" {
		writeError(w, http.StatusUnsupportedMediaType, "invalid_audio", "Audio must use application/octet-stream")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, wyoming.MaxAudioBytes)
	audio, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "audio_too_large", "Audio cannot exceed 20 seconds")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_audio", "Audio must be readable PCM data")
		return
	}
	if len(audio) == 0 || len(audio)%wyoming.SampleWidth != 0 {
		writeError(w, http.StatusBadRequest, "invalid_audio", "Audio must be non-empty 16 kHz mono signed 16-bit PCM no longer than 20 seconds")
		return
	}
	select {
	case s.assistantSlots <- struct{}{}:
		defer func() { <-s.assistantSlots }()
	case <-r.Context().Done():
		return
	default:
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "assistant_busy", "The local assistant is handling another request")
		return
	}
	if allowed, retryAfter := s.transcriptionLimit.allow(device.ID); !allowed {
		clear(audio)
		seconds := int((retryAfter + time.Second - 1) / time.Second)
		if seconds < 1 {
			seconds = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeError(w, http.StatusTooManyRequests, "speech_rate_limited", "This device has reached its local transcription limit")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 38*time.Second)
	defer cancel()
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "assistant.voice.transcribe.request", "local-wyoming-asr", "success"); auditErr != nil {
		clear(audio)
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The transcription request could not be recorded")
		return
	}
	transcript, err := s.speechTranscriber.Transcribe(ctx, audio)
	clear(audio)
	validTranscript := len(transcript) > 0 && len(transcript) <= wyoming.MaxTranscriptLen && utf8.ValidString(transcript) && strings.TrimSpace(transcript) != ""
	for _, character := range transcript {
		if character < 0x20 && character != '\n' && character != '\t' || character == 0x7f {
			validTranscript = false
			break
		}
	}
	auditResult := "success"
	if err != nil || !validTranscript {
		auditResult = "failure"
	}
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "assistant.voice.transcribe", "local-wyoming-asr", auditResult); auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The transcription request could not be recorded")
		return
	}
	if err != nil || !validTranscript {
		writeError(w, http.StatusBadGateway, "speech_failed", "The local speech service could not transcribe this recording")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]string{"transcript": transcript})
}

func (s *Server) assistantTurn(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authenticate(w, r, true)
	if !ok {
		return
	}
	if s.assistant == nil {
		writeError(w, http.StatusServiceUnavailable, "assistant_unavailable", "The local assistant is not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	var input assistantTurnInput
	if err := decodeJSONBody(w, r, &input); err != nil || len(input.Prompt) == 0 || len(input.Prompt) > assistant.MaxPromptBytes || strings.TrimSpace(input.Prompt) == "" ||
		(input.Provider != "" && input.Provider != "local" && input.Provider != "cloud") || len(input.ExternalDataScopes) > 12 {
		writeError(w, http.StatusBadRequest, "invalid_assistant_request", "A prompt of at most 4096 bytes is required")
		return
	}
	selectedScopes := make(map[string]bool, len(input.ExternalDataScopes))
	for _, scope := range input.ExternalDataScopes {
		if !assistantExternalDataScopePattern.MatchString(scope) || selectedScopes[scope] {
			writeError(w, http.StatusBadRequest, "invalid_assistant_request", "External data scopes must be valid and unique")
			return
		}
		selectedScopes[scope] = true
	}
	if input.Provider == "cloud" && !input.ExternalDataConsent {
		writeError(w, http.StatusBadRequest, "external_data_consent_required", "Cloud assistance requires consent to send the prompt and relevant HomeOS tool results to the configured provider")
		return
	}
	if input.Provider != "cloud" && len(selectedScopes) != 0 {
		writeError(w, http.StatusBadRequest, "invalid_assistant_request", "External data scopes are valid only for cloud assistance")
		return
	}
	select {
	case s.assistantSlots <- struct{}{}:
		defer func() { <-s.assistantSlots }()
	case <-r.Context().Done():
		return
	default:
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "assistant_busy", "The local assistant is handling another request")
		return
	}
	directMinecraftOperation := directMinecraftServerOperationRequested(input.Prompt)
	minecraftControlAcceptedOperation := ""
	tools := s.assistantTools(r, session, device, input.Prompt, &minecraftControlAcceptedOperation)
	providerName := input.Provider
	if providerName == "" {
		providerName = "local"
	}
	if providerName == "cloud" {
		tools = filterAssistantCloudTools(tools, selectedScopes)
	}
	for index := range tools {
		if assistantToolAuditsItself(tools[index].Name) {
			continue
		}
		run := tools[index].Run
		toolName := tools[index].Name
		tools[index].Run = func(ctx context.Context, args json.RawMessage) (any, error) {
			value, err := run(ctx, args)
			result := "success"
			if err != nil {
				result = "failure"
			}
			if auditErr := s.recordAPIAction(ctx, r, session, device, "assistant.tool.read", assistantToolAuditTarget(toolName, args), result); auditErr != nil {
				return nil, errors.New("audit unavailable")
			}
			return value, err
		}
	}
	turnTimeout := 45 * time.Second
	for _, tool := range tools {
		if tool.Name == "control_minecraft_server" {
			// The control call may wait up to 415 seconds at the HostRPC boundary.
			// Leave 90 seconds for the model's final response after it returns.
			turnTimeout = 505 * time.Second
			break
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), turnTimeout)
	defer cancel()
	var result assistant.Result
	var err error
	if providerName == "cloud" {
		selector, ok := s.assistant.(assistantProviderTurnSelector)
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "assistant_provider_unavailable", "The configured cloud assistant is unavailable")
			return
		}
		if auditErr := s.recordAPIAction(r.Context(), r, session, device, "assistant.external_data.consent", assistantCloudAuditTarget(selectedScopes), "success"); auditErr != nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The external AI request could not be recorded")
			return
		}
		result, err = selector.TurnWithProvider(ctx, "cloud", input.Prompt, tools)
	} else {
		result, err = s.assistant.Turn(ctx, input.Prompt, tools)
	}
	if err != nil && directMinecraftOperation != "" && minecraftControlAcceptedOperation == directMinecraftOperation {
		// The fixed host command succeeded and its outcome was audited. Preserve
		// that authoritative result even if the model cannot produce its final turn.
		result, err = assistant.Result{}, nil
	}
	auditResult := "success"
	if err != nil {
		auditResult = "failure"
	}
	auditTarget := "local-read-only"
	if providerName == "cloud" {
		auditTarget = assistantCloudAuditTarget(selectedScopes)
	} else {
		for _, tool := range tools {
			if tool.Name == "request_app_action" || tool.Name == "control_smart_home" || tool.Name == "control_minecraft_server" {
				auditTarget = "local-household-operations"
				break
			}
		}
	}
	if auditErr := s.recordAPIAction(r.Context(), r, session, device, "assistant.turn", auditTarget, auditResult); auditErr != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The assistant request could not be recorded")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "assistant_failed", "The configured assistant could not complete this request")
		return
	}
	if directMinecraftOperation != "" {
		if minecraftControlAcceptedOperation == directMinecraftOperation {
			result.Reply = "The Minecraft server " + directMinecraftOperation + " command was accepted by the host. This confirms only the host command returned success; it does not establish that the server is ready or reachable. Check minecraft_status for the observed runtime state."
			result.Actions = []assistant.Action{{Type: "minecraft_server_control", Operation: directMinecraftOperation, State: "accepted"}}
			if !slices.Contains(result.ToolsUsed, "control_minecraft_server") {
				result.ToolsUsed = []string{"control_minecraft_server"}
			}
		} else {
			// Never expose model-generated success language or a typed success
			// action when the host command and its outcome audit did not confirm it.
			result.Reply = "HomeOS could not confirm the Minecraft server command. Check minecraft_status before retrying."
			result.Actions = nil
		}
	}
	allowedTools := make(map[string]bool, len(tools))
	for _, tool := range tools {
		allowedTools[tool.Name] = true
	}
	validResult := len(result.Reply) <= assistant.MaxReplyBytes && utf8.ValidString(result.Reply) && len(result.ToolsUsed) <= assistant.MaxToolCalls
	seenTools := make(map[string]bool, len(result.ToolsUsed))
	for _, name := range result.ToolsUsed {
		if !allowedTools[name] || seenTools[name] {
			validResult = false
			break
		}
		seenTools[name] = true
	}
	if len(result.Actions) > 1 {
		validResult = false
	}
	for _, action := range result.Actions {
		validAppAction := action.Type == "app_lifecycle" && seenTools["request_app_action"] && assistantAppIDPattern.MatchString(action.AppID) &&
			(action.Operation == "start" || action.Operation == "stop" || action.Operation == "restart") &&
			regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(action.JobID) && action.State == "queued" && action.EntityID == "" && action.Service == ""
		validSmartHomeAction := action.Type == "smart_home_control" && seenTools["control_smart_home"] && action.AppID == "" && action.Operation == "" && action.JobID == "" &&
			smartHomeEntityIDPattern.MatchString(action.EntityID) && (action.Service == "turn_on" || action.Service == "turn_off") && action.State == "accepted" &&
			(action.Verification == "confirmed" || action.Verification == "mismatch" || action.Verification == "unavailable")
		validMinecraftAction := action.Type == "minecraft_server_control" && seenTools["control_minecraft_server"] && action.AppID == "" &&
			(action.Operation == "start" || action.Operation == "stop" || action.Operation == "restart") && action.JobID == "" &&
			action.State == "accepted" && minecraftControlAcceptedOperation == action.Operation && action.EntityID == "" && action.Service == "" && action.Verification == ""
		if !validAppAction && !validSmartHomeAction && !validMinecraftAction {
			validResult = false
			break
		}
	}
	if !validResult {
		writeError(w, http.StatusBadGateway, "assistant_failed", "The local assistant returned an invalid response")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, result)
}

var assistantExternalDataScopePattern = regexp.MustCompile(`^(app-data|app-backups|app-control|catalog|catalog-plans|data-inventory|minecraft|minecraft-client|minecraft-control|private-cameras|smart-home|smart-home-control|host-resources|atlas|workers|notifications)$`)

func assistantCloudAuditTarget(selected map[string]bool) string {
	scopes := make([]string, 0, len(selected))
	for scope := range selected {
		scopes = append(scopes, scope)
	}
	slices.Sort(scopes)
	if len(scopes) == 0 {
		return "configured-cloud-provider"
	}
	return "configured-cloud-provider[" + strings.Join(scopes, ",") + "]"
}

// filterAssistantCloudTools is a fail-closed policy boundary. Every future
// assistant tool must receive an explicit data classification before a cloud
// model can see it. Packaged public HomeOS documentation is the sole unscoped
// tool; every other tool requires a matching one-turn caller scope.
func filterAssistantCloudTools(tools []assistant.Tool, selected map[string]bool) []assistant.Tool {
	classifications := map[string]string{
		"search_homeos_docs":               "",
		"list_apps":                        "app-data",
		"get_app_status":                   "app-data",
		"get_app_declared_access":          "app-data",
		"get_app_job_status":               "app-data",
		"request_app_action":               "app-control",
		"list_app_backups":                 "app-backups",
		"minecraft_status":                 "minecraft",
		"get_minecraft_client_job_status":  "minecraft-client",
		"get_minecraft_placement_progress": "minecraft",
		"private_camera_status":            "private-cameras",
		"list_smart_home_entities":         "smart-home",
		"get_smart_home_entity":            "smart-home",
		"control_smart_home":               "smart-home-control",
		"system_resources":                 "host-resources",
		"system_capacity_forecast":         "host-resources",
		"read_atlas_observations":          "atlas",
		"list_minecraft_instances":         "minecraft",
		"list_minecraft_server_backups":    "minecraft",
		"control_minecraft_server":         "minecraft-control",
		"list_worker_status":               "workers",
		"get_worker_job_status":            "workers",
		"app_resource_usage":               "app-data",
		"summarize_notifications":          "notifications",
		"search_catalog":                   "catalog",
		"get_install_plan_status":          "catalog-plans",
		"summarize_data_inventory":         "data-inventory",
	}
	filtered := make([]assistant.Tool, 0, len(tools))
	for _, tool := range tools {
		scope, classified := classifications[tool.Name]
		if classified && (scope == "" || selected[scope]) {
			filtered = append(filtered, tool)
		}
	}
	return filtered
}

func assistantToolAuditsItself(name string) bool {
	switch name {
	case "private_camera_status", "list_smart_home_entities", "get_smart_home_entity", "request_app_action", "control_smart_home", "control_minecraft_server":
		return true
	default:
		return false
	}
}

func assistantToolAuditTarget(name string, args json.RawMessage) string {
	switch name {
	case "list_apps":
		return "apps"
	case "search_catalog":
		return "catalog-search"
	case "summarize_notifications":
		return "notifications"
	case "minecraft_status":
		return "minecraft"
	case "get_minecraft_client_job_status":
		return "minecraft-client-job-status"
	case "get_minecraft_placement_progress":
		return "minecraft-placement-progress"
	case "list_minecraft_instances":
		return "minecraft"
	case "list_minecraft_server_backups":
		return "minecraft-backups"
	case "read_atlas_observations":
		return "atlas"
	case "system_resources":
		return "host-resources"
	case "system_capacity_forecast":
		return "host-resources"
	case "summarize_data_inventory":
		return "data-inventory"
	case "list_worker_status":
		return "workers"
	case "get_worker_job_status":
		var input struct {
			JobID string `json:"jobId"`
		}
		if strictToolArgs(args, &input) == nil && assistantWorkerJobIDPattern.MatchString(input.JobID) {
			return input.JobID
		}
	case "get_app_job_status":
		return "app-lifecycle-job-status"
	case "list_app_backups":
		var input struct {
			AppID string `json:"appId"`
		}
		if strictToolArgs(args, &input) == nil && assistantAppIDPattern.MatchString(input.AppID) {
			return input.AppID
		}
	case "app_resource_usage":
		var input struct {
			AppID string `json:"appId"`
		}
		if strictToolArgs(args, &input) == nil && assistantAppIDPattern.MatchString(input.AppID) {
			return input.AppID
		}
	case "get_app_status", "get_app_declared_access":
		var input struct {
			AppID string `json:"appId"`
		}
		if strictToolArgs(args, &input) == nil && assistantAppIDPattern.MatchString(input.AppID) {
			return input.AppID
		}
	}
	return name
}

func assistantDeclaredAppAccessSummary(app store.App) (map[string]any, error) {
	if !assistantAppIDPattern.MatchString(app.ID) || app.Version == "" {
		return nil, errors.New("invalid app metadata")
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil || appManifest.AppID != app.ID || appManifest.Version != app.Version {
		return nil, errors.New("invalid app metadata")
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		return nil, errors.New("invalid app metadata")
	}
	networks := map[string]bool{}
	storageMountCount := 0
	sharedStorageMountCount := 0
	secretReferenceCount := 0
	for _, service := range appManifest.Services {
		for _, network := range service.Networks {
			switch network {
			case "app", "lan", "internet":
				networks[network] = true
			default:
				return nil, errors.New("invalid app metadata")
			}
		}
		storageMountCount += len(service.Storage)
		sharedStorageMountCount += len(service.SharedStorage)
		secretReferenceCount += len(service.Secrets)
	}
	declaredNetworks := make([]string, 0, len(networks))
	for _, network := range []string{"app", "lan", "internet"} {
		if networks[network] {
			declaredNetworks = append(declaredNetworks, network)
		}
	}
	return map[string]any{
		"appId": app.ID, "version": app.Version, "serviceCount": len(appManifest.Services),
		"declaredNetworks": declaredNetworks, "persistentStorageMountCount": storageMountCount,
		"sharedStorageMountCount": sharedStorageMountCount, "secretReferenceCount": secretReferenceCount,
		"dataDeclarationCount": len(appManifest.DataDeclarations),
		"evidenceNote":         "These counts and network requests come from the stored publisher-declared manifest. Data declarations are unverified claims. They do not prove live firewall, container, or data behavior.",
	}, nil
}

func (s *Server) assistantTools(r *http.Request, session auth.Session, device store.Device, userPrompt string,
	minecraftControlAcceptedOperation *string) []assistant.Tool {
	readAllowed := func(ctx context.Context, scope string) bool {
		_, err := s.access.Authorize(ctx, session.Subject, device.ID, scope, authz.Read)
		return err == nil
	}
	tools := make([]assistant.Tool, 0, 20)
	actionUsed := false
	if readAllowed(r.Context(), "") {
		if s.documentationSearch != nil {
			tools = append(tools, assistant.Tool{Name: "search_homeos_docs", Description: "Search packaged HomeOS operator documentation for a bounded how-to excerpt. Does not search private logs or files.", Parameters: documentationQuerySchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var input struct {
					Query string `json:"query"`
				}
				if strictToolArgs(args, &input) != nil || len(input.Query) == 0 || len(input.Query) > assistant.KnowledgeMaxQueryBytes || !readAllowed(ctx, "") {
					return nil, errors.New("denied or invalid documentation query")
				}
				searchCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				hits, err := s.documentationSearch.Search(searchCtx, input.Query)
				if err != nil {
					return nil, err
				}
				return map[string]any{"results": hits}, nil
			}})
		}
		tools = append(tools, assistant.Tool{Name: "summarize_notifications", Description: "Summarize up to twenty recent notifications for the signed-in account using counts and the newest timestamp only. Does not return notification IDs, source IDs, or individual read times.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			if !emptyArgs(args) || !readAllowed(ctx, "") {
				return nil, errors.New("denied")
			}
			items, err := s.repo.ListNotifications(ctx, session.Subject, "", assistantNotificationQueryLimit)
			if err != nil {
				return nil, errors.New("notifications unavailable")
			}
			return summarizeNotificationItems(items), nil
		}})
		tools = append(tools, assistant.Tool{Name: "list_apps", Description: "List installed apps visible to this user and their current saved state.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			if !emptyArgs(args) || !readAllowed(ctx, "") {
				return nil, errors.New("denied")
			}
			apps, err := s.repo.ListApps(ctx)
			if err != nil {
				return nil, err
			}
			visible := make([]map[string]string, 0, min(len(apps), 32))
			for _, app := range apps {
				if len(visible) == 32 {
					break
				}
				if readAllowed(ctx, app.ID) {
					visible = append(visible, map[string]string{"appId": app.ID, "version": app.Version, "state": app.State})
				}
			}
			return map[string]any{"apps": visible}, nil
		}})
	}
	// App-scoped grants are discovered per app; the requested ID is always checked again at execution.
	apps, err := s.repo.ListApps(r.Context())
	if err == nil {
		for _, app := range apps {
			if !readAllowed(r.Context(), app.ID) {
				continue
			}
			tools = append(tools, assistant.Tool{Name: "get_app_declared_access", Description: "Summarize one app's publisher-declared network grants and resource counts. This does not prove live firewall or data behavior, and it never returns manifest text, secret names or values, paths, or digests.", Parameters: appIDSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var input struct {
					AppID string `json:"appId"`
				}
				if strictToolArgs(args, &input) != nil || !assistantAppIDPattern.MatchString(input.AppID) || !readAllowed(ctx, input.AppID) {
					return nil, errors.New("denied")
				}
				app, err := s.repo.GetApp(ctx, input.AppID)
				if err != nil {
					return nil, errors.New("app metadata unavailable")
				}
				summary, err := assistantDeclaredAppAccessSummary(app)
				if err != nil {
					return nil, errors.New("app metadata is invalid")
				}
				if !readAllowed(ctx, input.AppID) {
					return nil, errors.New("denied")
				}
				if auditErr := s.recordAPIAction(ctx, r, session, device, "app.declared_access.read", input.AppID, "success"); auditErr != nil {
					return nil, errors.New("audit unavailable")
				}
				return summary, nil
			}})
			tools = append(tools, assistant.Tool{Name: "get_app_status", Description: "Read the saved and live runtime status of an app the user can access.", Parameters: appIDSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var input struct {
					AppID string `json:"appId"`
				}
				if strictToolArgs(args, &input) != nil || !assistantAppIDPattern.MatchString(input.AppID) || !readAllowed(ctx, input.AppID) {
					return nil, errors.New("denied")
				}
				app, err := s.repo.GetApp(ctx, input.AppID)
				if err != nil {
					return nil, err
				}
				output := map[string]any{"appId": app.ID, "version": app.Version, "state": app.State}
				if s.host == nil {
					output["runtime"] = "unavailable"
					return output, nil
				}
				appManifest, err := manifest.Parse(app.Manifest)
				if err != nil || appManifest.AppID != app.ID {
					return nil, errors.New("invalid app metadata")
				}
				digest, err := appManifest.Digest()
				if err != nil || digest != app.Digest {
					return nil, errors.New("invalid app metadata")
				}
				var requestID [16]byte
				if _, err := rand.Read(requestID[:]); err != nil {
					return nil, err
				}
				callCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
				defer cancel()
				response, err := s.host.Call(callCtx, hostrpc.ReadAppStatus, &appManifest, hex.EncodeToString(requestID[:]))
				if err != nil {
					return nil, err
				}
				statuses, err := compose.ParseStatuses(response.Output)
				if err != nil || len(statuses) > 32 {
					return nil, errors.New("invalid runtime status")
				}
				services := make([]map[string]string, 0, len(statuses))
				for _, status := range statuses {
					services = append(services, map[string]string{"service": status.Service, "state": status.State, "health": status.Health})
				}
				output["services"] = services
				return output, nil
			}})
			tools = append(tools, assistant.Tool{Name: "get_app_job_status", Description: "Read the state and timestamps of one lifecycle job for an app the user can access. It omits diagnostic errors, operation results, request keys, and actor identity.", Parameters: jobIDSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var input struct {
					JobID string `json:"jobId"`
				}
				if strictToolArgs(args, &input) != nil || !assistantJobIDPattern.MatchString(input.JobID) {
					return nil, errors.New("invalid job ID")
				}
				job, jobErr := s.repo.GetJob(ctx, input.JobID)
				if jobErr != nil || !assistantAppIDPattern.MatchString(job.AppID) || !readAllowed(ctx, job.AppID) {
					return nil, errors.New("denied or unavailable")
				}
				if job.Operation != "start" && job.Operation != "stop" && job.Operation != "restart" {
					return nil, errors.New("unsupported lifecycle job")
				}
				switch job.State {
				case "queued", "validating", "preparing", "running", "health-checking", "succeeded", "failed", "rolling-back", "rolled-back", "cancelled", "needs-reconciliation":
				default:
					return nil, errors.New("unsupported lifecycle job state")
				}
				return map[string]any{"jobId": job.ID, "appId": job.AppID, "operation": job.Operation,
					"state": job.State, "createdAt": job.CreatedAt, "updatedAt": job.UpdatedAt}, nil
			}})
			if s.host != nil {
				tools = append(tools, assistant.Tool{Name: "app_resource_usage", Description: "Read a bounded live resource snapshot for one app the user can access. Returns service names and CPU, memory, network, block I/O, and process counts; no host paths or container IDs.", Parameters: appIDSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
					var input struct {
						AppID string `json:"appId"`
					}
					if strictToolArgs(args, &input) != nil || !assistantAppIDPattern.MatchString(input.AppID) || !readAllowed(ctx, input.AppID) {
						return nil, errors.New("denied")
					}
					app, err := s.repo.GetApp(ctx, input.AppID)
					if err != nil {
						return nil, err
					}
					appManifest, err := manifest.Parse(app.Manifest)
					if err != nil || appManifest.AppID != app.ID {
						return nil, errors.New("invalid app metadata")
					}
					digest, err := appManifest.Digest()
					if err != nil || digest != app.Digest {
						return nil, errors.New("invalid app metadata")
					}
					var requestID [16]byte
					if _, err := rand.Read(requestID[:]); err != nil {
						return nil, err
					}
					callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
					defer cancel()
					response, err := s.host.Call(callCtx, hostrpc.ReadAppStats, &appManifest, hex.EncodeToString(requestID[:]))
					if err != nil {
						return nil, err
					}
					stats, err := compose.ParseStats(response.Output)
					if err != nil {
						return nil, err
					}
					const maxAppStatsForAssistant = 32
					truncated := len(stats) > maxAppStatsForAssistant
					if truncated {
						stats = stats[:maxAppStatsForAssistant]
					}
					containers := make([]map[string]string, 0, len(stats))
					for _, stat := range stats {
						containers = append(containers, map[string]string{
							"service": stat.Name, "cpuPercent": stat.CPUPercent,
							"memoryUsage": stat.MemoryUsage, "memoryPercent": stat.MemoryPercent,
							"networkIO": stat.NetworkIO, "blockIO": stat.BlockIO, "processes": stat.PIDs,
						})
					}
					return map[string]any{"appId": input.AppID, "observedAt": time.Now().UTC(), "containers": containers, "truncated": truncated}, nil
				}})
			}
			break // One parameterized tool is sufficient; authorization remains per requested app.
		}
		if err == nil {
			canManageApp := false
			for _, app := range apps {
				if _, manageErr := s.access.Authorize(r.Context(), session.Subject, device.ID, app.ID, authz.Manage); manageErr == nil {
					canManageApp = true
					break
				}
			}
			if canManageApp {
				tools = append(tools, assistant.Tool{Name: "list_app_backups", Description: "List recent backup IDs and creation times for one app the user can manage. This does not read or restore backup contents.", Parameters: appIDSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
					var input struct {
						AppID string `json:"appId"`
					}
					if strictToolArgs(args, &input) != nil || !assistantAppIDPattern.MatchString(input.AppID) {
						return nil, errors.New("invalid app ID")
					}
					if _, manageErr := s.access.Authorize(ctx, session.Subject, device.ID, input.AppID, authz.Manage); manageErr != nil {
						return nil, errors.New("denied")
					}
					if _, appErr := s.repo.GetApp(ctx, input.AppID); appErr != nil {
						return nil, errors.New("app unavailable")
					}
					backups, backupErr := s.repo.ListAppBackups(ctx, input.AppID, 21)
					if backupErr != nil {
						return nil, errors.New("backup inventory unavailable")
					}
					const visibleLimit = 20
					truncated := len(backups) > visibleLimit
					if truncated {
						backups = backups[:visibleLimit]
					}
					items := make([]map[string]any, 0, len(backups))
					for _, backup := range backups {
						items = append(items, map[string]any{"backupId": backup.ID, "createdAt": backup.CreatedAt})
					}
					return map[string]any{"appId": input.AppID, "backups": items, "truncated": truncated}, nil
				}})
			}
		}
	}
	if len(s.catalogIndexes) > 0 {
		tools = append(tools, assistant.Tool{Name: "search_catalog", Description: "Search current accepted signed HomeOS catalog metadata for apps this user can read. Returns bounded app IDs, versions, and matching dependency IDs only. Does not fetch package bytes or create an install plan.", Parameters: assistantCatalogSearchSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			var input struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			if strictToolArgs(args, &input) != nil || !validAssistantCatalogQuery(input.Query) || input.Limit < 1 || input.Limit > assistantCatalogSearchMaxResults {
				return nil, errors.New("denied or invalid catalog search")
			}
			return s.searchAssistantCatalog(ctx, session.Subject, device.ID, input.Query, input.Limit)
		}})
	}
	if s.minecraftStatus != nil && readAllowed(r.Context(), "minecraft") {
		tools = append(tools, assistant.Tool{Name: "minecraft_status", Description: "Read the local Hearthside systemd service state and privacy-safe HomeOS placement state. Local service state alone does not show which location owns the active world.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			if !emptyArgs(args) || !readAllowed(ctx, "minecraft") {
				return nil, errors.New("denied")
			}
			callCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
			defer cancel()
			status, err := s.minecraftStatus.Read(callCtx)
			if err != nil {
				return nil, err
			}
			return map[string]any{
				"localServiceState": status.State, "stateScope": "local-systemd-only",
				"observedAt": status.ObservedAt, "service": status.Service,
				"placement": s.assistantMinecraftPlacementSummary(ctx, session.Subject),
			}, nil
		}})
	}
	if readAllowed(r.Context(), "minecraft") {
		tools = append(tools, assistant.Tool{Name: "get_minecraft_client_job_status", Description: "Read one Minecraft desktop-worker job owned by the signed-in account. Returns only its fixed job type, state, attempt count, timestamps, and validated progress phase. Reading may durably expire a timed-out worker lease. It never returns account data, job input, result, worker or instance IDs, file paths, archive hashes, lease data, or raw errors. Cloud use requires the separate one-turn minecraft-client scope, and the opaque jobId argument is sent to that provider for the turn.", Parameters: minecraftClientJobStatusSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			var input struct {
				JobID string `json:"jobId"`
			}
			if strictToolArgs(args, &input) != nil || !assistantWorkerJobIDPattern.MatchString(input.JobID) || !readAllowed(ctx, "minecraft") {
				return nil, errors.New("denied or invalid Minecraft client job request")
			}
			job, err := s.repo.GetMinecraftClientJob(ctx, session.Subject, input.JobID)
			if err != nil {
				return nil, errors.New("Minecraft client job is unavailable")
			}
			result := map[string]any{
				"type": job.Type, "state": job.State, "attempt": job.Attempt,
				"createdAt": job.CreatedAt, "updatedAt": job.UpdatedAt,
			}
			if job.Progress != nil {
				result["progressPhase"] = job.Progress.Phase
			}
			return result, nil
		}})
	}
	if _, hostOK := s.host.(minecraftBackupHostCaller); hostOK && readAllowed(r.Context(), "minecraft") {
		if _, repositoryOK := s.repo.(assistantMinecraftPlacementProgressRepository); repositoryOK {
			tools = append(tools, assistant.Tool{Name: "get_minecraft_placement_progress", Description: "Read the active Hearthside server's validated HomeOS placement and up to three recent transition summaries. Returns only location, phase, runtime, receipt-backed target-profile readiness, fixed actions/states, revisions, and timestamps; never IDs, paths, or backup data. Read-only. Target-profile readiness reflects the last verified receipt, not live remote health or start authorization.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				if !emptyArgs(args) || !readAllowed(ctx, "minecraft") {
					return nil, errors.New("denied")
				}
				return s.assistantMinecraftPlacementProgress(ctx, session.Subject)
			}})
		}
	}
	if s.minecraftProfiles != nil && readAllowed(r.Context(), "minecraft") {
		tools = append(tools, assistant.Tool{Name: "list_minecraft_instances", Description: "List bounded Minecraft instance names, game versions, loaders, and Java versions. Does not read worlds, account data, files, or paths.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			if !emptyArgs(args) || !readAllowed(ctx, "minecraft") {
				return nil, errors.New("denied")
			}
			instances, err := s.minecraftProfiles.List()
			if err != nil {
				return nil, err
			}
			const maxMinecraftInstancesForAssistant = 12
			bounded := make([]map[string]any, 0, min(len(instances), maxMinecraftInstancesForAssistant))
			for _, instance := range instances {
				if len(bounded) == maxMinecraftInstancesForAssistant {
					break
				}
				bounded = append(bounded, map[string]any{
					"id": instance.ID, "name": instance.Name, "gameVersion": instance.GameVersion,
					"loader": instance.Loader.Kind, "loaderVersion": instance.Loader.Version, "javaMajorVersion": instance.Java.MajorVersion,
				})
			}
			return map[string]any{"instances": bounded, "truncated": len(instances) > len(bounded)}, nil
		}})
	}
	if _, ok := s.host.(minecraftBackupHostCaller); ok && readAllowed(r.Context(), "minecraft") {
		tools = append(tools, assistant.Tool{Name: "list_minecraft_server_backups", Description: "List up to twelve Minecraft server backup IDs, sizes, and modification times. Does not expose archive contents, backup names, storage locations, or filesystem paths.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			if !emptyArgs(args) || !readAllowed(ctx, "minecraft") {
				return nil, errors.New("denied")
			}
			caller, ok := s.host.(minecraftBackupHostCaller)
			if !ok || caller == nil {
				return nil, errors.New("Minecraft backups are unavailable")
			}
			requestID, err := randomMinecraftRequestID()
			if err != nil {
				return nil, errors.New("Minecraft backups are unavailable")
			}
			callCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			response, err := caller.CallMinecraft(callCtx, hostrpc.ListMinecraftBackups, "", "", requestID)
			if err != nil || !response.OK {
				return nil, errors.New("Minecraft backups are unavailable")
			}
			backups, err := hearthside.DecodeMinecraftBackupList(response.Output)
			if err != nil {
				return nil, errors.New("Minecraft backup information is invalid")
			}
			const maxBackupsForAssistant = 12
			recordCount := len(backups)
			truncated := recordCount > maxBackupsForAssistant
			if truncated {
				backups = backups[:maxBackupsForAssistant]
			}
			items := make([]map[string]any, 0, len(backups))
			for _, backup := range backups {
				items = append(items, map[string]any{"backupId": backup.BackupID, "sizeBytes": backup.Size, "modified": backup.Modified})
			}
			return map[string]any{"backups": items, "recordCount": recordCount, "truncated": truncated}, nil
		}})
	}
	if (s.atlasEarthquakes != nil || s.atlasAircraft != nil || s.atlasFires != nil || s.atlasDisasters != nil) && readAllowed(r.Context(), "atlas") {
		tools = append(tools, assistant.Tool{Name: "read_atlas_observations", Description: "Read a small sample from one cached public Atlas feed with source availability and freshness. Does not contact providers or reveal configured feed areas, credentials, or raw payloads.", Parameters: atlasObservationSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			var input struct {
				Source string `json:"source"`
				Limit  int    `json:"limit"`
			}
			if strictToolArgs(args, &input) != nil || input.Limit < 1 || input.Limit > 6 || !readAllowed(ctx, "atlas") {
				return nil, errors.New("denied or invalid Atlas request")
			}
			callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			var items []evidence.Observation
			var sourceState any
			switch input.Source {
			case "earthquakes":
				if s.atlasEarthquakes == nil {
					return nil, errors.New("Atlas source unavailable")
				}
				snapshot, err := s.atlasEarthquakes.Snapshot(callCtx)
				if err != nil {
					return nil, err
				}
				items, sourceState = snapshot.Items, snapshot.Source
			case "aircraft":
				if s.atlasAircraft == nil {
					return nil, errors.New("Atlas source unavailable")
				}
				snapshot, err := s.atlasAircraft.Snapshot(callCtx)
				if err != nil {
					return nil, err
				}
				items, sourceState = snapshot.Items, snapshot.Source
			case "fires":
				if s.atlasFires == nil {
					return nil, errors.New("Atlas source unavailable")
				}
				snapshot, err := s.atlasFires.Snapshot(callCtx)
				if err != nil {
					return nil, err
				}
				items, sourceState = snapshot.Items, snapshot.Source
			case "disasters":
				if s.atlasDisasters == nil {
					return nil, errors.New("Atlas source unavailable")
				}
				snapshot, err := s.atlasDisasters.Snapshot(callCtx)
				if err != nil {
					return nil, err
				}
				items, sourceState = snapshot.Items, snapshot.Source
			default:
				return nil, errors.New("unknown Atlas source")
			}
			count := len(items)
			if count > input.Limit {
				items = items[:input.Limit]
			}
			observations := make([]map[string]any, 0, len(items))
			for _, item := range items {
				observations = append(observations, atlasObservationSummary(item))
			}
			return map[string]any{"source": sourceState, "recordCount": count, "truncated": count > len(observations), "observations": observations}, nil
		}})
	}
	if s.host != nil {
		if _, permissionErr := s.access.Authorize(r.Context(), session.Subject, device.ID, "minecraft", authz.Admin); permissionErr == nil {
			tools = append(tools, assistant.Tool{Name: "control_minecraft_server", Description: "Start, stop, or restart the selected Minecraft server on a direct request. Requires Admin and local placement; host rechecks the profile under lock. Accepted means the host command succeeded, not that the server is ready; check minecraft_status.", Parameters: minecraftServerControlSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				if actionUsed {
					return nil, errors.New("only one state-changing action may be requested per assistant turn")
				}
				var input struct {
					Operation string `json:"operation"`
				}
				if strictToolArgs(args, &input) != nil || (input.Operation != "start" && input.Operation != "stop" && input.Operation != "restart") ||
					!directMinecraftServerActionRequested(userPrompt, input.Operation) {
					return nil, errors.New("action is not a direct request for the Minecraft server")
				}
				if _, permissionErr := s.access.Authorize(ctx, session.Subject, device.ID, "minecraft", authz.Admin); permissionErr != nil {
					return nil, errors.New("denied")
				}
				profileID, profileErr := s.assistantActiveLocalMinecraftProfile(ctx, session.Subject)
				if profileErr != nil {
					return nil, errors.New("Minecraft server is not verified as locally owned and stable")
				}
				profileControl, ok := s.host.(interface {
					CallMinecraftProfileControl(context.Context, string, string, string) (hostrpc.Response, error)
				})
				if !ok {
					return nil, errors.New("profile-bound Minecraft server control is unavailable")
				}
				target := "minecraft-server-kit.service:" + input.Operation
				actionUsed = true
				if auditErr := s.recordAPIAction(ctx, r, session, device, "assistant.minecraft.server.action.request", target, "success"); auditErr != nil {
					return nil, errors.New("audit unavailable")
				}
				requestID, requestErr := randomMinecraftRequestID()
				if requestErr != nil {
					auditCtx, auditCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
					_ = s.recordAPIAction(auditCtx, r, session, device, "assistant.minecraft.server.action", target, "failure")
					auditCancel()
					return nil, errors.New("Minecraft server control is unavailable")
				}
				callCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 415*time.Second)
				defer cancel()
				response, callErr := profileControl.CallMinecraftProfileControl(callCtx, profileID, input.Operation, requestID)
				outcome := "success"
				if callErr != nil || !response.OK {
					outcome = "failure"
				}
				auditCtx, auditCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
				defer auditCancel()
				if auditErr := s.recordAPIAction(auditCtx, r, session, device, "assistant.minecraft.server.action", target, outcome); auditErr != nil {
					return nil, errors.New("the command may have reached the server; check Minecraft status before retrying")
				}
				if callErr != nil || !response.OK {
					return nil, errors.New("the Minecraft host command did not confirm success; check server status before retrying")
				}
				*minecraftControlAcceptedOperation = input.Operation
				return map[string]string{"operation": input.Operation, "state": "accepted", "confirmation": "host-command-succeeded"}, nil
			}})
		}
	}
	if s.privateCameras != nil && readAllowed(r.Context(), "private-cameras") {
		tools = append(tools, assistant.Tool{Name: "private_camera_status", Description: "Read camera names and frame rates. This tool is available only to users with private camera read access.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			if !emptyArgs(args) || !readAllowed(ctx, "private-cameras") {
				return nil, errors.New("denied")
			}
			callCtx, cancel := context.WithTimeout(ctx, 9*time.Second)
			defer cancel()
			snapshot, err := s.privateCameras.Snapshot(callCtx)
			auditResult := "success"
			if err != nil {
				auditResult = "failure"
			}
			if auditErr := s.recordAPIAction(ctx, r, session, device, "private_cameras.assistant.read", "frigate", auditResult); auditErr != nil {
				return nil, errors.New("audit unavailable")
			}
			if err != nil {
				return nil, err
			}
			cameras := make([]map[string]any, 0, min(len(snapshot.Cameras), 32))
			for _, camera := range snapshot.Cameras {
				if len(cameras) == 32 {
					break
				}
				cameras = append(cameras, map[string]any{"name": camera.Name, "cameraFps": camera.CameraFPS, "detectionFps": camera.DetectionFPS})
			}
			return map[string]any{"observedAt": snapshot.ObservedAt, "cameras": cameras}, nil
		}})
	}
	if s.homeAssistant != nil && readAllowed(r.Context(), "smart-home") {
		tools = append(tools,
			assistant.Tool{Name: "list_smart_home_entities", Description: "List Home Assistant entity IDs explicitly allowlisted for read-only HomeOS access.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				if !emptyArgs(args) || !readAllowed(ctx, "smart-home") {
					return nil, errors.New("denied")
				}
				if err := s.recordAPIAction(ctx, r, session, device, "smart_home.assistant.entities.list", "home-assistant", "success"); err != nil {
					return nil, errors.New("audit unavailable")
				}
				return map[string]any{"entityIds": s.homeAssistant.AllowedEntityIDs()}, nil
			}},
			assistant.Tool{Name: "get_smart_home_entity", Description: "Read a single Home Assistant entity that is explicitly allowlisted by the HomeOS operator. This is read-only.", Parameters: smartHomeEntitySchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				var input struct {
					EntityID string `json:"entityId"`
				}
				if strictToolArgs(args, &input) != nil || !smartHomeEntityIDPattern.MatchString(input.EntityID) || !readAllowed(ctx, "smart-home") {
					return nil, errors.New("denied")
				}
				callCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
				defer cancel()
				state, err := s.homeAssistant.ReadState(callCtx, input.EntityID)
				auditResult := "success"
				if err != nil {
					auditResult = "failure"
				}
				if auditErr := s.recordAPIAction(ctx, r, session, device, "smart_home.assistant.entity.read", input.EntityID, auditResult); auditErr != nil {
					return nil, errors.New("audit unavailable")
				}
				if err != nil {
					return nil, err
				}
				return state, nil
			}},
		)
	}
	if s.host != nil && readAllowed(r.Context(), "") {
		if _, err := s.access.Authorize(r.Context(), session.Subject, device.ID, "", authz.Admin); err == nil {
			tools = append(tools, assistant.Tool{Name: "system_resources", Description: "Read overall host memory, disk, and load average metrics. Requires administrator access.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				if !emptyArgs(args) {
					return nil, errors.New("invalid arguments")
				}
				if _, err := s.access.Authorize(ctx, session.Subject, device.ID, "", authz.Admin); err != nil {
					return nil, err
				}
				var requestID [16]byte
				if _, err := rand.Read(requestID[:]); err != nil {
					return nil, err
				}
				callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				response, err := s.host.Call(callCtx, hostrpc.ReadHostResources, nil, hex.EncodeToString(requestID[:]))
				if err != nil {
					return nil, err
				}
				resources, err := compose.ParseHostResources(response.Output)
				if err != nil {
					return nil, err
				}
				return resources, nil
			}})
		}
	}
	if _, err := s.access.Authorize(r.Context(), session.Subject, device.ID, "", authz.Admin); err == nil {
		tools = append(tools, assistant.Tool{Name: "system_capacity_forecast", Description: "Estimate root filesystem capacity trend from recent bounded HomeOS history. The estimate can be insufficient, stale, flat, or uncertain and is not a guarantee.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			if !emptyArgs(args) {
				return nil, errors.New("invalid arguments")
			}
			if _, err := s.access.Authorize(ctx, session.Subject, device.ID, "", authz.Admin); err != nil {
				return nil, err
			}
			forecastCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			now := time.Now().UTC()
			samples, err := s.recentSystemResourceSamples(forecastCtx, now)
			if err != nil {
				return nil, err
			}
			forecast, err := forecastHostCapacity(samples, now)
			if err != nil {
				return nil, err
			}
			return forecast, nil
		}})
		tools = append(tools, assistant.Tool{Name: "get_install_plan_status", Description: "Read one catalog install plan's fixed state, update time, step total, and bounded counts by fixed step state. Requires current administrator access. Does not return plan or app identifiers, names, package digests, manifests, input, or error text.", Parameters: installPlanStatusSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			var input struct {
				PlanID string `json:"planId"`
			}
			if strictToolArgs(args, &input) != nil || !assistantJobIDPattern.MatchString(input.PlanID) {
				return nil, errors.New("denied or invalid install plan status request")
			}
			if _, err := s.access.Authorize(ctx, session.Subject, device.ID, "", authz.Admin); err != nil {
				return nil, errors.New("administrator access is required")
			}
			plan, err := s.repo.GetInstallPlan(ctx, input.PlanID)
			if err != nil || plan.ID != input.PlanID {
				return nil, errors.New("install plan is unavailable")
			}
			if !assistantInstallPlanStates[plan.State] || plan.UpdatedAt.IsZero() {
				return nil, errors.New("install plan status is unavailable")
			}
			steps, err := s.repo.ListInstallPlanSteps(ctx, input.PlanID)
			if err != nil || len(steps) == 0 || len(steps) > store.MaxInstallPlanSteps {
				return nil, errors.New("install plan progress is unavailable")
			}
			counts := make(map[string]int, len(assistantInstallPlanStepStates))
			for state := range assistantInstallPlanStepStates {
				counts[state] = 0
			}
			for _, step := range steps {
				if !assistantInstallPlanStepStates[step.State] {
					return nil, errors.New("install plan progress is unavailable")
				}
				counts[step.State]++
			}
			return map[string]any{
				"state": plan.State, "updatedAt": plan.UpdatedAt,
				"stepCount": len(steps), "stepStateCounts": counts,
			}, nil
		}})
		tools = append(tools, assistant.Tool{Name: "summarize_data_inventory", Description: "Read an aggregate-only summary of the household app data inventory. Requires current owner or administrator access. Returns nonremoved app and inventory-row counts, fixed declaration-status and sensitivity counts, and states that publisher declarations are unverified. It does not return app or declaration details, locations, processor names, digests, or secret values.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			if !emptyArgs(args) {
				return nil, errors.New("invalid data inventory summary request")
			}
			if _, err := s.access.Authorize(ctx, session.Subject, device.ID, "", authz.Admin); err != nil {
				return nil, errors.New("administrator access is required")
			}
			if err := s.recordAPIAction(ctx, r, session, device, "data.inventory.read", "household", "success"); err != nil {
				return nil, errors.New("data inventory audit is unavailable")
			}
			apps, err := s.repo.ListApps(ctx)
			if err != nil || len(apps) > dataInventoryMaxRows {
				return nil, errors.New("data inventory is unavailable")
			}
			summary, err := summarizeDataInventory(apps)
			if err != nil {
				return nil, errors.New("data inventory is unavailable")
			}
			return summary, nil
		}})
	}
	if role, err := s.access.Authorize(r.Context(), session.Subject, device.ID, "", authz.Admin); err == nil && role == "owner" {
		tools = append(tools, assistant.Tool{Name: "list_worker_status", Description: "List bounded status and declared capabilities for this owner's paired workers. Does not expose public keys, pairing codes, job inputs, or job results.", Parameters: emptyObjectSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			if !emptyArgs(args) {
				return nil, errors.New("invalid arguments")
			}
			role, err := s.access.Authorize(ctx, session.Subject, device.ID, "", authz.Admin)
			if err != nil || role != "owner" {
				return nil, errors.New("owner access is required")
			}
			workers, err := s.repo.ListWorkers(ctx, session.Subject)
			if err != nil {
				return nil, err
			}
			const maxWorkersForAssistant = 8
			bounded := make([]map[string]any, 0, min(len(workers), maxWorkersForAssistant))
			for _, worker := range workers {
				if len(bounded) == maxWorkersForAssistant {
					break
				}
				capabilities := append([]string(nil), worker.Capabilities...)
				bounded = append(bounded, map[string]any{
					"workerId": worker.ID, "label": worker.Label, "platform": worker.Platform,
					"declaredCapabilities": capabilities, "state": worker.State, "lastSeenAt": worker.LastSeenAt,
				})
			}
			return map[string]any{"workers": bounded, "truncated": len(workers) > len(bounded)}, nil
		}})
		tools = append(tools, assistant.Tool{Name: "get_worker_job_status", Description: "Read the state and timestamps of one fixed worker job owned by this household. Does not expose submitted text, computed results, lease tokens, or worker credentials.", Parameters: workerJobStatusSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
			var input struct {
				WorkerID string `json:"workerId"`
				JobID    string `json:"jobId"`
			}
			if strictToolArgs(args, &input) != nil || !assistantWorkerIDPattern.MatchString(input.WorkerID) || !assistantWorkerJobIDPattern.MatchString(input.JobID) {
				return nil, errors.New("invalid worker job identifiers")
			}
			role, err := s.access.Authorize(ctx, session.Subject, device.ID, "", authz.Admin)
			if err != nil || role != "owner" {
				return nil, errors.New("owner access is required")
			}
			job, err := s.repo.GetWorkerJob(ctx, session.Subject, input.WorkerID, input.JobID, time.Now().UTC())
			if err != nil {
				return nil, errors.New("worker job is unavailable")
			}
			return map[string]any{
				"jobId": job.ID, "workerId": job.WorkerID, "type": job.Type, "state": job.State,
				"attempt": job.Attempt, "createdAt": job.CreatedAt, "updatedAt": job.UpdatedAt,
			}, nil
		}})
	}
	if s.jobs != nil && err == nil {
		canOperate := false
		for _, app := range apps {
			if _, authErr := s.access.Authorize(r.Context(), session.Subject, device.ID, app.ID, authz.Operate); authErr == nil {
				canOperate = true
				break
			}
		}
		if canOperate {
			tools = append(tools, assistant.Tool{Name: "request_app_action", Description: "Queue start, stop, or restart for an installed app only when the user directly and clearly requests that operation. This queues a HomeOS job; it does not complete the action immediately.", Parameters: appActionRequestSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				if actionUsed {
					return nil, errors.New("only one app action may be queued per assistant turn")
				}
				var input struct {
					AppID     string `json:"appId"`
					Operation string `json:"operation"`
				}
				if strictToolArgs(args, &input) != nil || !assistantAppIDPattern.MatchString(input.AppID) || (input.Operation != "start" && input.Operation != "stop" && input.Operation != "restart") {
					return nil, errors.New("invalid action request")
				}
				if !directAppActionRequested(userPrompt, input.AppID, input.Operation) {
					return nil, errors.New("action is not an explicit direct request for this app")
				}
				if _, authErr := s.access.Authorize(ctx, session.Subject, device.ID, input.AppID, authz.Operate); authErr != nil {
					return nil, errors.New("denied")
				}
				app, appErr := s.repo.GetApp(ctx, input.AppID)
				if appErr != nil || app.ID != input.AppID {
					return nil, errors.New("app unavailable")
				}
				target := app.ID + ":" + input.Operation
				actionUsed = true
				if auditErr := s.recordAPIAction(ctx, r, session, device, "assistant.app.action.request", target, "success"); auditErr != nil {
					return nil, errors.New("audit unavailable")
				}
				var keyBytes [24]byte
				if _, randomErr := rand.Read(keyBytes[:]); randomErr != nil {
					_ = s.recordAPIAction(ctx, r, session, device, "assistant.app.action.queued", target, "failure")
					return nil, errors.New("action unavailable")
				}
				job, _, submitErr := s.jobs.Submit(ctx, app.ID, hex.EncodeToString(keyBytes[:]), input.Operation, session.Subject)
				if job.ID == "" || job.State != "queued" {
					_ = s.recordAPIAction(ctx, r, session, device, "assistant.app.action.queued", target, "failure")
					return nil, errors.New("action unavailable")
				}
				// A durable queued row remains accepted even if the in-memory channel is
				// full; the job engine's recovery loop will enqueue it later.
				// The prior intent audit is the fail-closed gate. A secondary outcome
				// audit is useful, but must not hide an already-created durable job ID.
				_ = s.recordAPIAction(ctx, r, session, device, "assistant.app.action.queued", target, "success")
				_ = submitErr
				return map[string]string{"appId": app.ID, "operation": input.Operation, "jobId": job.ID, "state": job.State}, nil
			}})
		}
	}
	if controller, ok := s.homeAssistant.(homeAssistantController); ok && len(controller.AllowedControlEntityIDs()) > 0 {
		if _, authErr := s.access.Authorize(r.Context(), session.Subject, device.ID, "smart-home", authz.Operate); authErr == nil {
			tools = append(tools, assistant.Tool{Name: "control_smart_home", Description: "Control one configured light or switch with turn_on or turn_off only when the user directly requests that action for the named entity. After Home Assistant accepts it, report its bounded state readback as confirmed, mismatch, or unavailable; this does not prove physical device state.", Parameters: smartHomeControlSchema(), Run: func(ctx context.Context, args json.RawMessage) (any, error) {
				if actionUsed {
					return nil, errors.New("only one state-changing action may be requested per assistant turn")
				}
				var input struct {
					EntityID string `json:"entityId"`
					Service  string `json:"service"`
				}
				if strictToolArgs(args, &input) != nil || !smartHomeEntityIDPattern.MatchString(input.EntityID) ||
					(input.Service != "turn_on" && input.Service != "turn_off") || !directSmartHomeActionRequested(userPrompt, input.EntityID, input.Service) {
					return nil, errors.New("action is not an explicit direct request")
				}
				if _, authErr := s.access.Authorize(ctx, session.Subject, device.ID, "smart-home", authz.Operate); authErr != nil {
					return nil, errors.New("denied")
				}
				if !slices.Contains(controller.AllowedControlEntityIDs(), input.EntityID) {
					return nil, errors.New("entity is not configured for control")
				}
				actionUsed = true
				target := input.EntityID + ":" + input.Service
				if auditErr := s.recordAPIAction(ctx, r, session, device, "smart_home.assistant.control.request", target, "success"); auditErr != nil {
					return nil, errors.New("audit unavailable")
				}
				callCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
				defer cancel()
				controlErr := controller.ControlEntity(callCtx, input.EntityID, input.Service)
				outcome := "success"
				if controlErr != nil {
					outcome = "failure"
				}
				if auditErr := s.recordAPIAction(ctx, r, session, device, "smart_home.assistant.control", target, outcome); auditErr != nil {
					return nil, errors.New("audit unavailable")
				}
				if controlErr != nil {
					return nil, errors.New("Home Assistant did not confirm the action; inspect the entity state before retrying")
				}
				verification := s.verifySmartHomeActionState(ctx, session.Subject, device.ID, input.EntityID, input.Service)
				verificationResult := "failure"
				if verification == "confirmed" {
					verificationResult = "success"
				}
				if auditErr := s.recordAPIAction(ctx, r, session, device, "smart_home.assistant.control.verify", target, verificationResult); auditErr != nil {
					return nil, errors.New("action may have been accepted but its state check could not be recorded; inspect the entity before retrying")
				}
				return map[string]string{"entityId": input.EntityID, "service": input.Service, "state": "accepted", "verification": verification}, nil
			}})
		}
	}
	return tools
}

func (s *Server) assistantActiveLocalMinecraftProfile(ctx context.Context, ownerSubject string) (string, error) {
	profiles, err := s.readMinecraftServerProfiles(ctx)
	if err != nil {
		return "", err
	}
	activeProfileID, activeCount := "", 0
	for _, serverProfile := range profiles {
		if serverProfile.Active {
			activeProfileID = serverProfile.ProfileID
			activeCount++
		}
	}
	if activeCount != 1 || !hearthside.ValidateMinecraftServerProfileID(activeProfileID) {
		return "", errors.New("active Minecraft profile is ambiguous")
	}
	reader, ok := s.repo.(minecraftPlacementReader)
	if !ok || reader == nil {
		return "", errors.New("Minecraft placement reader is unavailable")
	}
	placement, err := reader.GetMinecraftPlacement(ctx, ownerSubject, activeProfileID)
	if err != nil || minecraftremote.ValidatePlacement(placement) != nil || placement.ProfileID != activeProfileID ||
		placement.Phase != minecraftremote.PhaseIdle || placement.ActiveLocation != minecraftremote.LocationLocal ||
		placement.PendingLocation != "" || placement.RuntimeState == minecraftremote.RuntimeUnknown {
		return "", errors.New("Minecraft placement is remote, transitioning, uncertain, or unavailable")
	}
	return activeProfileID, nil
}

func (s *Server) assistantMinecraftPlacementSummary(ctx context.Context, ownerSubject string) map[string]string {
	unknown := map[string]string{"recordState": "unavailable"}
	profiles, err := s.readMinecraftServerProfiles(ctx)
	if err != nil {
		return unknown
	}
	activeProfileID, activeCount := "", 0
	for _, profile := range profiles {
		if profile.Active {
			activeProfileID = profile.ProfileID
			activeCount++
		}
	}
	if activeCount != 1 || !hearthside.ValidateMinecraftServerProfileID(activeProfileID) {
		return unknown
	}
	reader, ok := s.repo.(minecraftPlacementReader)
	if !ok || reader == nil {
		return unknown
	}
	placement, err := reader.GetMinecraftPlacement(ctx, ownerSubject, activeProfileID)
	if errors.Is(err, store.ErrMinecraftPlacementNotFound) {
		return map[string]string{"recordState": "not-initialized"}
	}
	if err != nil || minecraftremote.ValidatePlacement(placement) != nil || placement.ProfileID != activeProfileID {
		return unknown
	}
	summary := map[string]string{
		"recordState": "verified", "activeLocation": string(placement.ActiveLocation),
		"phase": string(placement.Phase), "runtimeState": string(placement.RuntimeState),
	}
	if placement.PendingLocation != "" {
		summary["pendingLocation"] = string(placement.PendingLocation)
	}
	return summary
}

const assistantCatalogSearchMaxResults = 5
const assistantCatalogSearchMaxDependencies = 4

type assistantCatalogSearchPackage struct {
	SourceID                      string   `json:"sourceId"`
	AppID                         string   `json:"appId"`
	Version                       string   `json:"version"`
	MatchingDependencyAppIDs      []string `json:"matchingDependencyAppIds,omitempty"`
	MatchingDependenciesTruncated bool     `json:"matchingDependenciesTruncated,omitempty"`
}

func validAssistantCatalogQuery(query string) bool {
	trimmed := strings.TrimSpace(query)
	if !utf8.ValidString(query) || len(trimmed) == 0 || len(query) > 128 {
		return false
	}
	for _, character := range query {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func assistantCatalogSearchSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":128},"limit":{"type":"integer","minimum":1,"maximum":5}},"required":["query","limit"],"additionalProperties":false}`)
}

func (s *Server) searchAssistantCatalog(ctx context.Context, subject, deviceID, query string, limit int) (map[string]any, error) {
	now := time.Now().UTC()
	query = strings.ToLower(strings.TrimSpace(query))
	sourceIDs := make([]string, 0, len(s.catalogIndexes))
	for sourceID := range s.catalogIndexes {
		sourceIDs = append(sourceIDs, sourceID)
	}
	slices.Sort(sourceIDs)
	results := make([]assistantCatalogSearchPackage, 0, limit+1)
	for _, sourceID := range sourceIDs {
		index := s.catalogIndexes[sourceID]
		if !index.ValidAt(now) {
			continue
		}
		current, err := s.catalogSnapshotCurrent(ctx, index)
		if err != nil {
			return nil, errors.New("accepted catalog state is unavailable")
		}
		if !current {
			continue
		}
		for _, entry := range index.Packages {
			matchedDependencies := make([]string, 0, assistantCatalogSearchMaxDependencies)
			matchedDependenciesTruncated := false
			matched := strings.Contains(strings.ToLower(entry.AppID), query) || strings.Contains(strings.ToLower(entry.Version), query)
			for _, dependency := range entry.Dependencies {
				if strings.Contains(strings.ToLower(dependency.AppID), query) || strings.Contains(strings.ToLower(dependency.Version), query) {
					matched = true
					if len(matchedDependencies) < assistantCatalogSearchMaxDependencies {
						matchedDependencies = append(matchedDependencies, dependency.AppID)
					} else {
						matchedDependenciesTruncated = true
					}
				}
			}
			if !matched {
				continue
			}
			if _, err := s.access.Authorize(ctx, subject, deviceID, entry.AppID, authz.Read); err != nil {
				if errors.Is(err, authz.ErrDenied) {
					continue
				}
				return nil, errors.New("catalog access could not be checked")
			}
			results = append(results, assistantCatalogSearchPackage{SourceID: index.SourceID, AppID: entry.AppID,
				Version: entry.Version, MatchingDependencyAppIDs: matchedDependencies,
				MatchingDependenciesTruncated: matchedDependenciesTruncated})
			if len(results) > limit {
				return map[string]any{"packages": results[:limit], "truncated": true}, nil
			}
		}
	}
	return map[string]any{"packages": results, "truncated": false}, nil
}

func (s *Server) verifySmartHomeActionState(ctx context.Context, subject, deviceID, entityID, service string) string {
	if s.homeAssistant == nil || !slices.Contains(s.homeAssistant.AllowedEntityIDs(), entityID) {
		return "unavailable"
	}
	if _, err := s.access.Authorize(ctx, subject, deviceID, "smart-home", authz.Read); err != nil {
		return "unavailable"
	}
	expected := "on"
	if service == "turn_off" {
		expected = "off"
	}
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	state, err := s.homeAssistant.ReadState(readCtx, entityID)
	if err != nil {
		return "unavailable"
	}
	if state.State == expected {
		return "confirmed"
	}
	return "mismatch"
}

func emptyObjectSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`)
}
func appIDSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"appId":{"type":"string","pattern":"^[a-z0-9][a-z0-9._-]{0,62}$"}},"required":["appId"],"additionalProperties":false}`)
}
func jobIDSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"jobId":{"type":"string","pattern":"^[a-f0-9]{32}$"}},"required":["jobId"],"additionalProperties":false}`)
}
func workerJobStatusSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"workerId":{"type":"string","pattern":"^[a-f0-9]{32}$"},"jobId":{"type":"string","pattern":"^[A-Za-z0-9_-]{32}$"}},"required":["workerId","jobId"],"additionalProperties":false}`)
}

func minecraftClientJobStatusSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"jobId":{"type":"string","pattern":"^[A-Za-z0-9_-]{32}$"}},"required":["jobId"],"additionalProperties":false}`)
}

func installPlanStatusSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"planId":{"type":"string","pattern":"^[a-f0-9]{32}$"}},"required":["planId"],"additionalProperties":false}`)
}
func smartHomeEntitySchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"entityId":{"type":"string","pattern":"^[a-z0-9_]{1,64}\\.[a-z0-9_]{1,64}$"}},"required":["entityId"],"additionalProperties":false}`)
}
func documentationQuerySchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","minLength":1,"maxLength":256}},"required":["query"],"additionalProperties":false}`)
}
func appActionRequestSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"appId":{"type":"string","pattern":"^[a-z0-9][a-z0-9._-]{0,62}$"},"operation":{"type":"string","enum":["start","stop","restart"]}},"required":["appId","operation"],"additionalProperties":false}`)
}
func smartHomeControlSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"entityId":{"type":"string","pattern":"^(light|switch)\\.[a-z0-9_]{1,64}$"},"service":{"type":"string","enum":["turn_on","turn_off"]}},"required":["entityId","service"],"additionalProperties":false}`)
}

func minecraftServerControlSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"operation":{"type":"string","enum":["start","stop","restart"]}},"required":["operation"],"additionalProperties":false}`)
}

func atlasObservationSchema() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"source":{"type":"string","enum":["earthquakes","aircraft","fires","disasters"]},"limit":{"type":"integer","minimum":1,"maximum":6}},"required":["source","limit"],"additionalProperties":false}`)
}

func atlasObservationSummary(observation evidence.Observation) map[string]any {
	claim := observation.Claim
	if runes := []rune(claim); len(runes) > 120 {
		claim = string(runes[:120]) + "…"
	}
	summary := map[string]any{
		"id": observation.ID, "subjectKind": observation.Subject.Kind, "subjectId": observation.Subject.ID,
		"claim": claim, "sourceName": observation.Source.Name,
		"observedFrom": observation.ObservedFrom, "observedTo": observation.ObservedTo,
		"availability": observation.Status.Availability, "freshness": observation.Status.Freshness,
		"confidenceScore": observation.Confidence.Score, "uncertaintyNote": observation.Uncertainty.Note,
	}
	if observation.Location != nil {
		summary["location"] = map[string]float64{"latitude": observation.Location.Latitude, "longitude": observation.Location.Longitude}
	}
	return summary
}

func directSmartHomeActionRequested(prompt, entityID, service string) bool {
	text := strings.ToLower(strings.TrimSpace(prompt))
	if text == "" || strings.ContainsAny(text, "\"'`“”‘’") {
		return false
	}
	for _, uncertain := range []string{"should i", "should we", "what if", "how do i", "how should", "how to", "tell me how", "can i ", "would it", "whether", " and ", " then ", " also ", "don't", "do not", "never ", "not ", "maybe", "might", "if ", "when ", "after ", "before ", "later", "tomorrow", " all ", " every ", " everything "} {
		if strings.Contains(text, uncertain) {
			return false
		}
	}
	verb := `(?:turn|switch)\s+on|enable`
	if service == "turn_off" {
		verb = `(?:turn|switch)\s+off|disable`
	}
	verbRequest := regexp.MustCompile(`^\s*(?:please\s+)?(?:(?:can|could|would) you\s+)?(?:please\s+)?(?:i want you to\s+)?(?:` + verb + `)\b`)
	match := verbRequest.FindStringIndex(text)
	if match == nil {
		return false
	}
	_, objectID, ok := strings.Cut(strings.ToLower(entityID), ".")
	if !ok {
		return false
	}
	name := strings.ReplaceAll(objectID, "_", " ")
	remaining := text[match[1]:]
	return regexp.MustCompile(`(?:^|[^a-z0-9])`+regexp.QuoteMeta(objectID)+`(?:$|[^a-z0-9])`).MatchString(remaining) ||
		(name != objectID && regexp.MustCompile(`(?:^|[^a-z0-9])`+regexp.QuoteMeta(name)+`(?:$|[^a-z0-9])`).MatchString(remaining))
}

func directMinecraftServerActionRequested(prompt, operation string) bool {
	text := strings.ToLower(strings.TrimSpace(prompt))
	if text == "" || strings.ContainsAny(text, "\"'`“”‘’") || strings.ContainsAny(text, "\r\n") ||
		regexp.MustCompile(`\bminecraft\s+servers\b`).MatchString(text) {
		return false
	}
	if operation != "start" && operation != "stop" && operation != "restart" {
		return false
	}
	if regexp.MustCompile(`\b(?:and|or|then|also|if|when|after|before|until|once|at|in|on|by|later|today|tomorrow|tonight|next|monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b`).MatchString(text) ||
		regexp.MustCompile(`\b\d+\s*(?:seconds?|minutes?|hours?|days?)\b`).MatchString(text) {
		return false
	}
	for _, uncertain := range []string{
		"should i", "should we", "what if", "how do i", "how should", "how to", "tell me how", "whether", "don't", "do not", "never ", "not ", "maybe", "might", "sometime",
		" all ", " every ", " everything ", "any server", "any minecraft",
	} {
		if strings.Contains(text, uncertain) {
			return false
		}
	}
	verbRequest := regexp.MustCompile(`^\s*(?:please\s+)?(?:(?:can|could|would) you\s+)?(?:please\s+)?(?:i want you to\s+)?` + regexp.QuoteMeta(operation) + `\b`)
	match := verbRequest.FindStringIndex(text)
	if match == nil {
		return false
	}
	remaining := text[match[1]:]
	if !regexp.MustCompile(`(?:^|[^a-z0-9])minecraft\s+servers?(?:$|[^a-z0-9])`).MatchString(remaining) {
		return false
	}
	// Require a single lifecycle verb in the request. A second verb often means
	// the prompt asks for multiple actions or describes a conditional sequence.
	if regexp.MustCompile(`(?:^|[^a-z0-9])(start|stop|restart|starting|stopping|restarting)(?:$|[^a-z0-9])`).MatchString(remaining) {
		return false
	}
	return true
}

func directMinecraftServerOperationRequested(prompt string) string {
	for _, operation := range []string{"start", "stop", "restart"} {
		if directMinecraftServerActionRequested(prompt, operation) {
			return operation
		}
	}
	return ""
}

func directAppActionRequested(prompt, appID, operation string) bool {
	text := strings.ToLower(strings.TrimSpace(prompt))
	if text == "" || strings.ContainsAny(text, "\"'`“”‘’") {
		return false
	}
	for _, uncertain := range []string{"should i", "should we", "what if", "how do i", "how should", "how to", "tell me how", "whether", " and ", " then ", " also ", "don't", "do not", "never ", "not ", "maybe", "might", "if ", "when ", "after ", "before ", "until ", "later", "tomorrow", " all ", " every ", " everything ", "any app"} {
		if strings.Contains(text, uncertain) {
			return false
		}
	}
	if operation != "start" && operation != "stop" && operation != "restart" {
		return false
	}
	verbRequest := regexp.MustCompile(`^\s*(?:please\s+)?(?:(?:can|could|would) you\s+)?(?:please\s+)?(?:i want you to\s+)?` + regexp.QuoteMeta(operation) + `\b`)
	match := verbRequest.FindStringIndex(text)
	if match == nil {
		return false
	}
	remaining := text[match[1]:]
	name := strings.NewReplacer("-", " ", "_", " ", ".", " ").Replace(strings.ToLower(appID))
	candidates := []string{strings.ToLower(appID), strings.Join(strings.Fields(name), " ")}
	for _, candidate := range candidates {
		if candidate != "" && regexp.MustCompile(`(?:^|[^a-z0-9])`+regexp.QuoteMeta(candidate)+`(?:$|[^a-z0-9])`).MatchString(remaining) {
			return true
		}
	}
	return false
}

func emptyArgs(args json.RawMessage) bool { return strictToolArgs(args, &struct{}{}) == nil }
func strictToolArgs(args json.RawMessage, out any) error {
	if manifest.ValidateJSON(args) != nil {
		return errors.New("invalid arguments")
	}
	decoder := json.NewDecoder(strings.NewReader(string(args)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

var _ = http.StatusOK
