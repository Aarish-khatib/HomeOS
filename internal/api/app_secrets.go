package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"unicode/utf8"

	"homeos/internal/appsecrets"
	"homeos/internal/authz"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

type appSecretMetadata interface {
	SetAppSecretPresence(context.Context, string, string, bool) error
	ListAppSecretPresence(context.Context, string, []string) ([]store.AppSecretPresence, error)
}
type appSecretListResponse struct {
	Secrets []store.AppSecretPresence `json:"secrets"`
}
type appSecretMutationRequest struct {
	Value string `json:"value"`
}
type appSecretMutationResponse struct {
	Name    string `json:"name"`
	Set     bool   `json:"set"`
	Runtime string `json:"runtime"`
}

func (s *Server) listAppSecrets(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("appID")
	if _, _, ok := s.authorizeRequest(w, r, appID, authz.Admin, false); !ok {
		return
	}
	app, _, declarations, err := s.loadSecretDeclarations(r.Context(), appID)
	if err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App secret declarations are unavailable")
		return
	}
	metadata, ok := s.repo.(appSecretMetadata)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "app_secret_unavailable", "App secret status is unavailable")
		return
	}
	names := secretNames(declarations)
	items, err := metadata.ListAppSecretPresence(r.Context(), app.ID, names)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "app_secret_unavailable", "App secret status is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, appSecretListResponse{Secrets: items})
}

func (s *Server) setAppSecret(w http.ResponseWriter, r *http.Request) {
	s.mutateAppSecret(w, r, false)
}

func (s *Server) deleteAppSecret(w http.ResponseWriter, r *http.Request) {
	s.mutateAppSecret(w, r, true)
}

func (s *Server) mutateAppSecret(w http.ResponseWriter, r *http.Request, remove bool) {
	appID, name := r.PathValue("appID"), r.PathValue("name")
	session, device, ok := s.authorizeRequest(w, r, appID, authz.Admin, true)
	if !ok {
		return
	}
	app, parsed, declarations, err := s.loadSecretDeclarations(r.Context(), appID)
	if err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	_, declared := declarations[name]
	if !declared {
		writeError(w, http.StatusNotFound, "secret_not_declared", "That secret is not declared by this app")
		return
	}
	var value []byte
	if remove {
		body, readErr := io.ReadAll(io.LimitReader(r.Body, 1))
		if readErr != nil || len(body) != 0 {
			writeError(w, http.StatusBadRequest, "invalid_secret_request", "Delete requests do not accept a body")
			return
		}
	} else {
		body, readErr := io.ReadAll(io.LimitReader(r.Body, (appsecrets.MaxValueBytes*6)+1024))
		if readErr != nil || len(body) == 0 || len(body) > (appsecrets.MaxValueBytes*6)+1023 || !utf8.Valid(body) {
			writeError(w, http.StatusBadRequest, "invalid_secret_request", "Secret request is invalid")
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		var input appSecretMutationRequest
		if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
			writeError(w, http.StatusBadRequest, "invalid_secret_request", "Secret request is invalid")
			return
		}
		value = []byte(input.Value)
		if appsecrets.ValidateValue(value) != nil {
			writeError(w, http.StatusBadRequest, "invalid_secret_value", "Secret value must be non-empty valid UTF-8, contain no NUL, and be at most 16 KiB")
			return
		}
	}
	metadata, ok := s.repo.(appSecretMetadata)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "app_secret_unavailable", "App secret storage is unavailable")
		return
	}
	caller, ok := s.host.(interface {
		CallAppSecret(context.Context, *manifest.Manifest, string, []byte, bool, bool) (hostrpc.Response, error)
	})
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "app_secret_unavailable", "App secret storage is unavailable")
		return
	}
	action := "app.secret.set"
	if remove {
		action = "app.secret.delete"
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, action+".request", appID+":"+name, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Secret change could not be audited")
		return
	}
	callResponse, callErr := caller.CallAppSecret(r.Context(), &parsed, name, value, remove, app.State == "running")
	for i := range value {
		value[i] = 0
	}
	if callErr != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, action+".complete", appID+":"+name, "failure")
		writeError(w, http.StatusBadGateway, "app_secret_update_failed", "Secret change could not be completed; runtime may require recovery")
		return
	}
	mutation, err := hostrpc.DecodeAppSecretMutationResult(callResponse.Output)
	if err != nil || !remove && !mutation.Set || remove && mutation.Set && mutation.Runtime != "restart-required" {
		writeError(w, http.StatusBadGateway, "app_secret_update_failed", "Secret change result could not be verified")
		return
	}
	if err := metadata.SetAppSecretPresence(r.Context(), appID, name, mutation.Set); err != nil {
		writeError(w, http.StatusInternalServerError, "app_secret_status_unavailable", "Secret changed but its status could not be saved")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, action+".complete", appID+":"+name, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Secret change completed but could not be fully audited")
		return
	}
	writeJSON(w, http.StatusOK, appSecretMutationResponse{Name: name, Set: mutation.Set, Runtime: mutation.Runtime})
}

func (s *Server) loadSecretDeclarations(ctx context.Context, appID string) (store.App, manifest.Manifest, map[string][]string, error) {
	app, err := s.repo.GetApp(ctx, appID)
	if err != nil {
		return store.App{}, manifest.Manifest{}, nil, err
	}
	parsed, err := manifest.Parse(app.Manifest)
	if err != nil || parsed.AppID != appID {
		return store.App{}, manifest.Manifest{}, nil, errors.New("app manifest is invalid")
	}
	declarations := make(map[string][]string)
	for _, service := range parsed.Services {
		for _, name := range service.Secrets {
			declarations[name] = append(declarations[name], service.Name)
		}
	}
	return app, parsed, declarations, nil
}

func secretNames(declarations map[string][]string) []string {
	names := make([]string, 0, len(declarations))
	for name := range declarations {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
