package api

import (
	"errors"
	"net/http"
	"sort"

	"homeos/internal/authz"
	"homeos/internal/hostrpc"
	"homeos/internal/manifest"
)

func (s *Server) appDataStorage(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authenticate(w, r, false)
	if !ok {
		return
	}
	appID := r.PathValue("appID")
	if _, err := s.access.Authorize(r.Context(), session.Subject, device.ID, "", authz.Admin); err != nil {
		if errors.Is(err, authz.ErrDenied) {
			_ = s.recordAPIAction(r.Context(), r, session, device, "data.storage.read", appID, "denied")
			writeError(w, http.StatusForbidden, "access_denied", "Access was denied")
		} else {
			_ = s.recordAPIAction(r.Context(), r, session, device, "data.storage.read", appID, "failure")
			writeError(w, http.StatusInternalServerError, "access_unavailable", "Access could not be checked")
		}
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "data.storage.read", appID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "data_storage_audit_unavailable", "Storage evidence could not be returned because its audit record was unavailable")
		return
	}
	app, err := s.repo.GetApp(r.Context(), appID)
	if err != nil || app.ID != appID || app.State == "removed" {
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	appManifest, err := manifest.Parse(app.Manifest)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "data_storage_unavailable", "Storage evidence could not be loaded")
		return
	}
	digest, err := appManifest.Digest()
	if err != nil || digest != app.Digest {
		writeError(w, http.StatusServiceUnavailable, "data_storage_unavailable", "Storage evidence could not be loaded")
		return
	}
	if s.host == nil {
		writeError(w, http.StatusServiceUnavailable, "data_storage_unavailable", "Runtime storage evidence is unavailable")
		return
	}
	requestID, err := newAppBackupJobID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "data_storage_unavailable", "Runtime storage evidence is unavailable")
		return
	}
	response, err := s.host.Call(r.Context(), hostrpc.ReadAppStorage, &appManifest, requestID)
	if err != nil || !response.OK || response.Version != hostrpc.ProtocolVersion || response.RequestID != requestID {
		writeError(w, http.StatusServiceUnavailable, "data_storage_unavailable", "Runtime storage evidence is unavailable")
		return
	}
	inventory, err := hostrpc.DecodeAppStorageInventory(response.Output)
	if err != nil || inventory.AppID != appID || inventory.ManifestDigest != digest || !matchesManifestStorage(appManifest, inventory.Volumes) || !matchesManifestSecrets(appManifest, inventory.Secrets) {
		writeError(w, http.StatusServiceUnavailable, "data_storage_unavailable", "Runtime storage evidence is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, inventory)
}

func matchesManifestSecrets(app manifest.Manifest, observed []hostrpc.AppSecretObservation) bool {
	expectedSet := make(map[string]struct{})
	for _, service := range app.Services {
		for _, name := range service.Secrets {
			expectedSet[name] = struct{}{}
		}
	}
	expected := make([]string, 0, len(expectedSet))
	for name := range expectedSet {
		expected = append(expected, name)
	}
	sort.Strings(expected)
	if len(expected) != len(observed) {
		return false
	}
	for index, name := range expected {
		if observed[index].Secret != name {
			return false
		}
	}
	return true
}

func matchesManifestStorage(app manifest.Manifest, observed []hostrpc.AppStorageObservation) bool {
	expectedSet := make(map[string]struct{})
	for _, service := range app.Services {
		for _, storage := range service.Storage {
			expectedSet[storage.Name] = struct{}{}
		}
	}
	expected := make([]string, 0, len(expectedSet))
	for name := range expectedSet {
		expected = append(expected, name)
	}
	sort.Strings(expected)
	if len(expected) != len(observed) {
		return false
	}
	for index, name := range expected {
		if observed[index].Volume != name {
			return false
		}
	}
	return true
}
