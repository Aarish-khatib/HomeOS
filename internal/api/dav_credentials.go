package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"homeos/internal/authz"
	"homeos/internal/store"
)

type davCredentialRepository interface {
	CreateDAVCredential(context.Context, store.DAVCredential, string, string) (store.DAVCredential, bool, error)
	ListDAVCredentials(context.Context, string) ([]store.DAVCredential, error)
	RevokeDAVCredential(context.Context, string, string, bool, time.Time) (bool, error)
}

type createDAVCredentialRequest struct {
	ExpiresAt string `json:"expiresAt,omitempty"`
}

type davCredentialView struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	DeviceID    string     `json:"deviceId"`
	DeviceLabel string     `json:"deviceLabel"`
	Owner       string     `json:"ownerSubject,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastUsedAt  *time.Time `json:"lastUsedAt,omitempty"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
}

type createDAVCredentialResponse struct {
	davCredentialView
	URL      string `json:"url"`
	Password string `json:"password,omitempty"`
}

type listDAVCredentialsResponse struct {
	Credentials []davCredentialView `json:"credentials"`
}

func (s *Server) createDAVCredential(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "calendar", authz.Operate, true)
	if !ok {
		return
	}
	key, valid := idempotencyKey(r)
	if !valid {
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1025))
	if err != nil || len(body) > 1024 {
		writeError(w, http.StatusBadRequest, "invalid_dav_credential_request", "Credential request is invalid")
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var input createDAVCredentialRequest
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_dav_credential_request", "Credential request is invalid")
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	var expiry time.Time
	if input.ExpiresAt != "" {
		expiry, err = time.Parse(time.RFC3339, input.ExpiresAt)
		if err != nil || expiry.Before(now.Add(5*time.Minute)) || expiry.After(now.AddDate(1, 0, 0)) {
			writeError(w, http.StatusBadRequest, "invalid_dav_credential_expiry", "Expiry must be between five minutes and one year from now")
			return
		}
		expiry = expiry.UTC().Truncate(time.Second)
	}
	expiryValue := ""
	if !expiry.IsZero() {
		expiryValue = expiry.Format(time.RFC3339)
	}
	requestDigest := sha256.Sum256([]byte("calendar-dav-credential-v1\n" + expiryValue))
	requestHash := hex.EncodeToString(requestDigest[:])
	var secretBytes [32]byte
	var idBytes [16]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "credential_generation_failed", "Credential could not be generated")
		return
	}
	defer clear(secretBytes[:])
	if _, err := rand.Read(idBytes[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "credential_generation_failed", "Credential could not be generated")
		return
	}
	password := base64.RawURLEncoding.EncodeToString(secretBytes[:])
	secretDigest := sha256.Sum256([]byte(password))
	credential := store.DAVCredential{ID: hex.EncodeToString(idBytes[:]), Owner: session.Subject, DeviceID: device.ID,
		AppID: "calendar", SecretHash: hex.EncodeToString(secretDigest[:]), CreatedAt: now, ExpiresAt: expiry}
	metadata, ok := s.repo.(davCredentialRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "dav_credentials_unavailable", "Calendar credentials are unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "calendar.dav-credential.create.request", "calendar", "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Credential change could not be audited")
		return
	}
	created, isNew, err := metadata.CreateDAVCredential(r.Context(), credential, key, requestHash)
	if errors.Is(err, store.ErrDAVCredentialIdempotencyConflict) {
		writeError(w, http.StatusConflict, "idempotency_conflict", "This idempotency key was already used for a different credential request")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dav_credentials_unavailable", "Credential could not be saved")
		return
	}
	response := createDAVCredentialResponse{davCredentialView: toDAVCredentialView(created), URL: s.config.PublicOrigin + "/dav/" + radicalePrincipal + "/"}
	if isNew {
		response.Password = password
		writeJSON(w, http.StatusCreated, response)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) listDAVCredentials(w http.ResponseWriter, r *http.Request) {
	session, _, ok := s.authorizeRequest(w, r, "calendar", authz.Read, false)
	if !ok {
		return
	}
	metadata, ok := s.repo.(davCredentialRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "dav_credentials_unavailable", "Calendar credentials are unavailable")
		return
	}
	ownerSubject := session.Subject
	if s.hasHouseholdDAVAdmin(r.Context(), session.Subject) {
		ownerSubject = ""
	}
	items, err := metadata.ListDAVCredentials(r.Context(), ownerSubject)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dav_credentials_unavailable", "Calendar credentials could not be loaded")
		return
	}
	response := listDAVCredentialsResponse{Credentials: make([]davCredentialView, 0, len(items))}
	for _, item := range items {
		view := toDAVCredentialView(item)
		if ownerSubject == "" {
			view.Owner = item.Owner
		}
		response.Credentials = append(response.Credentials, view)
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) revokeDAVCredential(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "calendar", authz.Operate, true)
	if !ok {
		return
	}
	id := r.PathValue("credentialID")
	if len(id) != 32 || strings.ToLower(id) != id {
		writeError(w, http.StatusNotFound, "dav_credential_not_found", "Credential was not found")
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		writeError(w, http.StatusNotFound, "dav_credential_not_found", "Credential was not found")
		return
	}
	metadata, ok := s.repo.(davCredentialRepository)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "dav_credentials_unavailable", "Calendar credentials are unavailable")
		return
	}
	allowAny := false
	if s.hasHouseholdDAVAdmin(r.Context(), session.Subject) {
		allowAny = true
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "calendar.dav-credential.revoke.request", "calendar", "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Credential change could not be audited")
		return
	}
	found, err := metadata.RevokeDAVCredential(r.Context(), id, session.Subject, allowAny, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dav_credentials_unavailable", "Credential could not be revoked")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "dav_credential_not_found", "Credential was not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func toDAVCredentialView(item store.DAVCredential) davCredentialView {
	view := davCredentialView{ID: item.ID, Username: item.ID, DeviceID: item.DeviceID, DeviceLabel: item.DeviceLabel,
		Owner: item.Owner, CreatedAt: item.CreatedAt}
	if !item.ExpiresAt.IsZero() {
		expiry := item.ExpiresAt
		view.ExpiresAt = &expiry
	}
	if !item.LastUsedAt.IsZero() {
		lastUsed := item.LastUsedAt
		view.LastUsedAt = &lastUsed
	}
	if !item.RevokedAt.IsZero() {
		revoked := item.RevokedAt
		view.RevokedAt = &revoked
	}
	return view
}

func (s *Server) hasHouseholdDAVAdmin(ctx context.Context, subject string) bool {
	repository, ok := s.repo.(interface {
		ListRoleGrants(context.Context, string) ([]store.RoleGrant, error)
	})
	if !ok {
		return false
	}
	grants, err := repository.ListRoleGrants(ctx, subject)
	if err != nil {
		return false
	}
	now := time.Now()
	for _, grant := range grants {
		if grant.AppID != "" || grant.DeviceID != "" || (grant.Role != "owner" && grant.Role != "admin") ||
			grant.ExpiresAt != nil && !grant.ExpiresAt.After(now) {
			continue
		}
		return true
	}
	return false
}
