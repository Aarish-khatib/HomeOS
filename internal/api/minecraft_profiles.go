package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"time"

	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/hostrpc"
	"homeos/internal/minecraft/profile"
	"homeos/internal/store"
)

type createMinecraftInstanceRequest struct {
	Name        string             `json:"name"`
	GameVersion string             `json:"gameVersion"`
	Loader      profile.Loader     `json:"loader"`
	Java        profile.Java       `json:"java"`
	Memory      profile.Memory     `json:"memory"`
	Migration   *profile.Migration `json:"migration,omitempty"`
}

type updateMinecraftInstanceRequest struct {
	ExpectedUpdatedAt time.Time      `json:"expectedUpdatedAt"`
	Name              string         `json:"name"`
	GameVersion       string         `json:"gameVersion"`
	Loader            profile.Loader `json:"loader"`
	Java              profile.Java   `json:"java"`
	Memory            profile.Memory `json:"memory"`
}

func (s *Server) listMinecraftInstances(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "minecraft", authz.Read, false); !ok {
		return
	}
	if s.minecraftProfiles == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	instances, err := s.minecraftProfiles.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_profiles_unavailable", "Minecraft instances could not be listed")
		return
	}
	writeJSON(w, http.StatusOK, instances)
}

func (s *Server) getMinecraftInstance(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "minecraft", authz.Read, false); !ok {
		return
	}
	if s.minecraftProfiles == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	id := r.PathValue("instanceID")
	if profile.ValidateID(id) != nil {
		writeError(w, http.StatusNotFound, "minecraft_instance_not_found", "Minecraft instance was not found")
		return
	}
	instance, err := s.minecraftProfiles.Get(id)
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusNotFound, "minecraft_instance_not_found", "Minecraft instance was not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_instance_unavailable", "Minecraft instance metadata could not be read")
		return
	}
	writeJSON(w, http.StatusOK, instance)
}

func (s *Server) exportMinecraftInstance(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "minecraft", authz.Read, false); !ok {
		return
	}
	if s.minecraftProfiles == nil {
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	id := r.PathValue("instanceID")
	if profile.ValidateID(id) != nil {
		writeError(w, http.StatusNotFound, "minecraft_instance_not_found", "Minecraft instance was not found")
		return
	}
	if _, err := s.minecraftProfiles.Get(id); errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusNotFound, "minecraft_instance_not_found", "Minecraft instance was not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_instance_unavailable", "Minecraft instance metadata could not be read")
		return
	}
	record, err := s.minecraftProfiles.ExportRecord(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "minecraft_instance_export_failed", "Minecraft instance metadata could not be exported")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="minecraft-instance-`+id+`.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(record)
}

func (s *Server) createMinecraftInstance(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	requestKey, validKey := idempotencyKey(r)
	if !validKey {
		s.auditMinecraftMutation(r, session, device, "minecraft.instance.create", "minecraft.instances", "failure")
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	if s.minecraftProfiles == nil {
		s.auditMinecraftMutation(r, session, device, "minecraft.instance.create", "minecraft.instances", "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	var input createMinecraftInstanceRequest
	if err := decodeJSONBody(w, r, &input); err != nil {
		s.auditMinecraftMutation(r, session, device, "minecraft.instance.create", "minecraft.instances", "failure")
		writeError(w, http.StatusBadRequest, "invalid_minecraft_instance", "Minecraft instance metadata is invalid")
		return
	}
	id := minecraftCreateID(session.Subject, requestKey)
	if err := validateMinecraftCreate(id, input); err != nil {
		s.auditMinecraftMutation(r, session, device, "minecraft.instance.create", id, "failure")
		writeError(w, http.StatusBadRequest, "invalid_minecraft_instance", "Minecraft instance metadata is invalid")
		return
	}
	instance, created, err := s.minecraftProfiles.CreateWithID(id, input.Name, input.GameVersion,
		input.Loader, input.Java, input.Memory, input.Migration)
	if err != nil {
		result := "failure"
		status, code, message := http.StatusServiceUnavailable, "minecraft_instance_create_failed", "Minecraft instance metadata could not be saved"
		if errors.Is(err, profile.ErrCreateIDConflict) {
			status, code, message = http.StatusConflict, "idempotency_key_conflict", "Idempotency key was already used for different metadata"
		}
		s.auditMinecraftMutation(r, session, device, "minecraft.instance.create", id, result)
		writeError(w, status, code, message)
		return
	}
	if !s.auditMinecraftMutation(r, session, device, "minecraft.instance.create", id, "success") {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Minecraft instance creation could not be audited")
		return
	}
	status := http.StatusCreated
	if !created {
		status = http.StatusOK
	}
	writeJSON(w, status, instance)
}

func (s *Server) updateMinecraftInstance(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	id := r.PathValue("instanceID")
	_, validKey := idempotencyKey(r)
	if !validKey {
		s.auditMinecraftMutation(r, session, device, "minecraft.instance.update", id, "failure")
		writeError(w, http.StatusBadRequest, "idempotency_key_required", "A valid Idempotency-Key header is required")
		return
	}
	if s.minecraftProfiles == nil {
		s.auditMinecraftMutation(r, session, device, "minecraft.instance.update", id, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_profiles_unavailable", "Minecraft instance metadata is unavailable")
		return
	}
	var input updateMinecraftInstanceRequest
	if err := decodeJSONBody(w, r, &input); err != nil || input.ExpectedUpdatedAt.IsZero() {
		s.auditMinecraftMutation(r, session, device, "minecraft.instance.update", id, "failure")
		writeError(w, http.StatusBadRequest, "invalid_minecraft_instance", "Minecraft instance update is invalid")
		return
	}
	changes := profile.Changes{Name: input.Name, GameVersion: input.GameVersion, Loader: input.Loader, Java: input.Java, Memory: input.Memory}
	instance, err := s.minecraftProfiles.Update(id, input.ExpectedUpdatedAt, changes)
	if err != nil {
		result := "failure"
		status, code, message := http.StatusBadRequest, "invalid_minecraft_instance", "Minecraft instance update is invalid"
		switch {
		case errors.Is(err, os.ErrNotExist):
			status, code, message = http.StatusNotFound, "minecraft_instance_not_found", "Minecraft instance was not found"
		case errors.Is(err, profile.ErrStaleUpdate):
			status, code, message = http.StatusConflict, "minecraft_instance_changed", "Minecraft instance changed; reload it before updating"
		}
		s.auditMinecraftMutation(r, session, device, "minecraft.instance.update", id, result)
		writeError(w, status, code, message)
		return
	}
	if !s.auditMinecraftMutation(r, session, device, "minecraft.instance.update", id, "success") {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Minecraft instance update could not be audited")
		return
	}
	writeJSON(w, http.StatusOK, instance)
}

func minecraftCreateID(subject, requestKey string) string {
	digest := sha256.Sum256([]byte("homeos:minecraft.instance.create\x00" + subject + "\x00" + requestKey))
	return hex.EncodeToString(digest[:16])
}

func validateMinecraftCreate(id string, input createMinecraftInstanceRequest) error {
	if err := profile.ValidateName(input.Name); err != nil {
		return err
	}
	paths := profile.Paths{
		Game: "game", Worlds: "game/saves", Mods: "game/mods", Config: "game/config",
		ResourcePacks: "game/resourcepacks", ShaderPacks: "game/shaderpacks", Screenshots: "game/screenshots",
		Logs: "game/logs", Runtime: "runtime",
	}
	if input.Java.Source == profile.RuntimeManaged {
		paths.Runtime = input.Java.HomePath
	}
	now := time.Now().UTC()
	instance := profile.Instance{SchemaVersion: profile.SchemaVersion, ID: id, Name: input.Name, GameVersion: input.GameVersion,
		Loader: input.Loader, Java: input.Java, Memory: input.Memory, Paths: paths, Migration: input.Migration, CreatedAt: now, UpdatedAt: now}
	return instance.Validate()
}

func (s *Server) auditMinecraftMutation(r *http.Request, session auth.Session, device store.Device, action, target, result string) bool {
	if err := s.recordAPIAction(r.Context(), r, session, device, action, target, result); err != nil {
		return false
	}
	return true
}

func (s *Server) controlMinecraftServer(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authorizeRequest(w, r, "minecraft", authz.Admin, true)
	if !ok {
		return
	}
	action := ""
	operation := hostrpc.ControlMinecraftProfile
	switch r.PathValue("action") {
	case "start":
		action = "start"
	case "stop":
		action = "stop"
	case "restart":
		action = "restart"
	case "backup":
		action, operation = "backup", hostrpc.BackupMinecraft
	default:
		writeError(w, http.StatusNotFound, "minecraft_control_not_found", "Minecraft server action was not found")
		return
	}
	target := "minecraft-server-kit.service"
	if operation == hostrpc.BackupMinecraft {
		target = "minecraft-server-kit-manual-backup.service"
	}
	profileID, ok := s.requireActiveLocalMinecraftPlacement(w, r, session.Subject)
	if !ok {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server."+action, target, "failure")
		return
	}
	if s.host == nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server."+action, target, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_control_unavailable", "Minecraft server control is unavailable")
		return
	}
	profileControl, profileControlOK := s.host.(interface {
		CallMinecraftProfileControl(context.Context, string, string, string) (hostrpc.Response, error)
	})
	if operation == hostrpc.ControlMinecraftProfile && !profileControlOK {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server."+action, target, "failure")
		writeError(w, http.StatusServiceUnavailable, "minecraft_control_unavailable", "Profile-bound Minecraft server control is unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "minecraft.server."+action+".request", target, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Minecraft server control could not be recorded")
		return
	}
	var requestID [16]byte
	if _, err := rand.Read(requestID[:]); err != nil {
		_ = s.recordAPIAction(r.Context(), r, session, device, "minecraft.server."+action, target, "failure")
		writeError(w, http.StatusInternalServerError, "minecraft_control_failed", "Minecraft server control could not be started")
		return
	}
	// Once the audited request is accepted, finish the bounded systemd action
	// even if the browser connection closes. The helper applies its own limit.
	operationTimeout := 415 * time.Second
	if operation == hostrpc.BackupMinecraft {
		operationTimeout = 32 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), operationTimeout)
	defer cancel()
	requestIDString := hex.EncodeToString(requestID[:])
	var callErr error
	if operation == hostrpc.ControlMinecraftProfile {
		_, callErr = profileControl.CallMinecraftProfileControl(ctx, profileID, action, requestIDString)
	} else {
		_, callErr = s.host.Call(ctx, operation, nil, requestIDString)
	}
	if callErr != nil {
		_ = s.recordAPIAction(ctx, r, session, device, "minecraft.server."+action, target, "failure")
		writeError(w, http.StatusBadGateway, "minecraft_control_failed", "Minecraft server control operation failed")
		return
	}
	if err := s.recordAPIAction(ctx, r, session, device, "minecraft.server."+action, target, "success"); err != nil {
		writeError(w, http.StatusInternalServerError, "audit_unavailable", "Minecraft server control completed but could not be fully recorded")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"moduleId": "minecraft", "unit": target, "action": action, "completed": true, "completedAt": time.Now().UTC(),
	})
}
