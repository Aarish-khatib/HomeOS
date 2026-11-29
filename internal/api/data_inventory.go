package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"homeos/internal/auth"
	"homeos/internal/authz"
	"homeos/internal/manifest"
	"homeos/internal/store"
)

const (
	dataInventoryDefaultLimit = 50
	dataInventoryMaxLimit     = 100
	dataInventoryMaxRows      = 20000
	dataInventoryMaxCursor    = 2048
)

type dataInventoryLocation struct {
	Kind     string `json:"kind"`
	Service  string `json:"service,omitempty"`
	Volume   string `json:"volume,omitempty"`
	Secret   string `json:"secret,omitempty"`
	Provider string `json:"provider,omitempty"`
}

type dataInventoryItem struct {
	AppID              string                  `json:"appId"`
	AppState           string                  `json:"appState"`
	DeclarationID      string                  `json:"declarationId,omitempty"`
	DeclarationStatus  string                  `json:"declarationStatus,omitempty"`
	Class              string                  `json:"class,omitempty"`
	Description        string                  `json:"description,omitempty"`
	Purpose            string                  `json:"purpose,omitempty"`
	Locations          []dataInventoryLocation `json:"locations,omitempty"`
	Sensitivity        string                  `json:"sensitivity,omitempty"`
	Retention          string                  `json:"retention,omitempty"`
	Export             string                  `json:"export,omitempty"`
	Deletion           string                  `json:"deletion,omitempty"`
	ExternalProcessors []string                `json:"externalProcessors,omitempty"`
	EvidenceStatus     string                  `json:"evidenceStatus,omitempty"`
	Publisher          string                  `json:"publisher"`
	Source             string                  `json:"source"`
	Version            string                  `json:"version"`
	PackageDigest      string                  `json:"packageDigest"`
	ManifestDigest     string                  `json:"manifestDigest"`
}

type dataInventoryResponse struct {
	SnapshotDigest string              `json:"snapshotDigest"`
	Items          []dataInventoryItem `json:"items"`
	NextCursor     string              `json:"nextCursor,omitempty"`
}

type dataInventoryAssistantSummary struct {
	NonremovedAppCount      int                                     `json:"nonremovedAppCount"`
	InventoryRowCount       int                                     `json:"inventoryRowCount"`
	DeclarationStatusCounts dataInventoryAssistantDeclarationCounts `json:"declarationStatusCounts"`
	SensitivityCounts       dataInventoryAssistantSensitivityCounts `json:"sensitivityCounts"`
	EvidenceNote            string                                  `json:"evidenceNote"`
}

type dataInventoryAssistantDeclarationCounts struct {
	PublisherDeclaredUnverified int `json:"publisher_declared_unverified"`
	NotDeclared                 int `json:"not_declared"`
	ManifestInvalid             int `json:"manifest_invalid"`
}

type dataInventoryAssistantSensitivityCounts struct {
	Ordinary  int `json:"ordinary"`
	Sensitive int `json:"sensitive"`
	Secret    int `json:"secret"`
}

type dataInventoryCursorClaims struct {
	Version           int    `json:"v"`
	Subject           string `json:"sub"`
	DeviceID          string `json:"device"`
	SnapshotDigest    string `json:"snapshot"`
	LastAppID         string `json:"lastAppId"`
	LastDeclarationID string `json:"lastDeclarationId"`
}

func (s *Server) dataInventory(w http.ResponseWriter, r *http.Request) {
	session, device, ok := s.authenticate(w, r, false)
	if !ok {
		return
	}
	if _, err := s.access.Authorize(r.Context(), session.Subject, device.ID, "", authz.Admin); err != nil {
		if errors.Is(err, authz.ErrDenied) {
			_ = s.recordAPIAction(r.Context(), r, session, device, "access.denied", "household-data-inventory", "denied")
			writeError(w, http.StatusForbidden, "access_denied", "Access was denied")
		} else {
			_ = s.recordAPIAction(r.Context(), r, session, device, "access.check", "household-data-inventory", "failure")
			writeError(w, http.StatusInternalServerError, "access_unavailable", "Access could not be checked")
		}
		return
	}
	limit, cursorValue, err := parseDataInventoryQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_data_inventory_query", "The inventory query is invalid")
		return
	}
	claims, hasCursor, err := s.decodeDataInventoryCursor(cursorValue, session, device)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_data_inventory_cursor", "The inventory cursor is invalid or belongs to another device")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "data.inventory.read", "household", "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "data_inventory_audit_unavailable", "The inventory could not be returned because its audit record was unavailable")
		return
	}
	apps, err := s.repo.ListApps(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "data_inventory_unavailable", "The data inventory could not be loaded")
		return
	}
	items, snapshot, err := buildDataInventory(apps)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "data_inventory_unavailable", "The data inventory could not be loaded")
		return
	}
	if hasCursor && claims.SnapshotDigest != snapshot {
		writeError(w, http.StatusConflict, "inventory_changed", "The inventory changed while paging; restart from the first page")
		return
	}
	start := 0
	if hasCursor {
		start = sort.Search(len(items), func(i int) bool {
			return compareInventoryKey(items[i].AppID, items[i].DeclarationID, claims.LastAppID, claims.LastDeclarationID) > 0
		})
		if start == 0 || compareInventoryKey(items[start-1].AppID, items[start-1].DeclarationID, claims.LastAppID, claims.LastDeclarationID) != 0 {
			writeError(w, http.StatusBadRequest, "invalid_data_inventory_cursor", "The inventory cursor is invalid or belongs to another device")
			return
		}
	}
	end := start + limit
	if end > len(items) {
		end = len(items)
	}
	page := make([]dataInventoryItem, 0, end-start)
	page = append(page, items[start:end]...)
	response := dataInventoryResponse{SnapshotDigest: snapshot, Items: page}
	if end < len(items) && end > start {
		last := items[end-1]
		response.NextCursor, err = s.encodeDataInventoryCursor(snapshot, last.AppID, last.DeclarationID, session, device)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "data_inventory_unavailable", "The data inventory could not be loaded")
			return
		}
	}
	writeJSON(w, http.StatusOK, response)
}

func parseDataInventoryQuery(raw string) (int, string, error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return 0, "", errors.New("malformed query")
	}
	for key, list := range values {
		if key != "limit" && key != "cursor" || len(list) != 1 {
			return 0, "", errors.New("unknown or repeated query parameter")
		}
	}
	limit := dataInventoryDefaultLimit
	if value, ok := values["limit"]; ok {
		if value[0] == "" || len(value[0]) > 3 {
			return 0, "", errors.New("invalid limit")
		}
		parsed, err := strconv.Atoi(value[0])
		if err != nil || parsed < 1 || parsed > dataInventoryMaxLimit || strconv.Itoa(parsed) != value[0] {
			return 0, "", errors.New("invalid limit")
		}
		limit = parsed
	}
	cursor := ""
	if value, ok := values["cursor"]; ok {
		cursor = value[0]
		if cursor == "" || len(cursor) > dataInventoryMaxCursor {
			return 0, "", errors.New("invalid cursor")
		}
	}
	return limit, cursor, nil
}

func buildDataInventory(apps []store.App) ([]dataInventoryItem, string, error) {
	if len(apps) > dataInventoryMaxRows {
		return nil, "", errors.New("inventory exceeds bounded row count")
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].ID < apps[j].ID })
	rows := make([]dataInventoryItem, 0, len(apps))
	snapshotState := make([]struct {
		AppID         string `json:"appId"`
		State         string `json:"state"`
		Publisher     string `json:"publisher"`
		Source        string `json:"source"`
		Version       string `json:"version"`
		PackageDigest string `json:"packageDigest"`
		ManifestHash  string `json:"manifestHash"`
	}, 0, len(apps))
	for _, app := range apps {
		if app.State == "removed" {
			continue
		}
		manifestHash := sha256.Sum256(app.Manifest)
		snapshotState = append(snapshotState, struct {
			AppID         string `json:"appId"`
			State         string `json:"state"`
			Publisher     string `json:"publisher"`
			Source        string `json:"source"`
			Version       string `json:"version"`
			PackageDigest string `json:"packageDigest"`
			ManifestHash  string `json:"manifestHash"`
		}{app.ID, app.State, app.Publisher, app.Source, app.Version, app.Digest, hex.EncodeToString(manifestHash[:])})
		base := dataInventoryItem{AppID: app.ID, AppState: app.State, Publisher: app.Publisher, Source: safeDataInventorySource(app.Source),
			Version: app.Version, PackageDigest: app.Digest, ManifestDigest: "sha256:" + hex.EncodeToString(manifestHash[:])}
		parsed, err := manifest.Parse(app.Manifest)
		if err != nil {
			base.DeclarationStatus = "manifest_invalid"
			rows = append(rows, base)
			continue
		}
		if len(parsed.DataDeclarations) == 0 {
			base.DeclarationStatus = "not_declared"
			rows = append(rows, base)
			continue
		}
		for _, declaration := range parsed.DataDeclarations {
			item := base
			item.DeclarationID = declaration.ID
			item.Class = declaration.Class
			item.Description = declaration.Description
			item.Purpose = declaration.Purpose
			item.Sensitivity = declaration.Sensitivity
			item.Retention = declaration.Retention
			item.Export = declaration.Export
			item.Deletion = declaration.Deletion
			item.EvidenceStatus = "publisher_declared_unverified"
			item.ExternalProcessors = append([]string(nil), declaration.ExternalProcessors...)
			for _, location := range declaration.Locations {
				item.Locations = append(item.Locations, dataInventoryLocation{Kind: location.Kind, Service: location.Service,
					Volume: location.Volume, Secret: location.Secret, Provider: location.Provider})
			}
			rows = append(rows, item)
		}
	}
	if len(rows) > dataInventoryMaxRows {
		return nil, "", errors.New("inventory exceeds bounded row count")
	}
	sort.Slice(rows, func(i, j int) bool {
		return compareInventoryKey(rows[i].AppID, rows[i].DeclarationID, rows[j].AppID, rows[j].DeclarationID) < 0
	})
	canonical, err := json.Marshal(snapshotState)
	if err != nil {
		return nil, "", fmt.Errorf("encode inventory snapshot: %w", err)
	}
	digest := sha256.Sum256(canonical)
	return rows, "sha256:" + hex.EncodeToString(digest[:]), nil
}

func summarizeDataInventory(apps []store.App) (dataInventoryAssistantSummary, error) {
	if len(apps) > dataInventoryMaxRows {
		return dataInventoryAssistantSummary{}, errors.New("inventory exceeds bounded row count")
	}
	nonremovedAppCount := 0
	for _, app := range apps {
		if app.State != "removed" {
			nonremovedAppCount++
		}
	}
	items, _, err := buildDataInventory(apps)
	if err != nil {
		return dataInventoryAssistantSummary{}, err
	}
	result := dataInventoryAssistantSummary{
		NonremovedAppCount:      nonremovedAppCount,
		InventoryRowCount:       len(items),
		DeclarationStatusCounts: dataInventoryAssistantDeclarationCounts{},
		SensitivityCounts:       dataInventoryAssistantSensitivityCounts{},
		EvidenceNote:            "Publisher declarations are unverified; counts do not describe independently observed data.",
	}
	for _, item := range items {
		switch item.DeclarationStatus {
		case "manifest_invalid":
			result.DeclarationStatusCounts.ManifestInvalid++
		case "not_declared":
			result.DeclarationStatusCounts.NotDeclared++
		case "":
			if item.EvidenceStatus != "publisher_declared_unverified" {
				return dataInventoryAssistantSummary{}, errors.New("inventory contains an unknown declaration evidence state")
			}
			result.DeclarationStatusCounts.PublisherDeclaredUnverified++
			switch item.Sensitivity {
			case "ordinary":
				result.SensitivityCounts.Ordinary++
			case "sensitive":
				result.SensitivityCounts.Sensitive++
			case "secret":
				result.SensitivityCounts.Secret++
			default:
				return dataInventoryAssistantSummary{}, errors.New("inventory contains an unknown sensitivity class")
			}
		default:
			return dataInventoryAssistantSummary{}, errors.New("inventory contains an unknown declaration status")
		}
	}
	return result, nil
}

func safeDataInventorySource(value string) string {
	if len(value) > 2048 {
		return ""
	}
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.Contains(value, "#") {
		return ""
	}
	return value
}

func compareInventoryKey(appA, declarationA, appB, declarationB string) int {
	if appA < appB {
		return -1
	}
	if appA > appB {
		return 1
	}
	if declarationA < declarationB {
		return -1
	}
	if declarationA > declarationB {
		return 1
	}
	return 0
}

func (s *Server) encodeDataInventoryCursor(snapshot, appID, declarationID string, session auth.Session, device store.Device) (string, error) {
	if snapshot == "" || appID == "" || session.Subject == "" || device.ID == "" || session.DeviceID != device.ID {
		return "", errors.New("inventory cursor identity is invalid")
	}
	encoded, err := json.Marshal(dataInventoryCursorClaims{Version: 1, Subject: session.Subject, DeviceID: device.ID,
		SnapshotDigest: snapshot, LastAppID: appID, LastDeclarationID: declarationID})
	if err != nil {
		return "", fmt.Errorf("encode inventory cursor: %w", err)
	}
	return s.sessions.SealOpaque("data-inventory-cursor-v1", encoded)
}

func (s *Server) decodeDataInventoryCursor(value string, session auth.Session, device store.Device) (dataInventoryCursorClaims, bool, error) {
	if value == "" {
		return dataInventoryCursorClaims{}, false, nil
	}
	if len(value) > dataInventoryMaxCursor || session.Subject == "" || device.ID == "" || session.DeviceID != device.ID {
		return dataInventoryCursorClaims{}, false, errors.New("inventory cursor identity is invalid")
	}
	encoded, err := s.sessions.OpenOpaque("data-inventory-cursor-v1", value)
	if err != nil {
		return dataInventoryCursorClaims{}, false, errors.New("inventory cursor is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	var claims dataInventoryCursorClaims
	if err := decoder.Decode(&claims); err != nil {
		return dataInventoryCursorClaims{}, false, errors.New("inventory cursor claims are invalid")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return dataInventoryCursorClaims{}, false, errors.New("inventory cursor contains trailing data")
	}
	if claims.Version != 1 || claims.Subject != session.Subject || claims.DeviceID != device.ID || claims.SnapshotDigest == "" || claims.LastAppID == "" || strings.ContainsAny(claims.LastAppID+claims.LastDeclarationID, "\x00\r\n") {
		return dataInventoryCursorClaims{}, false, errors.New("inventory cursor does not match this device")
	}
	return claims, true, nil
}
