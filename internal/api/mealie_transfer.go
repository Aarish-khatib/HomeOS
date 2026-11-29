package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"homeos/internal/authz"
	"homeos/internal/manifest"
	mealietransfer "homeos/internal/mealie"
)

const (
	mealieAppID        = "mealie"
	mealieVersion      = "3.31.0"
	mealieImage        = "ghcr.io/mealie-recipes/mealie@sha256:97e21ac96e9a8d1ee15aaf558ba3f14998936b9d6f334e40ebb4c6c2127dc12f"
	mealieJSONLimit    = 16 << 10
	mealieFormOverhead = 16 << 10
	mealieFieldLimit   = 1024
	mealieTimeout      = 5 * time.Minute
)

type mealieExportRequest struct {
	PAT         string   `json:"pat"`
	RecipeSlugs []string `json:"recipeSlugs"`
}

type mealieTransferForm struct {
	PAT           string
	PreviewID     string
	PreviewDigest string
	Confirm       bool
	Archive       []byte
}

type mealiePreviewResponse struct {
	PreviewID      string                 `json:"previewId"`
	ExpiresAt      time.Time              `json:"expiresAt"`
	ArchiveDigest  string                 `json:"archiveDigest"`
	PreviewDigest  string                 `json:"previewDigest"`
	Preview        mealietransfer.Preview `json:"preview"`
	ConflictPolicy string                 `json:"conflictPolicy"`
}

type mealieCommitResponse struct {
	Outcome      string `json:"outcome"`
	CreatedCount int    `json:"createdCount"`
	SkippedCount int    `json:"skippedCount"`
}

func (s *Server) exportMealieRecipes(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, mealieJSONLimit)
	session, device, ok := s.authorizeStreamingRequest(w, r, mealieAppID, authz.Operate)
	if !ok {
		return
	}
	body, ok := readMealieSignedBody(w, r, mealieJSONLimit)
	if !ok {
		return
	}
	defer clear(body)
	var input mealieExportRequest
	if !decodeMealieJSON(body, &input) || !mealietransfer.ValidPAT(input.PAT) || len(input.RecipeSlugs) == 0 || len(input.RecipeSlugs) > mealietransfer.MaxRecipes {
		writeError(w, http.StatusBadRequest, "invalid_mealie_transfer_request", "A valid Mealie token and 1 to 25 recipe slugs are required")
		return
	}
	seen := make(map[string]bool, len(input.RecipeSlugs))
	for _, slug := range input.RecipeSlugs {
		if !mealietransfer.ValidSlug(slug) || seen[slug] {
			writeError(w, http.StatusBadRequest, "invalid_mealie_transfer_request", "Recipe slugs must be valid and unique")
			return
		}
		seen[slug] = true
	}
	select {
	case s.mealieSlots <- struct{}{}:
		defer func() { <-s.mealieSlots }()
	default:
		writeError(w, http.StatusTooManyRequests, "mealie_transfer_busy", "Another bounded Mealie transfer is already being processed")
		return
	}
	client, _, err := s.mealieTransferClient(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mealie_transfer_unavailable", "The installed Mealie service is unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "mealie.portable_export", mealieAppID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Mealie export could not be audited")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), mealieTimeout)
	defer cancel()
	if _, err := client.AccountID(ctx, input.PAT); err != nil {
		writeError(w, http.StatusBadGateway, "mealie_export_failed", "Mealie could not authenticate the supplied token")
		return
	}
	archives := make([][]byte, 0, len(input.RecipeSlugs))
	defer func() {
		for _, recipe := range archives {
			clear(recipe)
		}
	}()
	for _, slug := range input.RecipeSlugs {
		recipe, err := client.FetchRecipe(ctx, input.PAT, slug)
		if err != nil {
			writeError(w, http.StatusBadGateway, "mealie_export_failed", "Mealie could not provide every selected recipe")
			return
		}
		archives = append(archives, recipe)
	}
	archive, _, err := mealietransfer.BuildArchive(archives)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "mealie_recipe_not_portable", "A selected recipe is outside the supported portable format")
		return
	}
	defer clear(archive)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="mealie-recipes.zip"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	_, _ = w.Write(archive)
}

func (s *Server) previewMealieImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, mealietransfer.MaxArchiveBytes+mealieFormOverhead)
	session, device, ok := s.authorizeStreamingRequest(w, r, mealieAppID, authz.Operate)
	if !ok {
		return
	}
	select {
	case s.mealieSlots <- struct{}{}:
		defer func() { <-s.mealieSlots }()
	default:
		writeError(w, http.StatusTooManyRequests, "mealie_transfer_busy", "Another bounded Mealie transfer is already being processed")
		return
	}
	input, ok := readMealieMultipart(w, r, false)
	if !ok {
		return
	}
	defer clear(input.Archive)
	if !mealietransfer.ValidPAT(input.PAT) {
		writeError(w, http.StatusBadRequest, "invalid_mealie_transfer_request", "A valid Mealie API token is required")
		return
	}
	recipes, err := mealietransfer.ParseArchive(input.Archive)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "mealie_archive_invalid", "The recipe archive is invalid or exceeds supported limits")
		return
	}
	defer clearMealieRecipes(recipes)
	client, appDigest, err := s.mealieTransferClient(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mealie_transfer_unavailable", "The installed Mealie service is unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "mealie.portable_import.preview", mealieAppID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Mealie import preview could not be audited")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), mealieTimeout)
	defer cancel()
	accountID, err := client.AccountID(ctx, input.PAT)
	if err != nil {
		writeError(w, http.StatusBadGateway, "mealie_preview_failed", "Mealie could not authenticate the supplied token")
		return
	}
	previewRows := make([]mealietransfer.PreviewRecipe, 0, len(recipes))
	seen := make(map[string]bool, len(recipes))
	for _, recipe := range recipes {
		row := mealietransfer.PreviewRecipe{File: recipe.File, Name: recipe.Name, Slug: recipe.Slug}
		if seen[recipe.Slug] {
			row.Skip, row.Reason = true, "duplicate_bundle"
		} else {
			seen[recipe.Slug] = true
			exists, err := client.RecipeExists(ctx, input.PAT, recipe.Slug)
			if err != nil {
				writeError(w, http.StatusBadGateway, "mealie_preview_failed", "Mealie could not check destination recipe conflicts")
				return
			}
			if exists {
				row.Skip, row.Reason = true, "exists"
			}
		}
		previewRows = append(previewRows, row)
	}
	preview, previewDigest, err := mealietransfer.NewPreview(previewRows)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "mealie_archive_invalid", "The recipe archive is invalid")
		return
	}
	archiveDigest := mealietransfer.ArchiveDigest(input.Archive)
	previewID, err := s.mealiePreviews.Issue(mealietransfer.PreviewClaims{OwnerSubject: session.Subject, DeviceID: device.ID,
		ManifestDigest: appDigest, AccountID: accountID, ArchiveDigest: archiveDigest, PreviewDigest: previewDigest, Recipes: preview.Recipes})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mealie_preview_unavailable", "Mealie import preview could not be created")
		return
	}
	claims, err := s.mealiePreviews.Lookup(previewID, session.Subject, device.ID, appDigest, accountID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mealie_preview_unavailable", "Mealie import preview could not be created")
		return
	}
	writeJSON(w, http.StatusCreated, mealiePreviewResponse{PreviewID: previewID, ExpiresAt: claims.ExpiresAt,
		ArchiveDigest: archiveDigest, PreviewDigest: previewDigest, Preview: preview, ConflictPolicy: "SKIP"})
}

func (s *Server) commitMealieImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, mealietransfer.MaxArchiveBytes+mealieFormOverhead)
	session, device, ok := s.authorizeStreamingRequest(w, r, mealieAppID, authz.Operate)
	if !ok {
		return
	}
	select {
	case s.mealieSlots <- struct{}{}:
		defer func() { <-s.mealieSlots }()
	default:
		writeError(w, http.StatusTooManyRequests, "mealie_transfer_busy", "Another bounded Mealie transfer is already being processed")
		return
	}
	input, ok := readMealieMultipart(w, r, true)
	if !ok {
		return
	}
	defer clear(input.Archive)
	if !mealietransfer.ValidPAT(input.PAT) || !input.Confirm || len(input.PreviewID) != 43 || input.PreviewID != r.PathValue("previewID") || len(input.PreviewDigest) != 64 {
		writeError(w, http.StatusBadRequest, "invalid_mealie_commit", "A matching preview, valid token, and explicit confirmation are required")
		return
	}
	recipes, err := mealietransfer.ParseArchive(input.Archive)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "mealie_archive_invalid", "The recipe archive is invalid or exceeds supported limits")
		return
	}
	defer clearMealieRecipes(recipes)
	client, appDigest, err := s.mealieTransferClient(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mealie_transfer_unavailable", "The installed Mealie service is unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "mealie.portable_import.commit", mealieAppID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Mealie import could not be audited")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), mealieTimeout)
	defer cancel()
	accountID, err := client.AccountID(ctx, input.PAT)
	if err != nil {
		writeError(w, http.StatusBadGateway, "mealie_commit_failed", "Mealie could not authenticate the supplied token")
		return
	}
	claims, err := s.mealiePreviews.Lookup(input.PreviewID, session.Subject, device.ID, appDigest, accountID)
	if err != nil || claims.PreviewDigest != strings.ToLower(input.PreviewDigest) || claims.ArchiveDigest != mealietransfer.ArchiveDigest(input.Archive) || len(claims.Recipes) != len(recipes) {
		writeError(w, http.StatusConflict, "mealie_preview_changed", "The recipe archive or account no longer matches the preview")
		return
	}
	for index, recipe := range recipes {
		if claims.Recipes[index].File != recipe.File || claims.Recipes[index].Slug != recipe.Slug || claims.Recipes[index].Name != recipe.Name {
			writeError(w, http.StatusConflict, "mealie_preview_changed", "The recipe archive no longer matches the preview")
			return
		}
		if !claims.Recipes[index].Skip {
			exists, err := client.RecipeExists(ctx, input.PAT, recipe.Slug)
			if err != nil || exists {
				writeError(w, http.StatusConflict, "mealie_destination_changed", "A destination recipe changed after preview; create a new preview")
				return
			}
		}
	}
	if len(input.PreviewDigest) != sha256.Size*2 {
		writeError(w, http.StatusConflict, "mealie_preview_changed", "The recipe archive or account no longer matches the preview")
		return
	}
	claimedDigest, err := hex.DecodeString(input.PreviewDigest)
	actualDigest, _ := hex.DecodeString(claims.PreviewDigest)
	if err != nil || len(actualDigest) != len(claimedDigest) || subtle.ConstantTimeCompare(actualDigest, claimedDigest) != 1 {
		writeError(w, http.StatusConflict, "mealie_preview_changed", "The recipe archive or account no longer matches the preview")
		return
	}
	if _, err := s.mealiePreviews.BeginCommit(input.PreviewID, session.Subject, device.ID, appDigest, accountID); err != nil {
		writeError(w, http.StatusConflict, "mealie_preview_unavailable", "The Mealie import preview was already used or expired")
		return
	}
	result := mealieCommitResponse{Outcome: "complete", SkippedCount: len(recipes) - claimsCountToImport(claims.Recipes)}
	for index, recipe := range recipes {
		if claims.Recipes[index].Skip {
			continue
		}
		_, err := client.CreateRecipe(ctx, input.PAT, recipe.Data)
		if err == nil {
			result.CreatedCount++
			continue
		}
		if errors.Is(err, mealietransfer.ErrOutcomeUnknown) {
			result.Outcome = "unknown"
		} else if result.CreatedCount > 0 {
			result.Outcome = "partial"
		} else {
			result.Outcome = "failed"
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func claimsCountToImport(rows []mealietransfer.PreviewRecipe) int {
	count := 0
	for _, row := range rows {
		if !row.Skip {
			count++
		}
	}
	return count
}

func clearMealieRecipes(recipes []mealietransfer.Recipe) {
	for i := range recipes {
		clear(recipes[i].Data)
		recipes[i].Data = nil
	}
}

func (s *Server) mealieTransferClient(ctx context.Context) (*mealietransfer.Client, string, error) {
	app, appManifest, port, status := s.loadProxyableApp(ctx, mealieAppID)
	if status != "" || app.ID != mealieAppID || app.State != "running" || appManifest.Version != mealieVersion || !s.ensureWebAppRuntime(ctx, app, appManifest) {
		return nil, "", mealietransfer.ErrUpstream
	}
	web, ok := appManifest.WebService()
	if !ok || web.Name != mealieAppID || web.Image != mealieImage || port != 9000 {
		return nil, "", mealietransfer.ErrUpstream
	}
	endpoint, ok := s.resolveAppWebEndpoint(ctx, appManifest, port)
	if !ok {
		return nil, "", mealietransfer.ErrUpstream
	}
	client, err := mealietransfer.NewClient(endpoint.Address, endpoint.Port, s.mealieHTTPDoer)
	if err != nil {
		return nil, "", err
	}
	return client, app.Digest, nil
}

func readMealieSignedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	if r.ContentLength <= 0 || r.ContentLength > limit {
		writeError(w, http.StatusRequestEntityTooLarge, "mealie_request_too_large", "Mealie transfer request size is invalid")
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(body)) != r.ContentLength || int64(len(body)) > limit || !matchesMealieBodyDigest(body, r.Header.Get("X-HomeOS-Content-SHA256")) {
		writeError(w, http.StatusBadRequest, "mealie_body_digest_invalid", "The signed request body could not be verified")
		return nil, false
	}
	return body, true
}

func matchesMealieBodyDigest(body []byte, claimed string) bool {
	if len(claimed) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(claimed)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(body)
	return subtle.ConstantTimeCompare(decoded, digest[:]) == 1
}

func decodeMealieJSON(body []byte, target any) bool {
	if len(body) == 0 || manifest.ValidateJSON(body) != nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return false
	}
	return errors.Is(decoder.Decode(new(any)), io.EOF)
}

func readMealieMultipart(w http.ResponseWriter, r *http.Request, commit bool) (mealieTransferForm, bool) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	maxWire := int64(mealietransfer.MaxArchiveBytes + mealieFormOverhead)
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" || r.ContentLength <= 0 || r.ContentLength > maxWire {
		writeError(w, http.StatusBadRequest, "invalid_mealie_multipart", "A bounded multipart Mealie archive is required")
		return mealieTransferForm{}, false
	}
	hasher := sha256.New()
	counted := &memoCountReader{reader: r.Body}
	tee := io.TeeReader(counted, hasher)
	reader := multipart.NewReader(tee, params["boundary"])
	var input mealieTransferForm
	expected := []string{"pat", "archive"}
	if commit {
		expected = []string{"pat", "previewId", "previewDigest", "confirm", "archive"}
	}
	for index, field := range expected {
		part, err := reader.NextPart()
		if err != nil || part.FormName() != field {
			if part != nil {
				_ = part.Close()
			}
			writeError(w, http.StatusBadRequest, "invalid_mealie_multipart", "Mealie fields must be supplied once in the documented order")
			return mealieTransferForm{}, false
		}
		if field != "archive" {
			if part.FileName() != "" {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "invalid_mealie_multipart", "Mealie fields must be plain form fields")
				return mealieTransferForm{}, false
			}
			value, readErr := io.ReadAll(io.LimitReader(part, mealieFieldLimit+1))
			_ = part.Close()
			if readErr != nil || len(value) > mealieFieldLimit {
				writeError(w, http.StatusBadRequest, "invalid_mealie_multipart", "Mealie form fields exceed the supported size")
				return mealieTransferForm{}, false
			}
			switch field {
			case "pat":
				input.PAT = string(value)
			case "previewId":
				input.PreviewID = string(value)
			case "previewDigest":
				input.PreviewDigest = string(value)
			case "confirm":
				input.Confirm = string(value) == "true"
			}
			continue
		}
		if part.FileName() == "" || len(part.FileName()) > 255 {
			_ = part.Close()
			writeError(w, http.StatusBadRequest, "invalid_mealie_multipart", "A ZIP archive file is required")
			return mealieTransferForm{}, false
		}
		archiveType, _, typeErr := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if typeErr != nil || archiveType != "application/zip" && archiveType != "application/octet-stream" {
			_ = part.Close()
			writeError(w, http.StatusUnsupportedMediaType, "invalid_mealie_multipart", "The archive must use the ZIP media type")
			return mealieTransferForm{}, false
		}
		input.Archive, err = io.ReadAll(io.LimitReader(part, int64(mealietransfer.MaxArchiveBytes)+1))
		_ = part.Close()
		if err != nil || len(input.Archive) == 0 || len(input.Archive) > mealietransfer.MaxArchiveBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "mealie_archive_too_large", "The Mealie archive exceeds the supported size")
			return mealieTransferForm{}, false
		}
		_ = index
	}
	if extra, err := reader.NextPart(); !errors.Is(err, io.EOF) || extra != nil {
		if extra != nil {
			_ = extra.Close()
		}
		writeError(w, http.StatusBadRequest, "invalid_mealie_multipart", "Unexpected multipart fields were supplied")
		return mealieTransferForm{}, false
	}
	if _, err := io.Copy(io.Discard, tee); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_mealie_multipart", "The Mealie upload could not be read")
		return mealieTransferForm{}, false
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	claimed := r.Header.Get("X-HomeOS-Content-SHA256")
	if counted.count != r.ContentLength || !hasExactMultipartTerminator(counted.tail, params["boundary"]) || len(claimed) != len(actual) || subtle.ConstantTimeCompare([]byte(strings.ToLower(claimed)), []byte(actual)) != 1 {
		writeError(w, http.StatusBadRequest, "mealie_body_digest_invalid", "The signed request body could not be verified")
		return mealieTransferForm{}, false
	}
	return input, true
}
