package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"homeos/internal/store"
)

func TestDataRetentionAPIRequiresAdminAndUsesExactConfirmation(t *testing.T) {
	server, repository, ownerKey, codec := newTestServer(t, "owner")
	defer repository.Close()

	previewBody := []byte(`{"classes":["notifications"]}`)
	previewRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/data-retention/previews", previewBody,
		true, "retention-api-preview-0000001", "retention-api-create-key-000001")
	previewResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(previewResponse, previewRequest)
	if previewResponse.Code != http.StatusOK || previewResponse.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("preview status = %d body=%s", previewResponse.Code, previewResponse.Body.String())
	}
	var preview store.DataRetentionPreview
	if err := json.Unmarshal(previewResponse.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if len(preview.ID) != 32 || len(preview.Counts) != 1 || preview.Counts[0].ExpectedCount != 0 {
		t.Fatalf("preview response = %#v", preview)
	}
	if strings.Contains(previewResponse.Body.String(), "sourceId") || strings.Contains(previewResponse.Body.String(), "inputText") || strings.Contains(previewResponse.Body.String(), "resultJson") {
		t.Fatalf("preview leaked record details: %s", previewResponse.Body.String())
	}

	wrongBody, _ := json.Marshal(map[string]string{"confirmation": "DELETE EXPIRED DATA " + strings.Repeat("0", 32)})
	wrongRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, "/api/v1/data-retention/previews/"+preview.ID+"/apply",
		wrongBody, true, "retention-api-wrong-confirm-01", "retention-api-wrong-apply-key-01")
	wrongResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(wrongResponse, wrongRequest)
	if wrongResponse.Code != http.StatusBadRequest {
		t.Fatalf("wrong confirmation status = %d body=%s", wrongResponse.Code, wrongResponse.Body.String())
	}
	if got := countAPIRetentionNotifications(t, repository); got != 0 {
		t.Fatalf("notifications after wrong confirmation = %d, want zero", got)
	}

	applyBody, _ := json.Marshal(map[string]string{"confirmation": preview.Confirmation})
	applyPath := "/api/v1/data-retention/previews/" + preview.ID + "/apply"
	applyRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, applyPath, applyBody, true,
		"retention-api-apply-00000001", "retention-api-apply-key-00001")
	applyResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(applyResponse, applyRequest)
	if applyResponse.Code != http.StatusOK || applyResponse.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(applyResponse.Body.String(), `"status":"applied"`) {
		t.Fatalf("apply status = %d body=%s", applyResponse.Code, applyResponse.Body.String())
	}
	if got := countAPIRetentionNotifications(t, repository); got != 0 {
		t.Fatalf("notifications after apply = %d, want zero", got)
	}

	// A signed replay with the same key/body returns the stored outcome and
	// cannot delete the fresh notification.
	replayRequest := signedAPIRequest(t, codec, ownerKey, http.MethodPost, applyPath, applyBody, true,
		"retention-api-replay-0000001", "retention-api-apply-key-00001")
	replayResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(replayResponse, replayRequest)
	if replayResponse.Code != http.StatusOK || replayResponse.Body.String() != applyResponse.Body.String() {
		t.Fatalf("apply replay = %d %s, first=%s", replayResponse.Code, replayResponse.Body.String(), applyResponse.Body.String())
	}
	if got := countAPIRetentionNotifications(t, repository); got != 0 {
		t.Fatalf("notifications after replay = %d, want zero", got)
	}
}

func TestDataRetentionAPIRoleProofAndIdempotencyGates(t *testing.T) {
	viewer, viewerStore, viewerKey, viewerCodec := newTestServer(t, "viewer")
	defer viewerStore.Close()
	body := []byte(`{"classes":["notifications"]}`)
	request := signedAPIRequest(t, viewerCodec, viewerKey, http.MethodPost, "/api/v1/data-retention/previews", body,
		true, "retention-api-viewer-0000001", "retention-api-viewer-key-00001")
	response := httptest.NewRecorder()
	viewer.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("viewer preview status = %d body=%s", response.Code, response.Body.String())
	}

	admin, adminStore, adminKey, adminCodec := newTestServer(t, "owner")
	defer adminStore.Close()
	withoutKey := signedAPIRequest(t, adminCodec, adminKey, http.MethodPost, "/api/v1/data-retention/previews", body,
		true, "retention-api-no-key-0000001")
	withoutKeyResponse := httptest.NewRecorder()
	admin.Handler().ServeHTTP(withoutKeyResponse, withoutKey)
	if withoutKeyResponse.Code != http.StatusBadRequest {
		t.Fatalf("preview without idempotency key status = %d", withoutKeyResponse.Code)
	}
	withoutProof := signedAPIRequest(t, adminCodec, adminKey, http.MethodPost, "/api/v1/data-retention/previews", body,
		true, "retention-api-no-proof-000001", "retention-api-no-proof-key-0001")
	withoutProof.Header.Del("X-HomeOS-Device-Signature")
	withoutProofResponse := httptest.NewRecorder()
	admin.Handler().ServeHTTP(withoutProofResponse, withoutProof)
	if withoutProofResponse.Code != http.StatusUnauthorized {
		t.Fatalf("preview without device proof status = %d", withoutProofResponse.Code)
	}
	withoutCSRF := signedAPIRequest(t, adminCodec, adminKey, http.MethodPost, "/api/v1/data-retention/previews", body,
		false, "retention-api-no-csrf-000001", "retention-api-no-csrf-key-0001")
	withoutCSRFResponse := httptest.NewRecorder()
	admin.Handler().ServeHTTP(withoutCSRFResponse, withoutCSRF)
	if withoutCSRFResponse.Code != http.StatusForbidden {
		t.Fatalf("preview without CSRF status = %d", withoutCSRFResponse.Code)
	}
	unauthenticated := httptest.NewRecorder()
	admin.Handler().ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodPost, "/api/v1/data-retention/previews", strings.NewReader(string(body))))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated preview status = %d", unauthenticated.Code)
	}
}

func countAPIRetentionNotifications(t *testing.T, repository *store.Store) int {
	t.Helper()
	items, err := repository.ListNotifications(context.Background(), "user-1", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(items)
}
