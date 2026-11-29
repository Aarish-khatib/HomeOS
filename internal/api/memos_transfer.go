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
	"regexp"
	"strconv"
	"strings"
	"time"

	"homeos/internal/authz"
	"homeos/internal/manifest"
	"homeos/internal/memostransfer"
)

const (
	memosAppID         = "memos"
	memosVersion       = "26.11.1"
	memosPort          = 5230
	memosImage         = "ghcr.io/usememos/memos@sha256:5dcd6e6b973a55b964f2fe2ccdaa33319463ab448a23404ebb5d2acbd19299ba"
	memosJSONLimit     = 8 << 10
	memosFormOverhead  = 64 << 10
	memosFieldLimit    = 512
	memosUsernameLimit = 36
	memosExportTimeout = 5 * time.Minute
	memosImportTimeout = 10 * time.Minute
	memosCommitTimeout = 2 * time.Minute
)

var memosUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,34}[A-Za-z0-9])?$`)

type memosCredentials struct {
	Username string `json:"username"`
	PAT      string `json:"pat"`
}

type memosImportMultipart struct {
	Username string
	PAT      string
	Archive  []byte
}

type memosPreviewRequest struct {
	PreviewDigest string `json:"previewDigest"`
	Username      string `json:"username"`
	PAT           string `json:"pat"`
	Confirm       bool   `json:"confirm"`
}

type memosPreviewResponse struct {
	PreviewID string                `json:"previewId"`
	ExpiresAt time.Time             `json:"expiresAt"`
	Preview   memostransfer.Preview `json:"preview"`
	Conflict  string                `json:"conflictPolicy"`
}

type memosCommitResponse struct {
	Outcome string                     `json:"outcome"`
	Result  memostransfer.ImportResult `json:"result"`
}

func (s *Server) exportMemosPortable(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, memosJSONLimit)
	session, device, ok := s.authorizeStreamingRequest(w, r, memosAppID, authz.Admin)
	if !ok {
		return
	}
	body, ok := readMemosSignedBody(w, r, memosJSONLimit)
	if !ok {
		return
	}
	var input memosCredentials
	if !decodeMemosJSON(body, &input) || !validMemosCredentials(input) {
		writeError(w, http.StatusBadRequest, "invalid_memos_transfer_request", "A valid Memos username and access token are required")
		return
	}
	client, _, err := s.memosTransferClient(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "memos_transfer_unavailable", "The installed Memos service is unavailable")
		return
	}
	select {
	case s.memosImportSlots <- struct{}{}:
		defer func() { <-s.memosImportSlots }()
	default:
		writeError(w, http.StatusTooManyRequests, "memos_transfer_busy", "Another bounded Memos transfer is already being processed")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "memos.portable_export.request", memosAppID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Memos export could not be audited")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), memosExportTimeout)
	defer cancel()
	response, err := client.OpenExport(ctx, input.Username, input.PAT)
	if err != nil {
		writeError(w, http.StatusBadGateway, "memos_export_failed", "Memos could not provide the export")
		return
	}
	defer response.Body.Close()
	archive, err := io.ReadAll(io.LimitReader(response.Body, int64(memostransfer.MaxArchiveBytes)+1))
	if err != nil {
		writeError(w, http.StatusBadGateway, "memos_export_failed", "Memos could not provide a complete export")
		return
	}
	if len(archive) == 0 || len(archive) > memostransfer.MaxArchiveBytes || memostransfer.ValidateArchive(archive) != nil {
		writeError(w, http.StatusUnprocessableEntity, "memos_export_invalid", "The Memos export is invalid or exceeds supported limits")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="memos-export.zip"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	if _, err := w.Write(archive); err != nil {
		return
	}
}

func (s *Server) previewMemosPortableImport(w http.ResponseWriter, r *http.Request) {
	maxWire := int64(memostransfer.MaxArchiveBytes + memosFormOverhead)
	r.Body = http.MaxBytesReader(w, r.Body, maxWire)
	session, device, ok := s.authorizeStreamingRequest(w, r, memosAppID, authz.Operate)
	if !ok {
		return
	}
	select {
	case s.memosImportSlots <- struct{}{}:
		defer func() { <-s.memosImportSlots }()
	default:
		writeError(w, http.StatusTooManyRequests, "memos_import_busy", "Another Memos import is already being processed")
		return
	}
	input, ok := readMemosMultipart(w, r)
	if !ok {
		return
	}
	if !validMemosCredentials(memosCredentials{Username: input.Username, PAT: input.PAT}) {
		writeError(w, http.StatusBadRequest, "invalid_memos_transfer_request", "A valid Memos username and access token are required")
		return
	}
	client, appDigest, err := s.memosTransferClient(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "memos_transfer_unavailable", "The installed Memos service is unavailable")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "memos.portable_import.preview", memosAppID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Memos import preview could not be audited")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), memosImportTimeout)
	defer cancel()
	uploadID, archiveSize, preview, err := client.UploadAndPreview(ctx, input.Username, input.PAT, input.Archive)
	if err != nil {
		if errors.Is(err, memostransfer.ErrInvalidArchive) {
			writeError(w, http.StatusUnprocessableEntity, "memos_archive_invalid", "The Memos archive is invalid or exceeds supported limits")
		} else {
			writeError(w, http.StatusBadGateway, "memos_preview_failed", "Memos could not validate the import")
		}
		return
	}
	previewID, err := s.memosPreviews.Issue(memostransfer.PreviewClaims{OwnerSubject: session.Subject, DeviceID: device.ID,
		ManifestDigest: appDigest, Username: input.Username, UploadID: uploadID, PreviewDigest: preview.Digest, ArchiveSize: archiveSize})
	if err != nil {
		if errors.Is(err, memostransfer.ErrPreviewCapacity) {
			writeError(w, http.StatusServiceUnavailable, "memos_preview_capacity", "Too many Memos previews are active; retry after one expires")
		} else {
			writeError(w, http.StatusServiceUnavailable, "memos_preview_unavailable", "Memos preview could not be retained")
		}
		return
	}
	writeJSON(w, http.StatusOK, memosPreviewResponse{PreviewID: previewID, ExpiresAt: time.Now().UTC().Add(memostransfer.PreviewLifetime),
		Preview: preview, Conflict: "SKIP"})
}

func (s *Server) commitMemosPortableImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, memosJSONLimit)
	session, device, ok := s.authorizeStreamingRequest(w, r, memosAppID, authz.Admin)
	if !ok {
		return
	}
	body, ok := readMemosSignedBody(w, r, memosJSONLimit)
	if !ok {
		return
	}
	var input memosPreviewRequest
	previewID := r.PathValue("previewID")
	if !decodeMemosJSON(body, &input) || !validMemosCredentials(memosCredentials{Username: input.Username, PAT: input.PAT}) ||
		!input.Confirm || len(previewID) != 43 || len(input.PreviewDigest) != 64 {
		writeError(w, http.StatusBadRequest, "invalid_memos_commit", "Explicit confirmation and the matching preview are required")
		return
	}
	claims, err := s.memosPreviews.Lookup(previewID, session.Subject, device.ID, "", input.Username)
	if err != nil || claims.PreviewDigest != input.PreviewDigest {
		writeError(w, http.StatusNotFound, "memos_preview_unavailable", "Memos import preview was not found or has expired")
		return
	}
	client, appDigest, err := s.memosTransferClient(r.Context())
	if err != nil || appDigest != claims.ManifestDigest {
		writeError(w, http.StatusConflict, "memos_build_changed", "The installed Memos build changed; create a new preview")
		return
	}
	if err := s.recordAPIAction(r.Context(), r, session, device, "memos.portable_import.commit", memosAppID, "success"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Memos import could not be audited")
		return
	}
	claims, err = s.memosPreviews.BeginCommit(previewID, session.Subject, device.ID, appDigest, input.Username)
	if err != nil || claims.PreviewDigest != input.PreviewDigest {
		writeError(w, http.StatusNotFound, "memos_preview_unavailable", "Memos import preview was not found or has expired")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), memosCommitTimeout)
	defer cancel()
	result, err := client.Commit(ctx, input.Username, input.PAT, claims.UploadID, claims.ArchiveSize)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "memos_import_outcome_unknown", "Memos may have received the import; inspect Memos before retrying")
		return
	}
	outcome := "complete"
	if result.Failed > 0 {
		outcome = "partial"
	}
	writeJSON(w, http.StatusOK, memosCommitResponse{Outcome: outcome, Result: result})
}

func (s *Server) memosTransferClient(ctx context.Context) (*memostransfer.Client, string, error) {
	app, appManifest, port, status := s.loadProxyableApp(ctx, memosAppID)
	if status != "" || app.ID != memosAppID || app.State != "running" || appManifest.Version != memosVersion || !s.ensureWebAppRuntime(ctx, app, appManifest) {
		return nil, "", memostransfer.ErrUpstream
	}
	webService, ok := appManifest.WebService()
	if !ok || webService.Name != memosAppID || webService.Image != memosImage || port != memosPort {
		return nil, "", memostransfer.ErrUpstream
	}
	endpoint, ok := s.resolveAppWebEndpoint(ctx, appManifest, port)
	if !ok {
		return nil, "", memostransfer.ErrUpstream
	}
	client, err := memostransfer.NewClient(endpoint.Address, endpoint.Port, s.memosHTTPDoer)
	if err != nil {
		return nil, "", err
	}
	return client, app.Digest, nil
}

func readMemosSignedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	if r.ContentLength <= 0 || r.ContentLength > limit {
		writeError(w, http.StatusRequestEntityTooLarge, "memos_request_too_large", "Memos transfer request size is invalid")
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(body)) != r.ContentLength || int64(len(body)) > limit || !matchesMemosBodyDigest(body, r.Header.Get("X-HomeOS-Content-SHA256")) {
		writeError(w, http.StatusBadRequest, "memos_body_digest_invalid", "The signed request body could not be verified")
		return nil, false
	}
	return body, true
}

type memoCountReader struct {
	reader io.Reader
	count  int64
	tail   []byte
}

func (r *memoCountReader) Read(buffer []byte) (int, error) {
	n, err := r.reader.Read(buffer)
	r.count += int64(n)
	if n > 0 {
		r.tail = append(r.tail, buffer[:n]...)
		if len(r.tail) > 128 {
			r.tail = append(r.tail[:0], r.tail[len(r.tail)-128:]...)
		}
	}
	return n, err
}

func readMemosMultipart(w http.ResponseWriter, r *http.Request) (memosImportMultipart, bool) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" || params["boundary"] == "" || r.ContentLength <= 0 || r.ContentLength > int64(memostransfer.MaxArchiveBytes+memosFormOverhead) {
		writeError(w, http.StatusBadRequest, "invalid_memos_multipart", "A bounded multipart Memos archive is required")
		return memosImportMultipart{}, false
	}
	hasher := sha256.New()
	counted := &memoCountReader{reader: r.Body}
	tee := io.TeeReader(counted, hasher)
	reader := multipart.NewReader(tee, params["boundary"])
	var input memosImportMultipart
	for index, expected := range []string{"username", "pat", "archive"} {
		part, err := reader.NextPart()
		if err != nil || part.FormName() != expected {
			writeError(w, http.StatusBadRequest, "invalid_memos_multipart", "Memos fields must be supplied once in the documented order")
			return memosImportMultipart{}, false
		}
		if index < 2 {
			if part.FileName() != "" {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "invalid_memos_multipart", "Memos credential fields must be plain form fields")
				return memosImportMultipart{}, false
			}
			value, readErr := io.ReadAll(io.LimitReader(part, memosFieldLimit+1))
			_ = part.Close()
			if readErr != nil || len(value) > memosFieldLimit {
				writeError(w, http.StatusBadRequest, "invalid_memos_multipart", "Memos credentials exceed the supported size")
				return memosImportMultipart{}, false
			}
			if index == 0 {
				input.Username = string(value)
			} else {
				input.PAT = string(value)
			}
			continue
		}
		if part.FileName() == "" || len(part.FileName()) > 255 {
			_ = part.Close()
			writeError(w, http.StatusBadRequest, "invalid_memos_multipart", "A ZIP archive file is required")
			return memosImportMultipart{}, false
		}
		archiveType, _, typeErr := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if typeErr != nil || archiveType != "application/zip" && archiveType != "application/octet-stream" {
			_ = part.Close()
			writeError(w, http.StatusUnsupportedMediaType, "invalid_memos_multipart", "The archive must use the ZIP media type")
			return memosImportMultipart{}, false
		}
		input.Archive, err = io.ReadAll(io.LimitReader(part, int64(memostransfer.MaxArchiveBytes)+1))
		_ = part.Close()
		if err != nil || len(input.Archive) == 0 || len(input.Archive) > memostransfer.MaxArchiveBytes {
			writeError(w, http.StatusRequestEntityTooLarge, "memos_archive_too_large", "The Memos archive exceeds the supported size")
			return memosImportMultipart{}, false
		}
	}
	if extra, err := reader.NextPart(); !errors.Is(err, io.EOF) || extra != nil {
		if extra != nil {
			_ = extra.Close()
		}
		writeError(w, http.StatusBadRequest, "invalid_memos_multipart", "Unexpected multipart fields were supplied")
		return memosImportMultipart{}, false
	}
	if _, err := io.Copy(io.Discard, tee); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_memos_multipart", "The Memos upload could not be read")
		return memosImportMultipart{}, false
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	claimed := r.Header.Get("X-HomeOS-Content-SHA256")
	if counted.count != r.ContentLength || !hasExactMultipartTerminator(counted.tail, params["boundary"]) ||
		len(claimed) != len(actual) || subtle.ConstantTimeCompare([]byte(strings.ToLower(claimed)), []byte(actual)) != 1 {
		writeError(w, http.StatusBadRequest, "memos_body_digest_invalid", "The signed request body could not be verified")
		return memosImportMultipart{}, false
	}
	return input, true
}

func hasExactMultipartTerminator(tail []byte, boundary string) bool {
	closing := []byte("\r\n--" + boundary + "--")
	closingCRLF := append(append([]byte(nil), closing...), '\r', '\n')
	return bytes.HasSuffix(tail, closing) || bytes.HasSuffix(tail, closingCRLF)
}

func decodeMemosJSON(body []byte, target any) bool {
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

func matchesMemosBodyDigest(body []byte, claimed string) bool {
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

func validMemosCredentials(input memosCredentials) bool {
	if len(input.Username) > memosUsernameLimit || !memosUsernamePattern.MatchString(input.Username) {
		return false
	}
	if len(input.PAT) < 16 || len(input.PAT) > memostransfer.MaxPATBytes || !strings.HasPrefix(input.PAT, "memos_pat_") || strings.TrimSpace(input.PAT) != input.PAT {
		return false
	}
	for _, char := range input.PAT {
		if char < 0x21 || char > 0x7e {
			return false
		}
	}
	return true
}
