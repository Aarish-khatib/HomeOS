package memostransfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	ExportMediaType         = "application/vnd.usememos.export+zip"
	MaxPATBytes             = 512
	maxUsernameBytes        = 36
	importChunkBytes        = 256 << 10
	maxResponseBytes        = 1 << 20
	maxAdvertisedChunkBytes = 16 << 20
	maxUploadIDBytes        = 256
	maxIssueCount           = 1000
	maxIssueTextBytes       = 1024
)

var (
	ErrUpstream = errors.New("Memos transfer upstream failed")
	ErrUnknown  = errors.New("Memos import outcome is unknown")
)

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type Client struct {
	baseURL string
	doer    HTTPDoer
}

func NewClient(address string, port int, doer HTTPDoer) (*Client, error) {
	ip := net.ParseIP(address)
	if ip == nil || port < 1 || port > 65535 {
		return nil, ErrUpstream
	}
	if doer == nil {
		transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second, TLSHandshakeTimeout: 5 * time.Second, MaxIdleConnsPerHost: 2}
		client := &http.Client{Transport: transport, Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		doer = client
	}
	if client, ok := doer.(*http.Client); ok {
		copy := *client
		copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		doer = &copy
	}
	return &Client{baseURL: "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(port)), doer: doer}, nil
}

type ImportIssueCount struct {
	Count int `json:"count"`
}

type Preview struct {
	MemoCount       int    `json:"memoCount"`
	AttachmentCount int    `json:"attachmentCount"`
	New             int    `json:"new"`
	Existing        int    `json:"existing"`
	Renamed         int    `json:"renamed"`
	WarningCount    int    `json:"warningCount"`
	Digest          string `json:"digest"`
}

type ImportResult struct {
	Created      int `json:"created"`
	Updated      int `json:"updated"`
	Skipped      int `json:"skipped"`
	Failed       int `json:"failed"`
	WarningCount int `json:"warningCount"`
	FailureCount int `json:"failureCount"`
}

type importResponse struct {
	UploadID      string          `json:"uploadId"`
	CommittedSize protoInt64      `json:"committedSize"`
	MaxChunkSize  int             `json:"maxChunkSize"`
	Plan          json.RawMessage `json:"plan"`
	Report        json.RawMessage `json:"report"`
}

type protoInt64 int64

func (value *protoInt64) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if len(raw) == 0 || raw == "null" {
		return errors.New("missing int64 value")
	}
	if raw[0] == '"' {
		var quoted string
		if err := json.Unmarshal(data, &quoted); err != nil {
			return err
		}
		raw = quoted
	}
	parsed, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return err
	}
	*value = protoInt64(parsed)
	return nil
}

type importPlan struct {
	MemoCount       int           `json:"memoCount"`
	AttachmentCount int           `json:"attachmentCount"`
	New             int           `json:"new"`
	Existing        int           `json:"existing"`
	Renamed         int           `json:"renamed"`
	Warnings        []importIssue `json:"warnings"`
}

type importReport struct {
	Created  int           `json:"created"`
	Updated  int           `json:"updated"`
	Skipped  int           `json:"skipped"`
	Failed   int           `json:"failed"`
	Warnings []importIssue `json:"warnings"`
	Failures []importIssue `json:"failures"`
}

type importIssue struct {
	MemoUID string `json:"memoUid"`
	Message string `json:"message"`
}

func (c *Client) OpenExport(ctx context.Context, username, pat string) (*http.Response, error) {
	if c == nil || !validUsername(username) || !validPAT(pat) {
		return nil, ErrUpstream
	}
	path := "/file/users/" + username + "/export"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, ErrUpstream
	}
	request.Header.Set("Authorization", "Bearer "+pat)
	request.Header.Set("Accept", ExportMediaType)
	response, err := c.doer.Do(request)
	if err != nil {
		return nil, ErrUpstream
	}
	if response.StatusCode != http.StatusOK {
		closeResponse(response)
		return nil, ErrUpstream
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != ExportMediaType || response.ContentLength > MaxArchiveBytes || response.Body == nil {
		closeResponse(response)
		return nil, ErrUpstream
	}
	return response, nil
}

func (c *Client) UploadAndPreview(ctx context.Context, username, pat string, archive []byte) (string, int64, Preview, error) {
	if c == nil || !validUsername(username) || !validPAT(pat) || len(archive) == 0 || len(archive) > MaxArchiveBytes {
		return "", 0, Preview{}, ErrUpstream
	}
	if err := ValidateArchive(archive); err != nil {
		return "", 0, Preview{}, ErrInvalidArchive
	}
	start, err := c.postImport(ctx, username, pat, map[string]any{"name": "users/" + username,
		"spec": map[string]int64{"totalSize": int64(len(archive))}, "writeOffset": 0})
	if err != nil || start.UploadID == "" || len(start.UploadID) > maxUploadIDBytes || start.CommittedSize != 0 || start.MaxChunkSize < 1 || start.MaxChunkSize > maxAdvertisedChunkBytes {
		return "", 0, Preview{}, ErrUpstream
	}
	uploadID := start.UploadID
	chunkSize := importChunkBytes
	if start.MaxChunkSize < chunkSize {
		chunkSize = start.MaxChunkSize
	}
	var committed int64
	for offset := 0; offset < len(archive); {
		end := offset + chunkSize
		if end > len(archive) {
			end = len(archive)
		}
		finish := end == len(archive)
		body := map[string]any{"name": "users/" + username, "writeOffset": offset,
			"data": archive[offset:end], "finishWrite": finish, "uploadId": uploadID}
		if finish {
			body["validateOnly"] = true
		}
		response, err := c.postImport(ctx, username, pat, body)
		if err != nil {
			return "", 0, Preview{}, err
		}
		if response.UploadID != uploadID || response.MaxChunkSize != start.MaxChunkSize {
			return "", 0, Preview{}, ErrUpstream
		}
		committed = int64(end)
		if int64(response.CommittedSize) != committed {
			return "", 0, Preview{}, ErrUpstream
		}
		offset = end
		if finish {
			preview, err := decodePreview(response.Plan)
			if err != nil || len(response.Report) != 0 {
				return "", 0, Preview{}, ErrUpstream
			}
			return uploadID, committed, preview, nil
		}
	}
	return "", 0, Preview{}, ErrUpstream
}

func (c *Client) Commit(ctx context.Context, username, pat, uploadID string, committedSize int64) (ImportResult, error) {
	if c == nil || !validUsername(username) || !validPAT(pat) || uploadID == "" || len(uploadID) > maxUploadIDBytes || committedSize <= 0 {
		return ImportResult{}, ErrUnknown
	}
	body := map[string]any{"name": "users/" + username, "uploadId": uploadID,
		"writeOffset": committedSize, "finishWrite": true, "conflictPolicy": "SKIP"}
	response, err := c.postImport(ctx, username, pat, body)
	if err != nil {
		return ImportResult{}, ErrUnknown
	}
	if response.UploadID != uploadID || int64(response.CommittedSize) != committedSize || len(response.Plan) != 0 {
		return ImportResult{}, ErrUnknown
	}
	result, err := decodeImportResult(response.Report)
	if err != nil {
		return ImportResult{}, ErrUnknown
	}
	return result, nil
}

func (c *Client) postImport(ctx context.Context, username, pat string, body any) (importResponse, error) {
	encoded, err := json.Marshal(body)
	if err != nil || len(encoded) > 512<<10 {
		return importResponse{}, ErrUpstream
	}
	path := "/api/users/" + username + ":importMemos"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(encoded))
	if err != nil {
		return importResponse{}, ErrUpstream
	}
	request.Header.Set("Authorization", "Bearer "+pat)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := c.doer.Do(request)
	if err != nil {
		return importResponse{}, ErrUpstream
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return importResponse{}, ErrUpstream
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return importResponse{}, ErrUpstream
	}
	var decoded importResponse
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&decoded); err != nil {
		return importResponse{}, ErrUpstream
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return importResponse{}, ErrUpstream
	}
	if len(decoded.UploadID) > maxUploadIDBytes || decoded.CommittedSize < 0 || decoded.MaxChunkSize < 0 {
		return importResponse{}, ErrUpstream
	}
	return decoded, nil
}

func decodePreview(raw json.RawMessage) (Preview, error) {
	if len(raw) == 0 || len(raw) > maxResponseBytes {
		return Preview{}, ErrUpstream
	}
	var plan importPlan
	if err := json.Unmarshal(raw, &plan); err != nil || !validCounts(plan.MemoCount, plan.AttachmentCount, plan.New, plan.Existing, plan.Renamed) || len(plan.Warnings) > maxIssueCount || !validIssues(plan.Warnings) {
		return Preview{}, ErrUpstream
	}
	digest := sha256.Sum256(raw)
	return Preview{MemoCount: plan.MemoCount, AttachmentCount: plan.AttachmentCount, New: plan.New,
		Existing: plan.Existing, Renamed: plan.Renamed, WarningCount: len(plan.Warnings), Digest: hex.EncodeToString(digest[:])}, nil
}

func decodeImportResult(raw json.RawMessage) (ImportResult, error) {
	if len(raw) == 0 || len(raw) > maxResponseBytes {
		return ImportResult{}, ErrUnknown
	}
	var report importReport
	if err := json.Unmarshal(raw, &report); err != nil || !validCounts(report.Created, report.Updated, report.Skipped, report.Failed) ||
		report.Updated != 0 || len(report.Warnings) > maxIssueCount || len(report.Failures) > maxIssueCount || !validIssues(report.Warnings) || !validIssues(report.Failures) {
		return ImportResult{}, ErrUnknown
	}
	return ImportResult{Created: report.Created, Updated: report.Updated, Skipped: report.Skipped, Failed: report.Failed,
		WarningCount: len(report.Warnings), FailureCount: len(report.Failures)}, nil
}

func validCounts(counts ...int) bool {
	for _, count := range counts {
		if count < 0 || count > 10_000_000 {
			return false
		}
	}
	return true
}

func validIssues(issues []importIssue) bool {
	for _, issue := range issues {
		if len(issue.MemoUID) > maxIssueTextBytes || len(issue.Message) > maxIssueTextBytes {
			return false
		}
	}
	return true
}

func validUsername(username string) bool {
	if len(username) == 0 || len(username) > maxUsernameBytes ||
		!(username[0] >= 'a' && username[0] <= 'z' || username[0] >= 'A' && username[0] <= 'Z' || username[0] >= '0' && username[0] <= '9') {
		return false
	}
	last := username[len(username)-1]
	if !(last >= 'a' && last <= 'z' || last >= 'A' && last <= 'Z' || last >= '0' && last <= '9') {
		return false
	}
	for _, char := range username {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-') {
			return false
		}
	}
	return true
}

func validPAT(pat string) bool {
	if len(pat) < 16 || len(pat) > MaxPATBytes || !strings.HasPrefix(pat, "memos_pat_") || strings.TrimSpace(pat) != pat {
		return false
	}
	for _, char := range pat {
		if char < 0x21 || char > 0x7e {
			return false
		}
	}
	return true
}

func closeResponse(response *http.Response) {
	if response != nil && response.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
	}
}

func (p Preview) Validate() error {
	if !validCounts(p.MemoCount, p.AttachmentCount, p.New, p.Existing, p.Renamed, p.WarningCount) || len(p.Digest) != 64 {
		return fmt.Errorf("%w: invalid preview", ErrUpstream)
	}
	return nil
}

func (r ImportResult) Validate() error {
	if !validCounts(r.Created, r.Updated, r.Skipped, r.Failed, r.WarningCount, r.FailureCount) {
		return fmt.Errorf("%w: invalid import result", ErrUnknown)
	}
	return nil
}
