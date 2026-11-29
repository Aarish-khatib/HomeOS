package workeragent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"homeos/internal/manifest"
	"homeos/internal/workerjob"
)

type claimedWordCountJob struct {
	JobID          string    `json:"jobId"`
	Type           string    `json:"type"`
	Text           string    `json:"text"`
	Attempt        int       `json:"attempt"`
	LeaseToken     string    `json:"leaseToken"`
	LeaseExpiresAt time.Time `json:"leaseExpiresAt"`
}

func pollOnce(ctx context.Context, workerConfig config, privateKey ed25519.PrivateKey, client *http.Client, now time.Time) (bool, error) {
	if client == nil {
		client = newHTTPClient()
	}
	now = now.UTC().Truncate(time.Second)
	claimPath := "/api/v1/worker/" + workerConfig.WorkerID + "/jobs/claim"
	claimResponse, err := sendSignedRequest(ctx, workerConfig.Coordinator, http.MethodPost, claimPath, nil, privateKey, client, now)
	if err != nil {
		return false, errors.New("send worker claim")
	}
	defer claimResponse.Body.Close()
	responseBody, err := readBoundedLimit(claimResponse.Body, maxJobResponseSize)
	if err != nil {
		return false, err
	}
	if claimResponse.StatusCode == http.StatusNoContent {
		if len(responseBody) != 0 {
			return false, errors.New("empty worker claim returned a body")
		}
		return false, nil
	}
	if claimResponse.StatusCode != http.StatusOK || len(responseBody) == 0 {
		return false, errors.New("worker claim was rejected")
	}
	job, err := decodeClaimedJob(responseBody, now)
	if err != nil {
		return false, err
	}
	result, err := workerjob.Compute(job.Type, job.Text)
	if err != nil {
		return false, errors.New("worker job input was rejected")
	}
	completionBody, err := json.Marshal(struct {
		LeaseToken string           `json:"leaseToken"`
		Result     workerjob.Result `json:"result"`
	}{LeaseToken: job.LeaseToken, Result: result})
	if err != nil {
		return false, errors.New("encode worker result")
	}
	completePath := "/api/v1/worker/" + workerConfig.WorkerID + "/jobs/" + job.JobID + "/complete"
	completeResponse, err := sendSignedRequest(ctx, workerConfig.Coordinator, http.MethodPost, completePath, completionBody, privateKey, client, now)
	if err != nil {
		return false, errors.New("send worker result")
	}
	defer completeResponse.Body.Close()
	responseBody, err = readBounded(completeResponse.Body)
	if err != nil {
		return false, err
	}
	if completeResponse.StatusCode != http.StatusNoContent || len(responseBody) != 0 {
		return false, errors.New("worker result was rejected")
	}
	return true, nil
}

func sendSignedRequest(ctx context.Context, coordinator, method, target string, body []byte, privateKey ed25519.PrivateKey,
	client *http.Client, issuedAt time.Time) (*http.Response, error) {
	request, err := signedRequest(ctx, method, target, body, privateKey, issuedAt)
	if err != nil {
		return nil, err
	}
	request.URL, err = url.Parse(coordinator + target)
	if err != nil {
		return nil, errors.New("coordinator URL is invalid")
	}
	request.Host = request.URL.Host
	return client.Do(request)
}

func decodeClaimedJob(body []byte, now time.Time) (claimedWordCountJob, error) {
	var job claimedWordCountJob
	if len(body) == 0 || len(body) > maxJobResponseSize || !utf8.Valid(body) || manifest.ValidateJSON(body) != nil {
		return claimedWordCountJob{}, errors.New("worker claim payload is invalid")
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&job); err != nil {
		return claimedWordCountJob{}, errors.New("worker claim payload is invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return claimedWordCountJob{}, errors.New("worker claim payload has trailing data")
	}
	token, err := base64.RawURLEncoding.Strict().DecodeString(job.LeaseToken)
	if err != nil || len(token) != 32 || base64.RawURLEncoding.EncodeToString(token) != job.LeaseToken ||
		!validWorkerJobID(job.JobID) || workerjob.ValidateInput(job.Type, job.Text) != nil ||
		job.Attempt < 1 || job.Attempt > workerjob.MaxAttempts ||
		!job.LeaseExpiresAt.After(now) || job.LeaseExpiresAt.After(now.Add(3*time.Minute)) {
		return claimedWordCountJob{}, errors.New("worker claim fields are invalid")
	}
	return job, nil
}

func validWorkerJobID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for index := range value {
		char := value[index]
		if !isASCIIAlphaNumeric(char) && char != '-' && char != '_' {
			return false
		}
	}
	return true
}

func readBoundedLimit(reader io.Reader, limit int) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if err != nil {
		return nil, errors.New("read coordinator response")
	}
	if len(body) > limit {
		return nil, errors.New("coordinator response exceeded its size limit")
	}
	return body, nil
}
