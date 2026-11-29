package mealie

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	MaxPATBytes            = 512
	maxSlugBytes           = 250
	maxCreateResponseBytes = maxSlugBytes + 64
	createPath             = "/api/recipes/create/html-or-json"
)

var ErrUpstream = errors.New("Mealie upstream request failed")
var ErrOutcomeUnknown = errors.New("Mealie create outcome is unknown")

var accountIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

type Client struct {
	baseURL string
	doer    HTTPDoer
}

func NewClient(host string, port int, doer HTTPDoer) (*Client, error) {
	if net.ParseIP(host) == nil || port != 9000 || doer == nil {
		return nil, ErrUpstream
	}
	return &Client{baseURL: "http://" + net.JoinHostPort(host, "9000"), doer: doer}, nil
}

// FetchRecipe reads one full structured recipe from the authenticated Mealie group.
func (c *Client) FetchRecipe(ctx context.Context, pat, slug string) ([]byte, error) {
	if !validPAT(pat) || !validSlug(slug) {
		return nil, ErrUpstream
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/recipes/"+url.PathEscape(slug), nil)
	if err != nil {
		return nil, ErrUpstream
	}
	request.Header.Set("Authorization", "Bearer "+pat)
	request.Header.Set("Accept", "application/json")
	response, err := c.doer.Do(request)
	if err != nil {
		closeResponseBody(response)
		return nil, ErrUpstream
	}
	if response == nil {
		return nil, ErrUpstream
	}
	defer closeResponse(response)
	if response.StatusCode != http.StatusOK || response.Body == nil || response.ContentLength > MaxMemberBytes {
		return nil, ErrUpstream
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil, ErrUpstream
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxMemberBytes+1))
	if err != nil || len(body) == 0 || len(body) > MaxMemberBytes || duplicateJSONKey(body) != nil {
		return nil, ErrUpstream
	}
	return body, nil
}

// RecipeExists returns false only when the fixed recipe endpoint returns 404.
func (c *Client) RecipeExists(ctx context.Context, pat, slug string) (bool, error) {
	if !validPAT(pat) || !validSlug(slug) {
		return false, ErrUpstream
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/recipes/"+url.PathEscape(slug), nil)
	if err != nil {
		return false, ErrUpstream
	}
	request.Header.Set("Authorization", "Bearer "+pat)
	request.Header.Set("Accept", "application/json")
	response, err := c.doer.Do(request)
	if err != nil || response == nil {
		closeResponseBody(response)
		return false, ErrUpstream
	}
	defer closeResponse(response)
	switch response.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusOK:
		if response.Body == nil || response.ContentLength > MaxMemberBytes {
			return false, ErrUpstream
		}
		mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			return false, ErrUpstream
		}
		copied, err := io.Copy(io.Discard, io.LimitReader(response.Body, MaxMemberBytes+1))
		if err != nil || copied > MaxMemberBytes {
			return false, ErrUpstream
		}
		return true, nil
	default:
		return false, ErrUpstream
	}
}

// CheckCredentials performs a bounded authenticated list request without returning recipe data.
func (c *Client) CheckCredentials(ctx context.Context, pat string) error {
	if !validPAT(pat) {
		return ErrUpstream
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/recipes?perPage=1&page=1", nil)
	if err != nil {
		return ErrUpstream
	}
	request.Header.Set("Authorization", "Bearer "+pat)
	request.Header.Set("Accept", "application/json")
	response, err := c.doer.Do(request)
	if err != nil || response == nil {
		closeResponseBody(response)
		return ErrUpstream
	}
	defer closeResponse(response)
	if response.StatusCode != http.StatusOK || response.Body == nil || response.ContentLength > 64<<10 {
		return ErrUpstream
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return ErrUpstream
	}
	var result map[string]json.RawMessage
	decoder := json.NewDecoder(io.LimitReader(response.Body, (64<<10)+1))
	if err := decoder.Decode(&result); err != nil || result == nil {
		return ErrUpstream
	}
	return nil
}

// AccountID validates the PAT and returns only its authenticated account identifier.
func (c *Client) AccountID(ctx context.Context, pat string) (string, error) {
	if !validPAT(pat) {
		return "", ErrUpstream
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/users/self", nil)
	if err != nil {
		return "", ErrUpstream
	}
	request.Header.Set("Authorization", "Bearer "+pat)
	request.Header.Set("Accept", "application/json")
	response, err := c.doer.Do(request)
	if err != nil || response == nil {
		closeResponseBody(response)
		return "", ErrUpstream
	}
	defer closeResponse(response)
	if response.StatusCode != http.StatusOK || response.Body == nil || response.ContentLength > 64<<10 {
		return "", ErrUpstream
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return "", ErrUpstream
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	if err != nil || len(body) == 0 || len(body) > 64<<10 || duplicateJSONKey(body) != nil {
		return "", ErrUpstream
	}
	var user map[string]json.RawMessage
	if err := json.Unmarshal(body, &user); err != nil || user == nil {
		return "", ErrUpstream
	}
	var id string
	if err := json.Unmarshal(user["id"], &id); err != nil || !accountIDPattern.MatchString(id) {
		return "", ErrUpstream
	}
	return strings.ToLower(id), nil
}

// CreateRecipe performs one non-idempotent structured import. A transport error is an unknown result.
func (c *Client) CreateRecipe(ctx context.Context, pat string, recipe []byte) (string, error) {
	if !validPAT(pat) || len(recipe) == 0 || len(recipe) > MaxMemberBytes || duplicateJSONKey(recipe) != nil {
		return "", ErrUpstream
	}
	var value map[string]any
	if err := json.Unmarshal(recipe, &value); err != nil || value == nil || value["groupId"] != neutralGroupID || !validMealieIngredientReferences(value) {
		return "", ErrUpstream
	}
	body, err := json.Marshal(struct {
		Data              string `json:"data"`
		IncludeTags       bool   `json:"includeTags"`
		IncludeCategories bool   `json:"includeCategories"`
	}{Data: string(recipe), IncludeTags: true, IncludeCategories: true})
	if err != nil || len(body) > MaxMemberBytes+(64<<10) {
		return "", ErrUpstream
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+createPath, bytes.NewReader(body))
	if err != nil {
		return "", ErrUpstream
	}
	request.Header.Set("Authorization", "Bearer "+pat)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response, err := c.doer.Do(request)
	if err != nil || response == nil {
		closeResponseBody(response)
		return "", ErrOutcomeUnknown
	}
	defer closeResponse(response)
	// Redirects, unexpected success codes and server errors can follow an
	// accepted mutation. Only a 4xx response is treated as a known rejection.
	if response.StatusCode >= http.StatusMultipleChoices {
		return "", ErrOutcomeUnknown
	}
	if response.StatusCode >= http.StatusOK && response.StatusCode != http.StatusCreated {
		return "", ErrOutcomeUnknown
	}
	if response.StatusCode != http.StatusCreated {
		return "", ErrUpstream
	}
	if response.Body == nil || response.ContentLength > maxCreateResponseBytes {
		return "", ErrOutcomeUnknown
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return "", ErrOutcomeUnknown
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxCreateResponseBytes+1))
	if err != nil || len(responseBody) == 0 || len(responseBody) > maxCreateResponseBytes || duplicateJSONKey(responseBody) != nil {
		return "", ErrOutcomeUnknown
	}
	var slug string
	decoder := json.NewDecoder(bytes.NewReader(responseBody))
	if err := decoder.Decode(&slug); err != nil || !validSlug(slug) || decoder.Decode(new(any)) != io.EOF {
		return "", ErrOutcomeUnknown
	}
	return slug, nil
}

func validPAT(value string) bool {
	if len(value) == 0 || len(value) > MaxPATBytes || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func ValidPAT(value string) bool { return validPAT(value) }

func ValidSlug(value string) bool { return validSlug(value) }

func closeResponse(response *http.Response) {
	if response != nil && response.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
	}
}

func closeResponseBody(response *http.Response) {
	if response != nil && response.Body != nil {
		_ = response.Body.Close()
	}
}
