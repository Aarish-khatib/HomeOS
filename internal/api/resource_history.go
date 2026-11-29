package api

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"homeos/internal/authz"
	"homeos/internal/store"
)

type resourceHistoryPage struct {
	Scope      string                 `json:"scope"`
	AppID      string                 `json:"appId,omitempty"`
	From       time.Time              `json:"from"`
	To         time.Time              `json:"to"`
	Samples    []store.ResourceSample `json:"samples"`
	NextBefore *time.Time             `json:"nextBefore,omitempty"`
}

func (s *Server) getSystemResourceHistory(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "", authz.Admin, false); !ok {
		return
	}
	s.writeResourceHistory(w, r, "system", "")
}

func (s *Server) getAppResourceHistory(w http.ResponseWriter, r *http.Request) {
	appID := r.PathValue("appID")
	if _, _, ok := s.authorizeRequest(w, r, appID, authz.Read, false); !ok {
		return
	}
	if _, err := s.repo.GetApp(r.Context(), appID); err != nil {
		writeError(w, http.StatusNotFound, "app_not_found", "App was not found")
		return
	}
	s.writeResourceHistory(w, r, "app", appID)
}

func (s *Server) writeResourceHistory(w http.ResponseWriter, r *http.Request, scope, appID string) {
	from, to, before, limit, err := parseResourceHistoryQuery(r.URL.Query(), time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusBadRequest, "resource_history_invalid_query", "The resource history window or page size is invalid")
		return
	}
	samples, hasMore, err := s.repo.ListResourceSamples(r.Context(), scope, appID, from, to, before, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "resource_history_unavailable", "Resource history is unavailable")
		return
	}
	page := resourceHistoryPage{Scope: scope, AppID: appID, From: from, To: to, Samples: samples}
	if hasMore && len(samples) > 0 {
		cursor := samples[0].ObservedAt
		page.NextBefore = &cursor
	}
	writeJSON(w, http.StatusOK, page)
}

func parseResourceHistoryQuery(values url.Values, now time.Time) (time.Time, time.Time, *time.Time, int, error) {
	allowed := map[string]bool{"from": true, "to": true, "before": true, "limit": true}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 {
			return time.Time{}, time.Time{}, nil, 0, errors.New("resource history query has an unknown or repeated field")
		}
	}
	parseTime := func(key string, fallback time.Time) (time.Time, error) {
		value := values.Get(key)
		if value == "" {
			return fallback, nil
		}
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return time.Time{}, errors.New("resource history timestamp is invalid")
		}
		return parsed.UTC(), nil
	}
	to, err := parseTime("to", now)
	if err != nil {
		return time.Time{}, time.Time{}, nil, 0, err
	}
	from, err := parseTime("from", to.Add(-24*time.Hour))
	if err != nil {
		return time.Time{}, time.Time{}, nil, 0, err
	}
	if !from.Before(to) || to.After(now.Add(30*time.Second)) || from.Before(now.Add(-store.ResourceSampleRetention)) || to.Sub(from) > store.ResourceSampleRetention {
		return time.Time{}, time.Time{}, nil, 0, errors.New("resource history time window is outside retention")
	}
	var before *time.Time
	if value := values.Get("before"); value != "" {
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			return time.Time{}, time.Time{}, nil, 0, errors.New("resource history cursor is invalid")
		}
		parsed = parsed.UTC()
		if !parsed.After(from) || parsed.After(to) || parsed.After(now.Add(30*time.Second)) {
			return time.Time{}, time.Time{}, nil, 0, errors.New("resource history cursor is outside the requested window")
		}
		before = &parsed
	}
	limit := 500
	if value := values.Get("limit"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > store.ResourceSampleMaxQueryRows {
			return time.Time{}, time.Time{}, nil, 0, errors.New("resource history limit is outside the allowed range")
		}
		limit = parsed
	}
	return from, to, before, limit, nil
}
