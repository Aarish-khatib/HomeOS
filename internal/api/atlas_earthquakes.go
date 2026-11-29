package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"homeos/internal/atlas/earthquakes"
	"homeos/internal/authz"
)

func (s *Server) getAtlasEarthquakes(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "atlas", authz.Read, false); !ok {
		return
	}
	if s.atlasEarthquakes == nil {
		writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Earthquake data is not available yet")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	snapshot, err := s.atlasEarthquakes.Snapshot(ctx)
	if err != nil {
		if errors.Is(err, earthquakes.ErrNoSnapshot) {
			writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Earthquake data is not available yet")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Cached earthquake data could not be read")
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}
