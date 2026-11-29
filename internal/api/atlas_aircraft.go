package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"homeos/internal/atlas/aircraft"
	"homeos/internal/authz"
)

func (s *Server) getAtlasAircraft(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "atlas", authz.Read, false); !ok {
		return
	}
	if s.atlasAircraft == nil {
		writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Aircraft data is not available yet")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	snapshot, err := s.atlasAircraft.Snapshot(ctx)
	if err != nil {
		if errors.Is(err, aircraft.ErrNoSnapshot) {
			writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Aircraft data is not available yet")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Cached aircraft data could not be read")
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}
