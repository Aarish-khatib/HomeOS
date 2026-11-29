package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"homeos/internal/atlas/fires"
	"homeos/internal/authz"
)

func (s *Server) getAtlasFires(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "atlas", authz.Read, false); !ok {
		return
	}
	if s.atlasFires == nil {
		writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Fire data is not available yet")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	snapshot, err := s.atlasFires.Snapshot(ctx)
	if err != nil {
		if errors.Is(err, fires.ErrNoSnapshot) {
			writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Fire data is not available yet")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Cached fire data could not be read")
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}
