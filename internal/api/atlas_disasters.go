package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"homeos/internal/atlas/disasters"
	"homeos/internal/authz"
)

func (s *Server) getAtlasDisasters(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authorizeRequest(w, r, "atlas", authz.Read, false); !ok {
		return
	}
	if s.atlasDisasters == nil {
		writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Disaster data is not available yet")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	snapshot, err := s.atlasDisasters.Snapshot(ctx)
	if err != nil {
		if errors.Is(err, disasters.ErrNoSnapshot) {
			writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Disaster data is not available yet")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "atlas_snapshot_unavailable", "Cached disaster data could not be read")
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}
