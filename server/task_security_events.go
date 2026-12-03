package server

import (
	"net/http"
	"strconv"
)

// taskSecurityEvents exposes only the short, classified anti-honeypot audit
// trail. Raw command and target data are intentionally not accepted or emitted
// by this API.
func (s *Server) taskSecurityEvents(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	if _, exists := s.m.Task(strconv.FormatInt(taskID, 10)); !exists {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	events, err := s.m.PG().ListTaskSecurityEvents(taskID, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}
