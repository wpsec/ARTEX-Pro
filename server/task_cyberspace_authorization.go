package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"

	"github.com/wpsec/ARTEX-local/db"
)

// confirmTaskCyberspaceAuthorization repairs legacy tasks that were created
// before their explicit authorization snapshot was persisted. The caller must
// repeat the approved scope; ordinary editable task scopes are never promoted.
func (s *Server) confirmTaskCyberspaceAuthorization(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.PG() == nil {
		writeErr(w, http.StatusServiceUnavailable, "任务授权数据源不可用")
		return
	}
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "任务 ID 无效")
		return
	}
	if _, ok := s.m.Task(strconv.FormatInt(taskID, 10)); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var input struct {
		Confirmed bool     `json:"confirmed"`
		Scopes    []string `json:"scopes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式无效")
		return
	}
	if !input.Confirmed {
		writeErr(w, http.StatusBadRequest, "必须显式确认红队专项授权范围")
		return
	}
	result, err := s.m.PG().ConfirmTaskCyberspaceAuthorization(r.Context(), taskID, input.Scopes)
	if err != nil {
		if errors.Is(err, db.ErrTaskCyberspaceAuthorizationUnavailable) {
			writeErr(w, http.StatusNotFound, "任务不存在或已归档")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !result.AlreadyConfirmed {
		if _, err := s.m.PG().AppendTaskSecurityEvent(db.TaskSecurityEventInput{
			TaskID: taskID, Source: "task_authorization", EventType: "cyberspace_authorization_confirmed",
			Severity: "info", Detail: "scope_count=" + strconv.Itoa(result.ScopeCount),
		}); err != nil {
			// The immutable authorization transaction has already committed; reporting a
			// failure here would invite a duplicate operator confirmation without
			// improving the boundary. Keep the task usable and surface the audit issue.
			log.Printf("[task-authorization] task %d 写入确认审计失败: %v", taskID, err)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"confirmed":         true,
		"already_confirmed": result.AlreadyConfirmed,
		"scope_count":       result.ScopeCount,
	})
}
