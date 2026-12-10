package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestArchiveStorageFailureCanRetryAndRestore(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	task, err := m.CreateTask("归档重试", "合成文件归档", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	defer func() { _, _ = m.pg.Exec(`DELETE FROM tasks WHERE id=$1`, id) }()
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	workspace := taskWorkspaceDir(m.dir, task.ID, task.WorkspaceKey)
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(workspace, "fixture.txt")
	content := []byte(strings.Repeat("合成归档数据\n", 2000))
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	queued, err := m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	job, err := m.pg.ClaimTaskArchiveJob(t.Context())
	if err != nil || job == nil || job.ID != queued.ID || job.ArchiveStartedAt == nil {
		t.Fatalf("归档队列任务=%+v err=%v", job, err)
	}
	if err := m.pg.FailTaskArchiveJobContext(t.Context(), job.ID, job.State, archiveFailureReason(syscall.ENOSPC)); err != nil {
		t.Fatal(err)
	}
	failed, err := m.pg.GetTaskArchive(job.ID)
	if err != nil || failed == nil || failed.State != "archive_failed" || !strings.Contains(failed.Error, "空间不足") {
		t.Fatalf("磁盘空间不足后应保留可重试状态：%+v err=%v", failed, err)
	}
	s := newAdmissionTestServer(m, nil)
	retry := httptest.NewRequest(http.MethodPost, "/archive", nil)
	retry.SetPathValue("id", task.ID)
	response := httptest.NewRecorder()
	s.queueTaskArchive(response, retry)
	if response.Code != http.StatusAccepted {
		t.Fatalf("归档重试响应=%d body=%s", response.Code, response.Body.String())
	}
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	ready, err := m.pg.GetTaskArchive(job.ID)
	if err != nil || ready == nil || ready.State != "ready" || ready.ArchiveStartedAt == nil || ready.ArchivedAt == nil || ready.CompressedSize <= 0 {
		t.Fatalf("重试完成后的归档=%+v err=%v", ready, err)
	}
	if _, err := m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJobWithContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(path)
	if err != nil || string(restored) != string(content) {
		t.Fatalf("文件还原失败：size=%d err=%v", len(restored), err)
	}
}

func TestTaskArchiveAPIQueueListAndLimits(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("archive api", "verify 202", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = m.pg.DeleteTask(taskID)
	}()

	// Start with an already-cancelled context so the background archive worker
	// exits before these route-contract assertions enqueue work.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dataDir := t.TempDir()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.archiveWG.Wait()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		s.Handler().ServeHTTP(recorder, req)
		return recorder
	}

	recorder := request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusConflict {
		t.Fatalf("running archive status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	recorder = request(http.MethodPost, "/api/tasks/"+task.ID+"/archive", "{}")
	if recorder.Code != http.StatusAccepted {
		t.Fatalf("archive queue status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var queued struct {
		ID    int64  `json:"id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &queued); err != nil {
		t.Fatal(err)
	}
	if queued.ID <= 0 || queued.State != "archive_queued" {
		t.Fatalf("unexpected queue response: %+v", queued)
	}

	recorder = request(http.MethodGet, "/api/task-archives?page=1&size=10&q="+task.ID, "")
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), fmt.Sprintf(`"task_id":%d`, taskID)) {
		t.Fatalf("archive list status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	ids := make([]string, 101)
	for index := range ids {
		ids[index] = strconv.Itoa(index + 1)
	}
	body, _ := json.Marshal(map[string]any{"task_ids": ids})
	recorder = request(http.MethodPost, "/api/tasks/archive/batch", string(body))
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "100") {
		t.Fatalf("oversized batch status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}
