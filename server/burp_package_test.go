package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestBurpPackageReadsOnlyReportOwnedReproductionRequests(t *testing.T) {
	report := strings.Join([]string{
		"# 文件上传校验缺失",
		"CVSS 4.0：CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N 8.7（高危）",
		"## 描述",
		"上传接口接受了不应执行的脚本文件。",
		"## 攻击链路",
		"```text",
		"上传功能",
		"└─ POST /upload",
		"   └─ 文件可被访问",
		"```",
		"## 测试过程",
		"测试时间：未记录\n测试角色：已授权测试账号。\n预期行为：拒绝脚本文件。\n实际结果：文件被保存。",
		"## Burp 复现",
		"以下两步按漏洞利用顺序导入 Repeater。",
		"```http",
		"POST /upload HTTP/1.1",
		"Host: app.example.test",
		"Authorization: Bearer session-secret",
		"Cookie: sid=cookie-secret",
		"Content-Type: application/json",
		"",
		`{"filename":"shell.php","content":"payload"}`,
		"```",
		"```http",
		"GET /uploads/shell.php HTTP/1.1",
		"Host: app.example.test",
		"Cookie: sid=cookie-secret",
		"```",
		"## 修复建议",
		"服务端仅允许业务需要的文件类型。",
		"<!-- artex:bound-traffic-evidence -->",
		"#### 证据绑定 99（漏洞验证）",
		"```http",
		"GET /internal-only HTTP/1.1",
		"Host: ignored.example.test",
		"```",
	}, "\n")

	exchanges, err := burpReproductionExchangesFromReport(report)
	if err != nil {
		t.Fatal(err)
	}
	if len(exchanges) != 2 {
		t.Fatalf("got %d reproduction requests, want 2", len(exchanges))
	}
	if exchanges[0].Method != "POST" || exchanges[0].Target != "/upload" || exchanges[1].Target != "/uploads/shell.php" {
		t.Fatalf("report order was not preserved: %+v", exchanges)
	}
	first := string(exchanges[0].Request)
	for _, want := range []string{"Authorization: Bearer session-secret", "Cookie: sid=cookie-secret", `{"filename":"shell.php","content":"payload"}`} {
		if !strings.Contains(first, want) {
			t.Fatalf("report request is missing %q: %q", want, first)
		}
	}
	for _, exchange := range exchanges {
		if strings.Contains(string(exchange.Request), "/internal-only") {
			t.Fatalf("traffic appendix was used as a Burp package source: %q", exchange.Request)
		}
	}
}

func TestBurpPackageArchivePreservesReportRequests(t *testing.T) {
	exchanges, err := burpReproductionExchangesFromReport(burpPackageReport())
	if err != nil {
		t.Fatal(err)
	}
	archiveBytes, err := buildBurpReproductionArchive(exchanges)
	if err != nil {
		t.Fatal(err)
	}
	files := readBurpPackageFiles(t, archiveBytes)
	request := files["replay/001-request.http"]
	for _, want := range []string{"POST /upload HTTP/1.1", "Authorization: Bearer session-secret", "Cookie: sid=cookie-secret", `{"token":"session-secret"}`} {
		if !bytes.Contains(request, []byte(want)) {
			t.Fatalf("Burp request did not retain report content %q: %q", want, request)
		}
	}
	if _, exists := files["replay/001-response.http"]; exists {
		t.Fatal("report-owned Burp package must not export associated HTTP responses")
	}
	var manifest burpPackageManifest
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version != 4 || len(manifest.Steps) != 2 || manifest.Steps[0].RequestFile != "replay/001-request.http" || manifest.Steps[0].RequestSHA256 != burpBodySHA256(request) {
		t.Fatalf("package manifest does not describe report requests: %+v", manifest)
	}
	readme := string(files["README.txt"])
	if !strings.Contains(readme, "不读取、不关联平台 HTTP 流量或证据绑定") || !strings.Contains(readme, "不做脱敏") {
		t.Fatalf("README does not state report ownership and raw retention: %q", readme)
	}
}

func TestBurpPackageRejectsMissingOrPlaceholderReportRequest(t *testing.T) {
	noRequest := strings.Replace(burpPackageReport(), "```http\nPOST /upload HTTP/1.1\nHost: app.example.test\nAuthorization: Bearer session-secret\nCookie: sid=cookie-secret\nContent-Type: application/json\n\n{\"token\":\"session-secret\"}\n```\n\n```http\nGET /uploads/shell.php HTTP/1.1\nHost: app.example.test\nCookie: sid=cookie-secret\n```", "未提供可发送请求包。", 1)
	if _, err := burpReproductionExchangesFromReport(noRequest); err == nil || !strings.Contains(err.Error(), "至少一个完整 HTTP 请求包") {
		t.Fatalf("report without a request package was accepted: %v", err)
	}
	placeholder := strings.Replace(burpPackageReport(), "Host: app.example.test", "Host: <需重新捕获>", 1)
	if _, err := burpReproductionExchangesFromReport(placeholder); err == nil || !strings.Contains(err.Error(), "Host") {
		t.Fatalf("placeholder report request was accepted: %v", err)
	}
}

func burpPackageReport() string {
	return strings.Join([]string{
		"# 上传接口校验缺失",
		"CVSS 4.0：CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N 8.7（高危）",
		"## 描述\n上传接口未校验文件类型。",
		"## 攻击链路\n```text\n上传功能\n└─ POST /upload\n   └─ 文件被保存\n```",
		"## 测试过程\n测试时间：未记录\n测试角色：已授权测试账号。\n预期行为：拒绝脚本文件。\n实际结果：文件被保存。",
		"## Burp 复现",
		"```http\nPOST /upload HTTP/1.1\nHost: app.example.test\nAuthorization: Bearer session-secret\nCookie: sid=cookie-secret\nContent-Type: application/json\n\n{\"token\":\"session-secret\"}\n```",
		"```http\nGET /uploads/shell.php HTTP/1.1\nHost: app.example.test\nCookie: sid=cookie-secret\n```",
		"## 修复建议\n服务端仅允许业务需要的文件类型。",
	}, "\n\n")
}

func readBurpPackageFiles(t *testing.T, archiveBytes []byte) map[string][]byte {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte, len(archive.File))
	for _, file := range archive.File {
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		contents, readErr := io.ReadAll(reader)
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil {
			t.Fatalf("read %s: %v", file.Name, errors.Join(readErr, closeErr))
		}
		files[file.Name] = contents
	}
	return files
}
