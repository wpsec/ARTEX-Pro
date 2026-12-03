package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type burpPackageExchange struct {
	Description string
	Request     []byte
	Method      string
	Target      string
	Host        string
}

type burpPackageManifest struct {
	Version     int                       `json:"version"`
	GeneratedAt time.Time                 `json:"generated_at"`
	Steps       []burpPackageManifestStep `json:"steps"`
}

type burpPackageManifestStep struct {
	Position      int    `json:"position"`
	Description   string `json:"description"`
	Method        string `json:"method"`
	Target        string `json:"target"`
	Host          string `json:"host"`
	RequestFile   string `json:"request_file"`
	RequestSHA256 string `json:"request_sha256"`
}

func (s *Server) downloadFindingBurpPackage(w http.ResponseWriter, r *http.Request) {
	access, ok := s.deliveryReportAccess(w, r)
	if !ok {
		return
	}
	report, err := s.m.pg.GetFindingDeliveryReport(access.taskID, access.findingID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取交付报告失败")
		return
	}
	if report == nil || !report.Exists || strings.TrimSpace(report.Content) == "" {
		writeErr(w, http.StatusNotFound, "该漏洞尚未保存交付报告")
		return
	}
	exchanges, err := burpReproductionExchangesFromReport(report.Content)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	archive, err := buildBurpReproductionArchive(exchanges)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "生成 Burp 复现包失败")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="artex-finding-%d-burp-reproduction.zip"`, access.findingID))
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(archive)
}

func burpReproductionExchangesFromReport(report string) ([]burpPackageExchange, error) {
	lines := strings.Split(strings.ReplaceAll(report, "\r\n", "\n"), "\n")
	inBurpSection := false
	var fence byte
	fenceLength := 0
	httpFence := false
	packet := make([]string, 0)
	exchanges := make([]burpPackageExchange, 0)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if fence != 0 {
			run := 0
			for run < len(trimmed) && trimmed[run] == fence {
				run++
			}
			if run >= fenceLength && strings.TrimSpace(trimmed[run:]) == "" {
				if httpFence {
					exchange, err := parseBurpReportRequest(strings.Join(packet, "\n"), len(exchanges)+1)
					if err != nil {
						return nil, err
					}
					exchanges = append(exchanges, exchange)
				}
				fence, fenceLength, httpFence = 0, 0, false
				packet = packet[:0]
				continue
			}
			if httpFence {
				packet = append(packet, line)
			}
			continue
		}
		if strings.HasPrefix(trimmed, "## ") {
			inBurpSection = strings.TrimSpace(strings.TrimPrefix(trimmed, "## ")) == "Burp 复现"
			continue
		}
		if !inBurpSection {
			continue
		}
		marker, length := deliveryOpeningFence(line)
		if marker == 0 {
			continue
		}
		fence, fenceLength = marker, length
		httpFence = strings.EqualFold(strings.TrimSpace(trimmed[length:]), "http")
		packet = packet[:0]
	}
	if fence != 0 {
		return nil, errors.New("交付报告的 Burp 复现包代码块未闭合")
	}
	if len(exchanges) == 0 {
		return nil, errors.New("交付报告的“Burp 复现”必须包含至少一个完整 HTTP 请求包")
	}
	return exchanges, nil
}

func parseBurpReportRequest(packet string, position int) (burpPackageExchange, error) {
	packet = strings.TrimSuffix(strings.ReplaceAll(packet, "\r\n", "\n"), "\n")
	head, body, _ := strings.Cut(packet, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) < 2 {
		return burpPackageExchange{}, fmt.Errorf("Burp 复现步骤 %d 缺少完整请求行或 Host 请求头", position)
	}
	requestLine := strings.Fields(strings.TrimSpace(lines[0]))
	if len(requestLine) != 3 || !strings.HasPrefix(strings.ToUpper(requestLine[2]), "HTTP/") || strings.ContainsAny(requestLine[1], "<>") {
		return burpPackageExchange{}, fmt.Errorf("Burp 复现步骤 %d 的请求行无效或仍含占位符", position)
	}
	host := ""
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return burpPackageExchange{}, fmt.Errorf("Burp 复现步骤 %d 的请求头格式无效", position)
		}
		if strings.EqualFold(strings.TrimSpace(name), "Host") {
			host = strings.TrimSpace(value)
		}
	}
	if host == "" || strings.ContainsAny(host, "<>") {
		return burpPackageExchange{}, fmt.Errorf("Burp 复现步骤 %d 缺少可用的 Host 请求头", position)
	}
	request := head
	if body != "" {
		request += "\n\n" + body
	}
	request = strings.ReplaceAll(request, "\n", "\r\n")
	return burpPackageExchange{
		Description: fmt.Sprintf("复现步骤 %d", position),
		Request:     []byte(request),
		Method:      strings.ToUpper(requestLine[0]),
		Target:      requestLine[1],
		Host:        host,
	}, nil
}

func buildBurpReproductionArchive(exchanges []burpPackageExchange) ([]byte, error) {
	if len(exchanges) == 0 {
		return nil, errors.New("没有可导出的 Burp 复现请求")
	}
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	manifest := burpPackageManifest{
		Version:     4,
		GeneratedAt: time.Now().UTC(),
		Steps:       make([]burpPackageManifestStep, 0, len(exchanges)),
	}
	for index, exchange := range exchanges {
		if len(exchange.Request) == 0 || exchange.Method == "" || exchange.Target == "" || exchange.Host == "" {
			return nil, errors.Join(errors.New("交付报告中存在不完整的 Burp 复现请求"), archive.Close())
		}
		requestFile := fmt.Sprintf("replay/%03d-request.http", index+1)
		if err := writeBurpArchiveFile(archive, requestFile, exchange.Request); err != nil {
			return nil, errors.Join(err, archive.Close())
		}
		manifest.Steps = append(manifest.Steps, burpPackageManifestStep{
			Position:      index + 1,
			Description:   burpReproductionStepDescription(exchange.Description, index+1),
			Method:        exchange.Method,
			Target:        exchange.Target,
			Host:          exchange.Host,
			RequestFile:   requestFile,
			RequestSHA256: burpBodySHA256(exchange.Request),
		})
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, errors.Join(err, archive.Close())
	}
	if err := writeBurpArchiveFile(archive, "manifest.json", manifestBytes); err != nil {
		return nil, errors.Join(err, archive.Close())
	}
	if err := writeBurpArchiveFile(archive, "README.txt", []byte(burpPackageReadme())); err != nil {
		return nil, errors.Join(err, archive.Close())
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func burpReproductionStepDescription(description string, position int) string {
	if description = strings.TrimSpace(description); description != "" {
		return description
	}
	return fmt.Sprintf("复现步骤 %d", position)
}

func burpPackageReadme() string {
	return "ARTEX Burp 漏洞复现包\n\n" +
		"replay/ 下的请求直接来自已保存交付报告的“Burp 复现”章节，按编号从小到大导入 Burp Suite Repeater 并发送。该包不读取、不关联平台 HTTP 流量或证据绑定。\n" +
		"请求头、Cookie、Authorization、业务参数和请求正文按交付报告原值保留，不做脱敏。manifest.json 记录每一步的请求方法、目标、Host、文件名和校验值。\n" +
		"这些文件不是 Burp 项目文件，包内没有发送或执行任何请求。导入前须确认当前 Burp 会话和目标环境仍在授权范围内。\n"
}

func writeBurpArchiveFile(archive *zip.Writer, name string, contents []byte) error {
	writer, err := archive.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
	if err != nil {
		return err
	}
	_, err = writer.Write(contents)
	return err
}

func burpBodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
