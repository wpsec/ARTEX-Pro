package db

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// MatchIntentTargetURL resolves a Runner request only to an asset that is both
// task-local and anchored to the current intent. Ambiguous matches deliberately
// return false so an automatic stop-loss can never expand to a guessed asset.
func (s *AssetStore) MatchIntentTargetURL(taskID, intentID int64, rawURL string) (int64, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return 0, false, fmt.Errorf("task, intent and asset store are required")
	}
	target, err := parseHoneypotTargetURL(rawURL)
	if err != nil {
		return 0, false, err
	}
	rows, err := s.db.Query(`
	SELECT asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
	FROM tasks task
	JOIN exploration_nodes intent
	  ON intent.id=$2 AND intent.exploration_id=task.exploration_id AND intent.kind='intent'
	JOIN exploration_anchors anchor ON anchor.node_id=intent.id
	JOIN assets asset ON asset.id=anchor.asset_id AND task.id=ANY(asset.task_ids)
	WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID, intentID)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()

	bestID, bestScore, bestCount := int64(0), 0, 0
	for rows.Next() {
		var assetID int64
		var assetURL, domain, ip string
		if err := rows.Scan(&assetID, &assetURL, &domain, &ip); err != nil {
			return 0, false, err
		}
		score := honeypotTargetMatchScore(target, assetURL, domain, ip)
		if score > bestScore {
			bestID, bestScore, bestCount = assetID, score, 1
		} else if score > 0 && score == bestScore {
			bestCount++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	return bestID, bestScore > 0 && bestCount == 1, nil
}

// MatchTaskTargetAuthority resolves a proxy-level signal only when one task asset
// is the unique best match for the observed origin. It deliberately needs no URL
// path or request contents because a shared authority alone can be ambiguous.
func (s *AssetStore) MatchTaskTargetAuthority(taskID int64, rawURL string) (int64, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, false, fmt.Errorf("task and asset store are required")
	}
	target, err := parseHoneypotTargetURL(rawURL)
	if err != nil {
		return 0, false, err
	}
	rows, err := s.db.Query(`
	SELECT asset.id, COALESCE(asset.url,''), COALESCE(asset.domain,''), COALESCE(asset.ip,'')
	FROM tasks task
	JOIN assets asset ON task.id=ANY(asset.task_ids)
	WHERE task.id=$1 AND task.deleted_at IS NULL`, taskID)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()

	bestID, bestScore, bestCount := int64(0), 0, 0
	for rows.Next() {
		var assetID int64
		var assetURL, domain, ip string
		if err := rows.Scan(&assetID, &assetURL, &domain, &ip); err != nil {
			return 0, false, err
		}
		score := honeypotTargetMatchScore(target, assetURL, domain, ip)
		if score > bestScore {
			bestID, bestScore, bestCount = assetID, score, 1
		} else if score > 0 && score == bestScore {
			bestCount++
		}
	}
	if err := rows.Err(); err != nil {
		return 0, false, err
	}
	return bestID, bestScore > 0 && bestCount == 1, nil
}

type honeypotTargetURL struct {
	full   string
	origin string
	host   string
}

func parseHoneypotTargetURL(raw string) (honeypotTargetURL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return honeypotTargetURL{}, fmt.Errorf("target URL must be absolute http or https")
	}
	parsed.Fragment = ""
	scheme := strings.ToLower(parsed.Scheme)
	host := normalizeHoneypotTargetHost(parsed.Hostname())
	port := parsed.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	hostPort := honeypotTargetHostPort(host, port)
	parsed.Scheme = scheme
	parsed.Host = hostPort
	return honeypotTargetURL{full: parsed.String(), origin: scheme + "://" + hostPort, host: host}, nil
}

func honeypotTargetHostPort(host, port string) string {
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if parsed := net.ParseIP(host); parsed != nil && strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func honeypotTargetMatchScore(target honeypotTargetURL, assetURL, domain, ip string) int {
	if asset, err := parseHoneypotTargetURL(assetURL); err == nil {
		switch {
		case asset.full == target.full:
			return 3
		case asset.origin == target.origin:
			return 2
		}
	}
	if host := normalizeHoneypotTargetHost(domain); host != "" && host == target.host {
		return 1
	}
	if host := normalizeHoneypotTargetHost(ip); host != "" && host == target.host {
		return 1
	}
	return 0
}

func normalizeHoneypotTargetHost(value string) string {
	value = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(value)), ".")
	if parsed := net.ParseIP(value); parsed != nil {
		return parsed.String()
	}
	return value
}
