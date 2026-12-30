package api

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"fence/internal/runtimebus"
	"github.com/google/uuid"

	"fence/pkg/ratelimit"
	"fence/pkg/routing"
)

type siteCreateRequest struct {
	Name            string                 `json:"name"`
	HostPattern     string                 `json:"host_pattern"`
	Priority        int                    `json:"priority"`
	Enabled         *bool                  `json:"enabled"`
	PolicyID        string                 `json:"policy_id"`
	UpstreamBalance *routing.BalanceConfig `json:"upstream_balance"`
}

type siteUpdateRequest = siteCreateRequest

type backendCreateRequest struct {
	Name          string                     `json:"name"`
	BaseURL       string                     `json:"base_url"`
	Priority      int                        `json:"priority"`
	Enabled       *bool                      `json:"enabled"`
	TLSSkipVerify *bool                      `json:"tls_skip_verify"`
	RateLimit     *ratelimit.OverridePayload `json:"rate_limit"`
}

type backendListItem struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	BaseURL       string           `json:"base_url"`
	Priority      int              `json:"priority"`
	Enabled       bool             `json:"enabled"`
	TLSSkipVerify bool             `json:"tls_skip_verify"`
	RateLimit     any              `json:"rate_limit"`
	Paths         []backendPathRow `json:"paths"`
	CreatedAt     time.Time        `json:"created_at"`
	UpdatedAt     time.Time        `json:"updated_at"`
}

func publishRoutingUpdate(ctx context.Context, state *runtimebus.Client) error {
	return state.Publish(ctx, "routing_updated", `{"v":1}`).Err()
}

func sitesCollectionHandler(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client) {
	switch r.Method {
	case http.MethodGet:
		listSites(w, r, db)
	case http.MethodPost:
		createSite(w, r, db, state)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func sitesTreeHandler(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/sites/")
	path = strings.Trim(path, "/")
	if path == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	parts := strings.Split(path, "/")
	siteID := parts[0]
	if _, err := uuid.Parse(siteID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid site id"})
		return
	}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodPut:
			var payload siteUpdateRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			updateSite(w, r, db, state, siteID, payload)
		case http.MethodDelete:
			deleteSite(w, r, db, state, siteID)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}
	if len(parts) == 2 && parts[1] == "tls" {
		switch r.Method {
		case http.MethodGet:
			getSiteTLS(w, r, db, siteID)
		case http.MethodPut:
			var payload siteTLSPutRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			putSiteTLS(w, r, db, state, siteID, payload)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}
	if len(parts) == 2 && parts[1] == "backends" {
		switch r.Method {
		case http.MethodGet:
			listBackends(w, r, db, siteID)
		case http.MethodPost:
			var payload backendCreateRequest
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
				return
			}
			createBackend(w, r, db, state, siteID, payload)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

func backendByIDHandler(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/backends/")
	rest = strings.Trim(rest, "/")
	if rest == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	parts := strings.Split(rest, "/")
	id := parts[0]
	if _, err := uuid.Parse(id); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid backend id"})
		return
	}
	if len(parts) == 2 && parts[1] == "switch" {
		switchBackend(w, r, db, state, id)
		return
	}
	if len(parts) == 2 && parts[1] == "paths" {
		backendPathsCollectionHandler(w, r, db, state, id)
		return
	}
	if len(parts) > 1 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodPut:
		var payload backendCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		updateBackend(w, r, db, state, id, payload)
	case http.MethodDelete:
		deleteBackend(w, r, db, state, id)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

type siteTLSPutRequest struct {
	TLSEnabled     *bool   `json:"tls_enabled"`
	TLSCertPem     *string `json:"tls_cert_pem"`
	TLSKeyPem      *string `json:"tls_key_pem"`
	CertificateID  *string `json:"certificate_id"` // nil = не менять; "" = отвязать; uuid = взять PEM из УЦ
	HTTP3Enabled   *bool   `json:"http3_enabled"`
	HTTP3Advertise *bool   `json:"http3_advertise"`
	HTTP3MaxAge    *int    `json:"http3_max_age"`
}

func getSiteTLS(w http.ResponseWriter, r *http.Request, db *sql.DB, siteID string) {
	var en bool
	var h3Enabled, h3Advertise bool
	var h3MaxAge int
	var cert, key, certID, certName sql.NullString
	err := db.QueryRowContext(r.Context(), `
SELECT s.tls_enabled, s.tls_cert_pem, s.tls_key_pem,
  COALESCE(s.certificate_id::text, ''), COALESCE(c.name, ''),
  s.http3_enabled, s.http3_advertise, s.http3_max_age
FROM sites s
LEFT JOIN certificates c ON c.id = s.certificate_id
WHERE s.id=$1::uuid`, siteID).Scan(&en, &cert, &key, &certID, &certName, &h3Enabled, &h3Advertise, &h3MaxAge)
	if err == sql.ErrNoRows {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "site not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	has := (strings.TrimSpace(cert.String) != "" && strings.TrimSpace(key.String) != "") || strings.TrimSpace(certID.String) != ""
	writeJSON(w, http.StatusOK, map[string]any{
		"tls_enabled":         en,
		"tls_has_certificate": has,
		"certificate_id":      strings.TrimSpace(certID.String),
		"certificate_name":    strings.TrimSpace(certName.String),
		"http3_enabled":       h3Enabled,
		"http3_advertise":     h3Advertise,
		"http3_max_age":       h3MaxAge,
	})
}

func putSiteTLS(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client, siteID string, payload siteTLSPutRequest) {
	var curEn bool
	var h3Enabled, h3Advertise bool
	var h3MaxAge int
	var curCert, curKey, curCertID sql.NullString
	err := db.QueryRowContext(r.Context(), `
SELECT tls_enabled, tls_cert_pem, tls_key_pem, COALESCE(certificate_id::text, ''),
  http3_enabled, http3_advertise, http3_max_age
FROM sites WHERE id=$1::uuid`, siteID).Scan(&curEn, &curCert, &curKey, &curCertID, &h3Enabled, &h3Advertise, &h3MaxAge)
	if err == sql.ErrNoRows {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "site not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	en := curEn
	if payload.TLSEnabled != nil {
		en = *payload.TLSEnabled
	}
	if payload.HTTP3Enabled != nil {
		h3Enabled = *payload.HTTP3Enabled
	}
	if payload.HTTP3Advertise != nil {
		h3Advertise = *payload.HTTP3Advertise
	}
	if payload.HTTP3MaxAge != nil {
		h3MaxAge = *payload.HTTP3MaxAge
	}
	if h3MaxAge < 0 || h3MaxAge > 86400 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "http3_max_age must be between 0 and 86400 seconds"})
		return
	}
	if !en {
		if payload.HTTP3Enabled != nil && *payload.HTTP3Enabled {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "HTTP/3 requires TLS"})
			return
		}
		h3Enabled = false
	}
	if !h3Enabled {
		h3Advertise = false
	}
	cert := curCert.String
	key := curKey.String
	certID := strings.TrimSpace(curCertID.String)

	if payload.CertificateID != nil {
		certID = strings.TrimSpace(*payload.CertificateID)
		if certID != "" {
			if _, err := uuid.Parse(certID); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid certificate_id"})
				return
			}
			var cPem, kPem string
			err = db.QueryRowContext(r.Context(), `
SELECT COALESCE(cert_pem, ''), COALESCE(key_pem, '') FROM certificates WHERE id=$1::uuid`, certID).Scan(&cPem, &kPem)
			if err == sql.ErrNoRows {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "certificate not found"})
				return
			}
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			if strings.TrimSpace(cPem) == "" || strings.TrimSpace(kPem) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "у выбранного сертификата УЦ нет PEM (ещё не выпущен?)"})
				return
			}
			cert = cPem
			key = kPem
		}
	}

	if payload.TLSCertPem != nil {
		cert = *payload.TLSCertPem
		if payload.CertificateID == nil {
			certID = "" // ручная замена PEM отвязывает УЦ
		}
	}
	if payload.TLSKeyPem != nil {
		key = *payload.TLSKeyPem
		if payload.CertificateID == nil {
			certID = ""
		}
	}

	if en && (strings.TrimSpace(cert) == "" || strings.TrimSpace(key) == "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tls_enabled requires certificate from УЦ or non-empty tls_cert_pem and tls_key_pem"})
		return
	}
	if en {
		if _, err := tls.X509KeyPair([]byte(cert), []byte(key)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid TLS certificate or private key"})
			return
		}
	}

	_, err = db.ExecContext(r.Context(), `
UPDATE sites SET tls_enabled=$2,
  tls_cert_pem=NULLIF(trim($3), ''),
  tls_key_pem=NULLIF(trim($4), ''),
  certificate_id=NULLIF(trim($5), '')::uuid,
  http3_enabled=$6, http3_advertise=$7, http3_max_age=$8,
  updated_at=NOW()
WHERE id=$1::uuid`,
		siteID, en, strings.TrimSpace(cert), strings.TrimSpace(key), certID, h3Enabled, h3Advertise, h3MaxAge)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeAuditLog(r.Context(), db, "system", "update", "site_tls", siteID, nil, map[string]any{"tls_enabled": en, "certificate_id": certID, "http3_enabled": h3Enabled, "http3_advertise": h3Advertise, "http3_max_age": h3MaxAge})
	if err := publishRoutingUpdate(r.Context(), state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": siteID, "updated": true, "certificate_id": certID})
}

func listSites(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	rows, err := db.QueryContext(r.Context(), `
SELECT id::text, name, host_pattern, priority, enabled, COALESCE(policy_id::text, ''), tls_enabled,
  (length(trim(COALESCE(tls_cert_pem, ''))) > 0 AND length(trim(COALESCE(tls_key_pem, ''))) > 0
    OR certificate_id IS NOT NULL) AS tls_has_certificate,
  COALESCE(certificate_id::text, ''), upstream_mode, upstream_key,
  created_at, updated_at
FROM sites
ORDER BY priority ASC, created_at ASC`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer rows.Close()
	type row struct {
		ID                string                `json:"id"`
		Name              string                `json:"name"`
		HostPattern       string                `json:"host_pattern"`
		Priority          int                   `json:"priority"`
		Enabled           bool                  `json:"enabled"`
		PolicyID          string                `json:"policy_id"`
		TLSEnabled        bool                  `json:"tls_enabled"`
		TLSHasCertificate bool                  `json:"tls_has_certificate"`
		CertificateID     string                `json:"certificate_id"`
		UpstreamBalance   routing.BalanceConfig `json:"upstream_balance"`
		CreatedAt         time.Time             `json:"created_at"`
		UpdatedAt         time.Time             `json:"updated_at"`
	}
	var items []row
	for rows.Next() {
		var it row
		if err := rows.Scan(&it.ID, &it.Name, &it.HostPattern, &it.Priority, &it.Enabled, &it.PolicyID, &it.TLSEnabled, &it.TLSHasCertificate, &it.CertificateID, &it.UpstreamBalance.Mode, &it.UpstreamBalance.Key, &it.CreatedAt, &it.UpdatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		items = append(items, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func createSite(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client) {
	var payload siteCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if strings.TrimSpace(payload.Name) == "" || strings.TrimSpace(payload.HostPattern) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and host_pattern required"})
		return
	}
	if payload.Priority == 0 {
		payload.Priority = 100
	}
	en := true
	if payload.Enabled != nil {
		en = *payload.Enabled
	}
	var policyArg interface{}
	if pid := strings.TrimSpace(payload.PolicyID); pid != "" {
		if _, err := uuid.Parse(pid); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy_id"})
			return
		}
		policyArg = pid
	}
	balance := routing.BalanceConfig{Mode: "priority"}
	if payload.UpstreamBalance != nil {
		balance = *payload.UpstreamBalance
		if err := balance.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	id := uuid.NewString()
	_, err := db.ExecContext(r.Context(), `
INSERT INTO sites(id, name, host_pattern, priority, enabled, policy_id, upstream_mode, upstream_key)
VALUES ($1::uuid, $2, $3, $4, $5, $6::uuid, $7, $8)`,
		id, payload.Name, strings.TrimSpace(payload.HostPattern), payload.Priority, en, policyArg, balance.Mode, balance.Key)
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "host_pattern already exists"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeAuditLog(r.Context(), db, "system", "create", "site", id, nil, map[string]any{"id": id, "host_pattern": payload.HostPattern})
	if err := publishRoutingUpdate(r.Context(), state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func updateSite(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client, id string, payload siteUpdateRequest) {
	if strings.TrimSpace(payload.Name) == "" || strings.TrimSpace(payload.HostPattern) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and host_pattern required"})
		return
	}
	if payload.Priority == 0 {
		payload.Priority = 100
	}
	en := true
	if payload.Enabled != nil {
		en = *payload.Enabled
	}
	var policyArg interface{}
	if pid := strings.TrimSpace(payload.PolicyID); pid != "" {
		if _, err := uuid.Parse(pid); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy_id"})
			return
		}
		policyArg = pid
	}
	var mode, key *string
	if b := payload.UpstreamBalance; b != nil {
		if err := b.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		mode, key = &b.Mode, &b.Key
	}
	res, err := db.ExecContext(r.Context(), `
UPDATE sites SET name=$2, host_pattern=$3, priority=$4, enabled=$5, policy_id=$6::uuid, upstream_mode=COALESCE($7,upstream_mode), upstream_key=COALESCE($8,upstream_key), updated_at=NOW()
WHERE id=$1::uuid`, id, payload.Name, strings.TrimSpace(payload.HostPattern), payload.Priority, en, policyArg, mode, key)
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "host_pattern already exists"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "site not found"})
		return
	}
	writeAuditLog(r.Context(), db, "system", "update", "site", id, nil, map[string]any{"id": id})
	if err := publishRoutingUpdate(r.Context(), state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "updated": true})
}

func deleteSite(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client, id string) {
	res, err := db.ExecContext(r.Context(), `DELETE FROM sites WHERE id=$1::uuid`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "site not found"})
		return
	}
	writeAuditLog(r.Context(), db, "system", "delete", "site", id, nil, nil)
	if err := publishRoutingUpdate(r.Context(), state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func listBackends(w http.ResponseWriter, r *http.Request, db *sql.DB, siteID string) {
	rows, err := db.QueryContext(r.Context(), `
SELECT id::text, name, base_url, priority, enabled, tls_skip_verify, rate_limit_override, created_at, updated_at
FROM backends
WHERE site_id=$1::uuid
ORDER BY priority ASC, created_at ASC`, siteID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer rows.Close()
	var items []backendListItem
	for rows.Next() {
		var it backendListItem
		var rlRaw []byte
		if err := rows.Scan(&it.ID, &it.Name, &it.BaseURL, &it.Priority, &it.Enabled, &it.TLSSkipVerify, &rlRaw, &it.CreatedAt, &it.UpdatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		rl, rerr := ratelimit.ParseOverrideJSON(rlRaw)
		if rerr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": rerr.Error()})
			return
		}
		it.RateLimit, _ = rateLimitOverrideToJSON(rl)
		paths, perr := loadPathsForBackend(r.Context(), db, it.ID)
		if perr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": perr.Error()})
			return
		}
		it.Paths = paths
		items = append(items, it)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func createBackend(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client, siteID string, payload backendCreateRequest) {
	if strings.TrimSpace(payload.Name) == "" || strings.TrimSpace(payload.BaseURL) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and base_url required"})
		return
	}
	if !validBaseURL(payload.BaseURL) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid base_url (need scheme and host, e.g. https://api:443)"})
		return
	}
	if payload.Priority == 0 {
		payload.Priority = 100
	}
	en := true
	if payload.Enabled != nil {
		en = *payload.Enabled
	}
	tlsSkip := false
	if payload.TLSSkipVerify != nil {
		tlsSkip = *payload.TLSSkipVerify
	}
	id := uuid.NewString()
	_, err := db.ExecContext(r.Context(), `
INSERT INTO backends(id, site_id, name, base_url, priority, enabled, tls_skip_verify)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7)`,
		id, siteID, payload.Name, strings.TrimSpace(payload.BaseURL), payload.Priority, en, tlsSkip)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := insertDefaultBackendPath(r.Context(), db, id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeAuditLog(r.Context(), db, "system", "create", "backend", id, nil, map[string]any{"site_id": siteID, "base_url": payload.BaseURL, "tls_skip_verify": tlsSkip})
	if err := publishRoutingUpdate(r.Context(), state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "site_id": siteID})
}

func updateBackend(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client, id string, payload backendCreateRequest) {
	if strings.TrimSpace(payload.Name) == "" || strings.TrimSpace(payload.BaseURL) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and base_url required"})
		return
	}
	if !validBaseURL(payload.BaseURL) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid base_url (need scheme and host)"})
		return
	}
	if payload.Priority == 0 {
		payload.Priority = 100
	}
	en := true
	if payload.Enabled != nil {
		en = *payload.Enabled
	}
	tlsSkip := false
	if payload.TLSSkipVerify != nil {
		tlsSkip = *payload.TLSSkipVerify
	}
	rlOverride, rlErr := rateLimitOverrideFromPayload(payload.RateLimit)
	if rlErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": rlErr.Error()})
		return
	}
	rlArg, rlArgErr := rateLimitOverrideDBArg(rlOverride)
	if rlArgErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": rlArgErr.Error()})
		return
	}
	res, err := db.ExecContext(r.Context(), `
UPDATE backends SET name=$2, base_url=$3, priority=$4, enabled=$5, tls_skip_verify=$6,
  rate_limit_override=$7::jsonb, updated_at=NOW()
WHERE id=$1::uuid`, id, payload.Name, strings.TrimSpace(payload.BaseURL), payload.Priority, en, tlsSkip, rlArg)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "backend not found"})
		return
	}
	writeAuditLog(r.Context(), db, "system", "update", "backend", id, nil, map[string]any{"id": id, "tls_skip_verify": tlsSkip})
	if err := publishRoutingUpdate(r.Context(), state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "updated": true})
}

func deleteBackend(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client, id string) {
	res, err := db.ExecContext(r.Context(), `DELETE FROM backends WHERE id=$1::uuid`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "backend not found"})
		return
	}
	writeAuditLog(r.Context(), db, "system", "delete", "backend", id, nil, nil)
	if err := publishRoutingUpdate(r.Context(), state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func isUniqueViolation(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate key") || strings.Contains(msg, "unique constraint")
}

const maxBackendTimeoutSec = 86400

func decodeAllowedCIDRsJSON(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func backendIPAllowFields(mode string, cidrs []string) (string, string, error) {
	mode = strings.TrimSpace(strings.ToLower(mode))
	if mode == "" {
		mode = routing.IPAllowNone
	}
	switch mode {
	case routing.IPAllowNone, routing.IPAllowPrivate, routing.IPAllowCustom:
	default:
		return "", "", errors.New("ip_allow_mode must be none, private, or custom")
	}
	if mode != routing.IPAllowCustom {
		return mode, "[]", nil
	}
	if _, err := routing.ParsePrefixList(cidrs); err != nil {
		return "", "", err
	}
	if len(cidrs) == 0 {
		return "", "", errors.New("allowed_cidrs required when ip_allow_mode is custom")
	}
	if len(cidrs) > 64 {
		return "", "", errors.New("allowed_cidrs: at most 64 entries")
	}
	encoded, err := routing.EncodeAllowedCIDRsJSON(cidrs)
	if err != nil {
		return "", "", err
	}
	return mode, encoded, nil
}

func backendTimeoutFields(timeout, idleTimeout *int) (int, int, error) {
	t := 0
	if timeout != nil {
		if *timeout < 0 || *timeout > maxBackendTimeoutSec {
			return 0, 0, errors.New("timeout must be between 0 and 86400 seconds")
		}
		t = *timeout
	}
	idle := 0
	if idleTimeout != nil {
		if *idleTimeout < 0 || *idleTimeout > maxBackendTimeoutSec {
			return 0, 0, errors.New("idle_timeout must be between 0 and 86400 seconds")
		}
		idle = *idleTimeout
	}
	return t, idle, nil
}

func normalizeBackendPathPrefix(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "*" {
		return "*", nil
	}
	p = routing.NormalizePathPrefix(p)
	if strings.ContainsAny(p, "?#") {
		return "", errors.New("path_prefix must be * or a path like /admin")
	}
	return p, nil
}

func validBaseURL(s string) bool {
	u, err := url.Parse(strings.TrimSpace(s))
	return err == nil && u != nil && u.Scheme != "" && u.Host != ""
}

// switchBackend changes only the address. A readiness probe runs on the
// deployment host, so the API never needs to fetch an operator-supplied URL.
func switchBackend(w http.ResponseWriter, r *http.Request, db *sql.DB, state *runtimebus.Client, id string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var p struct {
		Expected  string `json:"expected_base_url"`
		Candidate string `json:"base_url"`
	}
	valid := func(raw string) bool {
		u, e := url.Parse(raw)
		return e == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && (u.Path == "" || u.Path == "/") && u.User == nil && u.Fragment == "" && u.RawQuery == ""
	}
	if json.NewDecoder(r.Body).Decode(&p) != nil || !valid(p.Expected) || !valid(p.Candidate) || p.Expected == p.Candidate {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "two distinct HTTP(S) base URLs required"})
		return
	}
	res, err := db.ExecContext(r.Context(), `UPDATE backends SET base_url=$2,updated_at=NOW() WHERE id=$1::uuid AND base_url=$3 AND enabled=TRUE`, id, p.Candidate, p.Expected)
	if err == nil {
		var n int64
		n, err = res.RowsAffected()
		if err == nil && n != 1 {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "enabled backend with expected address not found"})
			return
		}
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeAuditLog(r.Context(), db, "system", "update", "backend", id, map[string]string{"base_url": p.Expected}, map[string]string{"base_url": p.Candidate})
	if err := publishRoutingUpdate(r.Context(), state); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "address saved, routing reload notification failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"updated": true})
}
