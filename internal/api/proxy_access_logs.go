package api

import (
	"database/sql"

	"net/http"
	"time"
)

func proxyAccessLogsHandler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	limit, offset, err := parseListPagination(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	qb := buildProxyAccessLogsQuery(r)
	page := beginLogPage(w, r, db, "proxy_access_logs", `id, host, method, path, COALESCE(client_ip,''), COALESCE(tcp_peer,''), COALESCE(backend_name,''),
       upstream_base, outcome,
       COALESCE(protocol,'http'), COALESCE(country_code,''), COALESCE(user_agent,''), created_at`, qb, limit, offset)
	if page == nil {
		return
	}
	rows, err := db.QueryContext(r.Context(), page.query, page.args...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer rows.Close()

	type item struct {
		ID           int64     `json:"id"`
		Host         string    `json:"host"`
		Method       string    `json:"method"`
		Path         string    `json:"path"`
		ClientIP     string    `json:"client_ip"`
		TCPPeer      string    `json:"tcp_peer"`
		BackendName  string    `json:"backend_name"`
		UpstreamBase string    `json:"upstream_base"`
		Outcome      string    `json:"outcome"`
		Protocol     string    `json:"protocol"`
		CountryCode  string    `json:"country_code"`
		UserAgent    string    `json:"user_agent"`
		CreatedAt    time.Time `json:"created_at"`
	}
	var out []item
	var stamp string
	for rows.Next() {
		if len(out) == limit && page.more(out[len(out)-1].ID, out[len(out)-1].CreatedAt, stamp) {
			break
		}
		var it item
		if err := rows.Scan(&it.ID, &it.Host, &it.Method, &it.Path, &it.ClientIP, &it.TCPPeer, &it.BackendName, &it.UpstreamBase, &it.Outcome, &it.Protocol, &it.CountryCode, &it.UserAgent, &it.CreatedAt, &stamp); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		out = append(out, it)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	page.meta["items"] = out
	writeJSON(w, http.StatusOK, page.meta)
}
