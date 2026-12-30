package api

import (
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	fencedb "fence/db"
)

// Cursor mode is opt-in. The original offset/total API stays available.
type logPage struct {
	query  string
	args   []any
	meta   map[string]any
	cursor bool
}

func beginLogPage(w http.ResponseWriter, r *http.Request, d *sql.DB, table, columns string, q *queryBuilder, limit, offset int) *logPage {
	params := r.URL.Query()
	p := &logPage{cursor: params.Has("cursor"), meta: map[string]any{"limit": limit, "offset": offset}}
	bad := func() *logPage {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid cursor or offset"})
		return nil
	}
	if p.cursor && offset != 0 {
		return bad()
	}
	if !p.cursor || params.Get("count") == "1" {
		var n int64
		stmt := "SELECT COUNT(*) FROM " + table + " " + q.whereSQL()
		args := q.argsSlice()
		if fencedb.IsSQLite(d) && len(q.parts) == 0 {
			stmt = "SELECT n FROM fess_log_totals WHERE stream=$1"
			args = []any{table}
		}
		if err := d.QueryRowContext(r.Context(), stmt, args...).Scan(&n); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return nil
		}
		p.meta["total"] = n
	}
	if token := params.Get("cursor"); token != "" {
		if len(token) > 128 {
			return bad()
		}
		raw, e := base64.RawURLEncoding.DecodeString(token)
		stamp, id, found := strings.Cut(string(raw), "|")
		n, err := strconv.ParseInt(id, 10, 64)
		if e != nil || !found || err != nil || n < 1 {
			return bad()
		}
		var value any
		if fencedb.IsSQLite(d) {
			// SQLite compares the original timestamp strings. Old rows use milliseconds,
			// newer rows nanoseconds. Never reformat the boundary before comparing.
			if _, err = time.Parse("2006-01-02 15:04:05", stamp); err != nil {
				if _, err = time.Parse(time.RFC3339Nano, stamp); err != nil {
					return bad()
				}
			}
			value = stamp
		} else {
			value, err = time.Parse(time.RFC3339Nano, stamp)
			if err != nil {
				return bad()
			}
		}
		q.add(fmt.Sprintf("(created_at,id)<($%d,$%d)", len(q.args)+1, len(q.args)+2), value, n)
	}
	stamp := "''"
	if fencedb.IsSQLite(d) && p.cursor {
		stamp = "CAST(created_at AS TEXT)"
	}
	if p.cursor {
		limit++
	}
	p.query = "SELECT " + columns + ", " + stamp + " AS page_stamp FROM " + table + " " + q.whereSQL() +
		fmt.Sprintf(" ORDER BY created_at DESC,id DESC LIMIT $%d OFFSET $%d", len(q.args)+1, len(q.args)+2)
	p.args = append(q.argsSlice(), limit, offset)
	return p
}

func (p *logPage) more(id int64, created time.Time, stamp string) bool {
	if !p.cursor {
		return false
	}
	if stamp == "" {
		stamp = created.UTC().Format(time.RFC3339Nano)
	}
	p.meta["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte(stamp + "|" + strconv.FormatInt(id, 10)))
	return true
}
