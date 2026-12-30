-- Stable tie-breaking for rows written in the same transaction.
CREATE INDEX IF NOT EXISTS proxy_access_logs_page_idx ON proxy_access_logs (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS waf_logs_page_idx ON waf_logs (created_at DESC, id DESC);
DROP INDEX IF EXISTS proxy_access_logs_created_at_idx;
