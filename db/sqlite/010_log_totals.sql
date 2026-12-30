-- The counters are derived state. Rotation and direct SQL deletes use the same triggers.
CREATE TABLE fess_log_totals (stream TEXT PRIMARY KEY, n INTEGER NOT NULL) WITHOUT ROWID;
INSERT INTO fess_log_totals SELECT 'proxy_access_logs', COUNT(*) FROM proxy_access_logs;
CREATE TRIGGER proxy_access_logs_insert_count AFTER INSERT ON proxy_access_logs BEGIN
    UPDATE fess_log_totals SET n=n+1 WHERE stream='proxy_access_logs';
END;
CREATE TRIGGER proxy_access_logs_delete_count AFTER DELETE ON proxy_access_logs BEGIN
    UPDATE fess_log_totals SET n=n-1 WHERE stream='proxy_access_logs';
END;
INSERT INTO fess_log_totals SELECT 'waf_logs', COUNT(*) FROM waf_logs;
CREATE TRIGGER waf_logs_insert_count AFTER INSERT ON waf_logs BEGIN
    UPDATE fess_log_totals SET n=n+1 WHERE stream='waf_logs';
END;
CREATE TRIGGER waf_logs_delete_count AFTER DELETE ON waf_logs BEGIN
    UPDATE fess_log_totals SET n=n-1 WHERE stream='waf_logs';
END;
INSERT INTO fess_log_totals SELECT 'malware_scan_logs', COUNT(*) FROM malware_scan_logs;
CREATE TRIGGER malware_scan_logs_insert_count AFTER INSERT ON malware_scan_logs BEGIN
    UPDATE fess_log_totals SET n=n+1 WHERE stream='malware_scan_logs';
END;
CREATE TRIGGER malware_scan_logs_delete_count AFTER DELETE ON malware_scan_logs BEGIN
    UPDATE fess_log_totals SET n=n-1 WHERE stream='malware_scan_logs';
END;
INSERT INTO fess_log_totals SELECT 'audit_logs', COUNT(*) FROM audit_logs;
CREATE TRIGGER audit_logs_insert_count AFTER INSERT ON audit_logs BEGIN
    UPDATE fess_log_totals SET n=n+1 WHERE stream='audit_logs';
END;
CREATE TRIGGER audit_logs_delete_count AFTER DELETE ON audit_logs BEGIN
    UPDATE fess_log_totals SET n=n-1 WHERE stream='audit_logs';
END;
-- Cover the hourly outcome counts and the stable time/id sort in the same index.
DROP INDEX IF EXISTS proxy_access_logs_created_at_idx;
CREATE INDEX proxy_access_logs_page_idx ON proxy_access_logs(created_at DESC,id DESC,outcome);
DROP INDEX IF EXISTS waf_logs_created_at_rule_idx;
CREATE INDEX waf_logs_page_idx ON waf_logs(created_at DESC,id DESC,rule_id);
