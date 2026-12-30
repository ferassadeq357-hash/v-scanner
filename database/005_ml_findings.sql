-- Adds the Random Forest verification result to each scanner finding.
-- Import once into the vscanner database after 004_ml_threat_log.sql.
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_findings' AND column_name='ml_label')=0, 'ALTER TABLE scan_findings ADD ml_label VARCHAR(15) NULL, ADD ml_confidence DECIMAL(5,2) NULL, ADD rule_severity VARCHAR(10) NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
