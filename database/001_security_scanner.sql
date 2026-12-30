-- Run once against the existing vscanner database.
SET @has_password_hash := (SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='password_hash');
SET @has_password := (SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='password');
SET @sql := IF(@has_password=0, 'ALTER TABLE users ADD password VARCHAR(255) NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF(@has_password_hash=1, 'UPDATE users SET password=password_hash WHERE (password IS NULL OR password="") AND password_hash IS NOT NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @has_column := (SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='password_hash');
SET @sql := IF(@has_column=1, 'ALTER TABLE users DROP COLUMN password_hash', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @has_column := (SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='is_active');
SET @sql := IF(@has_column=0, 'ALTER TABLE users ADD is_active TINYINT(1) NOT NULL DEFAULT 1', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='must_change_password')=0, 'ALTER TABLE users ADD must_change_password TINYINT(1) NOT NULL DEFAULT 1', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='created_by')=0, 'ALTER TABLE users ADD created_by INT NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='created_at')=0, 'ALTER TABLE users ADD created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='failed_attempts')=0, 'ALTER TABLE users ADD failed_attempts INT NOT NULL DEFAULT 0', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='users' AND column_name='lock_until')=0, 'ALTER TABLE users ADD lock_until DATETIME NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
ALTER TABLE users MODIFY role ENUM('admin','developer','user') NOT NULL DEFAULT 'developer';
UPDATE users SET role='developer' WHERE role='user';
ALTER TABLE users MODIFY role ENUM('admin','developer') NOT NULL DEFAULT 'developer';
-- Existing accounts already have chosen passwords; the forced change applies to new temporary passwords.
UPDATE users SET must_change_password=0;

CREATE TABLE IF NOT EXISTS scan_targets (
 id INT AUTO_INCREMENT PRIMARY KEY, user_id INT NOT NULL, target_name VARCHAR(255) NOT NULL,
 target_url VARCHAR(2048) NOT NULL, scan_type ENUM('full','sql_injection','xss') NOT NULL DEFAULT 'full',
 scan_depth ENUM('basic','medium','deep') NOT NULL DEFAULT 'basic', description TEXT NULL,
 status ENUM('pending','in_progress','completed','failed') NOT NULL DEFAULT 'pending',
 authorization_confirmed TINYINT(1) NOT NULL DEFAULT 0, authorized_at DATETIME NULL, authorized_ip VARCHAR(45) NULL,
 started_at DATETIME NULL, finished_at DATETIME NULL, pages_crawled INT NOT NULL DEFAULT 0,
 requests_sent INT NOT NULL DEFAULT 0, error_message TEXT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 CONSTRAINT fk_scan_targets_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
SET @cols := 'authorization_confirmed,authorized_at,authorized_ip,started_at,finished_at,pages_crawled,requests_sent,error_message';
-- Add scan columns individually, so this migration also upgrades the original table.
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_targets' AND column_name='authorization_confirmed')=0, 'ALTER TABLE scan_targets ADD authorization_confirmed TINYINT(1) NOT NULL DEFAULT 0', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_targets' AND column_name='authorized_at')=0, 'ALTER TABLE scan_targets ADD authorized_at DATETIME NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_targets' AND column_name='authorized_ip')=0, 'ALTER TABLE scan_targets ADD authorized_ip VARCHAR(45) NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_targets' AND column_name='started_at')=0, 'ALTER TABLE scan_targets ADD started_at DATETIME NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_targets' AND column_name='finished_at')=0, 'ALTER TABLE scan_targets ADD finished_at DATETIME NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_targets' AND column_name='pages_crawled')=0, 'ALTER TABLE scan_targets ADD pages_crawled INT NOT NULL DEFAULT 0', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_targets' AND column_name='requests_sent')=0, 'ALTER TABLE scan_targets ADD requests_sent INT NOT NULL DEFAULT 0', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;
SET @sql := IF((SELECT COUNT(*) FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_targets' AND column_name='error_message')=0, 'ALTER TABLE scan_targets ADD error_message TEXT NULL', 'SELECT 1'); PREPARE s FROM @sql; EXECUTE s; DEALLOCATE PREPARE s;

CREATE TABLE IF NOT EXISTS code_scans (
 id INT AUTO_INCREMENT PRIMARY KEY, user_id INT NOT NULL, scan_name VARCHAR(255) NOT NULL,
 original_filename VARCHAR(255) NOT NULL, stored_path VARCHAR(1024) NOT NULL, file_count INT NOT NULL DEFAULT 0,
 scan_type VARCHAR(20) NOT NULL DEFAULT 'full', status ENUM('pending','in_progress','completed','failed') NOT NULL DEFAULT 'pending',
 authorization_confirmed TINYINT(1) NOT NULL DEFAULT 0, authorized_at DATETIME NOT NULL, started_at DATETIME NULL,
 finished_at DATETIME NULL, error_message TEXT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS scan_findings (
 id INT AUTO_INCREMENT PRIMARY KEY, scan_target_id INT NULL, code_scan_id INT NULL,
 vuln_type ENUM('sqli','xss') NOT NULL, severity ENUM('high','medium','low') NOT NULL,
 url_or_file TEXT NOT NULL, parameter_or_line VARCHAR(512) NULL, payload_or_snippet TEXT NULL,
 evidence TEXT NULL, context VARCHAR(255) NULL, recommendation TEXT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(scan_target_id) REFERENCES scan_targets(id) ON DELETE CASCADE,
 FOREIGN KEY(code_scan_id) REFERENCES code_scans(id) ON DELETE CASCADE,
 INDEX idx_findings_target(scan_target_id), INDEX idx_findings_code(code_scan_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS settings (`key` VARCHAR(100) PRIMARY KEY, `value` TEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
INSERT IGNORE INTO settings(`key`,`value`) VALUES('lab_mode','0');
CREATE TABLE IF NOT EXISTS audit_log (
 id BIGINT AUTO_INCREMENT PRIMARY KEY, user_id INT NULL, action VARCHAR(100) NOT NULL,
 details TEXT NULL, ip VARCHAR(45) NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL, INDEX idx_audit_created(created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
