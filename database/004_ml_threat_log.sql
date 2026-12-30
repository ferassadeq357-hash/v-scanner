-- Machine-learning interceptor tables (report Tables 4 and 5).
-- Import once into the vscanner database after 001_security_scanner.sql.
CREATE TABLE IF NOT EXISTS threat_log (
 log_id INT AUTO_INCREMENT PRIMARY KEY,
 `timestamp` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 ip_address VARCHAR(45) NULL,
 user_id INT NULL,
 source_field VARCHAR(100) NULL,
 raw_payload TEXT NOT NULL,
 attack_type VARCHAR(15) NOT NULL,          -- final decision: Benign, SQLi, XSS or Error
 model_label VARCHAR(15) NULL,              -- raw Random Forest label before the threshold
 confidence DECIMAL(5,2) NULL,              -- percent, e.g. 98.67
 http_status SMALLINT NOT NULL,             -- 200 allowed, 403 blocked
 elapsed_ms INT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL,
 INDEX idx_threat_time(`timestamp`), INDEX idx_threat_type(attack_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS payload_features (
 feature_id INT AUTO_INCREMENT PRIMARY KEY,
 log_id INT NOT NULL,
 special_char_ratio DECIMAL(4,3) NOT NULL,
 sql_keyword_count INT NOT NULL,
 html_tag_count INT NOT NULL,
 all_features TEXT NULL,                    -- JSON of all 19 features used by the model
 FOREIGN KEY(log_id) REFERENCES threat_log(log_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
