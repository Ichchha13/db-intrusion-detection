-- ============================================================================
--  Database Intrusion Detection System (DB-IDS)
--  01_schema.sql  :  Database, tables, keys, indexes
--  Engine: MySQL 8.x  (InnoDB)
-- ============================================================================
--  Run order:  01_schema -> 02_signatures -> 03_triggers_procedures
--              -> 04_views -> (optional) 05_simulate via app/simulate.py
-- ============================================================================

DROP DATABASE IF EXISTS ids_db;
CREATE DATABASE ids_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE ids_db;

-- ----------------------------------------------------------------------------
-- 1. attack_types  (lookup table — 3NF: removes repeating type info)
-- ----------------------------------------------------------------------------
CREATE TABLE attack_types (
    type_id          INT AUTO_INCREMENT PRIMARY KEY,
    type_code        VARCHAR(40)  NOT NULL UNIQUE,
    type_name        VARCHAR(80)  NOT NULL,
    description      VARCHAR(255),
    default_severity ENUM('low','medium','high','critical') NOT NULL DEFAULT 'medium'
) ENGINE=InnoDB;

-- ----------------------------------------------------------------------------
-- 2. attack_signatures  (regex patterns, each linked to one attack_type)
-- ----------------------------------------------------------------------------
CREATE TABLE attack_signatures (
    signature_id INT AUTO_INCREMENT PRIMARY KEY,
    type_id      INT          NOT NULL,
    pattern      VARCHAR(255) NOT NULL,
    description  VARCHAR(255),
    is_active    TINYINT(1)   NOT NULL DEFAULT 1,
    CONSTRAINT fk_sig_type FOREIGN KEY (type_id)
        REFERENCES attack_types(type_id)
) ENGINE=InnoDB;

-- ----------------------------------------------------------------------------
-- 3. app_users  (the demo application table we are "protecting")
-- ----------------------------------------------------------------------------
CREATE TABLE app_users (
    user_id  INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50)  NOT NULL UNIQUE,
    password VARCHAR(100) NOT NULL,           -- plaintext only for the demo target
    role     VARCHAR(20)  NOT NULL DEFAULT 'user'
) ENGINE=InnoDB;

-- ----------------------------------------------------------------------------
-- 4. query_logs  (master log: EVERY input attempt is recorded here)
--    The BEFORE INSERT trigger fills is_malicious / matched_signature_id / severity
-- ----------------------------------------------------------------------------
CREATE TABLE query_logs (
    log_id               BIGINT AUTO_INCREMENT PRIMARY KEY,
    ip_address           VARCHAR(45)  NOT NULL,
    endpoint             VARCHAR(100) NOT NULL,
    raw_input            TEXT         NOT NULL,   -- the user-supplied value(s)
    full_query           TEXT,                    -- the query string that WOULD run
    is_malicious         TINYINT(1)   NOT NULL DEFAULT 0,
    matched_signature_id INT          NULL,
    severity             ENUM('none','low','medium','high','critical')
                                      NOT NULL DEFAULT 'none',
    created_at           DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_log_sig FOREIGN KEY (matched_signature_id)
        REFERENCES attack_signatures(signature_id),
    INDEX idx_log_ip        (ip_address),         -- fast per-IP lookups
    INDEX idx_log_created   (created_at),         -- time-window / trend queries
    INDEX idx_log_malicious (is_malicious)        -- filter attacks quickly
) ENGINE=InnoDB;

-- ----------------------------------------------------------------------------
-- 5. detected_attacks  (audit table: one row per CONFIRMED detection)
-- ----------------------------------------------------------------------------
CREATE TABLE detected_attacks (
    attack_id    BIGINT AUTO_INCREMENT PRIMARY KEY,
    log_id       BIGINT       NOT NULL,
    signature_id INT          NOT NULL,
    ip_address   VARCHAR(45)  NOT NULL,
    severity     ENUM('low','medium','high','critical') NOT NULL,
    detected_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_att_log FOREIGN KEY (log_id)
        REFERENCES query_logs(log_id),
    CONSTRAINT fk_att_sig FOREIGN KEY (signature_id)
        REFERENCES attack_signatures(signature_id),
    INDEX idx_att_ip   (ip_address),
    INDEX idx_att_time (detected_at)
) ENGINE=InnoDB;

-- ----------------------------------------------------------------------------
-- 6. blocked_ips  (auto-managed blocklist, maintained by stored procedure)
-- ----------------------------------------------------------------------------
CREATE TABLE blocked_ips (
    ip_address   VARCHAR(45) PRIMARY KEY,
    reason       VARCHAR(255),
    attack_count INT         NOT NULL DEFAULT 0,
    blocked_at   DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at   DATETIME    NULL,
    is_active    TINYINT(1)  NOT NULL DEFAULT 1
) ENGINE=InnoDB;

-- ----------------------------------------------------------------------------
-- 7. config_settings  (tunable thresholds — avoids hard-coding in logic)
-- ----------------------------------------------------------------------------
CREATE TABLE config_settings (
    setting_key   VARCHAR(50) PRIMARY KEY,
    setting_value VARCHAR(50) NOT NULL
) ENGINE=InnoDB;

-- ----------------------------------------------------------------------------
-- Seed: configuration + demo application users
-- ----------------------------------------------------------------------------
INSERT INTO config_settings (setting_key, setting_value) VALUES
    ('block_threshold',       '5'),    -- # of attacks that triggers a block
    ('block_window_minutes',  '10'),   -- rolling detection window
    ('block_duration_minutes','30');   -- how long a block stays active

INSERT INTO app_users (username, password, role) VALUES
    ('admin', 'admin@123',  'admin'),
    ('alice', 'wonderland', 'user'),
    ('bob',   'builder',    'user');
