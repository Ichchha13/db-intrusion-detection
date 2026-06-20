-- ============================================================================
--  03_triggers_procedures.sql  :  The "brain" of the IDS
--    * fn_match_signature  - returns the matching signature for an input
--    * fn_is_blocked       - is an IP currently blocked?
--    * trg_logs_before_ins - classifies every row on the way IN
--    * trg_logs_after_ins  - records the attack + evaluates auto-block
--    * sp_evaluate_block   - applies the blocklist rule
-- ============================================================================
USE ids_db;

DROP FUNCTION  IF EXISTS fn_match_signature;
DROP FUNCTION  IF EXISTS fn_is_blocked;
DROP PROCEDURE IF EXISTS sp_evaluate_block;
DROP TRIGGER   IF EXISTS trg_logs_before_ins;
DROP TRIGGER   IF EXISTS trg_logs_after_ins;

DELIMITER $$

-- ----------------------------------------------------------------------------
-- FUNCTION fn_match_signature(input)
--   Returns the signature_id of the highest-severity active signature whose
--   regex matches the input, or NULL if the input looks clean.
-- ----------------------------------------------------------------------------
CREATE FUNCTION fn_match_signature(p_input TEXT)
RETURNS INT
DETERMINISTIC
READS SQL DATA
BEGIN
    DECLARE v_done       INT DEFAULT 0;
    DECLARE v_sig_id     INT;
    DECLARE v_pattern    VARCHAR(255);
    DECLARE v_match      INT DEFAULT NULL;
    DECLARE v_text       TEXT;

    -- Cursor walks signatures, most severe first, so the worst match wins.
    DECLARE cur CURSOR FOR
        SELECT s.signature_id, s.pattern
        FROM   attack_signatures s
        JOIN   attack_types t ON s.type_id = t.type_id
        WHERE  s.is_active = 1
        ORDER  BY FIELD(t.default_severity,'critical','high','medium','low'),
                  s.signature_id;
    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_done = 1;

    SET v_text = LOWER(p_input);

    OPEN cur;
    read_loop: LOOP
        FETCH cur INTO v_sig_id, v_pattern;
        IF v_done = 1 THEN
            LEAVE read_loop;
        END IF;
        IF v_text REGEXP v_pattern THEN
            SET v_match = v_sig_id;
            LEAVE read_loop;            -- first (most severe) hit is enough
        END IF;
    END LOOP;
    CLOSE cur;

    RETURN v_match;
END$$

-- ----------------------------------------------------------------------------
-- FUNCTION fn_is_blocked(ip)  ->  1 if the IP has an active, unexpired block
-- ----------------------------------------------------------------------------
CREATE FUNCTION fn_is_blocked(p_ip VARCHAR(45))
RETURNS TINYINT
DETERMINISTIC
READS SQL DATA
BEGIN
    DECLARE v_cnt INT;
    SELECT COUNT(*) INTO v_cnt
    FROM   blocked_ips
    WHERE  ip_address = p_ip
      AND  is_active  = 1
      AND  (expires_at IS NULL OR expires_at > NOW());
    RETURN IF(v_cnt > 0, 1, 0);
END$$

-- ----------------------------------------------------------------------------
-- PROCEDURE sp_evaluate_block(ip)
--   Counts recent confirmed attacks from the IP inside the configured window;
--   if the threshold is reached, inserts/refreshes an auto-block entry.
-- ----------------------------------------------------------------------------
CREATE PROCEDURE sp_evaluate_block(IN p_ip VARCHAR(45))
BEGIN
    DECLARE v_threshold INT;
    DECLARE v_window    INT;
    DECLARE v_duration  INT;
    DECLARE v_count     INT;

    SELECT CAST(setting_value AS UNSIGNED) INTO v_threshold
        FROM config_settings WHERE setting_key = 'block_threshold';
    SELECT CAST(setting_value AS UNSIGNED) INTO v_window
        FROM config_settings WHERE setting_key = 'block_window_minutes';
    SELECT CAST(setting_value AS UNSIGNED) INTO v_duration
        FROM config_settings WHERE setting_key = 'block_duration_minutes';

    SELECT COUNT(*) INTO v_count
    FROM   detected_attacks
    WHERE  ip_address = p_ip
      AND  detected_at >= (NOW() - INTERVAL v_window MINUTE);

    IF v_count >= v_threshold THEN
        INSERT INTO blocked_ips
            (ip_address, reason, attack_count, blocked_at, expires_at, is_active)
        VALUES
            (p_ip,
             CONCAT('Auto-blocked: ', v_count, ' attacks in ', v_window, ' min'),
             v_count, NOW(), NOW() + INTERVAL v_duration MINUTE, 1)
        ON DUPLICATE KEY UPDATE
            attack_count = v_count,
            reason       = VALUES(reason),
            blocked_at   = NOW(),
            expires_at   = NOW() + INTERVAL v_duration MINUTE,
            is_active    = 1;
    END IF;
END$$

-- ----------------------------------------------------------------------------
-- TRIGGER (BEFORE INSERT): classify the row before it is stored
-- ----------------------------------------------------------------------------
CREATE TRIGGER trg_logs_before_ins
BEFORE INSERT ON query_logs
FOR EACH ROW
BEGIN
    DECLARE v_sig INT;
    SET v_sig = fn_match_signature(NEW.raw_input);
    IF v_sig IS NOT NULL THEN
        SET NEW.is_malicious         = 1;
        SET NEW.matched_signature_id = v_sig;
        SET NEW.severity = (
            SELECT t.default_severity
            FROM   attack_signatures s
            JOIN   attack_types t ON s.type_id = t.type_id
            WHERE  s.signature_id = v_sig
        );
    END IF;
END$$

-- ----------------------------------------------------------------------------
-- TRIGGER (AFTER INSERT): record the attack and re-evaluate the blocklist
-- ----------------------------------------------------------------------------
CREATE TRIGGER trg_logs_after_ins
AFTER INSERT ON query_logs
FOR EACH ROW
BEGIN
    IF NEW.is_malicious = 1 THEN
        INSERT INTO detected_attacks
            (log_id, signature_id, ip_address, severity)
        VALUES
            (NEW.log_id, NEW.matched_signature_id, NEW.ip_address, NEW.severity);
        CALL sp_evaluate_block(NEW.ip_address);
    END IF;
END$$

DELIMITER ;
