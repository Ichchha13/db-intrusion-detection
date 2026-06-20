-- ============================================================================
--  02_signatures.sql  :  Attack categories + detection signatures
--  Patterns are POSIX-class regex tested against LOWER(raw_input) in MySQL.
--  NOTE on quoting: a single quote inside a string literal is written as ''.
--                   Literal '(' '.' '*' are written as [(] [.] [*] so we
--                   never need backslashes (keeps the SQL clean & portable).
-- ============================================================================
USE ids_db;

-- ----------------------------------------------------------------------------
-- Attack categories
-- ----------------------------------------------------------------------------
INSERT INTO attack_types (type_code, type_name, description, default_severity) VALUES
('TAUTOLOGY','Boolean Tautology','Always-true conditions e.g. OR 1=1','high'),
('UNION',    'UNION-based',       'UNION SELECT to exfiltrate columns', 'critical'),
('COMMENT',  'Comment Injection', 'SQL comment markers used to truncate query','medium'),
('STACKED',  'Stacked Query',     'Piggy-backed second statement after ;','critical'),
('TIMEBLIND','Time-based Blind',  'SLEEP/BENCHMARK/WAITFOR delay probing','high'),
('SCHEMA',   'Schema Probing',    'Access to metadata tables/catalogs','high'),
('DESTRUCT', 'Destructive',       'DROP / TRUNCATE of tables or databases','critical'),
('FILEOS',   'File / OS Access',  'LOAD_FILE, OUTFILE, xp_cmdshell etc.','critical'),
('OBFUSCATE','Obfuscation',       'CHAR()/hex/CONCAT used to hide payload','medium');

-- ----------------------------------------------------------------------------
-- Signatures  (each maps to one attack_type via a sub-select on type_code)
-- ----------------------------------------------------------------------------
INSERT INTO attack_signatures (type_id, pattern, description) VALUES
-- Boolean tautologies:  or 1=1 ,  or 'a'='a ,  and 2 > 1
((SELECT type_id FROM attack_types WHERE type_code='TAUTOLOGY'),
 '(or|and)[[:space:]]+[[:alnum:]''"]+[[:space:]]*[=<>]+[[:space:]]*[[:alnum:]''"]+',
 'OR/AND comparison forming an always-true condition'),
((SELECT type_id FROM attack_types WHERE type_code='TAUTOLOGY'),
 '[''"][[:space:]]*=[[:space:]]*[''"]',
 'Quoted equality such as ''=''  /  "="'),

-- UNION based
((SELECT type_id FROM attack_types WHERE type_code='UNION'),
 'union[[:space:]]+(all[[:space:]]+)?select',
 'UNION [ALL] SELECT'),

-- Comment markers
((SELECT type_id FROM attack_types WHERE type_code='COMMENT'),
 '(--|#|/[*])',
 'SQL comment used to truncate the rest of the query'),

-- Stacked / piggy-backed queries
((SELECT type_id FROM attack_types WHERE type_code='STACKED'),
 ';[[:space:]]*(drop|insert|update|delete|create|alter|truncate|grant)',
 'Second statement chained after a semicolon'),

-- Time-based blind
((SELECT type_id FROM attack_types WHERE type_code='TIMEBLIND'),
 '(sleep[[:space:]]*[(]|benchmark[[:space:]]*[(]|waitfor[[:space:]]+delay|pg_sleep[[:space:]]*[(])',
 'Delay functions used for blind injection'),

-- Schema / metadata probing
((SELECT type_id FROM attack_types WHERE type_code='SCHEMA'),
 '(information_schema|sysobjects|syscolumns|mysql[.]user|pg_catalog)',
 'Access to database metadata / system catalogs'),

-- Destructive
((SELECT type_id FROM attack_types WHERE type_code='DESTRUCT'),
 '(drop|truncate)[[:space:]]+(table|database|schema)',
 'DROP / TRUNCATE of a table or database'),

-- File / OS access
((SELECT type_id FROM attack_types WHERE type_code='FILEOS'),
 '(load_file[[:space:]]*[(]|into[[:space:]]+outfile|into[[:space:]]+dumpfile|xp_cmdshell)',
 'File read/write or OS command execution via SQL'),

-- Obfuscation
((SELECT type_id FROM attack_types WHERE type_code='OBFUSCATE'),
 '(char[[:space:]]*[(]|0x[[:xdigit:]]{4,}|concat[[:space:]]*[(])',
 'CHAR()/hex/CONCAT used to obfuscate the payload');
