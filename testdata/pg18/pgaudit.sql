\set ON_ERROR_STOP 0
CREATE TABLE IF NOT EXISTS accounts (id int PRIMARY KEY, name text, note text);
TRUNCATE accounts;
GRANT SELECT, INSERT, UPDATE, DELETE ON accounts TO auditor;
-- WRITE with values containing commas, quotes and a newline
INSERT INTO accounts VALUES (1, 'alice', 'a, "quoted" note'), (2, 'bob', E'multi\nline');
-- READ with a multi-line statement containing a tab; SESSION and OBJECT
SELECT id,
	name
  FROM accounts
 WHERE note LIKE '%,%';
UPDATE accounts SET note = 'x' WHERE id = 2;
DELETE FROM accounts WHERE id = 99;
-- extended protocol: bound parameters, including a comma and quotes
SELECT $1::int + $2::int, $3::text \bind 1 2 'comma, "quote"' \g
SELECT name FROM accounts WHERE id = $1 \bind 1 \g
-- FUNCTION and statements run inside it (substatements)
CREATE OR REPLACE FUNCTION count_accounts() RETURNS bigint LANGUAGE plpgsql AS $$
BEGIN
  RETURN (SELECT count(*) FROM accounts);
END $$;
SELECT count_accounts();
DO $$ BEGIN PERFORM count(*) FROM accounts; END $$;
-- ROLE and MISC
GRANT SELECT ON accounts TO PUBLIC;
REVOKE SELECT ON accounts FROM PUBLIC;
SET work_mem = '8MB';
-- an error after an audited statement
SELECT 1/0;
BEGIN;
INSERT INTO accounts VALUES (3, 'carol', NULL);
ROLLBACK;
