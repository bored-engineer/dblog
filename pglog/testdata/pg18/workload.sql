\set ON_ERROR_STOP 0
CREATE TABLE IF NOT EXISTS t (id int PRIMARY KEY, note text);
TRUNCATE t;
INSERT INTO t VALUES (1, 'one');
-- unique violation: DETAIL + STATEMENT + LOCATION
INSERT INTO t VALUES (1, 'dup');
-- syntax error with cursor position
SELET 1;
-- undefined function: HINT
SELECT no_such_fn(1);
-- multi-line statement with an indented tab and commas/quotes
SELECT 'a, "quoted" value',
	id
  FROM t
 WHERE note <> 'x';
-- plpgsql error: CONTEXT and QUERY
CREATE OR REPLACE FUNCTION boom() RETURNS int LANGUAGE plpgsql AS $$
BEGIN
  PERFORM 1 / (SELECT count(*) - count(*) FROM t);
  RETURN 1;
END $$;
SELECT boom();
-- custom multi-line DETAIL and HINT, and a warning/notice
DO $$ BEGIN
  RAISE WARNING 'custom warning' USING DETAIL = E'line one\nline two', HINT = 'a hint';
  RAISE NOTICE 'notice with tab:	done';
  RAISE EXCEPTION 'custom error, with "quotes"' USING DETAIL = E'detail\n\tindented', HINT = E'hint 1\nhint 2', ERRCODE = 'P0001';
END $$;
-- unicode and CRLF inside a statement literal
SELECT 'héllo ☃', E'crlf\r\nend';
-- parallel worker error: leader_pid and backend_type
CREATE TABLE IF NOT EXISTS big AS SELECT g AS a FROM generate_series(1, 200000) g;
SET debug_parallel_query = on;
SET parallel_setup_cost = 0;
SET parallel_tuple_cost = 0;
SELECT sum(1 / (a - a)) FROM big;
RESET debug_parallel_query;
-- transaction with an xid and an error inside it
BEGIN;
INSERT INTO t VALUES (2, 'two');
SELECT 1/0;
ROLLBACK;
-- internal query errors: QUERY line and internal position
CREATE OR REPLACE FUNCTION q() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE 'SELECT nosuchcol
	FROM t';
END $$;
SELECT q();
DO $$ BEGIN PERFORM nosuchcol FROM t; END $$;
