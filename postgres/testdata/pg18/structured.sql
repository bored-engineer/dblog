-- Every message the statement and autoexplain packages parse.
\set lines 'two\nlines'
-- extended protocol: parse, bind and execute with bound parameters
SELECT $1::int + $2::int, $3::text,
	$4::text \bind 1 2 'it''s, a "test"' :lines \g
SELECT count(*) FROM pg_class WHERE relname = $1 \parse s1
\bind_named s1 pg_class \g
-- large object calls use the fastpath protocol
\lo_import /dev/null
\lo_unlink :LASTOID
-- statement text that ends like an error position
SELECT 1 -- look at character 12
\g
