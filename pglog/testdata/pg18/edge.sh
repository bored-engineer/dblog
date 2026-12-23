# Sourced by generate.sh for the edge capture, with $psql set. Logs a
# backtrace (backtrace_functions = 'int4div'), statements holding carriage
# returns, and bytes that are not valid UTF-8 from a SQL_ASCII database.
$psql -h 127.0.0.1 -U postgres -d postgres -c 'SELECT 1/0' >/dev/null 2>&1 || true
$psql -h 127.0.0.1 -U postgres -d postgres -c "$(printf "SELECT 'crlf\r\nline' AS a,\r\n 1/0")" >/dev/null 2>&1 || true
$psql -h 127.0.0.1 -U postgres -d postgres -c "$(printf "SELECT 'bare\rcr' AS a, 'tab\there' AS b")" >/dev/null 2>&1
$psql -h 127.0.0.1 -U postgres -d postgres -c "CREATE DATABASE ascii_db ENCODING 'SQL_ASCII' TEMPLATE template0 LC_COLLATE 'C' LC_CTYPE 'C'" >/dev/null 2>&1
$psql -h 127.0.0.1 -U postgres -d ascii_db -c "$(printf "SELECT 'latin1 caf\xe9 \xff\xfe' AS bytes")" >/dev/null 2>&1
$psql -h 127.0.0.1 -U postgres -d ascii_db -c "$(printf "SELECT nosuch_caf\xe9")" >/dev/null 2>&1 || true
