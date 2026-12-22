#!/usr/bin/env bash
# Writes one server version's stderr, csvlog and, from PostgreSQL 15, jsonlog
# output for the same events to the directory $1. Run by generate.sh with that
# version's programs on PATH, as a user other than root. If SYSLOG is set, the
# server also logs to the local syslog daemon.
set -euo pipefail
export LC_ALL=C PGUSER=postgres PGDATABASE=postgres PGHOST=127.0.0.1 PGPORT=${PG_PORT:-54331} PGCONNECT_TIMEOUT=5
OUT=$1
WORK=$(mktemp -d)
DATA=$WORK/data
trap 'pg_ctl -D "$DATA" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
MAJOR=$(postgres --version | sed 's/^[^0-9]*\([0-9]*\).*/\1/')

initdb -D "$DATA" --username=postgres --auth=trust --no-locale --encoding=UTF8 >/dev/null
destination=stderr,csvlog
[ "$MAJOR" -lt 15 ] || destination=$destination,jsonlog
[ -z "${SYSLOG:-}" ] || destination=$destination,syslog
cat >>"$DATA/postgresql.conf" <<CONF
port = $PGPORT
listen_addresses = '127.0.0.1,::1'
unix_socket_directories = ''
logging_collector = on
log_destination = '$destination'
log_directory = 'log'
log_rotation_age = 0
log_rotation_size = 0
log_timezone = 'UTC'
log_line_prefix = '%m [%p]: [%l-1] %quser=%u,db=%d,app=%a,client=%h '
log_connections = on
log_disconnections = on
log_checkpoints = on
log_lock_waits = on
log_temp_files = 0
log_autovacuum_min_duration = 0
log_min_duration_statement = 0
log_parameter_max_length = 5
deadlock_timeout = 100ms
work_mem = 64kB
autovacuum_naptime = 1s
autovacuum_vacuum_threshold = 1
autovacuum_analyze_threshold = 1
CONF
cat >"$DATA/pg_hba.conf" <<CONF
host all pwuser 127.0.0.1/32 md5
host all rejected 127.0.0.1/32 reject
host all all 127.0.0.1/32 trust
CONF
pg_ctl -D "$DATA" -w -l "$WORK/startup.log" start >/dev/null

sql() { psql -X -q -c "$1" >/dev/null 2>&1 || true; }
sql "CREATE ROLE pwuser LOGIN PASSWORD 'right'"
sql "CREATE ROLE rejected LOGIN"
sql "CREATE TABLE t AS SELECT i AS id, 0 AS n FROM generate_series(1, 100) i"

# failed connections
PGPASSWORD=wrong PGUSER=pwuser sql 'SELECT 1'
PGUSER=rejected sql 'SELECT 1'
PGUSER=nobody sql 'SELECT 1'
PGDATABASE=no_such_db sql 'SELECT 1'
PGHOST=::1 sql 'SELECT 1'

# bound parameters longer than log_parameter_max_length
echo "SELECT :a::text, :b::text;" >"$WORK/params.sql"
pgbench -n -t 1 -M extended -D "a=abc" -D "b=longer than five" -f "$WORK/params.sql" >/dev/null 2>&1
psql -X -q >/dev/null 2>&1 <<'SQL'
PREPARE p (int) AS SELECT n FROM t WHERE id = $1;
EXECUTE p(1);
SELECT count(*) FROM (SELECT i FROM generate_series(1, 20000) i ORDER BY i DESC) s;
SQL

# a statement longer than the 900 bytes syslog lines are split at
sql "SELECT '$(printf 'word%s ' $(seq 1 400))' AS long,
	1 AS tabbed"

# a lock wait, then a deadlock
sql 'BEGIN; UPDATE t SET n = 1 WHERE id = 1; SELECT pg_sleep(1); COMMIT' &
sleep 0.4
sql 'UPDATE t SET n = 2 WHERE id = 1'
wait
psql -X -q >/dev/null 2>&1 <<'SQL' &
BEGIN;
UPDATE t SET n = 3 WHERE id = 1;
SELECT pg_sleep(0.6);
UPDATE t SET n = 3 WHERE id = 2;
COMMIT;
SQL
sleep 0.2
psql -X -q >/dev/null 2>&1 <<'SQL' || true
BEGIN;
UPDATE t SET n = 4 WHERE id = 2;
UPDATE t SET n = 4 WHERE id = 1;
COMMIT;
SQL
wait

# a background process whose message quotes another server's FATAL error
sql "CREATE SUBSCRIPTION s CONNECTION 'host=127.0.0.1 port=$PGPORT user=postgres dbname=no@such' PUBLICATION p WITH (connect = false)"
sql 'ALTER SUBSCRIPTION s ENABLE'
sql 'DELETE FROM t WHERE id > 50'
sleep 4
sql 'CHECKPOINT'
pg_ctl -D "$DATA" -m fast -w stop >/dev/null

mkdir -p "$OUT"
for f in "$DATA"/log/*; do
	sed "s|$DATA|/var/lib/postgresql/data|g" "$f" >"$OUT/postgresql.${f##*.}"
done
