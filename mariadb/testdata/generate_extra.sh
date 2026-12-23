#!/bin/sh
# Captures the Percona, MySQL 5.7, log_sink_json and crash samples. Requires
# Docker; the 5.7 image is amd64 only.
set -eu
cd "$(dirname "$0")"
mkdir -p percona mysql57 mysql
id=
trap '[ -z "$id" ] || docker rm -f "$id" >/dev/null' EXIT

start() { # docker run arguments
    id=$(docker run -d --network none --hostname log-test -e MYSQL_ALLOW_EMPTY_PASSWORD=yes -e PERCONA_TELEMETRY_DISABLE=1 "$@")
    until docker exec "$id" sh -c 'case "$(cat /proc/1/comm)" in mysqld) exit 0;; *) exit 1;; esac' && query -e 'SELECT 1' >/dev/null 2>&1; do
        [ "$(docker inspect -f '{{.State.Running}}' "$id")" = true ]
        sleep 2
    done
}
stop() { docker rm -f "$id" >/dev/null; id=; }
query() { docker exec -i "$id" mysql -uroot "$@"; }
session() {
    query --force >/dev/null 2>&1 <<'SQL' || true
USE mysql;
SELECT 42 AS answer;
SELECT 'first
second, "quoted"' AS multiline;
SELECT * FROM nope.missing;
SQL
}
# The records from the last line matching a pattern, skipping initialization.
from_last() { awk -v re="$1" '$0 ~ re { buf = "" } { buf = buf $0 "\n" } END { printf "%s", buf }'; }

for fmt in OLD NEW JSON CSV; do
    start percona/percona-server:8.0 --skip-networking --plugin-load-add=audit_log.so \
        "--loose-audit-log-format=$fmt" --loose-audit-log-file=/tmp/audit.log --log-error=/tmp/error.log
    query -e "SET GLOBAL slow_query_log_file='/tmp/slow.log', long_query_time=0, log_slow_verbosity='full', slow_query_log=ON"
    session
    query -e "SET GLOBAL slow_query_log=OFF"
    sleep 3
    case $fmt in
    OLD) docker exec "$id" cat /tmp/audit.log | from_last '^<[?]xml' >percona/audit_old.xml ;;
    NEW) docker exec "$id" cat /tmp/audit.log | from_last '^<[?]xml' >percona/audit_new.xml ;;
    JSON) docker exec "$id" cat /tmp/audit.log | from_last '"name":"Audit"' >percona/audit.jsonl ;;
    CSV) docker exec "$id" cat /tmp/audit.log | from_last '^"Audit",' >percona/audit.csv ;;
    esac
    docker exec "$id" cat /tmp/slow.log >percona/slow.log
    stop
done

for fmt in JSON NEW; do
    start percona/percona-server:8.4 --skip-networking "--loose-audit-log-filter.format=$fmt" \
        --loose-audit-log-filter.file=/tmp/audit.log --log-error=/tmp/error.log
    query mysql -e 'source /usr/share/percona-server/audit_log_filter_linux_install.sql'
    query -e "SELECT audit_log_filter_set_filter('all', '{\"filter\": {\"log\": true}}'); SELECT audit_log_filter_set_user('%', 'all')" >/dev/null
    session
    sleep 3
    case $fmt in
    JSON) docker exec "$id" cat /tmp/audit.log >percona/audit_filter.json ;;
    NEW) docker exec "$id" cat /tmp/audit.log >percona/audit_filter.xml ;;
    esac
    stop
done

start --platform linux/amd64 mysql:5.7 --skip-networking --log-error=/tmp/error.log
query -e "SET GLOBAL general_log_file='/tmp/general.log', slow_query_log_file='/tmp/slow.log', long_query_time=0, general_log=ON, slow_query_log=ON"
query -e "USE mysql; SELECT 42 AS answer; SELECT 'first
second' AS multiline; SET GLOBAL slow_query_log=OFF, general_log=OFF" >/dev/null
for kind in general slow error; do
    docker exec "$id" cat "/tmp/$kind.log" >"mysql57/$kind.log"
done
stop

start mysql:8.4 --skip-networking --log-error=/tmp/error.log
query -e "INSTALL COMPONENT 'file://component_log_sink_json'; SET GLOBAL log_error_services='log_filter_internal; log_sink_internal; log_sink_json', log_error_verbosity=3, innodb_buffer_pool_size=268435456, gtid_mode=OFF_PERMISSIVE"
sleep 3
# Crash the server to capture the handler's report.
docker exec "$id" sh -c 'kill -SEGV 1'
docker wait "$id" >/dev/null
docker cp "$id:/tmp/error.log" mysql/crash.log
docker cp "$id:/tmp/error.log.00.json" mysql/error.json
stop
