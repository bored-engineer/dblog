#!/bin/sh
set -eu
cd "$(dirname "$0")"
for image in mysql:8.4 mariadb:11.4; do
    db=${image%:*}
    mkdir -p "$db"
    id=$(docker run -d --rm --network none --hostname log-test -e MYSQL_ALLOW_EMPTY_PASSWORD=yes "$image" --skip-networking --log-error=/tmp/error.log)
    trap 'docker stop "$id" >/dev/null' EXIT
    query() { docker exec -i "$id" "$db" -uroot "$@"; }
    until docker exec "$id" sh -c 'case "$(cat /proc/1/comm)" in mysqld|mariadbd) exit 0;; *) exit 1;; esac' && query -e 'SELECT 1' >/dev/null 2>&1; do
        docker inspect "$id" >/dev/null
        sleep 1
    done
    query <<'SQL'
SET GLOBAL general_log_file='/tmp/general.log', slow_query_log_file='/tmp/slow.log';
SET GLOBAL long_query_time=0;
SET GLOBAL general_log=ON, slow_query_log=ON;
SQL
    if [ "$db" = mariadb ]; then
        query -e "INSTALL SONAME 'server_audit'; SET GLOBAL server_audit_file_path='/tmp/audit.log', server_audit_logging=ON"
    fi
    query <<'SQL'
USE mysql;
SELECT 42 AS answer;
SELECT 'first
second' AS multiline;
SET GLOBAL slow_query_log=OFF, general_log=OFF;
SQL
    for kind in general slow error; do
        docker exec "$id" cat "/tmp/$kind.log" > "$db/$kind.log"
    done
    if [ "$db" = mariadb ]; then
        docker exec "$id" cat /tmp/audit.log > "$db/audit.log"
    fi
    docker stop "$id" >/dev/null
    trap - EXIT
done
