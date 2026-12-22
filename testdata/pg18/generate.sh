#!/bin/bash
# Regenerates the fixtures in this directory from a real PostgreSQL server.
# Each subdirectory holds the stderr, csvlog and jsonlog output of the same
# events under one log_line_prefix. Requires PostgreSQL 18; set PG_BIN to
# its bin directory if initdb is not on PATH. The pgaudit-* captures also
# need pgAudit 18 installed for that server, and the localized capture
# needs PostgreSQL built with NLS and the de_DE, fr_FR, tr_TR, ja_JP, ko_KR
# and ru_RU UTF-8 locales. Set CAPTURES to a space-separated list of
# capture names to regenerate only those.
#
#   testdata/pg18/generate.sh
#   CAPTURES='edge localized' testdata/pg18/generate.sh
set -euo pipefail
export LC_ALL=C
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${PG_BIN:+$PG_BIN/}
WORK=$(mktemp -d)
DATA=$WORK/data
PORT=${PG_PORT:-54329}
trap '"${BIN}pg_ctl" -D "$DATA" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT

"${BIN}initdb" -D "$DATA" --username=postgres --auth=trust --no-locale --encoding=UTF8 >/dev/null
cat >>"$DATA/postgresql.conf" <<CONF
port = $PORT
listen_addresses = '127.0.0.1,::1'
unix_socket_directories = ''
logging_collector = on
log_destination = 'stderr,csvlog,jsonlog'
log_directory = 'log'
log_rotation_age = 0
log_rotation_size = 0
log_timezone = 'UTC'
lc_messages = 'C'
log_statement = 'all'
log_connections = on
log_disconnections = on
log_error_verbosity = verbose
compute_query_id = on
log_min_messages = info
log_checkpoints = on
CONF

capture() {
	local name=$1 prefix=$2 opts=${3:-} workload=${4:-workload}
	if [ -n "${CAPTURES:-}" ] && [[ " $CAPTURES " != *" $name "* ]]; then
		return
	fi
	rm -rf "$DATA/log"
	"${BIN}pg_ctl" -D "$DATA" -o "-c log_line_prefix='$prefix' $opts" -w -l "$WORK/startup.log" start >/dev/null
	local psql="${BIN}psql -X -q -p $PORT"
	if [ ! -f "$WORK/setup.done" ]; then
		$psql -h 127.0.0.1 -U postgres -d postgres -f "$HERE/setup.sql" >/dev/null 2>&1
		touch "$WORK/setup.done"
	fi
	if [ "$workload" = pgaudit ]; then
		$psql -h 127.0.0.1 -U postgres -d 'my:db' -f "$HERE/pgaudit-setup.sql" >/dev/null 2>&1
	fi
	PGAPPNAME='my:app' $psql -h 127.0.0.1 -U 'alice@example.com' -d 'my:db' -f "$HERE/$workload.sql" >/dev/null 2>&1 || true
	if [ -f "$HERE/$name.sh" ]; then
		. "$HERE/$name.sh"
	fi
	PGAPPNAME='LOG' $psql -h ::1 -U postgres -d postgres -c 'SELECT 1' >/dev/null 2>&1
	PGAPPNAME='' $psql -h ::1 -U postgres -d postgres -c 'SELECT 2' >/dev/null 2>&1
	$psql -h 127.0.0.1 -U postgres -d no_such_db -c 'SELECT 1' >/dev/null 2>&1 || true
	$psql -h 127.0.0.1 -U postgres -d postgres -c 'CHECKPOINT' >/dev/null 2>&1
	"${BIN}pg_ctl" -D "$DATA" -m fast -w stop >/dev/null
	mkdir -p "$HERE/$name"
	for ext in log csv json; do
		sed "s|$DATA|/var/lib/postgresql/18/data|g" "$DATA"/log/*."$ext" >"$HERE/$name/postgresql.$ext"
	done
}

capture verbose '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:'
capture simple '%t:%r:%u@%d:[%p]:'
capture standard '%m [%p] '
capture terse '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:' '-c log_error_verbosity=default'
capture edge '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:' "-c backtrace_functions=int4div"
capture localized '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:' "-c lc_messages=de_DE.UTF-8"
capture structured '%m:%r:%u@%d:[%p]:' "-c log_statement=none -c log_min_duration_statement=0 -c shared_preload_libraries=auto_explain -c auto_explain.log_min_duration=0" structured

# pgAudit captures need the extension built for this server.
if ls "$("${BIN}pg_config" --pkglibdir)"/pgaudit.* >/dev/null 2>&1; then
	audit="-c shared_preload_libraries=pgaudit -c pgaudit.log=all -c pgaudit.log_catalog=off"
	audit="$audit -c pgaudit.log_rows=on -c pgaudit.log_parameter=on -c pgaudit.log_relation=on -c pgaudit.role=auditor"
	capture pgaudit-rds '%t:%r:%u@%d:[%p]:' "$audit -c log_error_verbosity=default" pgaudit
	capture pgaudit-verbose '%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:' "$audit" pgaudit
else
	echo "pgaudit is not installed for this server; skipping the pgAudit captures" >&2
fi
