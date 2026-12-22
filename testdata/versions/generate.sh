#!/usr/bin/env bash
# Regenerates this directory's captures with the official PostgreSQL images.
# Requires Docker. Pass major versions to regenerate only those:
#
#   testdata/versions/generate.sh
#   testdata/versions/generate.sh 13 17
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- 13 14 15 16 17 18
for major; do
	# The image's BusyBox provides the syslog daemon.
	docker run --rm --hostname db1 --entrypoint bash -e SYSLOG=1 \
		-v "$HERE/capture.sh:/capture.sh:ro" -v "$HERE/pg$major:/out" "postgres:$major-alpine" -c '
			syslogd -O /tmp/syslog -s 0
			mkdir /tmp/capture && chown postgres /tmp/capture
			su-exec postgres bash /capture.sh /tmp/capture 2>/dev/null ||
				gosu postgres bash /capture.sh /tmp/capture
			sleep 1
			cp /tmp/capture/* /out/
			grep "postgres\[" /tmp/syslog | sed "s|/tmp/tmp\.[A-Za-z0-9]*/data|/var/lib/postgresql/data|g" >/out/syslog
			chown -R '"$(id -u):$(id -g)"' /out'
done
