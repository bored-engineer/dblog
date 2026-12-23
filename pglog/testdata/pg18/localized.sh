# Sourced by generate.sh for the localized capture, with $psql set. The
# server logs in German; these sessions log in languages whose labels are
# spaced differently or whose position suffix wraps the number.
for lang in fr_FR tr_TR ja_JP ko_KR ru_RU; do
	PGOPTIONS="-c lc_messages=$lang.UTF-8" PGAPPNAME="app-$lang" \
		$psql -h 127.0.0.1 -U postgres -d postgres -f "$HERE/localized.sql" >/dev/null 2>&1 || true
done
