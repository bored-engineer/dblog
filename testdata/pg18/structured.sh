# Sourced by generate.sh for the structured capture, with $psql set. Only a
# superuser can change the auto_explain plan format.
for format in json yaml xml; do
	echo "SELECT \$1::text \\bind '$format' \\g" |
		PGOPTIONS="-c auto_explain.log_format=$format" $psql -h 127.0.0.1 -U postgres -d postgres >/dev/null 2>&1 || true
done
