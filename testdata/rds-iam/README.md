# RDS IAM authentication capture

Logs from an Amazon RDS for PostgreSQL 18.7 instance with IAM database
authentication enabled, `log_destination = 'csvlog'` (which RDS writes
alongside stderr), `log_connections = all`, `log_disconnections = on` and
`log_statement = all`. RDS's default `log_line_prefix`,
`%t:%r:%u@%d:[%p]:`, was left unchanged. The session logged in with a valid IAM token,
a garbage token, another user's token, a token for a user without
`rds_iam`, a token for a nonexistent user, without SSL, and five times in
a row reusing one token.

RDS authenticates IAM users through a PAM module that calls a local
`rdsauthproxy` service with libcurl's verbose output enabled, so each IAM
login leaves an unprefixed curl trace (`* Host rdsauthproxy:1108 was
resolved.`, `> POST /authenticateRequest HTTP/1.1`, `< HTTP/1.1 200 OK`,
...) in the stderr log. Other sessions' entries can appear in the middle
of a trace. csvlog does not contain the trace.

The files were fetched with `aws rds download-db-log-file-portion`, which
drops the carriage returns that end the trace's HTTP header lines on the
server (CloudWatch Logs keeps them); the tests add them back to check
both forms. The only edit is the client address, replaced with
203.0.113.10. The stderr log starts before RDS turned on csvlog, so it
has 13 startup entries csvlog lacks.
