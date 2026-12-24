package ingest_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/bored-engineer/dblog/ingest"
	"github.com/parquet-go/parquet-go"
)

func TestClassifyCloudLoggingPath(t *testing.T) {
	cases := []struct {
		path      string
		supported bool
		family    ingest.EngineFamily
		format    string
	}{
		{"cloudsql.googleapis.com/postgres.log/2026/12/23/22:00:00_22:59:59_S0.json", true, ingest.EnginePostgres, "text"},
		{"alloydb.googleapis.com/postgres.log/2026/12/23/22:00:00_22:59:59_S0.json", true, ingest.EnginePostgres, "text"},
		{"cloudsql.googleapis.com/mysql.err/2026/12/23/22:00:00_22:59:59_S0.json", true, ingest.EngineMariaDB, "error"},
		{"cloudsql.googleapis.com/mysql-general.log/2026/12/23/22:00:00_22:59:59_S0.json", true, ingest.EngineMariaDB, "general"},
		{"cloudsql.googleapis.com/mysql-slow.log/2026/12/23/22:00:00_22:59:59_S0.json", true, ingest.EngineMariaDB, "slow"},
		{"cloudsql.googleapis.com/sqlserver.err/2026/12/23/22:00:00_22:59:59_S0.json", true, ingest.EngineSQLServer, "error"},
		{"cloudsql.googleapis.com/sqlagent.out/2026/12/23/22:00:00_22:59:59_S0.json", true, ingest.EngineSQLServer, "agent"},
		{"cloudaudit.googleapis.com/data_access/2026/12/23/22:00:00_22:59:59_S0.json", true, "", "data_access"},
		{"cloudaudit.googleapis.com/activity/2026/12/23/22:00:00_22:59:59_S0.json", false, "", ""},
		{"cloudsql.googleapis.com/postgres.log/2026/12/23/22:00:00_22:59:59_S0.parquet", false, "", ""},
	}
	for _, tc := range cases {
		got := ingest.ClassifyCloudLoggingPath(tc.path)
		if got.Supported != tc.supported || got.EngineFamily != tc.family || got.Format != tc.format {
			t.Errorf("ClassifyCloudLoggingPath(%q) = %+v, want supported=%v family=%q format=%q",
				tc.path, got, tc.supported, tc.family, tc.format)
		}
	}
}

type memWriteCloser struct {
	bytes.Buffer
}

func (m *memWriteCloser) Close() error { return nil }

func TestConvertCloudLoggingDemuxPostgres(t *testing.T) {
	ndjson := strings.Join([]string{
		`{"logName":"projects/proj-a/logs/cloudsql.googleapis.com%2Fpostgres.log","timestamp":"2026-12-23T22:00:01Z","resource":{"type":"cloudsql_database","labels":{"project_id":"proj-a","region":"us-central1","database_id":"proj-a:pg-1"}},"textPayload":"2026-12-23 22:00:01.000 UTC [101]: [1-1] db=app,user=alice LOG:  statement: SELECT 1"}`,
		`{"logName":"projects/proj-b/logs/cloudsql.googleapis.com%2Fpostgres.log","timestamp":"2026-12-23T22:00:02Z","resource":{"type":"cloudsql_database","labels":{"project_id":"proj-b","region":"europe-west1","database_id":"proj-b:pg-2"}},"textPayload":"2026-12-23 22:00:02.000 UTC [202]: [1-1] db=billing,user=bob LOG:  statement: SELECT 2"}`,
		`{"logName":"projects/proj-a/logs/cloudsql.googleapis.com%2Fpostgres.log","timestamp":"2026-12-23T22:00:03Z","resource":{"type":"cloudsql_database","labels":{"project_id":"proj-a","region":"us-central1","database_id":"proj-a:pg-1"}},"textPayload":"2026-12-23 22:00:03.000 UTC [101]: [2-1] db=app,user=alice LOG:  statement: SELECT 3"}`,
	}, "\n") + "\n"

	objPath := "cloudsql.googleapis.com/postgres.log/2026/12/23/22:00:00_22:59:59_S0.json"
	written := make(map[string]*memWriteCloser)
	res, err := ingest.ConvertCloudLogging(context.Background(), strings.NewReader(ndjson), ingest.CloudLoggingOptions{
		ObjectPath:  objPath,
		Kind:        ingest.ClassifyCloudLoggingPath(objPath),
		SkipInvalid: true,
	}, func(_ context.Context, key string) (io.WriteCloser, error) {
		m := &memWriteCloser{}
		written[key] = m
		return m, nil
	})
	if err != nil {
		t.Fatalf("ConvertCloudLogging failed: %v", err)
	}
	if len(res.Outputs) != 2 {
		t.Fatalf("expected 2 demultiplexed outputs, got %d: %+v", len(res.Outputs), res.Outputs)
	}

	wantA := "proj-a/us-central1/pg-1/" + objPath + ".parquet"
	wantB := "proj-b/europe-west1/pg-2/" + objPath + ".parquet"
	for key, wantRows := range map[string]int64{wantA: 2, wantB: 1} {
		buf, ok := written[key]
		if !ok {
			t.Fatalf("missing output key %q", key)
		}
		pf, err := parquet.OpenFile(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatalf("open parquet %q: %v", key, err)
		}
		if pf.NumRows() != wantRows {
			t.Errorf("%q rows = %d, want %d", key, pf.NumRows(), wantRows)
		}
	}
}

func TestConvertCloudLoggingDataAccessMixed(t *testing.T) {
	ndjson := strings.Join([]string{
		`{"logName":"projects/p1/logs/cloudaudit.googleapis.com%2Fdata_access","timestamp":"2026-12-23T22:01:00Z","resource":{"type":"cloudsql_database","labels":{"project_id":"p1","region":"us-east1","database_id":"p1:pg-audit"}},"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","request":{"@type":"type.googleapis.com/google.cloud.sql.audit.v1.PgAuditEntry","auditClass":"READ","auditType":"SESSION","command":"SELECT","database":"db1","databaseSessionId":"100","statementId":"1","substatementId":"1","user":"alice","chunkCount":"1","chunkIndex":"1","parameter":"[none]","statement":"SELECT 1"}}}`,
		`{"logName":"projects/p2/logs/cloudaudit.googleapis.com%2Fdata_access","timestamp":"2026-12-23T22:01:01Z","resource":{"type":"cloudsql_database","labels":{"project_id":"p2","region":"us-west1","database_id":"p2:my-audit"}},"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","request":{"@type":"type.googleapis.com/google.cloud.sql.audit.v1.MysqlAuditEntry","msgType":"activity","date":"2026-12-23T22:01:01Z","threadId":"10","queryId":"20","user":"root","host":"localhost","ip":"","cmd":"select","query":"SELECT 1"}}}`,
		`{"logName":"projects/p3/logs/cloudaudit.googleapis.com%2Fdata_access","timestamp":"2026-12-23T22:01:02Z","resource":{"type":"gcs_bucket"},"protoPayload":{"methodName":"storage.objects.get"}}`,
	}, "\n") + "\n"

	objPath := "cloudaudit.googleapis.com/data_access/2026/12/23/22:00:00_22:59:59_S0.json"
	var mu sync.Mutex
	written := make(map[string]*memWriteCloser)
	res, err := ingest.ConvertCloudLogging(context.Background(), strings.NewReader(ndjson), ingest.CloudLoggingOptions{
		ObjectPath:  objPath,
		Kind:        ingest.ClassifyCloudLoggingPath(objPath),
		SkipInvalid: true,
	}, func(_ context.Context, key string) (io.WriteCloser, error) {
		mu.Lock()
		defer mu.Unlock()
		m := &memWriteCloser{}
		written[key] = m
		return m, nil
	})
	if err != nil {
		t.Fatalf("ConvertCloudLogging data_access failed: %v", err)
	}
	if len(res.Outputs) != 2 {
		t.Fatalf("expected 2 outputs (pgaudit + mysqlaudit), got %d: %+v", len(res.Outputs), res.Outputs)
	}

	wantPG := "p1/us-east1/pg-audit/" + objPath + ".pgaudit.parquet"
	wantMY := "p2/us-west1/my-audit/" + objPath + ".mysqlaudit.parquet"
	for _, key := range []string{wantPG, wantMY} {
		buf, ok := written[key]
		if !ok {
			t.Fatalf("missing expected key %q", key)
		}
		pf, err := parquet.OpenFile(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatalf("invalid parquet for %q: %v", key, err)
		}
		if pf.NumRows() != 1 {
			t.Errorf("%q rows = %d, want 1", key, pf.NumRows())
		}
	}
}
