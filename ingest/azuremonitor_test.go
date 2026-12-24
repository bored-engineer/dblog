package ingest_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/ingest"
	"github.com/parquet-go/parquet-go"
)

func TestClassifyAzureMonitorBlob(t *testing.T) {
	blobPath := "resourceId=/SUBSCRIPTIONS/11111111-2222-3333-4444-555555555555/RESOURCEGROUPS/MY-RG/PROVIDERS/MICROSOFT.DBFORPOSTGRESQL/FLEXIBLESERVERS/PG-PROD/y=2026/m=12/d=23/h=22/m=00/PT1H.json"
	b := ingest.ClassifyAzureMonitorBlob("insights-logs-postgresqllogs", blobPath)
	if !b.Supported || b.EngineFamily != ingest.EnginePostgres || b.Format != "text" {
		t.Fatalf("unexpected classification: %+v", b)
	}
	if b.Subscription != "11111111-2222-3333-4444-555555555555" || b.ResourceGroup != "my-rg" || b.Instance != "pg-prod" {
		t.Fatalf("unexpected partition fields: %+v", b)
	}
	wantEnd := time.Date(2026, 12, 23, 23, 0, 0, 0, time.UTC)
	if !b.HourEnd.Equal(wantEnd) {
		t.Fatalf("HourEnd = %v, want %v", b.HourEnd, wantEnd)
	}
	if b.IsComplete(time.Date(2026, 12, 23, 23, 5, 0, 0, time.UTC), 10*time.Minute) {
		t.Fatal("should not be complete during 10m grace period")
	}
	if !b.IsComplete(time.Date(2026, 12, 23, 23, 10, 0, 0, time.UTC), 10*time.Minute) {
		t.Fatal("should be complete after 10m grace period")
	}

	gotKey := ingest.AzureMonitorOutputKey("azure-db", b)
	wantKey := "azure-db/11111111-2222-3333-4444-555555555555/my-rg/pg-prod/insights-logs-postgresqllogs/" + blobPath + ".parquet"
	if gotKey != wantKey {
		t.Fatalf("AzureMonitorOutputKey = %q, want %q", gotKey, wantKey)
	}

	// Azure SQL with /DATABASES/<db> segment.
	sqlPath := "resourceId=/SUBSCRIPTIONS/AAAA/RESOURCEGROUPS/SQL-RG/PROVIDERS/MICROSOFT.SQL/SERVERS/SQLSRV1/DATABASES/APPDB/y=2026/m=12/d=23/h=21/m=00/PT1H.json"
	sb := ingest.ClassifyAzureMonitorBlob("insights-logs-sqlsecurityauditevents", sqlPath)
	if !sb.Supported || sb.EngineFamily != ingest.EngineSQLServer || sb.Format != "audit" || sb.Instance != "sqlsrv1_appdb" {
		t.Fatalf("unexpected sql blob classification: %+v", sb)
	}
}

func TestConvertAzureMonitorStreaming(t *testing.T) {
	t.Run("postgres", func(t *testing.T) {
		blobPath := "resourceId=/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG1/PROVIDERS/MICROSOFT.DBFORPOSTGRESQL/FLEXIBLESERVERS/PG1/y=2026/m=12/d=23/h=22/m=00/PT1H.json"
		b := ingest.ClassifyAzureMonitorBlob("insights-logs-postgresqllogs", blobPath)
		ndjson := `{"time":"2026-12-23T22:05:00Z","resourceId":"/subscriptions/1111/resourceGroups/rg1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg1","category":"PostgreSQLLogs","properties":{"timestamp":"2026-12-23 22:05:00.000 UTC","processId":42,"sqlerrcode":"00000","message":"2026-12-23 22:05:00.000 UTC [42]: [1-1] db=app,user=alice LOG:  statement: SELECT 1"}}` + "\n"

		var out bytes.Buffer
		res, err := ingest.ConvertAzureMonitor(context.Background(), strings.NewReader(ndjson), ingest.AzureMonitorOptions{
			Blob:        b,
			SkipInvalid: true,
		}, func() (io.Writer, error) {
			return &out, nil
		})
		if err != nil {
			t.Fatalf("ConvertAzureMonitor failed: %v", err)
		}
		if res.Rows != 1 {
			t.Fatalf("rows = %d, want 1", res.Rows)
		}
		pf, err := parquet.OpenFile(bytes.NewReader(out.Bytes()), int64(out.Len()))
		if err != nil {
			t.Fatalf("parquet.OpenFile: %v", err)
		}
		if pf.NumRows() != 1 {
			t.Fatalf("parquet NumRows = %d, want 1", pf.NumRows())
		}
	})

	t.Run("mysql-slow", func(t *testing.T) {
		blobPath := "resourceId=/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG1/PROVIDERS/MICROSOFT.DBFORMYSQL/FLEXIBLESERVERS/MY1/y=2026/m=12/d=23/h=22/m=00/PT1H.json"
		b := ingest.ClassifyAzureMonitorBlob("insights-logs-mysqlslowlogs", blobPath)
		ndjson := `{"time":"2026-12-23T22:05:00Z","resourceId":"/subscriptions/1111/resourceGroups/rg1/providers/Microsoft.DBforMySQL/flexibleServers/my1","category":"MySqlSlowLogs","properties":{"start_time":"2026-12-23T22:04:59Z","query_time":1.25,"lock_time":0.01,"rows_sent":10,"rows_examined":100,"db":"shop","sql_text":"SELECT * FROM orders"}}` + "\n"

		var out bytes.Buffer
		res, err := ingest.ConvertAzureMonitor(context.Background(), strings.NewReader(ndjson), ingest.AzureMonitorOptions{
			Blob:        b,
			SkipInvalid: true,
		}, func() (io.Writer, error) {
			return &out, nil
		})
		if err != nil {
			t.Fatalf("ConvertAzureMonitor mysql slow failed: %v", err)
		}
		if res.Rows != 1 {
			t.Fatalf("rows = %d, want 1", res.Rows)
		}
	})

	t.Run("sqlserver-audit", func(t *testing.T) {
		blobPath := "resourceId=/SUBSCRIPTIONS/1111/RESOURCEGROUPS/RG1/PROVIDERS/MICROSOFT.SQL/SERVERS/S1/DATABASES/DB1/y=2026/m=12/d=23/h=22/m=00/PT1H.json"
		b := ingest.ClassifyAzureMonitorBlob("insights-logs-sqlsecurityauditevents", blobPath)
		ndjson := `{"time":"2026-12-23T22:05:00Z","resourceId":"/subscriptions/1111/resourceGroups/rg1/providers/Microsoft.Sql/servers/s1/databases/db1","category":"SQLSecurityAuditEvents","properties":{"event_time":"2026-12-23T22:05:00.0000000Z","action_id":"SL  ","action_name":"SELECT","succeeded":true,"session_id":55,"server_principal_name":"appuser","database_name":"db1","statement":"SELECT 1"}}` + "\n"

		var out bytes.Buffer
		res, err := ingest.ConvertAzureMonitor(context.Background(), strings.NewReader(ndjson), ingest.AzureMonitorOptions{
			Blob:        b,
			SkipInvalid: true,
		}, func() (io.Writer, error) {
			return &out, nil
		})
		if err != nil {
			t.Fatalf("ConvertAzureMonitor sqlserver audit failed: %v", err)
		}
		if res.Rows != 1 {
			t.Fatalf("rows = %d, want 1", res.Rows)
		}
	})
}
