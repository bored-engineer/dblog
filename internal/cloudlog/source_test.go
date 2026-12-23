package cloudlog

import (
	"io"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSource(t *testing.T) {
	at := func(us int) time.Time { return time.Date(2026, 7, 18, 3, 10, 56, us*1000, time.UTC) }
	for name, tc := range map[string]struct {
		service *Service
		input   string
		used    []string
		want    []Source
	}{
		"subscription": {
			service: CloudWatch,
			input: `{"messageType":"DATA_MESSAGE","owner":"123","logGroup":"/aws/rds/instance/db/postgresql","logStream":"db.0","subscriptionFilters":["<all>"],"logEvents":[` +
				`{"id":"37","timestamp":1784344256123,"message":"a"},{"id":"38","timestamp":1784344256123,"message":"b","extractedFields":{"x":"1"}}]}`,
			want: []Source{
				{Server: "db.0", EventID: "37", Timestamp: at(123000), Attributes: `{"logGroup":"/aws/rds/instance/db/postgresql","logStream":"db.0","messageType":"DATA_MESSAGE","owner":"123","subscriptionFilters":["<all>"]}`},
				{Server: "db.0", EventID: "38", Timestamp: at(123000), Attributes: `{"extractedFields":{"x":"1"},"logGroup":"/aws/rds/instance/db/postgresql","logStream":"db.0","messageType":"DATA_MESSAGE","owner":"123","subscriptionFilters":["<all>"]}`},
			},
		},
		"events": {
			service: CloudWatch,
			input:   `{"nextToken":"t","events":[{"logStreamName":"db.0","timestamp":1784344256123,"message":"a","ingestionTime":1784344256124,"eventId":"9"},{"timestamp":"soon","message":"b"}]}`,
			want: []Source{
				{Server: "db.0", EventID: "9", Timestamp: at(123000), IngestionTime: at(124000), Attributes: `{"logStreamName":"db.0"}`},
				{Attributes: `{"timestamp":"soon"}`},
			},
		},
		"export": {
			service: CloudWatch,
			input:   "2026-07-18T03:10:56.123Z a\nb\n2026-07-18T03:10:56.124Z c\n9999-99-99T99:99:99.999Z d\n",
			want:    []Source{{Timestamp: at(123000)}, {Timestamp: at(124000)}, {}},
		},
		"cloud logging": {
			service: CloudLogging,
			input: `{"textPayload":"a","insertId":"i1","timestamp":"2026-07-18T03:10:56.123456Z","receiveTimestamp":"2026-07-18T05:10:56.5+02:00","severity":"INFO","labels":{},"trace":"",` +
				`"resource":{"type":"cloudsql_database","labels":{"database_id":"p:db","region":"us"}},"logName":"projects/p/logs/x"}`,
			want: []Source{{Server: "p:db", EventID: "i1", Timestamp: at(123456), IngestionTime: at(500000),
				Attributes: `{"labels":{},"logName":"projects/p/logs/x","resource":{"type":"cloudsql_database","labels":{"database_id":"p:db","region":"us"}},"severity":"INFO"}`}},
		},
		"split": {
			service: CloudLogging,
			input:   `{"textPayload":"b","insertId":"2","split":{"uid":"u","index":1,"totalSplits":2}}{"textPayload":"a","insertId":"1","split":{"uid":"u","index":0,"totalSplits":2}}`,
			want:    []Source{{EventID: "2"}},
		},
		"audit": {
			service: CloudLogging,
			input:   `{"protoPayload":{"authenticationInfo":{"principalEmail":"a@b"},"request":{"@type":"T","cmd":"select","priv_user":"x","status":"success","query":"SELECT 1"}},"resource":{"labels":{"instance_id":"alloy"}}}`,
			want:    []Source{{Server: "alloy", Attributes: `{"protoPayload":{"authenticationInfo":{"principalEmail":"a@b"},"request":{"@type":"T","status":"success"}},"resource":{"labels":{"instance_id":"alloy"}}}`}},
		},
		"azure": {
			service: AzureMonitor,
			input:   `{"records":[{"time":"2026-07-18T03:10:56.1234567Z","resourceId":"/S/db","category":"PostgreSQLLogs","properties":{"message":"a","errorLevel":"LOG","detail":"d","n":1.50}}]}`,
			used:    []string{"detail"},
			want:    []Source{{Server: "/S/db", Timestamp: at(123456).Add(700), Attributes: `{"category":"PostgreSQLLogs","properties":{"errorLevel":"LOG","n":1.50},"resourceId":"/S/db"}`}},
		},
		"azure table": {
			service: AzureMonitor,
			input:   `[{"TimeGenerated":"2026-07-18T03:10:56Z","_TimeReceived":"2026-07-18T03:10:56.000001Z","_ItemId":"7","LogicalServerName_s":"db","sql_text_s":"SELECT 1","query_time_d":1,"empty_s":"","TenantId":"T"}]`,
			used:    []string{"sql_text", "query_time"},
			want:    []Source{{Server: "db", EventID: "7", Timestamp: at(0), IngestionTime: at(1), Attributes: `{"LogicalServerName_s":"db","TenantId":"T"}`}},
		},
		"cloudnativepg": {
			service: CloudNativePG,
			input:   `{"level":"info","ts":"2026-07-18T03:10:56.123456789Z","logger":"postgres","logging_pod":"db-1","record":{}}{"ts":1784344256.123456}{"ts":"NaN"}`,
			want: []Source{
				{Server: "db-1", Timestamp: at(123456).Add(789), Attributes: `{"level":"info","logger":"postgres","logging_pod":"db-1"}`},
				{Timestamp: at(123456)}, {Attributes: `{"ts":"NaN"}`},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewReader(strings.NewReader(tc.input), tc.service, 1<<20)
			var got []Source
			for {
				rec, err := r.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range tc.used {
					rec.Value(key)
				}
				got = append(got, *rec.Source())
			}
			for i := range tc.want {
				tc.want[i].Service = tc.service.name
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}
