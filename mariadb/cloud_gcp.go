package mariadb

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// NewCloudLoggingScanner returns a [CloudScanner] for the ErrorLog, GeneralLog
// or SlowLog that Cloud SQL sends to Google Cloud Logging. It reads LogEntry
// objects from:
//
//   - The files a sink writes to Cloud Storage
//   - The output of gcloud logging read --format=json
//   - The JSON output of entries.list
//
// Records are read from "textPayload". Unsupported streams are reported by Err.
func NewCloudLoggingScanner(r io.Reader, stream string) *CloudScanner {
	return newCloudScanner(r, cloudlog.CloudLogging, stream)
}

// NewCloudLoggingAuditScanner is like [NewCloudLoggingScanner] for the
// MysqlAuditEntry events of the Cloud SQL audit plugin in Data Access audit
// logs. Their Operation is the SQL command, and ExtraFields lists the objects
// it used. Events split into chunks are joined.
func NewCloudLoggingAuditScanner(r io.Reader) *CloudAuditScanner {
	return newCloudAuditScanner(r, cloudlog.CloudLogging, (*CloudAuditScanner).decodeCloudLogging)
}

// https://cloud.google.com/sql/docs/mysql/use-db-audit
func (s *CloudAuditScanner) decodeCloudLogging(rec *cloudlog.Record) (bool, error) {
	if kind, _ := cloudlog.String(rec.Request["@type"]); !strings.HasSuffix(kind, ".MysqlAuditEntry") {
		return false, nil
	}
	// The documentation spells keys as both "privUser" and "priv_user".
	normalize := func(fields map[string]json.RawMessage) map[string]string {
		values := make(map[string]string, len(fields))
		for key, raw := range fields {
			if v, ok := cloudlog.String(raw); ok {
				values[strings.ToLower(strings.ReplaceAll(key, "_", ""))] = v
			}
		}
		return values
	}
	v := normalize(rec.Request)
	ts, err := cloudTime(v["date"], rec.Time)
	if err != nil {
		return false, err
	}
	if v["cmd"] == "" {
		return false, errors.New("MysqlAuditEntry: missing cmd")
	}
	var n cloudNumbers
	e := AuditEntry{
		Timestamp:    ts,
		Username:     v["user"],
		PrivUser:     v["privuser"],
		LoginUser:    v["gcpiamaccount"],
		Host:         v["host"],
		IP:           v["ip"],
		ConnectionID: n.value("threadId", v["threadid"]),
		QueryID:      n.value("queryId", v["queryid"]),
		Operation:    v["cmd"],
		Class:        v["msgtype"],
		Object:       v["query"],
		ReturnCode:   n.int32("errCode", v["errcode"]),
	}
	index, total := n.value("chunkIndex", v["chunkindex"]), n.value("chunkCount", v["chunkcount"])
	if raw := rec.Request["objects"]; raw != nil {
		var objects []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &objects); err != nil {
			return false, fmt.Errorf("MysqlAuditEntry: objects: %w", err)
		}
		var names []string
		for _, fields := range objects {
			o := normalize(fields)
			if e.Database == "" {
				e.Database = o["db"]
			}
			names = append(names, strings.Trim(o["db"]+"."+o["name"], "."))
		}
		e.ExtraFields = strings.Join(names, ",")
	}
	if n.err != nil {
		return false, fmt.Errorf("MysqlAuditEntry: %w", n.err)
	}
	line, raw := rec.Line, rec.Raw
	if total > 1 {
		key := fmt.Sprintf("%s\x00%d\x00%d\x00%s\x00%d", rec.Stream, e.ConnectionID, e.QueryID, e.Operation, total)
		c, joined, err := s.reader.AddChunk(key, index-1, total, rec, e.Object, raw+"\n")
		if err != nil || c == nil {
			return err == nil, err
		}
		e.Object, raw = joined[0], strings.TrimSuffix(joined[1], "\n")
		e.Repaired, line, e.Source = c.Repaired, c.Line, newSource(c.Source)
	}
	s.add(e, rec, raw, line)
	return true, nil
}
