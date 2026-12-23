package cloudlog

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"
)

// CloudLogging reads Google Cloud Logging LogEntry objects from the files of a
// Cloud Storage sink, the output of gcloud logging read and the responses of
// entries.list. Split entries are joined.
var CloudLogging = &Service{
	name:  "cloud-logging",
	lists: []string{"entries"},
	decode: func(r *Reader, rec *Record) (bool, error) {
		rec.Stream = string(rec.Fields["logName"]) + "\x00" + string(rec.Fields["resource"])
		rec.Time, _ = String(rec.Fields["timestamp"])
		if name, _ := String(rec.Fields["logName"]); name != "" {
			if name, err := url.PathUnescape(name); err == nil {
				rec.Log = path.Base(name)
			}
		}
		if rec.Text, rec.HasText = String(rec.Fields["textPayload"]); !rec.HasText {
			var payload struct {
				Request map[string]json.RawMessage `json:"request"`
			}
			if json.Unmarshal(rec.Fields["protoPayload"], &payload) == nil {
				rec.Request = payload.Request
			}
			return true, nil
		}
		var split struct {
			UID         string `json:"uid"`
			Index       int64  `json:"index"`
			TotalSplits int64  `json:"totalSplits"`
		}
		if raw := rec.Fields["split"]; raw != nil {
			if err := json.Unmarshal(raw, &split); err != nil {
				return false, fmt.Errorf("split: %w", err)
			}
		}
		if split.TotalSplits > 1 {
			key := fmt.Sprintf("split\x00%s\x00%d", split.UID, split.TotalSplits)
			c, joined, err := r.AddChunk(key, split.Index, split.TotalSplits, rec, rec.Text)
			if err != nil || c == nil {
				return false, err
			}
			rec.Text, rec.Line, rec.Repaired = joined[0], c.Line, c.Repaired
			rec.source = c.Source
		}
		return true, nil
	},
	describe: func(rec *Record, a attributes, s *Source) {
		a.add(rec.Fields, "textPayload", "protoPayload", "split")
		var payload map[string]json.RawMessage
		if json.Unmarshal(rec.Fields["protoPayload"], &payload) == nil {
			request := make(attributes)
			for key, raw := range rec.Request {
				if !auditColumns[strings.ToLower(strings.ReplaceAll(key, "_", ""))] {
					request.add(map[string]json.RawMessage{key: raw})
				}
			}
			p := make(attributes)
			p.add(payload, "request")
			if len(request) > 0 {
				p["request"] = json.RawMessage(request.String())
			}
			if len(p) > 0 {
				a["protoPayload"] = json.RawMessage(p.String())
			}
		}
		var resource struct {
			Labels attributes `json:"labels"`
		}
		if json.Unmarshal(rec.Fields["resource"], &resource) == nil {
			s.Server = resource.Labels.first("database_id", "instance_id", "pod_name")
		}
		s.EventID = a.take("insertId")
		s.Timestamp = a.takeTime(parseRFC3339, "timestamp")
		s.IngestionTime = a.takeTime(parseRFC3339, "receiveTimestamp")
	},
}

// auditColumns are the fields of a PgAuditEntry or MysqlAuditEntry that
// entries have fields for, in lower case and without underscores.
var auditColumns = map[string]bool{
	"chunkcount": true, "chunkindex": true, "user": true,
	// PostgreSQL
	"audittype": true, "statementid": true, "substatementid": true, "auditclass": true, "command": true,
	"objecttype": true, "object": true, "statement": true, "parameter": true, "database": true, "databasesessionid": true,
	// MySQL
	"msgtype": true, "date": true, "threadid": true, "queryid": true, "privuser": true, "gcpiamaccount": true,
	"ip": true, "host": true, "errcode": true, "cmd": true, "query": true,
}
