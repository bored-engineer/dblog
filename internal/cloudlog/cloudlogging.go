package cloudlog

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
)

// CloudLogging reads Google Cloud Logging LogEntry objects from the files of a
// Cloud Storage sink, the output of gcloud logging read and the responses of
// entries.list. Split entries are joined.
var CloudLogging = &Service{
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
			c, joined, err := r.AddChunk(key, split.Index, split.TotalSplits, rec.Line, rec.Repaired, rec.Text)
			if err != nil || c == nil {
				return false, err
			}
			rec.Text, rec.Line, rec.Repaired = joined[0], c.Line, c.Repaired
		}
		return true, nil
	},
}
