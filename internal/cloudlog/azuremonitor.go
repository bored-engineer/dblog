package cloudlog

import (
	"encoding/json"
	"strings"
)

// AzureMonitor reads Azure Monitor resource logs from the files of a storage
// account and the messages of an event hub, and rows of Log Analytics tables
// as JSON objects.
var AzureMonitor = &Service{
	lists: []string{"records"},
	decode: func(_ *Reader, rec *Record) (bool, error) {
		// Tables have no "properties", and spell its keys as "SqlErrorCode" or
		// "sqlerrcode_s".
		fields := rec.Fields
		var properties map[string]json.RawMessage
		if json.Unmarshal(rec.Fields["properties"], &properties) == nil && properties != nil {
			fields = properties
		}
		rec.Values = make(map[string]string, len(fields))
		for key, raw := range fields {
			if v, ok := String(raw); ok && v != "" {
				key = strings.ToLower(key)
				if n := len(key) - 2; n > 0 && key[n] == '_' && strings.IndexByte("sdtbg", key[n+1]) >= 0 {
					key = key[:n]
				}
				rec.Values[key] = v
			}
		}
		for _, key := range []string{"time", "TimeGenerated"} {
			if rec.Time == "" {
				rec.Time, _ = String(rec.Fields[key])
			}
		}
		rec.Text = rec.Values["message"]
		rec.HasText = rec.Text != ""
		for _, key := range []string{"resourceId", "_ResourceId", "ResourceId", "LogicalServerName"} {
			if rec.Stream == "" {
				rec.Stream = string(rec.Fields[key])
			}
		}
		return true, nil
	},
}
