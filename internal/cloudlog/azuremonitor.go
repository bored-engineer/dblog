package cloudlog

import (
	"encoding/json"
	"strings"
)

// AzureMonitor reads Azure Monitor resource logs from the files of a storage
// account and the messages of an event hub, and rows of Log Analytics tables
// as JSON objects.
var AzureMonitor = &Service{
	name:  "azure-monitor",
	lists: []string{"records"},
	decode: func(_ *Reader, rec *Record) (bool, error) {
		// Tables have no "properties", and spell its keys as "SqlErrorCode" or
		// "sqlerrcode_s".
		fields := rec.Fields
		var properties map[string]json.RawMessage
		if json.Unmarshal(rec.Fields["properties"], &properties) == nil && properties != nil {
			fields, rec.properties = properties, properties
		}
		rec.Values, rec.used = make(map[string]string, len(fields)), make(map[string]bool)
		for key, raw := range fields {
			if v, ok := String(raw); ok && v != "" {
				rec.Values[azureKey(key)] = v
			}
		}
		for _, key := range []string{"time", "TimeGenerated"} {
			if rec.Time == "" {
				rec.Time, _ = String(rec.Fields[key])
			}
		}
		rec.Text = rec.Value("message")
		rec.HasText = rec.Text != ""
		for _, key := range azureServers {
			if rec.Stream == "" {
				rec.Stream = string(rec.Fields[key])
			}
		}
		return true, nil
	},
	describe: func(rec *Record, a attributes, s *Source) {
		unused := func(fields map[string]json.RawMessage) attributes {
			left := make(attributes)
			left.add(fields)
			for key := range left {
				if rec.used[azureKey(key)] {
					delete(left, key)
				}
			}
			return left
		}
		if rec.properties != nil {
			a.add(rec.Fields, "properties")
			if p := unused(rec.properties); len(p) > 0 {
				a["properties"] = json.RawMessage(p.String())
			}
		} else {
			a.add(unused(rec.Fields))
		}
		if s.Server = a.first(azureServers...); s.Server == "" {
			s.Server = rec.Peek("logicalservername", "logical_server_name")
		}
		s.EventID = a.take("_ItemId")
		s.Timestamp = a.takeTime(parseRFC3339, "time", "TimeGenerated")
		s.IngestionTime = a.takeTime(parseRFC3339, "_TimeReceived")
	},
}

// azureServers are the fields that identify the server, by preference.
var azureServers = []string{"resourceId", "_ResourceId", "ResourceId", "LogicalServerName"}

// azureKey returns the name of a field without the suffix for its type.
func azureKey(key string) string {
	key = strings.ToLower(key)
	if n := len(key) - 2; n > 0 && key[n] == '_' && strings.IndexByte("sdtbg", key[n+1]) >= 0 {
		key = key[:n]
	}
	return key
}
