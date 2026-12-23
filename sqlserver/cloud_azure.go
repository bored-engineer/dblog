package sqlserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// NewAzureMonitorScanner returns a [CloudScanner] for the error events
// (category "Errors" / AzureSQLErrors) that Azure SQL Database and Azure SQL
// Managed Instance send to Azure Monitor. It reads:
//
//   - The PT1H.json files a diagnostic setting writes to a storage account
//   - The messages it sends to Event Hubs, with an array of "records"
//   - Rows of the AzureSQLErrors and AzureDiagnostics tables as JSON objects,
//     from az monitor log-analytics query or a data export rule
func NewAzureMonitorScanner(r io.Reader) *CloudScanner {
	return newCloudScanner(r, cloudlog.AzureMonitor, ErrorLog)
}

// NewAzureMonitorAuditScanner is like [NewAzureMonitorScanner] for the
// SQLSecurityAuditEvents and DevOpsOperationsAudit categories.
func NewAzureMonitorAuditScanner(r io.Reader) *CloudAuditScanner {
	return newCloudAuditScanner(r, cloudlog.AzureMonitor, (*CloudAuditScanner).decodeAzureMonitor)
}

func azureCategory(rec *cloudlog.Record) string {
	for _, k := range []string{"category", "Category"} {
		if v, ok := cloudlog.String(rec.Fields[k]); ok && v != "" {
			return v
		}
	}
	if v := rec.Peek("category"); v != "" {
		return v
	}
	if v, ok := cloudlog.String(rec.Fields["Type"]); ok && !strings.EqualFold(v, "AzureDiagnostics") {
		return v
	}
	return ""
}

func (s *CloudScanner) addAzureError(rec *cloudlog.Record) (bool, error) {
	cat := strings.ToLower(azureCategory(rec))
	errNumStr := rec.Value("error_number", "errornumber")
	switch {
	case cat == "errors" || cat == "azuresqlerrors" || cat == "sqlerrors":
	case cat != "":
		return false, nil
	case errNumStr == "":
		return false, nil
	}
	if errNumStr == "" && !rec.HasText {
		return false, nil
	}
	loc := s.Location
	if loc == nil {
		loc = time.UTC
	}
	tsStr := firstNonEmpty(rec.Value("timestamp_utc", "timestamputc", "event_time", "eventtime"), rec.Time)
	if tsStr == "" {
		return false, errors.New("missing timestamp")
	}
	ts, err := parseAuditTimestamp(tsStr, loc)
	if err != nil {
		return false, err
	}
	var nums cloudNumbers
	errNum := nums.int32Ptr("error_number", errNumStr)
	sevStr := rec.Value("severity")
	if sevStr == "" {
		if topSev, ok := cloudlog.String(rec.Fields["Severity"]); ok {
			sevStr = topSev
		} else if topSev, ok := cloudlog.String(rec.Fields["severity"]); ok {
			sevStr = topSev
		}
	}
	sev := nums.int32Ptr("severity", sevStr)
	state := nums.int32Ptr("state", rec.Value("state"))
	spid := nums.int32Ptr("session_id", rec.Value("session_id", "sessionid", "spid"))
	if nums.err != nil {
		return false, nums.err
	}
	e := Entry{
		Timestamp:   ts,
		Stream:      ErrorLog,
		SPID:        spid,
		ErrorNumber: errNum,
		Severity:    sev,
		State:       state,
		Database:    rec.Value("database_name", "databasename"),
		Message:     rec.Text,
		Raw:         rec.Raw,
		Repaired:    rec.Repaired,
		Source:      newSource(rec.Source()),
	}
	s.push(e, rec.Line)
	return true, nil
}

func (s *CloudAuditScanner) decodeAzureMonitor(rec *cloudlog.Record) (bool, error) {
	cat := strings.ToLower(azureCategory(rec))
	actionID := rec.Peek("action_id", "actionid")
	actionName := rec.Peek("action_name", "actionname")
	switch {
	case cat == "sqlsecurityauditevents" || cat == "devopsoperationsaudit":
	case cat != "":
		return false, nil
	case actionID == "" && actionName == "":
		return false, nil
	}
	loc := s.Location
	if loc == nil {
		loc = time.UTC
	}
	// Read fields through rec.Value so cloudlog omits them from Source.Attributes.
	v := map[string]string{
		"eventtime":                   firstNonEmpty(rec.Value("event_time", "eventtime"), rec.Time),
		"sequencenumber":              rec.Value("sequence_number", "sequencenumber"),
		"actionid":                    rec.Value("action_id", "actionid"),
		"actionname":                  rec.Value("action_name", "actionname"),
		"succeeded":                   azureBoolString(rec, "succeeded", "succeeded_b", "Succeeded"),
		"classtype":                   rec.Value("class_type", "classtype"),
		"classtypedescription":        rec.Value("class_type_description", "classtypedescription"),
		"sessionid":                   rec.Value("session_id", "sessionid"),
		"serverprincipalname":         rec.Value("server_principal_name", "serverprincipalname"),
		"databaseprincipalname":       rec.Value("database_principal_name", "databaseprincipalname"),
		"targetserverprincipalname":   rec.Value("target_server_principal_name", "targetserverprincipalname"),
		"targetdatabaseprincipalname": rec.Value("target_database_principal_name", "targetdatabaseprincipalname"),
		"sessionserverprincipalname":  rec.Value("session_server_principal_name", "sessionserverprincipalname"),
		"serverinstancename":          rec.Value("server_instance_name", "serverinstancename", "logical_server_name", "logicalservername"),
		"databasename":                rec.Value("database_name", "databasename"),
		"schemaname":                  rec.Value("schema_name", "schemaname"),
		"objectname":                  rec.Value("object_name", "objectname"),
		"objectid":                    rec.Value("object_id", "objectid"),
		"statement":                   rec.Value("statement"),
		"additionalinformation":       rec.Value("additional_information", "additionalinformation"),
		"datasensitivityinformation":  rec.Value("data_sensitivity_information", "datasensitivityinformation"),
		"clientip":                    rec.Value("client_ip", "clientip"),
		"applicationname":             rec.Value("application_name", "applicationname"),
		"hostname":                    rec.Value("host_name", "hostname"),
		"durationmilliseconds":        rec.Value("duration_milliseconds", "durationmilliseconds"),
		"responserows":                rec.Value("response_rows", "responserows"),
		"affectedrows":                rec.Value("affected_rows", "affectedrows"),
		"connectionid":                rec.Value("connection_id", "connectionid"),
		"transactionid":               rec.Value("transaction_id", "transactionid"),
	}
	e, err := parseAuditFields(v, loc)
	if err != nil {
		return false, err
	}
	s.add(e, rec, rec.Raw, rec.Line)
	return true, nil
}

// azureBoolString reads a boolean property whether serialized as a string,
// number, or unquoted JSON boolean (which cloudlog.String omits from Values).
func azureBoolString(rec *cloudlog.Record, keys ...string) string {
	if v := rec.Value(keys[0]); v != "" {
		return v
	}
	check := func(m map[string]json.RawMessage) string {
		for _, k := range keys {
			raw := bytes.TrimSpace(m[k])
			if string(raw) == "true" || string(raw) == "false" {
				return string(raw)
			}
		}
		return ""
	}
	if v := check(rec.Fields); v != "" {
		return v
	}
	var props map[string]json.RawMessage
	if json.Unmarshal(rec.Fields["properties"], &props) == nil && props != nil {
		return check(props)
	}
	return ""
}
