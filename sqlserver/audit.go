package sqlserver

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// AuditEntry holds one SQL Server Audit record from sys.fn_get_audit_file
// exports (JSON or CSV) or Azure SQL SQLSecurityAuditEvents.
// Timestamps are converted to UTC. Those without an offset are already UTC.
type AuditEntry struct {
	Timestamp                   time.Time
	SequenceNumber              *int32
	ActionID                    string
	ActionName                  string
	Succeeded                   *bool
	ClassType                   string
	ClassTypeDescription        string
	SessionID                   *int32
	ServerPrincipalName         string
	DatabasePrincipalName       string
	TargetServerPrincipalName   string
	TargetDatabasePrincipalName string
	SessionServerPrincipalName  string
	ServerInstanceName          string
	DatabaseName                string
	SchemaName                  string
	ObjectName                  string
	ObjectID                    *int64
	Statement                   string
	AdditionalInformation       string
	DataSensitivityInformation  string
	ClientIP                    string
	ApplicationName             string
	HostName                    string
	DurationUS                  *int64
	ResponseRows                *int64
	AffectedRows                *int64
	ConnectionID                string
	TransactionID               *int64
	// Raw is the original record text, set only when KeepRaw is true.
	Raw string
	// Repaired reports invalid UTF-8, invalid UTF-16, or unpaired JSON
	// surrogates replaced during decoding.
	Repaired bool
	// AmbiguousJSON marks JSON objects lacking specific SQL Server audit
	// fields that distinguish them from generic application logs.
	AmbiguousJSON bool
	// Source holds cloud log envelope metadata when read by CloudAuditScanner.
	Source *Source
}

type auditFormat uint8

const (
	auditAuto auditFormat = iota
	auditJSON
	auditCSV
)

// AuditScanner reads SQL Server Audit exports in JSON (JSONL, concatenated
// objects, or a JSON array) and CSV (with a header row naming
// sys.fn_get_audit_file columns). Both UTF-8 and UTF-16 inputs are accepted.
type AuditScanner struct {
	// SkipInvalid counts and skips malformed records instead of stopping.
	SkipInvalid bool
	// KeepRaw retains the original record text in AuditEntry.Raw.
	KeepRaw bool
	// Location is not used: SQL Server Audit times are UTC.
	Location *time.Location

	text    *textReader
	br      *bufio.Reader
	format  auditFormat
	objects cloudlog.Objects
	csvCols []string
	csvLine int64
	entry   AuditEntry
	line    int64
	skipped int64
	err     error
}

// NewAuditScanner returns an AuditScanner reading from r.
func NewAuditScanner(r io.Reader) *AuditScanner {
	s := new(AuditScanner)
	s.Reset(r)
	return s
}

// Reset discards buffered data and starts reading from r.
func (s *AuditScanner) Reset(r io.Reader) {
	s.text = newTextReader(r)
	s.br = bufio.NewReaderSize(s.text, 64<<10)
	s.format = auditAuto
	s.objects = cloudlog.Objects{Max: maxRecord, Array: true}
	s.csvCols = nil
	s.csvLine = 0
	s.entry = AuditEntry{}
	s.line = 0
	s.skipped = 0
	s.err = nil
}

// Entry returns the audit event read by the last successful Scan.
func (s *AuditScanner) Entry() AuditEntry { return s.entry }

// Err returns the first error that stopped scanning, or nil at end of input.
func (s *AuditScanner) Err() error { return s.err }

// Line returns the one-based physical line where the current record starts.
func (s *AuditScanner) Line() int64 { return s.line }

// Skipped returns how many malformed records SkipInvalid dropped.
func (s *AuditScanner) Skipped() int64 { return s.skipped }

// Scan advances to the next audit event and reports whether one was read.
func (s *AuditScanner) Scan() bool {
	if s.err != nil {
		return false
	}
	if s.format == auditAuto {
		ok, err := s.detectFormat()
		if err != nil {
			s.err = err
			return false
		}
		if !ok {
			return false
		}
	}
	switch s.format {
	case auditJSON:
		return s.scanJSON()
	case auditCSV:
		return s.scanCSV()
	}
	return false
}

func (s *AuditScanner) detectFormat() (bool, error) {
	var skippedLines int64
	for {
		b, err := s.br.ReadByte()
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		switch b {
		case ' ', '\t', '\r':
			continue
		case '\n':
			skippedLines++
			continue
		}
		if err := s.br.UnreadByte(); err != nil {
			return false, err
		}
		if b == '{' || b == '[' {
			s.format = auditJSON
			s.objects.Reset(s.br)
			s.objects.Line = skippedLines + 1
			return true, nil
		}
		s.format = auditCSV
		s.csvLine = skippedLines
		return s.readCSVHeader()
	}
}

func (s *AuditScanner) scanJSON() bool {
	for {
		startLine, offset, raw, err := s.objects.Next()
		repUTF16 := s.text.takeRepaired()
		if err == io.EOF {
			return false
		}
		if err != nil {
			if s.SkipInvalid {
				s.skipped++
				if recErr := s.objects.Recover(err); recErr != nil {
					s.err = recErr
					return false
				}
				continue
			}
			s.err = err
			return false
		}
		rawCopy := string(raw)
		s.objects.Trim()
		e, err := s.decodeJSONObject([]byte(rawCopy), repUTF16)
		if err != nil {
			if s.SkipInvalid {
				s.skipped++
				continue
			}
			s.err = fmt.Errorf("failed to decode SQL Server audit JSON at byte offset %d: %w", offset, err)
			return false
		}
		if s.KeepRaw {
			e.Raw = rawCopy
		}
		s.entry = e
		s.line = startLine
		return true
	}
}

func (s *AuditScanner) decodeJSONObject(raw []byte, repUTF16 bool) (AuditEntry, error) {
	if !utf8.Valid(raw) {
		return AuditEntry{}, errors.New("invalid UTF-8")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return AuditEntry{}, err
	}
	norm := make(map[string]string, len(fields))
	for k, v := range fields {
		if str, ok := jsonScalar(v); ok && str != "" {
			norm[normalizeAuditKey(k)] = str
		}
	}
	e, err := parseAuditFields(norm, s.Location)
	if err != nil {
		return AuditEntry{}, err
	}
	e.Repaired = repUTF16 || cloudlog.HasUnpairedSurrogate(raw)
	e.AmbiguousJSON = e.ActionID == "" || (e.SessionID == nil && e.ServerPrincipalName == "" && e.DatabasePrincipalName == "")
	return e, nil
}

func jsonScalar(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return "", false
	}
	if raw[0] == '"' {
		var s string
		err := json.Unmarshal(raw, &s)
		return s, err == nil
	}
	if string(raw) == "true" || string(raw) == "false" {
		return string(raw), true
	}
	return string(raw), raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9')
}

func normalizeAuditKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	return strings.ReplaceAll(k, "_", "")
}

func (s *AuditScanner) readCSVHeader() (bool, error) {
	startLine, rawRecord, fields, rep, err := s.nextCSVRecord()
	if err == io.EOF {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("line %d: invalid SQL Server audit CSV header: %w", startLine, err)
	}
	_ = rawRecord
	_ = rep
	cols := make([]string, len(fields))
	recognized := 0
	for i, f := range fields {
		if i == 0 {
			f = strings.TrimPrefix(f, "\xef\xbb\xbf")
		}
		cols[i] = normalizeAuditKey(f)
		switch cols[i] {
		case "eventtime", "actionid", "actionname", "serverprincipalname", "statement", "sessionid":
			recognized++
		}
	}
	if recognized < 2 {
		return false, fmt.Errorf("line %d: unrecognized SQL Server audit CSV header", startLine)
	}
	s.csvCols = cols
	return true, nil
}

func (s *AuditScanner) scanCSV() bool {
	for {
		startLine, rawRecord, fields, rep, err := s.nextCSVRecord()
		if err == io.EOF {
			return false
		}
		if err != nil {
			if s.SkipInvalid {
				s.skipped++
				continue
			}
			// Audit records may contain sensitive SQL literals.
			s.err = fmt.Errorf("invalid SQL Server audit CSV record at line %d", startLine)
			return false
		}
		if len(fields) != len(s.csvCols) {
			if s.SkipInvalid {
				s.skipped++
				continue
			}
			s.err = fmt.Errorf("invalid SQL Server audit CSV record at line %d: got %d fields, want %d", startLine, len(fields), len(s.csvCols))
			return false
		}
		norm := make(map[string]string, len(fields))
		for i, v := range fields {
			if v != "" && !strings.EqualFold(v, "NULL") {
				norm[s.csvCols[i]] = v
			}
		}
		e, err := parseAuditFields(norm, s.Location)
		if err != nil {
			if s.SkipInvalid {
				s.skipped++
				continue
			}
			s.err = fmt.Errorf("invalid SQL Server audit CSV record at line %d: %w", startLine, err)
			return false
		}
		e.Repaired = rep || !utf8.ValidString(rawRecord)
		if s.KeepRaw {
			e.Raw = rawRecord
		}
		s.entry = e
		s.line = startLine
		return true
	}
}

// nextCSVRecord reads one physical or multiline quoted CSV record while
// tracking exact 1-based physical line numbers and enforcing maxRecord.
func (s *AuditScanner) nextCSVRecord() (startLine int64, raw string, fields []string, repaired bool, err error) {
	var buf bytes.Buffer
	inQuotes := false
	for {
		var lineBuf []byte
		lineBytes, readErr := cloudlog.ReadLine(s.br, &lineBuf, true, maxRecord)
		rep := s.text.takeRepaired()
		if readErr == io.EOF && buf.Len() == 0 {
			return 0, "", nil, false, io.EOF
		}
		if readErr != nil && readErr != io.EOF {
			s.csvLine++
			if startLine == 0 {
				startLine = s.csvLine
			}
			return startLine, "", nil, false, readErr
		}
		if readErr == nil || len(lineBytes) > 0 {
			s.csvLine++
			if startLine == 0 {
				if len(bytes.TrimSpace(lineBytes)) == 0 {
					if readErr == io.EOF {
						return 0, "", nil, false, io.EOF
					}
					continue
				}
				startLine = s.csvLine
			} else {
				if buf.Len()+1+len(lineBytes) > maxRecord {
					return startLine, "", nil, false, errors.New("audit CSV record exceeds maximum size")
				}
				buf.WriteByte('\n')
			}
			repaired = repaired || rep
			buf.Write(lineBytes)
			for _, b := range lineBytes {
				if b == '"' {
					inQuotes = !inQuotes
				}
			}
		}
		if !inQuotes || readErr == io.EOF {
			rawStr := buf.String()
			r := csv.NewReader(strings.NewReader(rawStr))
			r.FieldsPerRecord = -1
			rec, parseErr := r.Read()
			if parseErr != nil {
				return startLine, "", nil, repaired, parseErr
			}
			if extra, extraErr := r.Read(); extraErr != io.EOF || len(extra) > 0 {
				return startLine, "", nil, repaired, errors.New("unexpected trailing CSV data")
			}
			return startLine, rawStr, rec, repaired, nil
		}
	}
}

func parseAuditFields(v map[string]string, loc *time.Location) (AuditEntry, error) {
	tsStr := firstNonEmpty(v["eventtime"], v["time"], v["timegenerated"], v["timestamp"])
	if tsStr == "" {
		return AuditEntry{}, errors.New("missing event_time")
	}
	ts, err := parseAuditTimestamp(tsStr)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("invalid event_time: %w", err)
	}
	actionID := strings.TrimRight(v["actionid"], " ")
	actionName := v["actionname"]
	if actionID == "" && actionName == "" && v["statement"] == "" {
		return AuditEntry{}, errors.New("missing action_id or statement")
	}
	var nums cloudNumbers
	succeeded, err := parseAuditBool(v["succeeded"])
	if err != nil {
		return AuditEntry{}, fmt.Errorf("invalid succeeded: %w", err)
	}
	durMS := nums.int64("duration_milliseconds", v["durationmilliseconds"])
	var durUS *int64
	if durMS != nil {
		us := *durMS * 1000
		durUS = &us
	}
	e := AuditEntry{
		Timestamp:                   ts,
		SequenceNumber:              nums.int32Ptr("sequence_number", v["sequencenumber"]),
		ActionID:                    actionID,
		ActionName:                  actionName,
		Succeeded:                   succeeded,
		ClassType:                   strings.TrimRight(v["classtype"], " "),
		ClassTypeDescription:        v["classtypedescription"],
		SessionID:                   nums.int32Ptr("session_id", v["sessionid"]),
		ServerPrincipalName:         v["serverprincipalname"],
		DatabasePrincipalName:       v["databaseprincipalname"],
		TargetServerPrincipalName:   v["targetserverprincipalname"],
		TargetDatabasePrincipalName: v["targetdatabaseprincipalname"],
		SessionServerPrincipalName:  v["sessionserverprincipalname"],
		ServerInstanceName:          firstNonEmpty(v["serverinstancename"], v["logicalservername"]),
		DatabaseName:                v["databasename"],
		SchemaName:                  v["schemaname"],
		ObjectName:                  v["objectname"],
		ObjectID:                    nums.int64("object_id", v["objectid"]),
		Statement:                   v["statement"],
		AdditionalInformation:       v["additionalinformation"],
		DataSensitivityInformation:  v["datasensitivityinformation"],
		ClientIP:                    v["clientip"],
		ApplicationName:             v["applicationname"],
		HostName:                    v["hostname"],
		DurationUS:                  durUS,
		ResponseRows:                nums.int64("response_rows", v["responserows"]),
		AffectedRows:                nums.int64("affected_rows", v["affectedrows"]),
		ConnectionID:                connectionID(v["connectionid"]),
		TransactionID:               nums.int64("transaction_id", v["transactionid"]),
	}
	if nums.err != nil {
		return AuditEntry{}, nums.err
	}
	return e, nil
}

// connectionID formats a connection ID, which SQL Server Audit holds as a GUID,
// the same way for every source. CSV output of sys.fn_get_audit_file can have
// its bytes in hexadecimal, where the first three groups are little-endian.
func connectionID(v string) string {
	if b, err := hex.DecodeString(strings.TrimPrefix(v, "0x")); err == nil && len(b) == 16 {
		slices.Reverse(b[0:4])
		slices.Reverse(b[4:6])
		slices.Reverse(b[6:8])
		return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
	}
	if len(v) == 36 && strings.Count(v, "-") == 4 {
		return strings.ToUpper(v)
	}
	return v
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func parseAuditBool(v string) (*bool, error) {
	if v == "" {
		return nil, nil
	}
	var b bool
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1":
		b = true
	case "false", "0":
		b = false
	default:
		return nil, fmt.Errorf("unexpected value %q", v)
	}
	return &b, nil
}

func parseAuditTimestamp(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "T") && (strings.HasSuffix(v, "Z") || hasNumericOffset(v)) {
		return parseRFC3339(v)
	}
	// SQL Server datetimeoffset(7) uses "2026-07-18 14:23:01.1234567 +00:00".
	if m := strings.LastIndexAny(v, "+-"); m > 10 && strings.Contains(v[m:], ":") {
		base := strings.TrimSpace(v[:m])
		offset := strings.TrimSpace(v[m:])
		return parseRFC3339(strings.Replace(base, " ", "T", 1) + offset)
	}
	// SQL Server writes event_time in UTC, whatever the server's time zone.
	return parseStamp(v, time.UTC)
}

type cloudNumbers struct{ err error }

func (n *cloudNumbers) int64(name, v string) *int64 {
	if v == "" {
		return nil
	}
	v, _ = strings.CutSuffix(v, ".0")
	i, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		if n.err == nil {
			n.err = fmt.Errorf("invalid %s", name)
		}
		return nil
	}
	return &i
}

func (n *cloudNumbers) int32Ptr(name, v string) *int32 {
	i := n.int64(name, v)
	if i == nil {
		return nil
	}
	if int64(int32(*i)) != *i {
		if n.err == nil {
			n.err = fmt.Errorf("invalid %s", name)
		}
		return nil
	}
	v32 := int32(*i)
	return &v32
}
