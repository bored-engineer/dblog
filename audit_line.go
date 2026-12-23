package mysqllog

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// syslogAudit matches server_audit and Percona audit_log records sent to syslog
// under their default identifiers. The groups are the time and the record.
var syslogAudit = regexp.MustCompile(`^(?:<\d+>(?:1 )?)?([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) +\S+ +(?:mysql-server_auditing|percona-audit)(?:\[\d+\])?: *(.*)$`)

// syslogAudit5424 matches RFC 5424 syslog lines for server_audit and Percona audit_log.
var syslogAudit5424 = regexp.MustCompile(`^<\d{1,3}>1 (\d{4}-\d\d-\d\dT\S+) \S+ (?:mysql-server_auditing|percona-audit) \S+ \S+ (?:-|(?:\[(?:\\.|[^\]\\])*\])+) (?:\x{feff})?(.*)$`)

func isSyslogAudit(line string) bool {
	return syslogAudit.MatchString(line) || syslogAudit5424.MatchString(line)
}

func matchSyslogAudit(line string) []string {
	if m := syslogAudit.FindStringSubmatch(line); m != nil {
		return m
	}
	return syslogAudit5424.FindStringSubmatch(line)
}

// parseLine parses one record of a line-oriented audit log.
func (s *AuditScanner) parseLine(line string) (AuditEntry, bool) {
	if s.format == auditFormatSyslog {
		m := matchSyslogAudit(line)
		if m == nil {
			return AuditEntry{}, false
		}
		record := m[2]
		switch {
		case strings.HasPrefix(record, "{"):
			return parseEnterpriseAuditJSON([]byte(record), s.Location)
		case strings.HasPrefix(record, "<"):
			return parseAuditXML([]byte(record), s.Location)
		case strings.HasPrefix(record, `"`):
			return s.parsePerconaCSV([]byte(record), s.Location)
		}
		// server_audit leaves the time to syslog.
		ts, ok := s.syslogTime(m[1])
		if !ok {
			return AuditEntry{}, false
		}
		return parseAudit(strconv.FormatInt(ts.UnixMicro(), 10)+","+record, s.Location)
	}
	return parseAudit(line, s.Location)
}

func (s *AuditScanner) syslogTime(v string) (time.Time, bool) {
	if t, err := parseRFC3339(v); err == nil {
		return t.UTC(), true
	}
	s.usedReference = true
	loc, ref := s.Location, s.Reference
	if loc == nil {
		loc = time.UTC
	}
	if ref.IsZero() {
		ref = time.Now()
	}
	limit := ref.Add(24 * time.Hour)
	// Eight years covers the gap between leap days around 2100.
	localYear := limit.In(loc).Year()
	for year := localYear; year > localYear-9; year-- {
		wall, err := time.Parse("2006 Jan _2 15:04:05", strconv.Itoa(year)+" "+v)
		if err != nil {
			continue
		} // February 29 in a non-leap year.
		t, err := resolveWallTime(wall, loc)
		if err != nil {
			// A future date can belong to last year. Otherwise don't
			// silently move a missing hour into an earlier year.
			_, offset := limit.In(loc).Zone()
			if wall.Unix() > limit.Unix()+int64(offset) {
				continue
			}
			return time.Time{}, false
		}
		if !t.After(limit) {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
