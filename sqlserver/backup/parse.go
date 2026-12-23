// Package backup parses SQL Server backup and restore entries from ERRORLOG.
package backup

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/sqlserver"
)

// Backup and restore event kinds.
const (
	KindDatabaseBackup     = "database_backup"
	KindDifferentialBackup = "differential_backup"
	KindLogBackup          = "log_backup"
	KindDatabaseRestore    = "database_restore"
	KindLogRestore         = "log_restore"
	KindBackupThroughput   = "backup_throughput"
	KindRestoreThroughput  = "restore_throughput"
	KindBackupFailed       = "backup_failed"
	KindRestoreFailed      = "restore_failed"
)

// Backup target types.
const (
	TypeDatabase     = "database"
	TypeDifferential = "differential"
	TypeLog          = "log"
)

// Entry holds context and structured backup or restore details.
type Entry struct {
	Timestamp      time.Time
	ProcessInfo    string
	SPID           *int32
	ErrorNumber    *int32
	Severity       *int32
	State          *int32
	Kind           string
	BackupType     string
	Database       string
	Pages          *int64
	Duration       *time.Duration
	ThroughputMBps *float64
	FirstLSN       string
	LastLSN        string
	FullBackupLSN  string
	DeviceCount    *int32
	DeviceType     string
	DevicePath     string
}

var (
	pagesDumpedRE   = regexp.MustCompile(`\bpages dumped: (\d+)\b`)
	firstLSNRE      = regexp.MustCompile(`\bfirst LSN: ([0-9]+:[0-9]+:[0-9]+)\b`)
	lastLSNRE       = regexp.MustCompile(`\blast LSN: ([0-9]+:[0-9]+:[0-9]+)\b`)
	fullBackupLSNRE = regexp.MustCompile(`\bfull backup LSN: ([0-9]+:[0-9]+:[0-9]+)\b`)
	deviceCountRE   = regexp.MustCompile(`\bnumber of dump devices: (\d+)\b`)
	deviceInfoRE    = regexp.MustCompile(`\bTYPE=([A-Z_]+):\s*\{'([^']*)'\}`)

	throughputRE = regexp.MustCompile(`^(BACKUP|RESTORE) (DATABASE WITH DIFFERENTIAL|DATABASE|LOG) successfully processed (\d+) pages in ([0-9]+\.[0-9]+) seconds \(([0-9]+\.[0-9]+) MB/sec\)\.$`)
	failedRE     = regexp.MustCompile(`^(BACKUP|RESTORE) failed to complete the command (?:BACKUP|RESTORE) (DATABASE|LOG) (.+?)\.(?: Check the backup application log for detailed messages\.)?$`)
)

// Parse extracts a backup or restore event from a SQL Server ErrorLog entry.
func Parse(src sqlserver.Entry) (Entry, bool) {
	if src.Stream != "" && src.Stream != sqlserver.ErrorLog {
		return Entry{}, false
	}
	msg := strings.TrimSpace(src.Message)
	if msg == "" || strings.Contains(msg, "\n") {
		return Entry{}, false
	}
	e := Entry{
		Timestamp:   src.Timestamp,
		ProcessInfo: src.ProcessInfo,
		SPID:        src.SPID,
		ErrorNumber: src.ErrorNumber,
		Severity:    src.Severity,
		State:       src.State,
	}

	for _, prefix := range []struct {
		lead, kind, btype string
	}{
		{"Database backed up. Database: ", KindDatabaseBackup, TypeDatabase},
		{"Database differential changes backed up. Database: ", KindDifferentialBackup, TypeDifferential},
		{"Log was backed up. Database: ", KindLogBackup, TypeLog},
		{"Database was restored: Database: ", KindDatabaseRestore, TypeDatabase},
		{"Log was restored. Database: ", KindLogRestore, TypeLog},
	} {
		if after, ok := strings.CutPrefix(msg, prefix.lead); ok {
			db, tail, found := strings.Cut(after, ", creation date(time): ")
			if !found || db == "" {
				return Entry{}, false
			}
			e.Kind = prefix.kind
			e.BackupType = prefix.btype
			e.Database = db
			parseDetailClauses(&e, tail)
			return e, true
		}
	}

	if m := throughputRE.FindStringSubmatch(msg); m != nil {
		if m[1] == "BACKUP" {
			e.Kind = KindBackupThroughput
		} else {
			e.Kind = KindRestoreThroughput
		}
		switch m[2] {
		case "DATABASE":
			e.BackupType = TypeDatabase
		case "DATABASE WITH DIFFERENTIAL":
			e.BackupType = TypeDifferential
		case "LOG":
			e.BackupType = TypeLog
		}
		pages, err1 := strconv.ParseInt(m[3], 10, 64)
		dur, err2 := time.ParseDuration(m[4] + "s")
		mbps, err3 := strconv.ParseFloat(m[5], 64)
		if err1 != nil || err2 != nil || err3 != nil {
			return Entry{}, false
		}
		e.Pages = &pages
		e.Duration = &dur
		e.ThroughputMBps = &mbps
		return e, true
	}

	if m := failedRE.FindStringSubmatch(msg); m != nil {
		if m[1] == "BACKUP" {
			e.Kind = KindBackupFailed
		} else {
			e.Kind = KindRestoreFailed
		}
		if m[2] == "LOG" {
			e.BackupType = TypeLog
		} else {
			e.BackupType = TypeDatabase
		}
		db := strings.TrimSpace(m[3])
		if base, ok := strings.CutSuffix(db, " WITH DIFFERENTIAL"); ok && base != "" {
			db = strings.TrimSpace(base)
			e.BackupType = TypeDifferential
		}
		if db == "" {
			return Entry{}, false
		}
		e.Database = db
		return e, true
	}

	return Entry{}, false
}

func parseDetailClauses(e *Entry, tail string) {
	if m := pagesDumpedRE.FindStringSubmatch(tail); m != nil {
		if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			e.Pages = &n
		}
	}
	if m := firstLSNRE.FindStringSubmatch(tail); m != nil {
		e.FirstLSN = m[1]
	}
	if m := lastLSNRE.FindStringSubmatch(tail); m != nil {
		e.LastLSN = m[1]
	}
	if m := fullBackupLSNRE.FindStringSubmatch(tail); m != nil {
		e.FullBackupLSN = m[1]
	}
	if m := deviceCountRE.FindStringSubmatch(tail); m != nil {
		if n, err := strconv.ParseInt(m[1], 10, 32); err == nil {
			n32 := int32(n)
			e.DeviceCount = &n32
		}
	}
	if m := deviceInfoRE.FindStringSubmatch(tail); m != nil {
		e.DeviceType = m[1]
		e.DevicePath = m[2]
	}
}
