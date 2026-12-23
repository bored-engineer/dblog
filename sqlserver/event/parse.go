// Package event parses SQL Server engine activity entries from ERRORLOG:
// I/O stalls and errors (823/824/825/833), deadlocks (1205 and trace flag 1222
// deadlock graphs), database startup/recovery/option changes, DBCC CHECKDB
// completions, and configuration changes.
package event

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/sqlserver"
)

// Server event kinds.
const (
	KindIOStall              = "io_stall"
	KindIORetry              = "io_retry"
	KindIOError              = "io_error"
	KindDeadlockVictim       = "deadlock_victim"
	KindDeadlockGraph        = "deadlock_graph"
	KindDatabaseStarting     = "database_starting"
	KindRecoveryComplete     = "recovery_complete"
	KindDatabaseOption       = "database_option"
	KindCheckDB              = "checkdb"
	KindConfigurationChanged = "configuration_changed"
)

// Entry holds context and parsed server event fields. Fields not applicable to
// Kind are zero or nil.
type Entry struct {
	Timestamp   time.Time
	ProcessInfo string
	SPID        *int32
	ErrorNumber *int32
	Severity    *int32
	State       *int32
	Kind        string

	Database   string
	DatabaseID *int32
	Duration   *time.Duration

	// I/O stall and error fields (823/824/825/833).
	Occurrences *int64
	Threshold   *time.Duration
	FilePath    string
	Offset      string
	OSError     string

	// Deadlock fields (1205 and trace flag 1222).
	VictimSPID    *int32
	VictimProcess string
	Resource      string

	// Recovery phase durations.
	AnalysisTime *time.Duration
	RedoTime     *time.Duration
	UndoTime     *time.Duration

	// Database option and sp_configure fields.
	OptionName  string
	OptionValue string
	OldValue    string

	// DBCC CHECKDB fields.
	User           string
	ErrorsFound    *int64
	ErrorsRepaired *int64
}

var (
	ioStallRE = regexp.MustCompile(`^SQL Server has encountered (\d+) occurrence\(s\) of I/O requests taking longer than (\d+) seconds to complete on file \[(.*)\] in database id (\d+)\. The OS file handle is 0x[0-9a-fA-F]+\. The offset of the latest long I/O is: (0x[0-9a-fA-F]+)\.(?: The duration of the latest long I/O is: (\d+) ms\.)?$`)
	ioRetryRE = regexp.MustCompile(`^A read of the file '(.+)' at offset (0x[0-9a-fA-F]+) succeeded after failing (\d+) time\(s\) with error: (.+?)\. Additional messages in the SQL Server error log`)
	ioOSRE    = regexp.MustCompile(`^The operating system returned error (.+?) to SQL Server during a (?:read|write) at offset (0x[0-9a-fA-F]+) in file '(.+?)'\.`)
	ioLogicRE = regexp.MustCompile(`^SQL Server detected a logical consistency-based I/O error: (.+?)\. It occurred during a (?:read|write) of page \(\d+:\d+\) in database ID (\d+) at offset (0x[0-9a-fA-F]+) in file '(.+?)'\.`)

	deadlockVictimRE   = regexp.MustCompile(`^Transaction \(Process ID (\d+)\) was deadlocked on (.+?) resources with another process and has been chosen as the deadlock victim\. Rerun the transaction\.$`)
	deadlockGraphVicRE = regexp.MustCompile(`\bvictim=([A-Za-z0-9_]+)`)
	deadlockXMLVicRE   = regexp.MustCompile(`<victimProcess\s+id="([^"]+)"`)

	dbStartRE  = regexp.MustCompile(`^Starting up database '(.+)'\.$`)
	recoveryRE = regexp.MustCompile(`^Recovery completed for database (.+) \(database ID (\d+)\) in (\d+) second\(s\) \(analysis (\d+) ms, redo (\d+) ms, undo (\d+) ms\.\)`)
	dbOptionRE = regexp.MustCompile(`^Setting database option ([A-Z0-9_]+) to (.+?) for database '(.+)'\.$`)

	checkDBSummaryRE = regexp.MustCompile(`^DBCC CHECKDB \((.+?)\)(?: WITH [^)]+)? executed by (.+?) found (\d+) errors and repaired (\d+) errors\. Elapsed time: (\d+) hours (\d+) minutes (\d+) seconds\.`)
	checkDBCleanRE   = regexp.MustCompile(`^CHECKDB for database '(.+)' finished without errors on \d{4}-\d\d-\d\d `)

	configRE = regexp.MustCompile(`^Configuration option '(.+?)' changed from (-?\d+) to (-?\d+)\. Run the RECONFIGURE statement to install\.$`)
)

// Parse extracts a server activity event from a SQL Server ErrorLog entry.
func Parse(src sqlserver.Entry) (Entry, bool) {
	if src.Stream != "" && src.Stream != sqlserver.ErrorLog {
		return Entry{}, false
	}
	msg := strings.TrimSpace(src.Message)
	if msg == "" {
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

	if strings.HasPrefix(msg, "deadlock-list") && strings.Contains(msg, "\n") || strings.HasPrefix(msg, "<deadlock-list>") || strings.HasPrefix(msg, "<deadlock>") {
		return parseDeadlockGraph(e, msg)
	}
	if strings.Contains(msg, "\n") {
		return Entry{}, false
	}

	switch {
	case strings.HasPrefix(msg, "SQL Server has encountered "):
		if m := ioStallRE.FindStringSubmatch(msg); m != nil {
			occ, ok1 := parseInt64(m[1])
			threshSec, ok2 := parseInt64(m[2])
			dbID, ok3 := parseInt32(m[4])
			if !ok1 || !ok2 || !ok3 {
				return Entry{}, false
			}
			thresh := time.Duration(threshSec) * time.Second
			e.Kind = KindIOStall
			e.Occurrences = &occ
			e.Threshold = &thresh
			e.FilePath = m[3]
			e.DatabaseID = &dbID
			e.Offset = m[5]
			if m[6] != "" {
				if ms, ok := parseInt64(m[6]); ok {
					d := time.Duration(ms) * time.Millisecond
					e.Duration = &d
				}
			}
			return e, true
		}

	case strings.HasPrefix(msg, "A read of the file '"):
		if m := ioRetryRE.FindStringSubmatch(msg); m != nil {
			occ, ok := parseInt64(m[3])
			if !ok {
				return Entry{}, false
			}
			e.Kind = KindIORetry
			e.FilePath = m[1]
			e.Offset = m[2]
			e.Occurrences = &occ
			e.OSError = m[4]
			return e, true
		}

	case strings.HasPrefix(msg, "The operating system returned error "):
		if m := ioOSRE.FindStringSubmatch(msg); m != nil {
			e.Kind = KindIOError
			e.OSError = m[1]
			e.Offset = m[2]
			e.FilePath = m[3]
			return e, true
		}

	case strings.HasPrefix(msg, "SQL Server detected a logical consistency-based I/O error: "):
		if m := ioLogicRE.FindStringSubmatch(msg); m != nil {
			dbID, ok := parseInt32(m[2])
			if !ok {
				return Entry{}, false
			}
			e.Kind = KindIOError
			e.OSError = m[1]
			e.DatabaseID = &dbID
			e.Offset = m[3]
			e.FilePath = m[4]
			return e, true
		}

	case strings.HasPrefix(msg, "Transaction (Process ID "):
		if m := deadlockVictimRE.FindStringSubmatch(msg); m != nil {
			spid, ok := parseInt32(m[1])
			if !ok {
				return Entry{}, false
			}
			e.Kind = KindDeadlockVictim
			e.VictimSPID = &spid
			e.Resource = m[2]
			return e, true
		}

	case strings.HasPrefix(msg, "Starting up database '"):
		if m := dbStartRE.FindStringSubmatch(msg); m != nil {
			e.Kind = KindDatabaseStarting
			e.Database = m[1]
			return e, true
		}

	case strings.HasPrefix(msg, "Recovery completed for database "):
		if m := recoveryRE.FindStringSubmatch(msg); m != nil {
			dbID, ok1 := parseInt32(m[2])
			sec, ok2 := parseInt64(m[3])
			analysisMS, ok3 := parseInt64(m[4])
			redoMS, ok4 := parseInt64(m[5])
			undoMS, ok5 := parseInt64(m[6])
			if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
				return Entry{}, false
			}
			dur := time.Duration(sec) * time.Second
			analysis := time.Duration(analysisMS) * time.Millisecond
			redo := time.Duration(redoMS) * time.Millisecond
			undo := time.Duration(undoMS) * time.Millisecond
			e.Kind = KindRecoveryComplete
			e.Database = m[1]
			e.DatabaseID = &dbID
			e.Duration = &dur
			e.AnalysisTime = &analysis
			e.RedoTime = &redo
			e.UndoTime = &undo
			return e, true
		}

	case strings.HasPrefix(msg, "Setting database option "):
		if m := dbOptionRE.FindStringSubmatch(msg); m != nil {
			e.Kind = KindDatabaseOption
			e.OptionName = m[1]
			e.OptionValue = m[2]
			e.Database = m[3]
			return e, true
		}

	case strings.HasPrefix(msg, "DBCC CHECKDB ("):
		if m := checkDBSummaryRE.FindStringSubmatch(msg); m != nil {
			found, ok1 := parseInt64(m[3])
			rep, ok2 := parseInt64(m[4])
			hh, ok3 := parseInt64(m[5])
			mm, ok4 := parseInt64(m[6])
			ss, ok5 := parseInt64(m[7])
			if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
				return Entry{}, false
			}
			dur := time.Duration(hh)*time.Hour + time.Duration(mm)*time.Minute + time.Duration(ss)*time.Second
			e.Kind = KindCheckDB
			e.Database = m[1]
			e.User = m[2]
			e.ErrorsFound = &found
			e.ErrorsRepaired = &rep
			e.Duration = &dur
			return e, true
		}

	case strings.HasPrefix(msg, "CHECKDB for database '"):
		if m := checkDBCleanRE.FindStringSubmatch(msg); m != nil {
			zero := int64(0)
			e.Kind = KindCheckDB
			e.Database = m[1]
			e.ErrorsFound = &zero
			return e, true
		}

	case strings.HasPrefix(msg, "Configuration option '"):
		if m := configRE.FindStringSubmatch(msg); m != nil {
			e.Kind = KindConfigurationChanged
			e.OptionName = m[1]
			e.OldValue = m[2]
			e.OptionValue = m[3]
			return e, true
		}
	}

	return Entry{}, false
}

func parseDeadlockGraph(e Entry, msg string) (Entry, bool) {
	e.Kind = KindDeadlockGraph
	if m := deadlockGraphVicRE.FindStringSubmatch(msg); m != nil {
		e.VictimProcess = m[1]
	} else if m := deadlockXMLVicRE.FindStringSubmatch(msg); m != nil {
		e.VictimProcess = m[1]
	}
	if e.VictimProcess != "" {
		// Locate "process id=<victim> ... spid=<N>" or `<process id="<victim>" ... spid="<N>"`.
		re := regexp.MustCompile(`process\s+id="?` + regexp.QuoteMeta(e.VictimProcess) + `"?\b[^\n>]*?\bspid="?(\d+)"?`)
		if m := re.FindStringSubmatch(msg); m != nil {
			if spid, ok := parseInt32(m[1]); ok {
				e.VictimSPID = &spid
			}
		}
	}
	return e, true
}

func parseInt64(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

func parseInt32(s string) (int32, bool) {
	n, err := strconv.ParseInt(s, 10, 32)
	return int32(n), err == nil
}
