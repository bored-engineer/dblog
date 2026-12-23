// Package event parses PostgreSQL server activity entries: lock waits
// (log_lock_waits), deadlocks, temporary files (log_temp_files), checkpoints
// (log_checkpoints), and autovacuum runs (log_autovacuum_min_duration).
package event

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/postgres"
)

// Server event kinds.
const (
	// KindLockWait reports a process still waiting after deadlock_timeout.
	KindLockWait = "lock_wait"
	// KindLockAcquired reports the end of such a wait.
	KindLockAcquired = "lock_acquired"
	// KindLockFailed reports a wait that ended without the lock.
	KindLockFailed = "lock_failed"
	// KindLockUnavailable reports a lock that NOWAIT found taken
	// (log_lock_failures, from PostgreSQL 18).
	KindLockUnavailable = "lock_unavailable"
	// KindDeadlockAvoided reports a deadlock resolved by reordering the queue.
	KindDeadlockAvoided = "deadlock_avoided"
	// KindDeadlockDetected is the log_lock_waits entry for a deadlock. The
	// error that follows it is a KindDeadlock.
	KindDeadlockDetected = "deadlock_detected"
	// KindDeadlock is the "deadlock detected" error that cancels a statement.
	KindDeadlock             = "deadlock"
	KindTemporaryFile        = "temporary_file"
	KindCheckpointStarting   = "checkpoint_starting"
	KindCheckpointComplete   = "checkpoint_complete"
	KindRestartpointStarting = "restartpoint_starting"
	KindRestartpointComplete = "restartpoint_complete"
	KindAutovacuum           = "autovacuum"
	KindAutoanalyze          = "autoanalyze"
)

// Entry holds session context and a parsed server event. Fields that do not
// apply to Kind, or that the server version does not report, are zero or nil.
type Entry struct {
	Timestamp       time.Time
	User            string
	Dbname          string
	Pid             int32
	RemoteHost      string
	RemotePort      uint16
	SessionID       string
	ApplicationName string
	QueryID         int64
	Kind            string
	// Duration is the time spent waiting for a lock, or the total time of a
	// checkpoint, autovacuum or autoanalyze.
	Duration *time.Duration

	// ProcessID is the process that waits for LockMode on LockTarget, such as
	// "ShareLock" on "transaction 1234". Holders and WaitQueue come from DETAIL.
	ProcessID  int32
	LockMode   string
	LockTarget string
	Holders    []int32
	WaitQueue  []int32
	// Waits is the cycle a KindDeadlock reports.
	Waits []Wait

	// Path and Size describe a temporary file.
	Path string
	Size *int64

	// Reason lists the flags of a checkpoint, such as "time" or "immediate
	// force wait". Before PostgreSQL 19 only a starting checkpoint has them.
	Reason         string
	BuffersWritten *int64
	WALAdded       *int64
	WALRemoved     *int64
	WALRecycled    *int64
	WriteTime      *time.Duration
	SyncTime       *time.Duration
	DistanceKB     *int64
	EstimateKB     *int64

	// Table is the database, schema and table name of an autovacuum or
	// autoanalyze, joined by dots.
	Table         string
	Aggressive    bool
	Wraparound    bool
	IndexScans    *int64
	PagesRemoved  *int64
	PagesRemain   *int64
	TuplesRemoved *int64
	TuplesRemain  *int64
	TuplesDead    *int64 // dead but not yet removable
	BufferHits    *int64
	BufferReads   *int64
	BufferDirtied *int64
	WALBytes      *int64
}

// Wait is one edge of a deadlock.
type Wait struct {
	ProcessID  int32
	LockMode   string
	LockTarget string
	BlockedBy  int32
}

var (
	lockRE       = regexp.MustCompile(`^process (\d+) (still waiting for|acquired|failed to acquire|avoided deadlock for|detected deadlock while waiting for) (\S+) on (.+?)(?: by rearranging queue order)? after (\d+\.\d{3}) ms$`)
	lockBusyRE   = regexp.MustCompile(`^process (\d+) could not obtain (\S+) on (.+)$`)
	holdersRE    = regexp.MustCompile(`^Process(?:es)? holding the lock: ([\d, ]*)[.,] Wait queue: ([\d, ]*)\.$`)
	waitRE       = regexp.MustCompile(`^Process (\d+) waits for (\S+) on (.+); blocked by process (\d+)\.$`)
	tempRE       = regexp.MustCompile(`(?s)^temporary file: path "(.*)", size (\d+)$`)
	checkpointRE = regexp.MustCompile(`^(checkpoint|restartpoint) (starting:|complete:(?:([a-z -]*):)? wrote (\d+) buffers)`)
	walFilesRE   = regexp.MustCompile(`(\d+) (?:WAL|transaction log) file\(s\) added, (\d+) removed, (\d+) recycled`)
	timesRE      = regexp.MustCompile(`write=(\d+\.\d+) s, sync=(\d+\.\d+) s, total=(\d+\.\d+) s`)
	distanceRE   = regexp.MustCompile(`distance=(\d+) kB, estimate=(\d+) kB`)
	vacuumRE     = regexp.MustCompile(`^automatic (aggressive )?(vacuum|analyze)( to prevent wraparound)? of table "(.+)"(?: inheritance tree)?(?:: index scans: (\d+)| system usage: .*)?$`)
	pagesRE      = regexp.MustCompile(`(?m)^pages: (\d+) removed, (\d+) remain`)
	tuplesRE     = regexp.MustCompile(`(?m)^tuples: (\d+) removed, (\d+) remain, (\d+) are dead`)
	buffersRE    = regexp.MustCompile(`(?m)^buffer usage: (\d+) hits, (\d+) (?:reads|misses), (\d+) dirtied`)
	walBytesRE   = regexp.MustCompile(`(?m)^WAL usage: .*?(\d+) bytes`)
	elapsedRE    = regexp.MustCompile(`elapsed: (\d+\.\d+) s`)
)

// Parse extracts a server event from a PostgreSQL log record.
func Parse(pg postgres.Entry) (Entry, bool) {
	e := Entry{
		Timestamp:       pg.Timestamp,
		User:            pg.User,
		Dbname:          pg.Dbname,
		Pid:             pg.Pid,
		RemoteHost:      pg.RemoteHost,
		RemotePort:      pg.RemotePort,
		SessionID:       pg.SessionID,
		ApplicationName: pg.ApplicationName,
		QueryID:         pg.QueryID,
	}
	msg := pg.Message
	if msg == "deadlock detected" && (pg.ErrorSeverity == "" || pg.ErrorSeverity == postgres.SeverityError) {
		e.Kind = KindDeadlock
		// Only the initial lines describe waits. The following process
		// statements can contain arbitrary multiline SQL.
		for line := range strings.SplitSeq(pg.Detail, "\n") {
			m := waitRE.FindStringSubmatch(line)
			if m == nil {
				break
			}
			pid, ok1 := parsePID(m[1])
			by, ok2 := parsePID(m[4])
			if ok1 && ok2 {
				e.Waits = append(e.Waits, Wait{ProcessID: pid, LockMode: m[2], LockTarget: m[3], BlockedBy: by})
			}
		}
		return e, true
	}
	if pg.ErrorSeverity != "" && pg.ErrorSeverity != postgres.SeverityLog {
		return Entry{}, false
	}
	ok := false
	switch {
	case strings.HasPrefix(msg, "process "):
		ok = parseLock(&e, msg, pg.Detail)
	case strings.HasPrefix(msg, "temporary file: "):
		if m := tempRE.FindStringSubmatch(msg); m != nil {
			e.Kind, e.Path, e.Size = KindTemporaryFile, m[1], number(m[2])
			ok = e.Size != nil
		}
	case strings.HasPrefix(msg, "checkpoint "), strings.HasPrefix(msg, "restartpoint "):
		ok = parseCheckpoint(&e, msg)
	case strings.HasPrefix(msg, "automatic "):
		ok = parseVacuum(&e, msg)
	}
	if !ok {
		return Entry{}, false
	}
	return e, true
}

var lockKinds = map[string]string{
	"still waiting for":                   KindLockWait,
	"acquired":                            KindLockAcquired,
	"failed to acquire":                   KindLockFailed,
	"avoided deadlock for":                KindDeadlockAvoided,
	"detected deadlock while waiting for": KindDeadlockDetected,
}

func parseLock(e *Entry, msg, detail string) bool {
	var pid, kind string
	if m := lockRE.FindStringSubmatch(msg); m != nil {
		pid, kind, e.LockMode, e.LockTarget = m[1], lockKinds[m[2]], m[3], m[4]
		e.Duration = duration(m[5], "ms")
	} else if m := lockBusyRE.FindStringSubmatch(msg); m != nil {
		pid, kind, e.LockMode, e.LockTarget = m[1], KindLockUnavailable, m[2], m[3]
	} else {
		return false
	}
	var ok bool
	if e.ProcessID, ok = parsePID(pid); !ok {
		return false
	}
	e.Kind = kind
	if d := holdersRE.FindStringSubmatch(detail); d != nil {
		e.Holders, e.WaitQueue = parsePIDs(d[1]), parsePIDs(d[2])
	}
	return true
}

func parseCheckpoint(e *Entry, msg string) bool {
	m := checkpointRE.FindStringSubmatch(msg)
	if m == nil {
		return false
	}
	if m[2] == "starting:" {
		e.Kind = m[1] + "_starting"
		e.Reason = strings.TrimSpace(msg[len(m[0]):])
		return true
	}
	e.Kind = m[1] + "_complete"
	e.Reason = strings.TrimSpace(m[3])
	e.BuffersWritten = number(m[4])
	if f := walFilesRE.FindStringSubmatch(msg); f != nil {
		e.WALAdded, e.WALRemoved, e.WALRecycled = number(f[1]), number(f[2]), number(f[3])
	}
	if f := timesRE.FindStringSubmatch(msg); f != nil {
		e.WriteTime, e.SyncTime, e.Duration = duration(f[1], "s"), duration(f[2], "s"), duration(f[3], "s")
	}
	if f := distanceRE.FindStringSubmatch(msg); f != nil {
		e.DistanceKB, e.EstimateKB = number(f[1]), number(f[2])
	}
	return true
}

func parseVacuum(e *Entry, msg string) bool {
	first, _, _ := strings.Cut(msg, "\n")
	m := vacuumRE.FindStringSubmatch(first)
	if m == nil {
		return false
	}
	e.Kind = KindAutovacuum
	if m[2] == "analyze" {
		e.Kind = KindAutoanalyze
	}
	e.Aggressive, e.Wraparound, e.Table = m[1] != "", m[3] != "", m[4]
	e.IndexScans = number(m[5])
	// Older servers put system usage on the same line as the table.
	// Exclude the quoted identifier before looking for statistics.
	msg = msg[strings.LastIndexByte(first, '"')+1:]
	if f := pagesRE.FindStringSubmatch(msg); f != nil {
		e.PagesRemoved, e.PagesRemain = number(f[1]), number(f[2])
	}
	if f := tuplesRE.FindStringSubmatch(msg); f != nil {
		e.TuplesRemoved, e.TuplesRemain, e.TuplesDead = number(f[1]), number(f[2]), number(f[3])
	}
	if f := buffersRE.FindStringSubmatch(msg); f != nil {
		e.BufferHits, e.BufferReads, e.BufferDirtied = number(f[1]), number(f[2]), number(f[3])
	}
	if f := walBytesRE.FindStringSubmatch(msg); f != nil {
		e.WALBytes = number(f[1])
	}
	if f := elapsedRE.FindStringSubmatch(msg); f != nil {
		e.Duration = duration(f[1], "s")
	}
	return true
}

func parsePID(s string) (int32, bool) {
	n, err := strconv.ParseInt(s, 10, 32)
	return int32(n), err == nil
}

func parsePIDs(s string) []int32 {
	var out []int32
	for f := range strings.SplitSeq(s, ", ") {
		if pid, ok := parsePID(f); ok {
			out = append(out, pid)
		}
	}
	return out
}

// number returns nil if s is empty or out of range.
func number(s string) *int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

func duration(s, unit string) *time.Duration {
	d, err := time.ParseDuration(s + unit)
	if err != nil {
		return nil
	}
	return &d
}
