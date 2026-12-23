package event

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/postgres"
)

func ptr[T any](v T) *T { return &v }

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   postgres.Entry
		want Entry
	}{
		{"lock wait", postgres.Entry{ErrorSeverity: "LOG", Message: "process 7 still waiting for ExclusiveLock on tuple (0,1) of relation 2 of database 3 after 1000.123 ms", Detail: "Processes holding the lock: 5, 6. Wait queue: 7, 8."},
			Entry{Kind: KindLockWait, ProcessID: 7, LockMode: "ExclusiveLock", LockTarget: "tuple (0,1) of relation 2 of database 3", Duration: ptr(1000123 * time.Microsecond), Holders: []int32{5, 6}, WaitQueue: []int32{7, 8}}},
		{"deadlock avoided", postgres.Entry{Message: "process 7 avoided deadlock for ShareLock on transaction 9 by rearranging queue order after 1.000 ms"},
			Entry{Kind: KindDeadlockAvoided, ProcessID: 7, LockMode: "ShareLock", LockTarget: "transaction 9", Duration: ptr(time.Millisecond)}},
		{"lock failed", postgres.Entry{Message: "process 7 failed to acquire ShareLock on transaction 9 after 2.000 ms"},
			Entry{Kind: KindLockFailed, ProcessID: 7, LockMode: "ShareLock", LockTarget: "transaction 9", Duration: ptr(2 * time.Millisecond)}},
		{"deadlock", postgres.Entry{ErrorSeverity: "ERROR", Message: "deadlock detected", Detail: "Process 1 waits for ShareLock on transaction 9; blocked by process 2.\nProcess 2 waits for ShareLock on transaction 8; blocked by process 1.\nProcess 1: UPDATE t\nProcess 2: UPDATE u"},
			Entry{Kind: KindDeadlock, Waits: []Wait{{1, "ShareLock", "transaction 9", 2}, {2, "ShareLock", "transaction 8", 1}}}},
		{"temporary file", postgres.Entry{Message: `temporary file: path "base/x "y".1", size 42`},
			Entry{Kind: KindTemporaryFile, Path: `base/x "y".1`, Size: ptr(int64(42))}},
		{"checkpoint starting", postgres.Entry{Message: "checkpoint starting: immediate force wait"},
			Entry{Kind: KindCheckpointStarting, Reason: "immediate force wait"}},
		{"restartpoint", postgres.Entry{Message: "restartpoint complete: wrote 5 buffers (0.0%); 1 WAL file(s) added, 2 removed, 3 recycled; write=1.500 s, sync=0.001 s, total=2.000 s; sync files=0, longest=0.000 s, average=0.000 s; distance=10 kB, estimate=20 kB"},
			Entry{Kind: KindRestartpointComplete, BuffersWritten: ptr(int64(5)), WALAdded: ptr(int64(1)), WALRemoved: ptr(int64(2)), WALRecycled: ptr(int64(3)),
				WriteTime: ptr(1500 * time.Millisecond), SyncTime: ptr(time.Millisecond), Duration: ptr(2 * time.Second), DistanceKB: ptr(int64(10)), EstimateKB: ptr(int64(20))}},
		// PostgreSQL 18 log_lock_failures separates the lists with a comma.
		{"lock unavailable", postgres.Entry{ErrorSeverity: "LOG", Message: "process 7 could not obtain RowShareLock on relation 2 of database 3", Detail: "Processes holding the lock: 5, 6, Wait queue: 8."},
			Entry{Kind: KindLockUnavailable, ProcessID: 7, LockMode: "RowShareLock", LockTarget: "relation 2 of database 3", Holders: []int32{5, 6}, WaitQueue: []int32{8}}},
		{"checkpoint 18", postgres.Entry{Message: "checkpoint complete: wrote 5 buffers (0.0%), wrote 1 SLRU buffers; 1 WAL file(s) added"},
			Entry{Kind: KindCheckpointComplete, BuffersWritten: ptr(int64(5))}},
		// PostgreSQL 19 repeats the flags on completion.
		{"checkpoint 19", postgres.Entry{Message: "checkpoint complete: end-of-recovery fast wait: wrote 5 buffers (0.0%), wrote 1 SLRU buffers; 1 WAL file(s) added, 2 removed, 3 recycled; write=1.500 s, sync=0.001 s, total=2.000 s; sync files=0"},
			Entry{Kind: KindCheckpointComplete, Reason: "end-of-recovery fast wait", BuffersWritten: ptr(int64(5)), WALAdded: ptr(int64(1)), WALRemoved: ptr(int64(2)), WALRecycled: ptr(int64(3)),
				WriteTime: ptr(1500 * time.Millisecond), SyncTime: ptr(time.Millisecond), Duration: ptr(2 * time.Second)}},
		{"restartpoint 19 without flags", postgres.Entry{Message: "restartpoint complete:: wrote 5 buffers (0.0%)"},
			Entry{Kind: KindRestartpointComplete, BuffersWritten: ptr(int64(5))}},
		{"analyze inheritance tree", postgres.Entry{Message: "automatic analyze of table \"db.public.a\" inheritance tree\nsystem usage: CPU: user: 0.00 s, system: 0.00 s, elapsed: 1.25 s"},
			Entry{Kind: KindAutoanalyze, Table: "db.public.a", Duration: ptr(1250 * time.Millisecond)}},
		{"vacuum", postgres.Entry{Message: "automatic aggressive vacuum to prevent wraparound of table \"db.public.a \"b\"\": index scans: 1\npages: 2 removed, 3 remain, 3 scanned\ntuples: 4 removed, 5 remain, 6 are dead but not yet removable\nbuffer usage: 7 hits, 8 misses, 9 dirtied\nWAL usage: 1 records, 2 full page images, 300 bytes\nsystem usage: CPU: user: 0.00 s, system: 0.00 s, elapsed: 1.25 s"},
			Entry{Kind: KindAutovacuum, Aggressive: true, Wraparound: true, Table: `db.public.a "b"`, IndexScans: ptr(int64(1)), PagesRemoved: ptr(int64(2)), PagesRemain: ptr(int64(3)),
				TuplesRemoved: ptr(int64(4)), TuplesRemain: ptr(int64(5)), TuplesDead: ptr(int64(6)), BufferHits: ptr(int64(7)), BufferReads: ptr(int64(8)), BufferDirtied: ptr(int64(9)), WALBytes: ptr(int64(300)), Duration: ptr(1250 * time.Millisecond)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := Parse(tc.in)
			if !ok || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ok=%v\ngot  %+v\nwant %+v", ok, got, tc.want)
			}
		})
	}
	for _, e := range []postgres.Entry{
		{ErrorSeverity: "ERROR", Message: "checkpoint starting: time"},
		{ErrorSeverity: "LOG", Message: "deadlock detected"},
		{Message: "process 99999999999 acquired ShareLock on transaction 1 after 1.000 ms"},
		{Message: "process 7 exited"},
		{Message: "checkpoints are occurring too frequently (1 second apart)"},
		{Message: "checkpoint skipped"},
		{Message: `temporary file: path "x", size 99999999999999999999`},
		{Message: "automatic vacuum of nothing"},
		{Message: "statement: SELECT 1"},
	} {
		if got, ok := Parse(e); ok {
			t.Errorf("accepted %q: %+v", e.Message, got)
		}
	}
}

// Every server version must produce each of the events the captures exercise.
func TestRealLogs(t *testing.T) {
	for major := 13; major <= 18; major++ {
		t.Run(fmt.Sprint(major), func(t *testing.T) {
			f, err := os.Open(filepath.Join("..", "testdata", "versions", fmt.Sprintf("pg%d", major), "postgresql.csv"))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			got := map[string][]Entry{}
			s := postgres.NewCSVScanner(io.Reader(f))
			for s.Scan() {
				if e, ok := Parse(s.Entry()); ok {
					got[e.Kind] = append(got[e.Kind], e)
				}
			}
			if s.Err() != nil {
				t.Fatal(s.Err())
			}
			for _, kind := range []string{KindLockWait, KindLockAcquired, KindDeadlockDetected, KindDeadlock, KindTemporaryFile, KindCheckpointStarting, KindCheckpointComplete, KindAutovacuum, KindAutoanalyze} {
				if len(got[kind]) == 0 {
					t.Errorf("no %s", kind)
				}
			}
			if t.Failed() {
				return
			}
			if e := got[KindLockWait][0]; e.ProcessID != e.Pid || len(e.Holders) != 1 || !slices.Contains(e.WaitQueue, e.Pid) || *e.Duration < 100*time.Millisecond {
				t.Errorf("%+v", e)
			}
			if e := got[KindDeadlock][0]; len(e.Waits) != 2 || e.Waits[0].BlockedBy != e.Waits[1].ProcessID {
				t.Errorf("%+v", e)
			}
			if e := got[KindCheckpointComplete][0]; e.BuffersWritten == nil || e.WALAdded == nil || e.Duration == nil || e.DistanceKB == nil {
				t.Errorf("%+v", e)
			}
			for _, e := range append(got[KindAutovacuum], got[KindAutoanalyze]...) {
				if e.Table == "" || e.Duration == nil || e.Kind == KindAutovacuum && (e.IndexScans == nil || e.PagesRemain == nil || e.TuplesDead == nil || e.BufferHits == nil || e.WALBytes == nil) {
					t.Errorf("%+v", e)
				}
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add("ERROR", "deadlock detected", "Process 1 waits for ShareLock on transaction 9; blocked by process 2.")
	f.Add("LOG", "process 7 still waiting for ShareLock on transaction 9 after 1.000 ms", "Process holding the lock: 5. Wait queue: .")
	f.Add("LOG", "automatic vacuum of table \"a.b.c\": index scans: 0\npages: 0 removed, 1 remain", "")
	f.Add("LOG", "checkpoint complete: wrote 1 buffers (0.1%); write=0.1 s, sync=0.1 s, total=0.1 s", "")
	f.Fuzz(func(t *testing.T, severity, msg, detail string) {
		e, ok := Parse(postgres.Entry{ErrorSeverity: severity, Message: msg, Detail: detail})
		if ok != (e.Kind != "") || e.Duration != nil && *e.Duration < 0 {
			t.Fatalf("ok=%v %+v", ok, e)
		}
	})
}

func TestEventTextIsNotMetadata(t *testing.T) {
	const wait = "Process 1 waits for ShareLock on transaction 9; blocked by process 2."
	e, ok := Parse(postgres.Entry{Message: "deadlock detected", Detail: wait + "\nProcess 1: UPDATE t SET val = 'text\n" + wait + "\n'"})
	if !ok || len(e.Waits) != 1 {
		t.Errorf("waits from SQL: %+v", e.Waits)
	}
	for _, sep := range []string{" ", "\n"} {
		e, ok := Parse(postgres.Entry{Message: `automatic analyze of table "db.public.elapsed: 99.00 s"` + sep + "system usage: CPU: user: 0.00 s, system: 0.00 s, elapsed: 1.25 s"})
		if !ok || e.Duration == nil || *e.Duration != 1250*time.Millisecond {
			t.Errorf("duration from table name: %v", e.Duration)
		}
	}
}
