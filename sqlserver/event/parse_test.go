package event_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/sqlserver"
	"github.com/bored-engineer/dblog/sqlserver/event"
)

func ExampleParse() {
	e := sqlserver.Entry{
		Stream:  sqlserver.ErrorLog,
		Message: "SQL Server has encountered 3 occurrence(s) of I/O requests taking longer than 15 seconds to complete on file [/var/opt/mssql/data/shop.mdf] in database id 5. The OS file handle is 0x0000000000000A14. The offset of the latest long I/O is: 0x0000000012340000. The duration of the latest long I/O is: 18420 ms.",
	}
	if ev, ok := event.Parse(e); ok {
		fmt.Println(ev.Kind, *ev.Occurrences, ev.FilePath, *ev.DatabaseID, ev.Duration.Milliseconds())
	}
	// Output: io_stall 3 /var/opt/mssql/data/shop.mdf 5 18420
}

func TestParseEvents(t *testing.T) {
	ev, ok := event.Parse(sqlserver.Entry{
		Message: "Transaction (Process ID 52) was deadlocked on lock resources with another process and has been chosen as the deadlock victim. Rerun the transaction.",
	})
	if !ok || ev.Kind != event.KindDeadlockVictim || *ev.VictimSPID != 52 || ev.Resource != "lock" {
		t.Fatalf("deadlock victim: ok=%v %+v", ok, ev)
	}

	graph, ok := event.Parse(sqlserver.Entry{
		Message: "deadlock-list\n deadlock victim=process24a8048\n  process-list\n   process id=process24a8048 taskpriority=0 spid=64 sbid=0",
	})
	if !ok || graph.Kind != event.KindDeadlockGraph || graph.VictimProcess != "process24a8048" || graph.VictimSPID == nil || *graph.VictimSPID != 64 {
		t.Fatalf("deadlock graph: ok=%v %+v", ok, graph)
	}

	rec, ok := event.Parse(sqlserver.Entry{
		Message: "Recovery completed for database shop (database ID 5) in 1 second(s) (analysis 18 ms, redo 640 ms, undo 342 ms.) This is an informational message only. No user action is required.",
	})
	if !ok || rec.Kind != event.KindRecoveryComplete || rec.Database != "shop" || *rec.DatabaseID != 5 ||
		*rec.Duration != time.Second || *rec.AnalysisTime != 18*time.Millisecond ||
		*rec.RedoTime != 640*time.Millisecond || *rec.UndoTime != 342*time.Millisecond {
		t.Fatalf("recovery: ok=%v %+v", ok, rec)
	}

	chk, ok := event.Parse(sqlserver.Entry{
		Message: "DBCC CHECKDB (shop) WITH NO_INFOMSGS executed by sa found 0 errors and repaired 0 errors. Elapsed time: 0 hours 0 minutes 2 seconds. Internal database snapshot has split point LSN = 37:416:1.",
	})
	if !ok || chk.Kind != event.KindCheckDB || chk.Database != "shop" || chk.User != "sa" ||
		*chk.ErrorsFound != 0 || *chk.ErrorsRepaired != 0 || *chk.Duration != 2*time.Second {
		t.Fatalf("checkdb: ok=%v %+v", ok, chk)
	}

	cfg, ok := event.Parse(sqlserver.Entry{
		Message: "Configuration option 'max server memory (MB)' changed from 2147483647 to 16384. Run the RECONFIGURE statement to install.",
	})
	if !ok || cfg.Kind != event.KindConfigurationChanged || cfg.OptionName != "max server memory (MB)" ||
		cfg.OldValue != "2147483647" || cfg.OptionValue != "16384" {
		t.Fatalf("config: ok=%v %+v", ok, cfg)
	}

	retry, ok := event.Parse(sqlserver.Entry{
		Message: "A read of the file '/var/opt/mssql/data/shop.mdf' at offset 0x00000000120000 succeeded after failing 1 time(s) with error: 1117(The request could not be performed because of an I/O device error.). Additional messages in the SQL Server error log and system event log may provide more detail.",
	})
	if !ok || retry.Kind != event.KindIORetry || retry.FilePath != "/var/opt/mssql/data/shop.mdf" || *retry.Occurrences != 1 {
		t.Fatalf("io retry: ok=%v %+v", ok, retry)
	}

	ioErr, ok := event.Parse(sqlserver.Entry{
		Message: "SQL Server detected a logical consistency-based I/O error: incorrect checksum (expected: 0x1234; actual: 0x5678). It occurred during a read of page (1:240) in database ID 5 at offset 0x000000001e0000 in file '/var/opt/mssql/data/shop.mdf'. Additional messages in the SQL Server error log...",
	})
	if !ok || ioErr.Kind != event.KindIOError || *ioErr.DatabaseID != 5 || ioErr.FilePath != "/var/opt/mssql/data/shop.mdf" {
		t.Fatalf("io error: ok=%v %+v", ok, ioErr)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("SQL Server has encountered 3 occurrence(s) of I/O requests taking longer than 15 seconds to complete on file [/data/shop.mdf] in database id 5. The OS file handle is 0xA. The offset of the latest long I/O is: 0x10. The duration of the latest long I/O is: 18000 ms.")
	f.Add("Transaction (Process ID 52) was deadlocked on lock resources with another process and has been chosen as the deadlock victim. Rerun the transaction.")
	f.Add("deadlock-list\n deadlock victim=process1\n  process id=process1 spid=52")
	f.Add("Recovery completed for database shop (database ID 5) in 1 second(s) (analysis 10 ms, redo 20 ms, undo 30 ms.)")
	f.Fuzz(func(t *testing.T, msg string) {
		got, ok := event.Parse(sqlserver.Entry{Stream: sqlserver.ErrorLog, Message: msg})
		if ok && got.Kind == "" {
			t.Fatalf("empty kind from %q", msg)
		}
	})
}
