package backup_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/bored-engineer/dblog/sqlserver"
	"github.com/bored-engineer/dblog/sqlserver/backup"
)

func ExampleParse() {
	e := sqlserver.Entry{
		Stream:      sqlserver.ErrorLog,
		ProcessInfo: "Backup",
		Message:     "Database backed up. Database: shop, creation date(time): 2026/01/15(09:12:33), pages dumped: 482, first LSN: 37:416:37, last LSN: 37:448:1, number of dump devices: 1, device information: (FILE=1, TYPE=DISK: {'/var/opt/mssql/backup/shop.bak'}). This is an informational message only. No user action is required.",
	}
	if b, ok := backup.Parse(e); ok {
		fmt.Println(b.Kind, b.Database, *b.Pages, b.DeviceType, b.DevicePath)
	}
	// Output: database_backup shop 482 DISK /var/opt/mssql/backup/shop.bak
}

func TestParseBackup(t *testing.T) {
	b, ok := backup.Parse(sqlserver.Entry{
		Message: "Database differential changes backed up. Database: shop, creation date(time): 2026/01/15(09:12:33), pages dumped: 64, first LSN: 37:500:1, last LSN: 37:512:1, full backup LSN: 37:416:37, number of dump devices: 1, device information: (FILE=1, TYPE=URL: {'https://acct.blob.core.windows.net/bk/shop_diff.bak'}). This is an informational message only. No user action is required.",
	})
	if !ok || b.Kind != backup.KindDifferentialBackup || b.BackupType != backup.TypeDifferential ||
		b.Database != "shop" || *b.Pages != 64 || b.FullBackupLSN != "37:416:37" ||
		b.DeviceType != "URL" || b.DevicePath != "https://acct.blob.core.windows.net/bk/shop_diff.bak" {
		t.Fatalf("differential: ok=%v %+v", ok, b)
	}

	tp, ok := backup.Parse(sqlserver.Entry{
		Message: "BACKUP DATABASE WITH DIFFERENTIAL successfully processed 64 pages in 0.045 seconds (11.111 MB/sec).",
	})
	if !ok || tp.Kind != backup.KindBackupThroughput || tp.BackupType != backup.TypeDifferential ||
		*tp.Pages != 64 || *tp.Duration != 45*time.Millisecond || *tp.ThroughputMBps != 11.111 {
		t.Fatalf("throughput: ok=%v %+v", ok, tp)
	}

	fail, ok := backup.Parse(sqlserver.Entry{
		Message: "BACKUP failed to complete the command BACKUP DATABASE shop WITH DIFFERENTIAL. Check the backup application log for detailed messages.",
	})
	if !ok || fail.Kind != backup.KindBackupFailed || fail.BackupType != backup.TypeDifferential || fail.Database != "shop" {
		t.Fatalf("failed: ok=%v %+v", ok, fail)
	}

	rest, ok := backup.Parse(sqlserver.Entry{
		Message: "RESTORE LOG successfully processed 18 pages in 0.009 seconds (15.625 MB/sec).",
	})
	if !ok || rest.Kind != backup.KindRestoreThroughput || rest.BackupType != backup.TypeLog || *rest.Pages != 18 {
		t.Fatalf("restore: ok=%v %+v", ok, rest)
	}
}

func FuzzParse(f *testing.F) {
	f.Add("Database backed up. Database: shop, creation date(time): 2026/01/15(09:12:33), pages dumped: 482, first LSN: 37:416:37, last LSN: 37:448:1, number of dump devices: 1, device information: (FILE=1, TYPE=DISK: {'/tmp/shop.bak'}). This is an informational message only.")
	f.Add("BACKUP DATABASE successfully processed 482 pages in 0.214 seconds (17.593 MB/sec).")
	f.Add("BACKUP failed to complete the command BACKUP LOG shop. Check the backup application log for detailed messages.")
	f.Fuzz(func(t *testing.T, msg string) {
		got, ok := backup.Parse(sqlserver.Entry{Stream: sqlserver.ErrorLog, Message: msg})
		if ok && got.Kind == "" {
			t.Fatalf("empty kind from %q", msg)
		}
	})
}
