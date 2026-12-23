package mysqllog

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/bored-engineer/mysqllog/internal/nulskip"
)

func TestSyslogAudit(t *testing.T) {
	in := "Dec 31 23:59:59 db1 mysql-server_auditing: db1,alice,localhost,1,2,QUERY,test,'SELECT 1',0\n" +
		"Jan  1 00:00:01 db1 sshd[1]: unrelated\n" +
		"<14>Jan  1 00:00:02 db1 mysql-server_auditing[9]: db1,bob,localhost,1,3,CONNECT,test,,0\n" +
		"<14>1 2026-01-01T00:00:03.5+01:00 db1 percona-audit: {\"audit_record\":{\"name\":\"Quit\",\"timestamp\":\"2026-01-01T00:00:03Z\",\"user\":\"carol\"}}\n" +
		"Jan  1 00:00:04 db1 percona-audit: \"Quit\",\"4_2026-01-01T00:00:00\",\"2026-01-01T00:00:04Z\",\"1\",0,\"dave\",\"dave\",\"\",\"\",\"localhost\",\"\",\"\"\n"
	s := NewAuditScanner(strings.NewReader(in))
	s.Reference = time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	var got []string
	for s.Scan() {
		e := s.Entry()
		got = append(got, e.Username+" "+e.Timestamp.Format(time.DateTime))
	}
	want := "alice 2025-12-31 23:59:59,bob 2026-01-01 00:00:02,carol 2026-01-01 00:00:03,dave 2026-01-01 00:00:04"
	if s.Err() != nil || strings.Join(got, ",") != want {
		t.Fatalf("%q %v", got, s.Err())
	}
	// A leap day resolves to a year that has one.
	s.Reset(strings.NewReader("Feb 29 00:00:00 h mysql-server_auditing: h,u,l,1,2,QUERY,d,'q',0\n"))
	s.Reference = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	if !s.Scan() || s.Entry().Timestamp.Year() != 2024 {
		t.Fatalf("%+v %v", s.Entry(), s.Err())
	}
}

func TestPerconaCSVDamage(t *testing.T) {
	quit := `"Quit","2_2026-01-01T00:00:00","2026-01-01T00:00:00Z","1",0,"u","u","","","localhost","",""` + "\n"
	for name, damaged := range map[string]string{
		"cut inside quotes": `"Query","1_2026-01-01T00:00:00","2026-01-01T00:00:00Z","select","1",0,"SELECT '` + "\n",
		"cut first line":    `ECT 1","u","localhost","","",""` + "\n",
		"wrong columns":     `"Quit","1_2026-01-01T00:00:00","2026-01-01T00:00:00Z","1",0` + "\n",
		"bad number":        `"Quit","1_2026-01-01T00:00:00","2026-01-01T00:00:00Z","x","y","u","u","","","localhost","",""` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			in := damaged + quit
			if name == "cut first line" {
				in += quit
			}
			_, _, strict := scanAudit(in, nil)
			entries, _, s := scanAudit(in, skipInvalid)
			if strict.Err() == nil || s.Err() != nil || s.Skipped() != 1 || len(entries) == 0 || entries[0].Operation != "Quit" {
				t.Fatalf("strict=%v entries=%+v skipped=%d err=%v", strict.Err(), entries, s.Skipped(), s.Err())
			}
		})
	}
}

func TestAuditIdentityFields(t *testing.T) {
	entries, _, s := scanAudit(`{"timestamp":"2026-01-01 00:00:00","class":"general","event":"status","account":{"user":"proxied"},"login":{"user":"alice"}}`, nil)
	if s.Err() != nil || len(entries) != 1 || entries[0].Username != "proxied" || entries[0].LoginUser != "alice" {
		t.Fatalf("%+v %v", entries, s.Err())
	}
}

func TestCrashTimeWithoutDate(t *testing.T) {
	in := "2026-01-01T23:59:59Z 1 [Note] x\n00:00:05 UTC - mysqld got signal 11 ;\nThread pointer: 0x0\n"
	entries, _, s := scanAll(t, ErrorLog, in)
	if s.Err() != nil || len(entries) != 2 || entries[1].Severity != SeverityError ||
		!entries[1].Timestamp.Equal(time.Date(2026, 1, 2, 0, 0, 5, 0, time.UTC)) {
		t.Fatalf("%+v %v", entries, s.Err())
	}
}

func TestSlowExtraCounters(t *testing.T) {
	in := "# Time: 2026-01-01T00:00:00Z\n# User@Host: a[a] @ h []\n# Query_time: 1 Merge_passes: 2\n" +
		"#   InnoDB_IO_r_ops: 3  InnoDB_IO_r_bytes: 4\n# explain: id: 1\nSET timestamp=1;\nSELECT 1;\n"
	entries, _, s := scanAll(t, SlowLog, in)
	want := `{"InnoDB_IO_r_bytes":"4","InnoDB_IO_r_ops":"3","Merge_passes":"2"}`
	if s.Err() != nil || len(entries) != 1 || entries[0].Extra != want {
		t.Fatalf("%+v %v", entries, s.Err())
	}
}

func TestSlowSetLines(t *testing.T) {
	for _, line := range []string{
		"SET ;", "SET x=1;", "SET timestamp;", "SET timestamp=1", "SET insert_id=x;", "SET timestamp=+1;",
		"SET timestamp=1.;", "SET timestamp=1.x;", "SET timestamp=1.0000000001;",
	} {
		if _, _, ok := parseSlowSet(line); ok {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestNULSkip(t *testing.T) {
	for in, want := range map[string]string{"": "", "\x00\x00": "", "\x00\x00a\x00b": "a\x00b", "ab": "ab"} {
		got, err := io.ReadAll(nulskip.NewReader(iotest.OneByteReader(strings.NewReader(in))))
		if err != nil || string(got) != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

func TestPerconaShortRecords(t *testing.T) {
	const tail = `","2_2026-01-01T00:00:00","2026-01-01T00:00:00Z",`
	good := `"NoAudit` + tail + `"8.0","--port=3306","Linux"`
	for _, cut := range []string{`"Quit` + tail + `"3"`, `"Connect` + tail + `"3",0,"u"`, `"Query` + tail + `"select","3",0`, `"Query` + tail + strings.Repeat(",", 10000)} {
		entries, _, s := scanAudit(cut+"\n"+good, skipInvalid)
		if s.Err() != nil || s.Skipped() != 1 || len(entries) != 1 || entries[0].Operation != "NoAudit" {
			t.Fatalf("got %d skipped %d err %v", len(entries), s.Skipped(), s.Err())
		}
	}
}

func TestPerconaCSVQuotedNewlines(t *testing.T) {
	const prefix = `"Query","1_2026-01-01T00:00:00","2026-01-01T00:00:00Z","select","1",0,"`
	const suffix = `","u","localhost","","",""`
	query := "SELECT 'a\r\nb\n" + strings.Repeat("x", 70000) + "\r\nc', 'quote \"';"
	row := prefix + strings.ReplaceAll(query, `"`, `""`) + suffix
	for _, input := range []string{row, row + "\n", strings.ReplaceAll(row+"\n", "\n", "\r\n")} {
		got, _, s := scanAudit(input, nil)
		if s.Err() != nil || len(got) != 1 || got[0].Object != query {
			t.Errorf("quoted SQL changed, rows=%d, error=%v", len(got), s.Err())
		}
	}
}
