package mysqllog

import (
	"strings"
	"testing"
)

// These records follow the format strings in the MariaDB and Percona sources.

func TestMariaDBTableEvents(t *testing.T) {
	const prefix = "20260101 00:00:00,srv,root,localhost,5,9,"
	for record, want := range map[string]string{
		"READ,db,t1,":              "t1",
		"READ,db,a,,b,":            "a,,b",
		"WRITE,db,a,999999999999,": "a,999999999999",
		"READ,db,'a,b',0,SSL":      "'a,b'",
		"WRITE,db,'a,b,":           "'a,b",
		"WRITE,db,a,b,":            "a,b",
		"RENAME,db,t1|db.t2,":      "t1|db.t2",
		"CREATE,db,t1,0":           "t1",
		"CONNECT,db,TLSv1.3,0":     "TLSv1.3",
		"PROXY_CONNECT,,`a`,0":     "`a`",
		"DROP,db,t1,0,SSL":         "t1",
		"ALTER,db,t1,,trailing":    "",
	} {
		e, ok := parseAudit(prefix+record, nil)
		if ok != (want != "") || ok && (e.Object != want || e.Database == "db" != strings.Contains(record, ",db,") || e.ReturnCode != 0) {
			t.Errorf("%s: %v %+v", record, ok, e)
		}
	}
	// Only table events lack a return code. Others were cut short.
	for _, record := range []string{"CONNECT,db,,", "QUERY,db,'SELECT 1',", "READ,db,t1"} {
		if e, ok := parseAudit(prefix+record, nil); ok {
			t.Errorf("%s: %+v", record, e)
		}
	}
}

func TestPerconaUserForms(t *testing.T) {
	const query = `{"audit_record":{"name":"Query","record":"1_2026","timestamp":"2026-01-01T00:00:00Z","user":"app[alice] @ db1 [10.0.0.1]"}}` + "\n"
	const connect = `{"audit_record":{"name":"Connect","record":"2_2026","timestamp":"2026-01-01T00:00:00Z","user":"alice","priv_user":"app","os_login":"ubuntu","host":"db1","ip":"10.0.0.1"}}` + "\n"
	const xml = `<AUDIT_RECORD NAME="Query" TIMESTAMP="2026-01-01T00:00:00Z" USER="app[alice] @ db1 [10.0.0.1]"/>`
	const csv = `"Query","1_2026-01-01T00:00:00","2026-01-01T00:00:00Z","select","1",0,"SELECT 1","app[alice] @ db1 [10.0.0.1]","","","",""` + "\n"
	for _, in := range []string{query + connect, xml, csv} {
		entries, _, s := scanAudit(in, nil)
		if s.Err() != nil || len(entries) == 0 {
			t.Fatal(len(entries), s.Err())
		}
		for _, e := range entries {
			if e.Username != "alice" || e.PrivUser != "app" || e.Host != "db1" || e.IP != "10.0.0.1" || (e.Operation == "Connect") != (e.OSUser == "ubuntu") {
				t.Errorf("%+v", e)
			}
		}
	}
	// Anonymous and replication sessions have no login name.
	e := AuditEntry{Username: "app[] @ localhost []"}
	if e.splitUserHost(); e.Username != "app" || e.Host != "localhost" || e.IP != "" {
		t.Errorf("%+v", e)
	}
}

func TestLiteralConnectionUsername(t *testing.T) {
	const login = "app[alice] @ h []"
	for _, in := range []string{
		`{"audit_record":{"name":"Connect","timestamp":"2026-01-01T00:00:00Z","user":"app[alice] @ h []"}}`,
		`<AUDIT_RECORD NAME="Quit" TIMESTAMP="2026-01-01T00:00:00Z" USER="app[alice] @ h []"/>`,
		`"Connect","1_2026-01-01T00:00:00","2026-01-01T00:00:00Z","1",0,"app[alice] @ h []","","","","","",""`,
	} {
		entries, _, s := scanAudit(in+"\n", nil)
		if s.Err() != nil || len(entries) != 1 || entries[0].Username != login || entries[0].Host != "" || entries[0].PrivUser != "" {
			t.Errorf("%s: %+v %v", in, entries, s.Err())
		}
	}
}

func TestPerconaFilterXMLEvents(t *testing.T) {
	for body, want := range map[string][3]string{ // Object, Query, ExtraFields
		"<DB>d</DB><SQLTEXT>SELECT 1</SQLTEXT><TABLE>t</TABLE>":                           {"t", "SELECT 1", ""},
		"<VARIABLE_NAME>v</VARIABLE_NAME><VARIABLE_VALUE>1</VARIABLE_VALUE>":              {"v=1", "", ""},
		"<DB>d</DB><STORED_PROGRAM>p</STORED_PROGRAM>":                                    {"p", "", ""},
		"<COMPONENT>c</COMPONENT><PRODUCER>p</PRODUCER><MESSAGE>m</MESSAGE><MAP/>":        {"m", "", "c/p"},
		"<FLAGS>1</FLAGS><SQLTEXT>a</SQLTEXT><REWRITTEN_QUERY>b</REWRITTEN_QUERY>":        {"a", "b", "1"},
		"<SQLTEXT>a</SQLTEXT><REWRITTEN_QUERY></REWRITTEN_QUERY>":                         {"a", "", ""},
		"<CONNECTION_TYPE>Socket</CONNECTION_TYPE><COMMAND_CLASS>connect</COMMAND_CLASS>": {"", "", "Socket"},
	} {
		entries, _, s := scanAudit("<AUDIT_RECORD><NAME>x</NAME><TIMESTAMP>2026-01-01T00:00:00Z</TIMESTAMP>"+body+"</AUDIT_RECORD>", nil)
		if s.Err() != nil || len(entries) != 1 {
			t.Fatal(body, s.Err())
		}
		if e := entries[0]; [3]string{e.Object, e.Query, e.ExtraFields} != want {
			t.Errorf("%s: %+v", body, e)
		}
	}
}

func TestAuditCommandData(t *testing.T) {
	entries, _, s := scanAudit(`{"timestamp":"2026-01-01 00:00:00","id":1,"class":"command","event":"command_start","connection_id":1,"command_data":{"name":"command_start","status":0,"command":"query"}}`, nil)
	if s.Err() != nil || len(entries) != 1 || entries[0].SQLCommand != "query" {
		t.Fatal(entries, s.Err())
	}
}

func TestJSONErrorSeverity(t *testing.T) {
	s := NewJSONScanner(strings.NewReader(`{"prio":1,"err_code":1,"msg":"x","label":"Error"}`))
	if !s.Scan() || s.Entry().Severity != SeverityError {
		t.Fatal(s.Entry(), s.Err())
	}
}

func TestMariaDBSlowWarnings(t *testing.T) {
	const head = "# Time: 260101  0:00:00\n# User@Host: a[a] @ h []\n# Thread_id: 9  Schema: d  QC_hit: No\n" +
		"# Stored_routine: `d`.`my proc`\n# Warnings\n"
	const warning = "# Warning          1292 Truncated incorrect DOUBLE value: 'a\n# Query_time: 5  Bogus: 1\nuse x;\nb'\n"
	for _, set := range []string{"SET timestamp=1;\n", "use `e`;\nSET insert_id=2,timestamp=1;\n"} {
		s := NewScanner(strings.NewReader(head+warning+set+"SELECT 1;\n"), SlowLog)
		if !s.Scan() {
			t.Fatal(s.Err())
		}
		e := s.Entry()
		if e.Message != "SELECT 1;" || e.QueryTimeUS != nil || e.Extra != "{\"Stored_routine\":\"`d`.`my proc`\"}" {
			t.Errorf("%+v", e)
		}
	}
	s := NewScanner(strings.NewReader(head+warning+"use e;\nSET insert_id=1;\nSET timestamp=1;\nSELECT 1;\n"), SlowLog)
	if !s.Scan() || s.Entry().Database != "e" || s.Entry().Message != "SELECT 1;" {
		t.Errorf("%+v", s.Entry())
	}
	// Without the statement header, nothing is dropped.
	cut := strings.Repeat("# Warnings\n", 20000) + "cut"
	s = NewScanner(strings.NewReader(head+cut), SlowLog)
	if !s.Scan() || s.Entry().Message != cut {
		t.Errorf("%+v", s.Entry())
	}
}
