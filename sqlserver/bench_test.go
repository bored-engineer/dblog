package sqlserver

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func BenchmarkScanner(b *testing.B) {
	for name, c := range map[string]struct {
		stream string
		data   []byte
	}{
		"error-utf8": {
			ErrorLog,
			[]byte(strings.Repeat(
				"2026-07-18 14:23:05.12 Logon       Error: 18456, Severity: 14, State: 8.\n"+
					"2026-07-18 14:23:05.12 Logon       Login failed for user 'sa'. Reason: Password did not match. [CLIENT: 10.0.0.5]\n",
				5000)),
		},
		"error-utf16le": {
			ErrorLog,
			encodeUTF16(strings.Repeat(
				"2026-07-18 14:23:01.45 spid52      Starting up database 'shop'.\r\n",
				5000), binary.LittleEndian, true),
		},
		"agent": {
			AgentLog,
			[]byte(strings.Repeat(
				"2026-07-18 14:23:11 - ! [298] SQLServer Error: 15404, Permission denied. [SQLSTATE 42000]\n",
				10000)),
		},
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(c.data)))
			b.ReportAllocs()
			for b.Loop() {
				s := NewScanner(bytes.NewReader(c.data), c.stream)
				for s.Scan() {
				}
				if s.Err() != nil {
					b.Fatal(s.Err())
				}
			}
		})
	}
}

func BenchmarkAuditScanner(b *testing.B) {
	for name, payload := range map[string]string{
		"json": strings.Repeat(`{"event_time":"2026-07-18T14:23:07.450Z","action_id":"SL  ","succeeded":true,"session_id":52,"server_principal_name":"app","database_name":"shop","statement":"SELECT 1"}`+"\n", 10000),
		"csv": "event_time,action_id,succeeded,session_id,server_principal_name,database_name,statement\n" +
			strings.Repeat("2026-07-18 14:23:07.4500000,SL  ,1,52,app,shop,SELECT 1\n", 10000),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			for b.Loop() {
				s := NewAuditScanner(strings.NewReader(payload))
				for s.Scan() {
				}
				if s.Err() != nil {
					b.Fatal(s.Err())
				}
			}
		})
	}
}
