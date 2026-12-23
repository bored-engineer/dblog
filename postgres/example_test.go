package postgres_test

import (
	"fmt"
	"strings"

	"github.com/bored-engineer/dblog/postgres"
)

func ExampleNewTextScanner() {
	const log = "2026-07-18 03:10:56.123 UTC [1333] alice@mydb ERROR:  division by zero\n" +
		"2026-07-18 03:10:56.123 UTC [1333] alice@mydb STATEMENT:  SELECT 1/0;\n"
	s := postgres.NewTextScanner(strings.NewReader(log))
	for s.Scan() {
		e := s.Entry()
		fmt.Println(s.Line(), e.ErrorSeverity, e.Message, "|", e.Statement)
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: 1 ERROR division by zero | SELECT 1/0;
}

func ExampleNewCSVScanner() {
	const log = "2026-07-18 03:10:56.123 UTC,alice,mydb,1333,127.0.0.1:54321,5f2b.535,1,SELECT,2026-07-18 03:00:00 UTC,3/4,0,LOG,00000,\"statement: SELECT 1\"\n"
	s := postgres.NewCSVScanner(strings.NewReader(log))
	for s.Scan() {
		e := s.Entry()
		fmt.Println(e.User, e.RemoteHost, e.RemotePort, e.Message)
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: alice 127.0.0.1 54321 statement: SELECT 1
}

func ExampleNewJSONScanner() {
	const log = `{"timestamp":"2026-07-18 03:10:56.123 UTC","user":"alice","dbname":"mydb","pid":1333,"error_severity":"LOG","message":"ready"}` + "\n"
	s := postgres.NewJSONScanner(strings.NewReader(log))
	for s.Scan() {
		e := s.Entry()
		fmt.Println(e.User, e.ErrorSeverity, e.StateCode, e.Message)
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: alice LOG 00000 ready
}
