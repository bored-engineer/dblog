package pgaudit_test

import (
	"fmt"
	"strings"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/pgaudit"
)

func ExampleParse() {
	const log = "2026-07-18 03:10:56 UTC:127.0.0.1(54321):alice@mydb:[123]:LOG:  AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.accounts,SELECT * FROM public.accounts,<none>,4\n"
	s := postgres.NewTextScanner(strings.NewReader(log))
	for s.Scan() {
		if a, ok := pgaudit.Parse(s.Entry()); ok {
			fmt.Println(a.AuditType, a.Class, a.Command, a.ObjectName, *a.Rows)
		}
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: SESSION READ SELECT public.accounts 4
}
