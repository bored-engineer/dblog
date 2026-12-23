package statement_test

import (
	"fmt"
	"strings"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/statement"
)

func ExampleParse() {
	const log = "2026-07-18 03:10:56.123 UTC [1333] alice@shop LOG:  duration: 4.250 ms  execute s1: SELECT * FROM orders WHERE id = $1\n" +
		"2026-07-18 03:10:56.123 UTC [1333] alice@shop DETAIL:  parameters: $1 = '42'\n"
	s := postgres.NewTextScanner(strings.NewReader(log))
	for s.Scan() {
		if st, ok := statement.Parse(s.Entry()); ok {
			fmt.Println(st.Kind, *st.Duration, st.StatementName, st.Parameters[0].Value)
		}
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: execute 4.25ms s1 42
}
