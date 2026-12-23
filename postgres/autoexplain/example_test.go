package autoexplain_test

import (
	"fmt"
	"strings"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/autoexplain"
)

func ExampleParse() {
	const log = "2026-07-18 03:10:56.123 UTC [1333] alice@shop LOG:  duration: 12.345 ms  plan:\n" +
		"\t{\n" +
		"\t  \"Query Text\": \"SELECT * FROM orders WHERE id = $1\",\n" +
		"\t  \"Query Parameters\": \"$1 = '42'\",\n" +
		"\t  \"Plan\": {\"Node Type\": \"Index Scan\"}\n" +
		"\t}\n"
	s := postgres.NewTextScanner(strings.NewReader(log))
	for s.Scan() {
		if p, ok := autoexplain.Parse(s.Entry()); ok {
			fmt.Println(p.Format, p.Duration, p.QueryText, p.QueryParameters)
		}
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: json 12.345ms SELECT * FROM orders WHERE id = $1 $1 = '42'
}
