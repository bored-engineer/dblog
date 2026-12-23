package connection_test

import (
	"fmt"
	"strings"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/connection"
)

func ExampleParse() {
	const log = "2026-12-22 03:51:54 UTC:203.0.113.10(52006):iam_user@postgres:[1589]:LOG:  connection authorized: user=iam_user database=postgres application_name=probe SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256)\n"
	s := postgres.NewTextScanner(strings.NewReader(log))
	for s.Scan() {
		if c, ok := connection.Parse(s.Entry()); ok {
			fmt.Println(c.Event, c.User, c.Dbname, c.SSLProtocol, c.SSLBits)
		}
	}
	if err := s.Err(); err != nil {
		fmt.Println(err)
	}
	// Output: authorized iam_user postgres TLSv1.3 256
}
