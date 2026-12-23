package event_test

import (
	"fmt"

	"github.com/bored-engineer/dblog/postgres"
	"github.com/bored-engineer/dblog/postgres/event"
)

func ExampleParse() {
	e, ok := event.Parse(postgres.Entry{
		ErrorSeverity: "LOG",
		Message:       "process 7 still waiting for ShareLock on transaction 9 after 1000.123 ms",
		Detail:        "Process holding the lock: 5. Wait queue: 7.",
	})
	fmt.Println(ok, e.Kind, e.LockMode, e.LockTarget, e.Holders, *e.Duration)
	// Output: true lock_wait ShareLock transaction 9 [5] 1.000123s
}
