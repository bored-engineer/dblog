package pgtime

import (
	"math"
	"testing"
	"time"
)

func TestMilliseconds(t *testing.T) {
	for input, want := range map[string]time.Duration{"0": 0, "0.001": time.Microsecond, "9223372036854.775807": math.MaxInt64} {
		if got, ok := Milliseconds(input); !ok || got != want {
			t.Errorf("%s: %v %v", input, got, ok)
		}
	}
	for _, input := range []string{"", "1.0.1", "1s", "-1", "1e2", "9223372036854.775808"} {
		if _, ok := Milliseconds(input); ok {
			t.Errorf("accepted %s", input)
		}
	}
}
