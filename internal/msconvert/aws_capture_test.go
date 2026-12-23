package msconvert

import (
	"bytes"
	"strings"
	"testing"
)

func TestRDSErrorLogNames(t *testing.T) {
	for _, name := range []string{"ERROR", "ERROR.1", "log/ERROR.5"} {
		if got := detect(name); got != "error" {
			t.Errorf("%s: %q", name, got)
		}
	}
	for _, name := range []string{"error.txt", "errors"} {
		if got := detect(name); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A Firehose object can hold only another log group's records.
func TestOtherLogsOnly(t *testing.T) {
	const in = `{"messageType":"DATA_MESSAGE","logGroup":"/aws/rds/instance/db/sqlaudit","logStream":"db","logEvents":[{"id":"1","timestamp":1,"message":"{}"}]}`
	cmd := NewCommand()
	var out bytes.Buffer
	cmd.SetArgs([]string{"--cloud", "cloudwatch", "--format", "error", "-o", t.TempDir(), "-"})
	cmd.SetIn(strings.NewReader(in))
	cmd.SetOut(&out)
	if err := cmd.Execute(); err != nil || !strings.Contains(out.String(), "only records of other logs") {
		t.Fatal(err, out.String())
	}
}
