package sourceflag

import (
	"testing"
	"time"

	"github.com/bored-engineer/dblog/internal/cloudlog"
	"github.com/spf13/pflag"
)

func parse(t *testing.T, args ...string) (Values, error) {
	t.Helper()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	read := Register(flags)
	if err := flags.Parse(args); err != nil {
		t.Fatal(err)
	}
	return read()
}

func TestApply(t *testing.T) {
	v, err := parse(t)
	if err != nil || v.Metadata() != "" || v.Applier()(nil) != nil {
		t.Fatalf("%+v %v", v, err)
	}

	v, err = parse(t, "--source-server", "db", "--source-attribute", "env=a=b,<c>", "--source-attribute", "n=1", "--source-attribute", "n=2")
	if err != nil {
		t.Fatal(err)
	}
	apply := v.Applier()
	const added = `"env":"a=b,<c>","n":"2"`
	if got := *apply(nil); got != (cloudlog.Source{Server: "db", Attributes: "{" + added + "}"}) {
		t.Errorf("%+v", got)
	}
	in := cloudlog.Source{Service: "cloudwatch", Server: "old", EventID: "1", Timestamp: time.Unix(1, 0), Attributes: `{"a":1.50,"n":{}}`}
	original := in
	want := in
	want.Server, want.Attributes = "db", `{"a":1.50,`+added+`}`
	for range 2 {
		if got := *apply(&in); got != want {
			t.Errorf("got  %+v\nwant %+v", got, want)
		}
	}
	if in != original {
		t.Errorf("changed the input to %+v", in)
	}
	if got := apply(nil).Attributes; got != "{"+added+"}" {
		t.Errorf("kept attributes of another record: %s", got)
	}

	for _, args := range [][]string{
		{"--source-server", ""}, {"--source-service="}, {"--source-server", "\xff"},
		{"--source-attribute", "x"}, {"--source-attribute", "=x"}, {"--source-attribute", "x=\xff"},
	} {
		if _, err := parse(t, args...); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}
