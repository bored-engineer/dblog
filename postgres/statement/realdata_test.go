package statement

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bored-engineer/dblog/postgres"
)

func TestRealLogs(t *testing.T) {
	for name, newScanner := range map[string]func(*os.File) postgres.Scanner{
		"postgresql.log":  func(f *os.File) postgres.Scanner { return postgres.NewTextScanner(f) },
		"postgresql.csv":  func(f *os.File) postgres.Scanner { return postgres.NewCSVScanner(f) },
		"postgresql.json": func(f *os.File) postgres.Scanner { return postgres.NewJSONScanner(f) },
	} {
		t.Run(name, func(t *testing.T) {
			f, err := os.Open(filepath.Join("..", "testdata", "pg18", "structured", name))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			s := newScanner(f)
			kinds := map[string]int{}
			functions := map[string]uint32{}
			var params []Parameter
			position := false
			for s.Scan() {
				e, ok := Parse(s.Entry())
				if !ok {
					continue
				}
				if e.Duration == nil {
					t.Errorf("no duration: %+v", e)
				}
				kinds[e.Kind]++
				if e.Kind == KindFastpath {
					functions[e.FunctionName] = e.FunctionOID
				}
				if e.Kind == KindExecute && len(e.Parameters) == 4 {
					params = e.Parameters
				}
				position = position || e.SQL == "SELECT 1 -- look at character 12"
			}
			if s.Err() != nil {
				t.Fatal(s.Err())
			}
			for _, kind := range []string{KindStatement, KindParse, KindBind, KindExecute, KindFastpath} {
				if kinds[kind] == 0 {
					t.Errorf("no %s events: %v", kind, kinds)
				}
			}
			want := []string{"1", "2", `it's, a "test"`, "two\nlines"}
			if len(params) != len(want) {
				t.Fatalf("parameters: %+v", params)
			}
			for i, w := range want {
				if params[i].Value != w || params[i].Null {
					t.Errorf("parameter %d: %+v, want %q", i+1, params[i], w)
				}
			}
			if functions["lo_creat"] == 0 && functions["lo_create"] == 0 {
				t.Errorf("fastpath functions: %v", functions)
			}
			if !position {
				t.Error("statement text ending in a position was altered")
			}
		})
	}
}
