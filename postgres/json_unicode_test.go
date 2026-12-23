package postgres

import "testing"

func TestUnpairedSurrogate(t *testing.T) {
	for raw, want := range map[string]bool{
		`"\uD83D\ude00"`:       false,
		`"\\ud800"`:            false,
		`"\ufffd�"`:            false,
		`"\uD7FF\ue000"`:       false,
		`"\ud800"`:             true,
		`"\uDFFF"`:             true,
		`"\ud800\u0041"`:       true,
		`"\ud800\ud800\udfff"`: true,
		`"\ud800\udfff\udfff"`: true,
		`"\\\uDBFF"`:           true,
		`"\ud800\\udfff"`:      true,
		`["\uDBFF","\uDC00"]`:  true,
	} {
		if got := hasUnpairedSurrogate([]byte(raw)); got != want {
			t.Errorf("%s: got %v, want %v", raw, got, want)
		}
	}
}

func FuzzSurrogateDetection(f *testing.F) {
	for _, s := range []string{`"\ud800"`, `"\uDBFF\uDFFF"`, `"\uFFFF"`, `"\\udfff"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		p := jsonParser{data: []byte(raw)}
		if _, err := p.string(); err == nil && p.i == len(raw) && hasUnpairedSurrogate(p.data) != p.repaired {
			t.Fatalf("surrogate detection disagrees with jsonlog decoder on %q", raw)
		}
	})
}
